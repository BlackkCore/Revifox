using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.M7SandboxLab;

/// <summary>Checks shared by the delivery and wizard runs: what the installer leaves on the guest, and what it removes.</summary>
internal static partial class Program
{
    private static string PowerShellExe => Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
    private static string Work(string name) => Path.Combine(SandboxWorkDir, name);
    private static string StartMenuLink => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Revifox.lnk");
    private static string DesktopLink => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "Revifox.lnk");

    private static string CopyPayload(string name)
    {
        var target = Work(name);
        File.Copy(Path.Combine(AppContext.BaseDirectory, "payload", name), target, overwrite: true);
        return target;
    }

    /// <summary>msiexec needs PROPERTY="value", so the arguments are one raw string. <paramref name="elevate"/> is for the unelevated phase: this guest elevates without asking.</summary>
    private static int Msiexec(string arguments, string log, bool elevate = false) =>
        StartAndWait(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), $"{arguments} /norestart /l*v \"{Work(log)}\"", elevate, 600_000);

    private static int StartAndWait(string file, string arguments, bool elevate, int timeoutMs)
    {
        var info = new ProcessStartInfo(file, arguments) { UseShellExecute = elevate, CreateNoWindow = !elevate };
        if (elevate) { info.Verb = "runas"; info.WindowStyle = ProcessWindowStyle.Hidden; }
        using var process = Process.Start(info)!;
        if (process.WaitForExit(timeoutMs)) return process.ExitCode;
        try { process.Kill(entireProcessTree: true); }
        catch (Exception ex) { WriteLine($"  could not end {Path.GetFileName(file)}: {ex.Message}"); }
        return -1;
    }

    private static string RunPowerShell(string script, bool elevate)
    {
        var id = Guid.NewGuid().ToString("N");
        var (file, output) = (Work(id + ".ps1"), Work(id + ".txt"));
        File.WriteAllText(file, $"& {{\r\n{script}\r\n}} *>&1 | Out-File -LiteralPath '{output}' -Encoding utf8", new UTF8Encoding(true));
        var exit = StartAndWait(PowerShellExe, $"-NoProfile -ExecutionPolicy Bypass -File \"{file}\"", elevate, 180_000);
        return File.Exists(output) ? File.ReadAllText(output).Trim() : $"(no output, exit {exit})";
    }

    private static string ShortcutTarget(string link)
    {
        if (!File.Exists(link)) return "";
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
        return (string)shell.CreateShortcut(link).TargetPath;
    }

    private static bool SamePath(string? a, string b) => string.Equals(a?.TrimEnd('\\'), b, StringComparison.OrdinalIgnoreCase);

    private static List<(string Name, string Version, string Location)> AppsEntries()
    {
        var entries = new List<(string, string, string)>();
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var uninstall = machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")!;
            foreach (var id in uninstall.GetSubKeyNames())
            {
                using var key = uninstall.OpenSubKey(id);
                if (key?.GetValue("DisplayName") is string name && name.Contains("Revifox", StringComparison.Ordinal)
                    && key.GetValue("SystemComponent") is not 1)
                    entries.Add((name, key.GetValue("DisplayVersion") as string ?? "", key.GetValue("InstallLocation") as string ?? ""));
            }
        }
        return entries;
    }

    private static Dictionary<string, long> RowCounts(string database)
    {
        var counts = new Dictionary<string, long>(StringComparer.Ordinal);
        if (!File.Exists(database)) return counts;
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = database, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        connection.Open();
        var tables = new List<string>();
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'";
            using var reader = command.ExecuteReader();
            while (reader.Read()) tables.Add(reader.GetString(0));
        }
        foreach (var table in tables)
        {
            using var command = connection.CreateCommand();
            command.CommandText = $"SELECT COUNT(*) FROM \"{table}\"";
            counts[table] = (long)command.ExecuteScalar()!;
        }
        return counts;
    }

    private static string Show(IEnumerable<(string Name, string Version, string Location)> entries) =>
        string.Join("; ", entries.Select(e => $"{e.Name} {e.Version} at '{e.Location}'"));

    /// <summary>Folder record, Apps entry and shortcuts all point at <paramref name="root"/>, with exactly the shortcuts asked for.</summary>
    private static void CheckInstalledAt(string name, string root, bool startMenu, bool desktop)
    {
        var appExe = Path.Combine(root, AppPaths.AppExeName);
        var recorded = AppPaths.ReadRecordedInstallDir();
        var apps = AppsEntries();
        var (start, desk) = (ShortcutTarget(StartMenuLink), ShortcutTarget(DesktopLink));
        Record(name, File.Exists(appExe) && SamePath(recorded, root) && apps.Count == 1 && apps[0].Name == "Revifox" && SamePath(apps[0].Location, root)
            && (startMenu ? SamePath(start, appExe) : !File.Exists(StartMenuLink)) && (desktop ? SamePath(desk, appExe) : !File.Exists(DesktopLink)),
            $"appExists={File.Exists(appExe)}, recorded='{recorded}', apps=[{Show(apps)}], startMenu='{start}' (wanted {startMenu}), desktop='{desk}' (wanted {desktop})");
    }

    /// <summary>The task runs from the install folder and succeeds, and no other Revifox task is left.</summary>
    private static void CheckWatcherTask(string name, string root, bool elevate)
    {
        var lines = RunPowerShell("""
            Start-ScheduledTask -TaskPath '\Revifox\' -TaskName 'RevifoxWatcher'
            Start-Sleep -Seconds 3
            for ($i = 0; $i -lt 60 -and (Get-ScheduledTask -TaskPath '\Revifox\' -TaskName 'RevifoxWatcher').State -eq 'Running'; $i++) { Start-Sleep -Seconds 1 }
            'RESULT=' + (Get-ScheduledTaskInfo -TaskPath '\Revifox\' -TaskName 'RevifoxWatcher').LastTaskResult
            Get-ScheduledTask | Where-Object { ($_.TaskPath + $_.TaskName) -match 'Revifox' } | ForEach-Object { 'TASK=' + $_.TaskPath + $_.TaskName + '|' + $_.Actions[0].Execute.Trim('"') + '|' + (Test-Path -LiteralPath $_.Actions[0].Execute.Trim('"')) }
            """, elevate).Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        var tasks = lines.Where(l => l.StartsWith("TASK=", StringComparison.Ordinal)).ToList();
        var expected = $@"TASK=\Revifox\RevifoxWatcher|{Path.Combine(root, AppPaths.WatcherExeName)}|True";
        Record(name, lines.Contains("RESULT=0") && tasks.Count == 1 && tasks[0].Equals(expected, StringComparison.OrdinalIgnoreCase), string.Join("; ", lines));
    }

    private static void CheckUninstalled(string name, string root, bool elevate)
    {
        var tasks = RunPowerShell("Get-ScheduledTask | Where-Object { ($_.TaskPath + $_.TaskName) -match 'Revifox' } | ForEach-Object { $_.TaskPath + $_.TaskName }", elevate);
        var apps = AppsEntries();
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Revifox");
        var values = key?.GetValueNames() ?? [];
        var left = Directory.Exists(root) ? Directory.EnumerateFileSystemEntries(root).Take(10).Select(Path.GetFileName).ToList() : [];
        Record(name, apps.Count == 0 && !Directory.Exists(root) && !File.Exists(StartMenuLink) && !File.Exists(DesktopLink) && tasks.Length == 0 && values.Length == 0,
            $"apps=[{Show(apps)}], folderExists={Directory.Exists(root)} [{string.Join(",", left)}], startMenu={File.Exists(StartMenuLink)}, desktop={File.Exists(DesktopLink)}, tasks='{tasks}', registryValues=[{string.Join(",", values)}]");
    }

    /// <summary>Silent installs into places a standard user controls, a network path and a shared root: each must fail and leave nothing.</summary>
    private static void CheckUnsafeDestinationsRefused(string msi)
    {
        _ = RunSystemExe("sc.exe", ["config", "seclogon", "start=", "demand"], 10_000);
        _ = RunSystemExe("net.exe", ["start", "seclogon"], 15_000);
        const string user = "RevifoxOther";
        var password = "Rvf!Std" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)) + "9a";
        _ = RunSystemExe("net.exe", ["user", user, password, "/add", "/y"], 15_000);
        var made = RunExeAsUser(PowerShellExe, ["-NoProfile", "-Command",
            @"New-Item -ItemType Directory C:\StdMade, C:\Users\Public\StdTarget | Out-Null; cmd.exe /c mklink /J C:\StdLink C:\Users\Public\StdTarget"], user, password, 60_000);
        Record("Unsafe_StandardUserPreparedFolders", Directory.Exists(@"C:\StdMade") && Directory.Exists(@"C:\StdLink"), $"exit={made.ExitCode} {made.StdOut.Trim()} {made.StdErr.Trim()}");

        foreach (var (name, folder) in new[]
        {
            ("StandardUserFolder", @"C:\StdMade"), ("BelowStandardUserFolder", @"C:\StdMade\Revifox"), ("Junction", @"C:\StdLink"),
            ("NetworkPath", @"\\localhost\C$\Revifox"), ("UserProfile", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revifox")),
            ("ProgramFilesRoot", Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)),
        })
        {
            var log = $"unsafe-{name}.log";
            var exit = Msiexec($"/i \"{msi}\" /qn INSTALLFOLDER=\"{folder}\"", log);
            var reason = File.Exists(Work(log)) ? File.ReadLines(Work(log)).FirstOrDefault(l => l.Contains("Revifox setup:", StringComparison.Ordinal)) : null;
            Record($"Unsafe_{name}_Refused", exit == 1603 && AppsEntries().Count == 0 && !File.Exists(Path.Combine(folder, AppPaths.AppExeName)) && AppPaths.ReadRecordedInstallDir() is null,
                $"folder={folder}, exit={exit}, apps=[{Show(AppsEntries())}], reason='{reason?.Trim()}'");
        }
        _ = RunSystemExe("net.exe", ["user", user, "/delete"], 15_000);
    }

    /// <summary>Guest only, discarded with it: UAC on without a prompt, then a restart so the next phase runs unelevated.</summary>
    private static void RestartWithUacOn()
    {
        using (var policy = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", writable: true))
        {
            policy!.SetValue("EnableLUA", 1, RegistryValueKind.DWord);
            policy.SetValue("ConsentPromptBehaviorAdmin", 0, RegistryValueKind.DWord);
        }
        WriteLine("Guest only (discarded with it): EnableLUA=1, ConsentPromptBehaviorAdmin=0; restarting so the app can run unelevated.");
        _ = RunSystemExe("shutdown.exe", ["/r", "/t", "3"], 10_000);
    }
}
