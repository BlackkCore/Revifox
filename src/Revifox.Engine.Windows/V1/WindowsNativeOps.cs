using Revifox.Core;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Revifox.Windows;

namespace Revifox.Engine.Windows.V1;

public sealed record RegEntrySpec(
    string Hive,
    string Path,
    string Name,
    string ValueKind,
    string? ApplyValue,
    string? DefaultOriginalValue,
    bool RemoveOnApply = false);

public sealed record ServiceEntrySpec(
    string ServiceName,
    int ApplyStartType,
    int DefaultOriginalStartType,
    bool StopOnApply = false,
    bool StartOnUndo = false);

public sealed record TaskEntrySpec(string TaskPath, bool DisableOnApply);

public sealed record InstalledAppxInfo(string Name, string PackageFullName, string Publisher);

public sealed record RestorePointEntry(uint SequenceNumber, string Description, DateTimeOffset CreatedAt, string TypeLabel);

public sealed record StartupAppInfo(string Scope, string Name, string Command, bool IsEnabled, bool IsMicrosoft, string Fingerprint);

public sealed record CleanupCategoryInfo(string Id, string Label, string Path, long Bytes);

public sealed record DiagnosticsSnapshot(
    double CpuUsagePercent,
    double RamUsedGb,
    double RamTotalGb,
    double RamUsagePercent,
    double? CpuTempCelsius,
    double? GpuTempCelsius,
    string SystemDriveSummary,
    double SystemDriveFreeGb,
    double SystemDriveTotalGb,
    string SsdHealthStatus,
    double? BootTimeSeconds,
    IReadOnlyList<ProcessUsageInfo> TopProcesses,
    bool UltimatePerformanceAvailable,
    string ActivePowerPlanName,
    int BackgroundProcessCount = 0);

public sealed record ProcessUsageInfo(string Name, int Pid, double MemoryMb, double CpuSeconds);

/// <summary>
/// One active network adapter and the DNS servers set on it by hand. An empty list means "automatic" (from DHCP).
/// <paramref name="Id"/> is the adapter GUID and <paramref name="V4Index"/>/<paramref name="V6Index"/> are the interface indexes, so nothing depends on the Windows display language.
/// </summary>
public sealed record DnsAdapterState(string Id, string Name, int V4Index, int? V6Index, IReadOnlyList<string> V4, IReadOnlyList<string> V6);

public interface INativeWindowsBackend
{
    InteractiveUserInfo InteractiveUser { get; }

    RegistryValueSnapshot ReadRegistry(string hive, string path, string name);
    bool WriteRegistry(string hive, string path, string name, string valueKind, string? value, bool removeValue = false);

    ServiceStateSnapshot ReadService(string serviceName);
    /// <param name="delayedAutoStart">For start type 2: true for "Automatic (Delayed Start)", false for plain automatic, null to keep the delayed flag the service already has.</param>
    bool SetServiceStartType(string serviceName, int startType, bool stopIfDisabling = false, bool startIfEnabling = false, bool? delayedAutoStart = null);

    TaskStateSnapshot ReadScheduledTask(string taskPath);
    bool SetScheduledTaskEnabled(string taskPath, bool enabled);

    IReadOnlyList<StartupAppInfo> EnumerateStartupApps();
    StartupStateSnapshot ReadStartupState(string scope, string name);
    bool SetStartupEnabled(string scope, string name, bool enabled);

    IReadOnlyList<InstalledAppxInfo> EnumerateAppxPackages();
    bool RemoveAppxPackage(string packageNamePattern);

    IReadOnlyList<CleanupCategoryInfo> MeasureCleanupCategories();
    (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanCleanupCategory(string categoryId);
    long MeasureSafeTempAndCacheBytes(out IReadOnlyList<(string Label, string Path, long Bytes)> breakdown);
    (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanSafeTempAndCaches();

    (int ExitCode, string StdOut, string StdErr) RunSystemTool(string executableName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default);

    string? ReadWindowsEdition();
    bool? ReadOptionalFeatureEnabled(string featureName, CancellationToken ct = default);
    (bool Ok, bool RebootRequired, string Detail) SetOptionalFeatureEnabled(string featureName, bool enable, CancellationToken ct = default);

    IReadOnlyList<RestorePointEntry> ListRestorePoints();
    RestorePointBatchDecision AttemptCreateRestorePoint(string description, bool enableProtectionIfOff);
    bool DeleteRestorePoint(uint sequenceNumber);

    DiagnosticsSnapshot CollectDiagnostics();
    void BroadcastSettingsChange();
    void RestartExplorer();

    /// <summary>Full task paths found under a Task Scheduler folder such as <c>\Microsoft\Windows\WindowsUpdate\</c> (folders below it included).</summary>
    IReadOnlyList<string> EnumerateTaskPaths(string folder) => [];

    /// <summary>Active (connected, non-loopback, non-tunnel) adapters with their hand-set DNS servers. Empty when none can be found.</summary>
    IReadOnlyList<DnsAdapterState> ReadDnsAdapters() => [];

    /// <summary>Sets an adapter's DNS servers; an empty list restores automatic (DHCP) for that family. IPv6 is skipped when the adapter has none. False if any change failed.</summary>
    bool SetDnsServers(string adapterId, IReadOnlyList<string> v4, IReadOnlyList<string> v6) => false;
}

/// <summary>
/// Live Windows 11 implementation of <see cref="INativeWindowsBackend"/> using direct Win32/.NET APIs
/// and fixed-argument System32 tools. 100% AOT-compatible.
/// </summary>
public sealed partial class LiveWindowsBackend : INativeWindowsBackend
{
    private readonly WindowsServicingStore _servicing = new();
    private readonly WindowsRestorePointBackend _rpBackend = new();

    public InteractiveUserInfo InteractiveUser => InteractiveUserResolver.Resolve();

    public RegistryValueSnapshot ReadRegistry(string hive, string path, string name)
    {
        try
        {
            using var key = InteractiveUserResolver.OpenSubKeyReadOnly(hive, path, InteractiveUser);
            if (key is null)
                return new(hive, path, name, "None", null, Existed: false);

            var val = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (val is null)
                return new(hive, path, name, "None", null, Existed: false);

            var kind = key.GetValueKind(name);
            var serialized = kind switch
            {
                RegistryValueKind.Binary when val is byte[] bytes => Convert.ToHexString(bytes),
                RegistryValueKind.MultiString when val is string[] arr => string.Join("\n", arr),
                RegistryValueKind.DWord => Convert.ToUInt32(val, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
                RegistryValueKind.QWord => Convert.ToUInt64(val, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
                _ => Convert.ToString(val, CultureInfo.InvariantCulture) ?? "",
            };
            return new(hive, path, name, kind.ToString(), serialized, Existed: true);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return new(hive, path, name, "None", null, Existed: false);
        }
    }

    public bool WriteRegistry(string hive, string path, string name, string valueKind, string? value, bool removeValue = false)
    {
        try
        {
            if (removeValue || string.Equals(value, "<RemoveEntry>", StringComparison.OrdinalIgnoreCase) || string.Equals(valueKind, "Remove", StringComparison.OrdinalIgnoreCase))
            {
                using var existing = InteractiveUserResolver.OpenSubKeyExistingWritable(hive, path, InteractiveUser);
                existing?.DeleteValue(name, throwOnMissingValue: false);
                return true;
            }

            using var key = InteractiveUserResolver.OpenSubKey(hive, path, writable: true, InteractiveUser);
            if (key is null) return false;

            switch (valueKind.ToLowerInvariant())
            {
                case "dword":
                    var dw = uint.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var u32)
                        ? unchecked((int)u32)
                        : int.Parse(value ?? "0", CultureInfo.InvariantCulture);
                    key.SetValue(name, dw, RegistryValueKind.DWord);
                    break;
                case "qword":
                    var qw = ulong.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var u64)
                        ? unchecked((long)u64)
                        : long.Parse(value ?? "0", CultureInfo.InvariantCulture);
                    key.SetValue(name, qw, RegistryValueKind.QWord);
                    break;
                case "expandstring":
                    key.SetValue(name, value ?? "", RegistryValueKind.ExpandString);
                    break;
                case "multistring":
                    var multi = string.IsNullOrEmpty(value) ? Array.Empty<string>() : value.Split('\n');
                    key.SetValue(name, multi, RegistryValueKind.MultiString);
                    break;
                case "binary":
                    var bytes = string.IsNullOrEmpty(value) ? [] : Convert.FromHexString(value);
                    key.SetValue(name, bytes, RegistryValueKind.Binary);
                    break;
                default:
                    key.SetValue(name, value ?? "", RegistryValueKind.String);
                    break;
            }
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException or FormatException)
        {
            return false;
        }
    }

    public ServiceStateSnapshot ReadService(string serviceName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}", writable: false);
            if (key?.GetValue("Start") is int start)
                return new(serviceName, start, Existed: true, DelayedAutoStart: start == 2 ? key.GetValue("DelayedAutostart") is int d && d != 0 : null);
            return new(serviceName, -1, Existed: false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return new(serviceName, -1, Existed: false);
        }
    }

    private static bool RawDelayedFlag(string serviceName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}", writable: false);
            return key?.GetValue("DelayedAutostart") is int d && d != 0;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return false;
        }
    }

    public bool SetServiceStartType(string serviceName, int startType, bool stopIfDisabling = false, bool startIfEnabling = false, bool? delayedAutoStart = null)
    {
        try
        {
            // sc.exe "start= auto", "demand" and "disabled" all clear the delayed flag, so an automatic start says which one it is.
            // Unknown (1.0.0 history): keep the raw flag even when the service is not automatic now; 1.0.0 wrote Start directly and left DelayedAutostart set.
            var delayed = startType == 2 && (delayedAutoStart ?? RawDelayedFlag(serviceName));
            // Go through the SCM (like WinUtil's Set-Service): a raw registry Start write is only read at boot.
            var scStart = startType switch { 0 => "boot", 1 => "system", 2 => delayed ? "delayed-auto" : "auto", 3 => "demand", 4 => "disabled", _ => null };
            if (scStart is null) return false; // never write a start type Windows does not define
            var (scExit, _, _) = RunSystemTool("sc.exe", ["config", serviceName, "start=", scStart], TimeSpan.FromSeconds(15));
            if (scExit != 0)
            {
                // Protected services (WaaSMedicSvc) refuse the SCM even for admins; fall back to the registry value, effective after restart.
                using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}", writable: true);
                if (key is null) return false;
                key.SetValue("Start", startType, RegistryValueKind.DWord);
                if (startType == 2) key.SetValue("DelayedAutostart", delayed ? 1 : 0, RegistryValueKind.DWord);
            }

            if (stopIfDisabling && startType == 4)
                _ = RunSystemTool("sc.exe", ["stop", serviceName], TimeSpan.FromSeconds(15));
            else if (startIfEnabling && startType == 2)
                _ = RunSystemTool("sc.exe", ["start", serviceName], TimeSpan.FromSeconds(15));
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return false;
        }
    }

    public TaskStateSnapshot ReadScheduledTask(string taskPath)
    {
        // /XML is locale-independent: <Enabled>false</Enabled> inside <Settings> denotes a disabled task.
        var (exit, xml, _) = RunSystemTool("schtasks.exe", ["/Query", "/TN", taskPath, "/XML"], TimeSpan.FromSeconds(15));
        if (exit != 0 || string.IsNullOrWhiteSpace(xml))
            return new(taskPath, Enabled: false, Existed: false);
        var disabled = IsTaskXmlDisabled(xml);
        return new(taskPath, Enabled: !disabled, Existed: true);
    }

    internal static bool IsTaskXmlDisabled(string taskXml)
    {
        var settingsStart = taskXml.IndexOf("<Settings", StringComparison.OrdinalIgnoreCase);
        var settingsEnd = settingsStart >= 0
            ? taskXml.IndexOf("</Settings>", settingsStart, StringComparison.OrdinalIgnoreCase)
            : -1;
        var scope = settingsStart >= 0 && settingsEnd > settingsStart
            ? taskXml.Substring(settingsStart, settingsEnd - settingsStart)
            : taskXml;
        return scope.Contains("<Enabled>false</Enabled>", StringComparison.OrdinalIgnoreCase);
    }

    public bool SetScheduledTaskEnabled(string taskPath, bool enabled)
    {
        var flag = enabled ? "/Enable" : "/Disable";
        var (exit, _, _) = RunSystemTool("schtasks.exe", ["/Change", "/TN", taskPath, flag], TimeSpan.FromSeconds(20));
        return exit == 0;
    }

    public IReadOnlyList<StartupAppInfo> EnumerateStartupApps()
    {
        var list = new List<StartupAppInfo>();
        ReadRunKey("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", list);
        ReadRunKey("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", list);
        return list;
    }

    private void ReadRunKey(string scope, string runPath, string approvedPath, List<StartupAppInfo> list)
    {
        try
        {
            using var runKey = InteractiveUserResolver.OpenSubKeyReadOnly(scope, runPath, InteractiveUser);
            if (runKey is null) return;
            using var approvedKey = InteractiveUserResolver.OpenSubKeyReadOnly(scope, approvedPath, InteractiveUser);

            foreach (var name in runKey.GetValueNames())
            {
                if (string.IsNullOrWhiteSpace(name)) continue;
                var cmd = runKey.GetValue(name) as string ?? "";
                if (string.IsNullOrWhiteSpace(cmd)) continue;
                var enabled = true;
                if (approvedKey?.GetValue(name) is byte[] raw && raw.Length >= 4)
                    enabled = (raw[0] & 1) == 0;

                var lower = (name + " " + cmd).ToLowerInvariant();
                var isMicrosoft = lower.Contains("securityhealth") || lower.Contains("windows defender")
                    || lower.Contains("windefend") || lower.Contains("realtek") || lower.Contains("nvidia")
                    || lower.Contains("amd") || lower.Contains("intel") || lower.Contains("audio")
                    || lower.Contains("vanguard") || lower.Contains("vgtray") || lower.Contains("easyanticheat")
                    || lower.Contains("battleye") || lower.Contains("faceit");

                list.Add(new StartupAppInfo(scope, name, cmd, enabled, isMicrosoft, $"{scope}|{name}"));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
    }

    public StartupStateSnapshot ReadStartupState(string scope, string name)
    {
        var apps = EnumerateStartupApps();
        var match = apps.FirstOrDefault(a => string.Equals(a.Scope, scope, StringComparison.OrdinalIgnoreCase)
            && string.Equals(a.Name, name, StringComparison.OrdinalIgnoreCase));
        return match is null
            ? new(scope, name, Enabled: false, Existed: false)
            : new(scope, name, Enabled: match.IsEnabled, Existed: true);
    }

    public bool SetStartupEnabled(string scope, string name, bool enabled)
    {
        var approvedPath = scope.Equals("HKCU", StringComparison.OrdinalIgnoreCase)
            ? @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
            : @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        try
        {
            using var key = InteractiveUserResolver.OpenSubKey(scope, approvedPath, writable: true, InteractiveUser);
            if (key is null) return false;
            var payload = new byte[12];
            payload[0] = enabled ? (byte)0x02 : (byte)0x03;
            key.SetValue(name, payload, RegistryValueKind.Binary);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return false;
        }
    }

    public IReadOnlyList<InstalledAppxInfo> EnumerateAppxPackages()
    {
        var list = new List<InstalledAppxInfo>();
        try
        {
            var (exit, stdout, _) = RunSystemTool("powershell.exe",
                ["-NoProfile", "-NonInteractive", "-Command",
                 "Get-AppxPackage -AllUsers | Select-Object Name,PackageFullName,Publisher | ConvertTo-Csv -NoTypeInformation"],
                TimeSpan.FromSeconds(30));
            if (exit != 0 || string.IsNullOrWhiteSpace(stdout)) return list;

            var lines = stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
            for (var i = 1; i < lines.Length; i++)
            {
                var parts = ParseCsvLine(lines[i]);
                if (parts.Count >= 3 && !string.IsNullOrWhiteSpace(parts[0]))
                    list.Add(new InstalledAppxInfo(parts[0], parts[1], parts[2]));
            }
        }
        catch { }
        return list;
    }

    public bool RemoveAppxPackage(string packageNamePattern)
    {
        if (string.IsNullOrWhiteSpace(packageNamePattern)
            || packageNamePattern.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or '*')))
            return false;

        if (AppxRemovalCatalog.IsProtectedPackage(packageNamePattern.Trim('*')))
            return false;

        // Remove per-user, all-users, and provisioned packages, then verify the package is actually gone.
        var script =
            $"$pat = '{packageNamePattern}'; " +
            "$hadErr = $false; " +
            "$userPkgs = @(Get-AppxPackage -Name $pat -ErrorAction SilentlyContinue); " +
            "foreach ($p in $userPkgs) { try { Remove-AppxPackage -Package $p.PackageFullName -ErrorAction Stop } catch { $hadErr = $true } }; " +
            "$allPkgs = @(Get-AppxPackage -AllUsers -Name $pat -ErrorAction SilentlyContinue); " +
            "foreach ($p in $allPkgs) { try { Remove-AppxPackage -Package $p.PackageFullName -AllUsers -ErrorAction Stop } catch { $hadErr = $true } }; " +
            "$prov = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object DisplayName -Like $pat); " +
            "foreach ($pr in $prov) { try { Remove-AppxProvisionedPackage -Online -PackageName $pr.PackageName -ErrorAction Stop | Out-Null } catch { $hadErr = $true } }; " +
            "$remUser = @(Get-AppxPackage -AllUsers -Name $pat -ErrorAction SilentlyContinue); " +
            "$remProv = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object DisplayName -Like $pat); " +
            "if ($remUser.Count -gt 0 -or $remProv.Count -gt 0) { exit 2 }; " +
            "if ($hadErr -and $userPkgs.Count -eq 0 -and $allPkgs.Count -eq 0 -and $prov.Count -eq 0) { exit 1 }; " +
            "exit 0";
        var (exit, _, _) = RunSystemTool("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], TimeSpan.FromMinutes(2));
        return exit == 0;
    }

    private IReadOnlyList<(string Id, string Label, string Path)> SafeCleanupLocations()
    {
        var userProfile = InteractiveUser.ProfilePath;
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var localAppData = Path.Combine(userProfile, "AppData", "Local");
        // Never the TEMP variable: a user-set value could point anywhere, and this process is elevated.
        var userTemp = Path.Combine(localAppData, "Temp");
        return
        [
            ("windows_temp", "Windows Temp", Path.Combine(winDir, "Temp")),
            ("user_temp", "User Temp", userTemp),
            ("windows_prefetch", "Windows Prefetch", Path.Combine(winDir, "Prefetch")),
            ("d3d_cache", "DirectX Shader Cache", Path.Combine(localAppData, "D3DSCache")),
            ("wer_archive", "Windows Error Reports", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows", "WER", "ReportArchive")),
            ("delivery_opt", "Delivery Optimization Cache", Path.Combine(winDir, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Cache")),
        ];
    }

    public IReadOnlyList<CleanupCategoryInfo> MeasureCleanupCategories()
    {
        var items = new List<CleanupCategoryInfo>();
        var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (id, label, rawPath) in SafeCleanupLocations())
        {
            string fullPath;
            try { fullPath = Path.GetFullPath(rawPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
            catch { fullPath = rawPath; }

            long bytes = 0;
            if (!string.IsNullOrWhiteSpace(fullPath) && seenDirs.Add(fullPath) && Directory.Exists(fullPath))
            {
                bytes = MeasureDirectoryBytesExact(fullPath);
            }
            items.Add(new CleanupCategoryInfo(id, label, fullPath, bytes));
        }
        return items;
    }

    /// <summary>Files younger than this are never cleaned (they may belong to a running app or installer).</summary>
    public static readonly TimeSpan CleanupMinAge = TimeSpan.FromHours(24);

    public static long MeasureDirectoryBytesExact(string directoryPath, TimeSpan? minAge = null) =>
        Revifox.Engine.Windows.WindowsRegenerableCleanStore.CleanTree(directoryPath, minAge ?? CleanupMinAge, delete: false).BytesDeleted;

    public long MeasureSafeTempAndCacheBytes(out IReadOnlyList<(string Label, string Path, long Bytes)> breakdown)
    {
        var cats = MeasureCleanupCategories();
        breakdown = cats.Select(c => (c.Label, c.Path, c.Bytes)).ToList();
        return cats.Sum(c => c.Bytes);
    }

    public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanCleanupCategory(string categoryId)
    {
        var loc = SafeCleanupLocations().FirstOrDefault(l => l.Id.Equals(categoryId, StringComparison.OrdinalIgnoreCase));
        if (string.IsNullOrWhiteSpace(loc.Path)) return (0, 0, 0);
        return CleanDirectorySafe(loc.Path);
    }

    public static (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanDirectorySafe(string directoryPath, TimeSpan? minAge = null)
    {
        var r = Revifox.Engine.Windows.WindowsRegenerableCleanStore.CleanTree(directoryPath, minAge ?? CleanupMinAge, delete: true);
        return (r.BytesDeleted, r.FilesDeleted, r.ReparsePointsSkipped + r.LockedSkipped);
    }

    public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanSafeTempAndCaches()
    {
        long freed = 0;
        int deleted = 0, skipped = 0;
        var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (_, _, rawPath) in SafeCleanupLocations())
        {
            string fullPath;
            try { fullPath = Path.GetFullPath(rawPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
            catch { fullPath = rawPath; }
            if (!seenDirs.Add(fullPath)) continue;
            var (f, d, s) = CleanDirectorySafe(fullPath);
            freed += f;
            deleted += d;
            skipped += s;
        }
        return (freed, deleted, skipped);
    }

    /// <summary>Test seam (InternalsVisibleTo only): replaces the System32 tool runner so SCM, DNS and task logic can be tested without touching the machine.</summary>
    internal Func<string, IReadOnlyList<string>, (int ExitCode, string StdOut, string StdErr)>? ToolRunner { get; init; }

    public (int ExitCode, string StdOut, string StdErr) RunSystemTool(string executableName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default)
    {
        if (ToolRunner is { } fake) return fake(executableName, args);
        var sysDir = Environment.SystemDirectory;
        var exePath = ResolveToolPath(sysDir, executableName);

        if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath))
            return (-1, "", RuntimeText.T("nat.noTool", "System tool not found: {0}", exePath ?? executableName));

        var psi = new ProcessStartInfo(exePath)
        {
            WorkingDirectory = sysDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        try
        {
            var r = BoundedWindowsTool.Run(psi, timeout, ct);
            return (r.ExitCode, r.StdOut, r.StdErr);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            return (-1, "", ex.Message);
        }
    }

    internal static string? ResolveToolPath(string sysDir, string executableName)
    {
        if (executableName.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase))
            return Path.Combine(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe");

        if (executableName.Equals("OneDriveSetup.exe", StringComparison.OrdinalIgnoreCase))
        {
            var sys32 = Path.Combine(sysDir, "OneDriveSetup.exe");
            if (File.Exists(sys32)) return sys32;
            var sysWow64 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64", "OneDriveSetup.exe");
            if (File.Exists(sysWow64)) return sysWow64;
            return sys32;
        }

        // Elevated, so only the protected App Installer package under Program Files\WindowsApps; never the user's alias folder or PATH.
        if (executableName.Equals("winget.exe", StringComparison.OrdinalIgnoreCase))
            return Revifox.WinGet.WinGetBulkRunner.Resolve(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));

        return Path.Combine(sysDir, executableName);
    }

    public string? ReadWindowsEdition()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", false);
            return key?.GetValue("EditionID") as string ?? key?.GetValue("ProductName") as string;
        }
        catch { return null; }
    }

    public bool? ReadOptionalFeatureEnabled(string featureName, CancellationToken ct = default) =>
        _servicing.ReadOptionalFeature(featureName, ct);

    public (bool Ok, bool RebootRequired, string Detail) SetOptionalFeatureEnabled(string featureName, bool enable, CancellationToken ct = default)
    {
        var args = enable
            ? new[] { "/Online", "/Enable-Feature", $"/FeatureName:{featureName}", "/All", "/NoRestart" }
            : new[] { "/Online", "/Disable-Feature", $"/FeatureName:{featureName}", "/NoRestart" };
        var (exit, stdout, stderr) = RunSystemTool("dism.exe", args, TimeSpan.FromMinutes(15), ct);
        if (exit == 0) return (true, false, "Completed.");
        if (exit is 3010 or 1641) return (true, true, "Completed. A Windows restart is required.");
        var msg = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : stderr.Trim();
        return (false, false, string.IsNullOrWhiteSpace(msg) ? $"DISM exited with code {exit}." : msg);
    }

    public IReadOnlyList<RestorePointEntry> ListRestorePoints()
    {
        var list = new List<RestorePointEntry>();
        var (exit, stdout, _) = RunSystemTool("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-Command",
             "Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Select-Object SequenceNumber,Description,CreationTime,RestorePointType | ConvertTo-Csv -NoTypeInformation"],
            TimeSpan.FromSeconds(20));
        if (exit != 0 || string.IsNullOrWhiteSpace(stdout)) return list;

        var lines = stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        for (var i = 1; i < lines.Length; i++)
        {
            var parts = ParseCsvLine(lines[i]);
            if (parts.Count >= 4 && uint.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var seq))
            {
                var created = TryParseWmiOrIsoDate(parts[2]) ?? DateTimeOffset.UtcNow;
                var typeLabel = parts[3] switch
                {
                    "0" => RuntimeText.T("rp.type.install", "Application Install"),
                    "1" => RuntimeText.T("rp.type.uninstall", "Application Uninstall"),
                    "10" => RuntimeText.T("rp.type.driver", "Device Driver Install"),
                    "12" => RuntimeText.T("rp.type.settings", "Modify Settings"),
                    _ => RuntimeText.T("rp.type.system", "System Restore Point"),
                };
                list.Add(new RestorePointEntry(seq, parts[1], created, typeLabel));
            }
        }
        return list.OrderByDescending(r => r.SequenceNumber).ToList();
    }

    public RestorePointBatchDecision AttemptCreateRestorePoint(string description, bool enableProtectionIfOff)
    {
        long totalBytes = 0;
        long freeBytes = 0;
        try
        {
            var di = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\");
            totalBytes = di.TotalSize;
            freeBytes = di.AvailableFreeSpace;
        }
        catch { }

        var coordinator = new RestorePointCoordinator(_rpBackend);
        return coordinator.PrepareForBatch(description, freeBytes > 1024L * 1024 * 1024, totalBytes, enableProtectionIfOff);
    }

    public bool DeleteRestorePoint(uint sequenceNumber)
    {
        try { return SRRemoveRestorePoint(sequenceNumber) == 0; }
        catch { return false; }
    }

    public DiagnosticsSnapshot CollectDiagnostics()
    {
        var cpuPct = ReadCpuUsagePercent();
        var (ramUsedGb, ramTotalGb, ramPct) = ReadMemoryUsage();
        var (driveSummary, freeGb, totalGb) = ReadSystemDrive();
        var (topProcs, procCount) = ReadTopProcessesWithCount(8);
        var (ultAvail, activePlan) = ReadPowerPlanInfo();
        var (cpuTemp, ssdHealth, bootSec) = ReadCimDiagnostics();
        double? gpuTemp = null; // Never invent GPU temperature when unavailable.

        return new DiagnosticsSnapshot(
            cpuPct, ramUsedGb, ramTotalGb, ramPct,
            cpuTemp, gpuTemp,
            driveSummary, freeGb, totalGb,
            ssdHealth, bootSec, topProcs,
            ultAvail, activePlan,
            BackgroundProcessCount: procCount);
    }

    public void BroadcastSettingsChange()
    {
        try
        {
            _ = SendMessageTimeout(new IntPtr(0xFFFF), 0x001A, IntPtr.Zero, "ImmersiveColorSet", 0x0002, 2000, out _);
            _ = SendMessageTimeout(new IntPtr(0xFFFF), 0x001A, IntPtr.Zero, "Policy", 0x0002, 2000, out _);
        }
        catch { }
    }

    public void RestartExplorer()
    {
        try
        {
            foreach (var p in Process.GetProcessesByName("explorer"))
            {
                using (p)
                {
                    try { p.Kill(); p.WaitForExit(3000); } catch { }
                }
            }
            var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            if (File.Exists(explorer))
                Process.Start(new ProcessStartInfo(explorer) { UseShellExecute = true });
        }
        catch { }
    }

    private static double ReadCpuUsagePercent()
    {
        try
        {
            // Take the median of 3 consecutive 250ms intervals to filter out single-interval spikes
            // and keep Before vs After CPU readings comparable.
            Span<double> samples = stackalloc double[3];
            var count = 0;
            for (var i = 0; i < 3; i++)
            {
                if (!GetSystemTimes(out var idle1, out var kernel1, out var user1)) break;
                Thread.Sleep(250);
                if (!GetSystemTimes(out var idle2, out var kernel2, out var user2)) break;
                var idle = idle2 - idle1;
                var total = (kernel2 - kernel1) + (user2 - user1);
                if (total == 0) continue;
                var busy = Math.Clamp(1.0 - ((double)idle / total), 0.0, 1.0);
                samples[count++] = Math.Round(busy * 100.0, 1);
            }
            if (count == 0) return 0;
            if (count == 1) return samples[0];
            if (count == 2) return Math.Round((samples[0] + samples[1]) / 2.0, 1);
            samples.Sort();
            return samples[1];
        }
        catch { return 0; }
    }

    private static (double UsedGb, double TotalGb, double Pct) ReadMemoryUsage()
    {
        const double gb = 1024d * 1024d * 1024d;
        Span<double> usedSamples = stackalloc double[3];
        double totalGb = 0;
        var count = 0;
        for (var i = 0; i < 3; i++)
        {
            var mem = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            if (GlobalMemoryStatusEx(ref mem) && mem.ullTotalPhys > 0)
            {
                totalGb = mem.ullTotalPhys / gb;
                usedSamples[count++] = (mem.ullTotalPhys - mem.ullAvailPhys) / gb;
            }
            if (i < 2) Thread.Sleep(150);
        }
        if (count == 0 || totalGb <= 0) return (0, 0, 0);
        var slice = usedSamples[..count];
        slice.Sort();
        var used = slice[count / 2];
        var pct = Math.Round(used / totalGb * 100.0, 1);
        return (Math.Round(used, 1), Math.Round(totalGb, 1), pct);
    }

    private (double? CpuTemp, string SsdHealth, double? BootSec) ReadCimDiagnostics()
    {
        double? cpuTemp = null;
        string ssdHealth = "Unavailable";
        double? bootSec = null;

        const string script =
            "$t = try { (Get-CimInstance -Namespace root/WMI -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop | Measure-Object CurrentTemperature -Maximum).Maximum } catch { $null }; " +
            "$d = try { (Get-PhysicalDisk -ErrorAction Stop | ForEach-Object { \"$($_.FriendlyName): $($_.HealthStatus)\" }) -join ' | ' } catch { 'Unavailable' }; " +
            "$b = try { (Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100} -MaxEvents 1 -ErrorAction Stop).Properties[6].Value } catch { $null }; " +
            "Write-Output \"TEMP=$t\"; Write-Output \"DISK=$d\"; Write-Output \"BOOT=$b\"";

        var (exit, stdout, _) = RunSystemTool("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], TimeSpan.FromSeconds(15));
        if (exit == 0 && !string.IsNullOrWhiteSpace(stdout))
        {
            foreach (var raw in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (raw.StartsWith("TEMP=", StringComparison.Ordinal) && double.TryParse(raw[5..], NumberStyles.Float, CultureInfo.InvariantCulture, out var tRaw))
                {
                    var c = (tRaw / 10.0) - 273.15;
                    if (c is > 5 and < 125) cpuTemp = Math.Round(c, 1);
                }
                else if (raw.StartsWith("DISK=", StringComparison.Ordinal) && raw.Length > 5)
                {
                    ssdHealth = raw[5..].Trim();
                }
                else if (raw.StartsWith("BOOT=", StringComparison.Ordinal) && double.TryParse(raw[5..], NumberStyles.Float, CultureInfo.InvariantCulture, out var ms) && ms > 0)
                {
                    bootSec = Math.Round(ms / 1000.0, 1);
                }
            }
        }
        return (cpuTemp, string.IsNullOrWhiteSpace(ssdHealth) ? "Unavailable" : ssdHealth, bootSec);
    }

    private static (string Summary, double FreeGb, double TotalGb) ReadSystemDrive()
    {
        try
        {
            var root = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
            var di = new DriveInfo(root);
            const double gb = 1024d * 1024d * 1024d;
            var free = Math.Round(di.AvailableFreeSpace / gb, 1);
            var total = Math.Round(di.TotalSize / gb, 1);
            return (string.Create(CultureInfo.InvariantCulture, $"{root} {free:0.0} GB free of {total:0.0} GB"), free, total);
        }
        catch { return ("Unavailable", 0, 0); }
    }

    private static (IReadOnlyList<ProcessUsageInfo> Top, int TotalCount) ReadTopProcessesWithCount(int count)
    {
        var list = new List<ProcessUsageInfo>();
        var totalCount = 0;
        try
        {
            var all = Process.GetProcesses();
            totalCount = all.Length;
            foreach (var p in all)
            {
                using (p)
                {
                    try
                    {
                        if (p.Id is 0 or 4) continue;
                        var memMb = Math.Round(p.WorkingSet64 / (1024d * 1024d), 1);
                        double cpuSec = 0;
                        try { cpuSec = Math.Round(p.TotalProcessorTime.TotalSeconds, 1); } catch { }
                        list.Add(new ProcessUsageInfo(p.ProcessName, p.Id, memMb, cpuSec));
                    }
                    catch { }
                }
            }
        }
        catch { }
        return (list.OrderByDescending(p => p.MemoryMb).Take(count).ToList(), totalCount);
    }

    private (bool UltimateAvailable, string ActivePlan) ReadPowerPlanInfo()
    {
        var (exit, stdout, _) = RunSystemTool("powercfg.exe", ["/getactivescheme"], TimeSpan.FromSeconds(10));
        var active = "Unavailable";
        if (exit == 0 && !string.IsNullOrWhiteSpace(stdout))
        {
            var start = stdout.IndexOf('(');
            var end = stdout.LastIndexOf(')');
            if (start >= 0 && end > start)
                active = stdout[(start + 1)..end].Trim();
        }
        var isUltimateActive = active.Contains("Ultimate Performance", StringComparison.OrdinalIgnoreCase);
        return (exit == 0 && !isUltimateActive, active);
    }

    private static DateTimeOffset? TryParseWmiOrIsoDate(string raw)
    {
        if (DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dto))
            return dto;
        if (raw.Length >= 14 && DateTime.TryParseExact(raw[..14], "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dt))
            return new DateTimeOffset(dt);
        return null;
    }

    private static List<string> ParseCsvLine(string line)
    {
        var result = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;
        foreach (var ch in line)
        {
            if (ch == '"') inQuotes = !inQuotes;
            else if (ch == ',' && !inQuotes) { result.Add(current.ToString()); current.Clear(); }
            else current.Append(ch);
        }
        result.Add(current.ToString());
        return result;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemTimes(out ulong idleTime, out ulong kernelTime, out ulong userTime);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("srclient.dll")]
    private static partial int SRRemoveRestorePoint(uint dwRPNum);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("user32.dll", EntryPoint = "SendMessageTimeoutW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, IntPtr wParam, string lParam, uint flags, uint timeout, out IntPtr result);
}
