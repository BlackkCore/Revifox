using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Uia = System.Windows.Automation;

namespace Revifox.M7SandboxLab;

/// <summary>
/// <c>--verify-standard-user</c> (N4): the delivered app, started by a real standard user, reaching the engine through its own runas path.
/// Windows asks that user for an administrator password on the secure desktop; a person types it. The only trust step is the public certificate.
/// Phase 1 (default administrator, UAC off): certificate, install, opt-in, the two accounts, UAC on, restart.
/// Phase 2: the lab starts a copy of itself as the standard user, which drives the installed app.
/// </summary>
internal static partial class Program
{
    private const string StandardUser = "rvfstd";
    private const string AdminUser = "rvfadmin";
    private const string DriverDir = @"C:\RevifoxN4Lab";
    private const string DriverOut = @"C:\RevifoxN4Out";
    private const int OwnerWaitMs = 600_000;

    private sealed record N4State(string StandardPassword, string AdminPassword, uint Original, uint? ValueBeforePreset, int InstallChecksFailed);

    private static readonly string N4StatePath = Path.Combine(SandboxWorkDir, "n4-state.json");

    private static int RunStandardUserVerification()
    {
        Directory.CreateDirectory(SandboxWorkDir);
        try { return File.Exists(N4StatePath) ? StandardUserPhaseTwo() : StandardUserPhaseOne(); }
        catch (Exception ex)
        {
            Record("N4_UnhandledException", false, ex.ToString());
            return FinishStandardUser(0);
        }
    }

    private static int FinishStandardUser(int earlierFailures)
    {
        var failed = Results.Count(r => !r.Passed) + earlierFailures;
        WriteLine($"SUMMARY: {Results.Count(r => r.Passed)}/{Results.Count} passed in this phase, {failed} failed overall.");
        File.WriteAllText(DonePath, failed == 0 ? "PASS" : "FAIL", new UTF8Encoding(false));
        foreach (var log in Directory.EnumerateFiles(SandboxWorkDir, "*.log"))
            File.Copy(log, Path.Combine(SandboxOutDir, Path.GetFileName(log)), overwrite: true);
        return failed == 0 ? ExitPassed : ExitCheckFailed;
    }

    private static string ThrowawayPassword() => "Rvf-" + RandomNumberGenerator.GetInt32(100000, 1000000) + "-ok";

    private static void ShowCredentials(N4State state)
    {
        // Console only: these guest-only accounts are discarded with the Sandbox and are never written to the log or the host.
        Console.WriteLine();
        Console.WriteLine("  ==============================================================");
        Console.WriteLine("  When Windows asks for an administrator, type:");
        Console.WriteLine($"      user name:  {AdminUser}");
        Console.WriteLine($"      password:   {state.AdminPassword}");
        Console.WriteLine("  ==============================================================");
        Console.WriteLine();
    }

    private static int StandardUserPhaseOne()
    {
        File.WriteAllText(LiveLogPath, "", new UTF8Encoding(false));
        WriteLine("=== N4 1/2: delivered installer, public certificate, two guest accounts ===");
        RecordGuestOs();
        var payload = Path.Combine(AppContext.BaseDirectory, "payload");
        var msi = CopyPayload("new.msi");
        WriteLine($"InstallerSha256: {ComputeSha256(msi)}");
        ImportReleaseCertificate(payload, msi);
        var install = Msiexec($"/i \"{msi}\" /qn", "n4-install.log");
        var root = AppPaths.DefaultInstallRoot;
        Record("N4_Install", install == 0, $"exit={install}");
        RecordInstalledSignatures(root);
        var optIn = RunExe(Path.Combine(root, AppPaths.EngineHostExeName), ["--set-apply-optin", "on", "--user-confirmed"], 60_000);
        Record("N4_OptInByAdministrator", optIn.ExitCode == 0, $"exit={optIn.ExitCode}");

        var entries = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(root, "catalog", "entries"));
        var (start, found) = PreparePowerValue((SetPowerSetting)entries.Single(e => e.Id == DeliveryEntryId).Apply!.Single());

        var state = new N4State(ThrowawayPassword(), ThrowawayPassword(), start, found, 0);
        var accounts = RunPowerShell($$"""
            $s = ConvertTo-SecureString '{{state.StandardPassword}}' -AsPlainText -Force
            $a = ConvertTo-SecureString '{{state.AdminPassword}}' -AsPlainText -Force
            New-LocalUser -Name '{{StandardUser}}' -Password $s -PasswordNeverExpires | Out-Null
            New-LocalUser -Name '{{AdminUser}}' -Password $a -PasswordNeverExpires | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member '{{StandardUser}}'
            Add-LocalGroupMember -SID 'S-1-5-32-544' -Member '{{AdminUser}}'
            'accounts-ready'
            """, elevate: false);
        Record("N4_Accounts", accounts.Contains("accounts-ready", StringComparison.Ordinal), $"standard user '{StandardUser}', administrator '{AdminUser}'");

        Directory.CreateDirectory(DriverDir);
        foreach (var f in Directory.GetFiles(AppContext.BaseDirectory)) File.Copy(f, Path.Combine(DriverDir, Path.GetFileName(f)), overwrite: true);
        Directory.CreateDirectory(DriverOut);
        _ = RunExe(Path.Combine(Environment.SystemDirectory, "icacls.exe"), [DriverOut, "/grant", StandardUser + ":(OI)(CI)M"], 30_000);

        File.WriteAllText(N4StatePath, JsonSerializer.Serialize(state with { InstallChecksFailed = Results.Count(r => !r.Passed) }));
        ShowCredentials(state);
        using (var policy = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", writable: true))
        {
            policy!.SetValue("EnableLUA", 1, RegistryValueKind.DWord);
            policy.SetValue("ConsentPromptBehaviorUser", 1, RegistryValueKind.DWord); // standard users: ask for credentials on the secure desktop
            policy.SetValue("PromptOnSecureDesktop", 1, RegistryValueKind.DWord);
        }
        WriteLine("Guest only (discarded with it): EnableLUA=1, standard users are asked for administrator credentials; restarting.");
        _ = RunSystemExe("shutdown.exe", ["/r", "/t", "3"], 10_000);
        return ExitPassed;
    }

    private static int StandardUserPhaseTwo()
    {
        var state = JsonSerializer.Deserialize<N4State>(File.ReadAllText(N4StatePath))!;
        WriteLine("=== N4 2/2: the installed app, run by the standard user ===");
        var entries = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(AppPaths.DefaultInstallRoot, "catalog", "entries"));
        var op = (SetPowerSetting)entries.Single(e => e.Id == DeliveryEntryId).Apply!.Single();
        var adapter = new WindowsSystemAdapter();
        var report = Path.Combine(DriverOut, "n4-results.json");
        File.Delete(report);
        ShowCredentials(state);
        Console.WriteLine("  Read the user name and password above, then press Enter to start. A prompt appears within a minute.");
        _ = Console.ReadLine();

        var secure = new System.Security.SecureString();
        foreach (var ch in state.StandardPassword) secure.AppendChar(ch);
        var psi = new ProcessStartInfo(Path.Combine(DriverDir, "Revifox.M7SandboxLab.exe"), $"--standard-user-driver \"{report}\"")
        {
            UserName = StandardUser, Password = secure, LoadUserProfile = true, UseShellExecute = false, WorkingDirectory = DriverDir,
        };
        using (var driver = Process.Start(psi)!)
        {
            if (!driver.WaitForExit(OwnerWaitMs * 2)) driver.Kill(entireProcessTree: true);
        }
        if (File.Exists(report))
            foreach (var item in JsonSerializer.Deserialize<List<ChildCheckResult>>(File.ReadAllText(report)) ?? []) Record(item.Name, item.Passed, item.Detail);
        else Record("N4_DriverRan", false, "the standard-user driver wrote no results");

        Record("N4_ExactOriginalAtEnd", ParsePowerUint(adapter.Detect(op).Value) == state.Original, $"value={ParsePowerUint(adapter.Detect(op).Value)} (original {state.Original})");
        return FinishStandardUser(state.InstallChecksFailed);
    }

    /// <summary>Runs as the standard user and drives the installed app.</summary>
    private static int RunStandardUserDriver(string reportPath)
    {
        var results = new List<ChildCheckResult>();
        void Add(string name, bool passed, string detail)
        {
            results.Add(new(name, passed, detail));
            File.WriteAllText(reportPath, JsonSerializer.Serialize(results));
        }
        try
        {
            using (var identity = WindowsIdentity.GetCurrent())
                Add("N4_DriverIsStandardUser", !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) && identity.Name.EndsWith("\\" + StandardUser, StringComparison.OrdinalIgnoreCase), identity.Name);

            var appExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.AppExeName);
            var entries = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(AppPaths.DefaultInstallRoot, "catalog", "entries"));
            var entry = entries.Single(e => e.Id == DeliveryEntryId);
            var op = (SetPowerSetting)entry.Apply!.Single();
            var adapter = new WindowsSystemAdapter();
            uint? Real() => ParsePowerUint(adapter.Detect(op).Value);
            var original = Real();
            DecideAcceptance(entry);

            Directory.CreateDirectory(AppPaths.DefaultUserStateDirectory);
            File.WriteAllText(Path.Combine(AppPaths.DefaultUserStateDirectory, "settings.json"), "{\"Mode\":\"Advanced\",\"Theme\":\"Light\",\"Language\":\"en\",\"WelcomeDismissed\":true}");
            var (app, window) = StartAppAsUser(appExe);
            var token = InspectProcessToken(app.Id);
            Add("N4_AppRunsUnelevatedAsStandardUser", window is not null && token is { Error: null, IsElevated: false, IsAdminEnabled: false }, token.Format());
            if (window is null) return 1;

            if (!PlanEntry(window, DeliveryEntryId, "N4", alsoTick: PerUserEntryId)) { Add("N4_PreviewRequested", false, "review options not found"); return 1; }
            var confirm = WaitFor(() => Under(window, "review-confirm", DeliveryEntryId), OwnerWaitMs);   // the owner answers the prompt now
            Add("N4_RunasPromptApprovedAndEngineLive", confirm is not null && Process.GetProcessesByName(HostProcessName).Length == 1,
                $"confirmRow={confirm is not null}, engineProcesses={Process.GetProcessesByName(HostProcessName).Length}, engineLabel='{NameOf(window, "review-engine-label")}', banner='{NameOf(window, "review-banner")}'");
            if (confirm is null) { CloseAppAndHost(app, "n4"); return 1; }
            var plan = PlanText(window);
            Add("N9_PerUserFixExplainedToStandardUser", plan.Contains(EnOtherAccount, StringComparison.Ordinal) && Under(window, "review-confirm", PerUserEntryId) is null,
                $"confirmRowForPerUserFix={Under(window, "review-confirm", PerUserEntryId) is not null}, plan='{plan}'");

            // Another process of the same user, while the real session is up: it cannot stand a second server beside the engine's pipe.
            // Its client cannot reach the busy single instance, so the caller check is proven on a lab-started engine (CheckUnsignedCallersRefused).
            var pipes = Directory.GetFiles(@"\\.\pipe\").Select(Path.GetFileName).Where(n => n!.StartsWith("Revifox.Engine.", StringComparison.Ordinal)).ToList();
            var client = pipes.Count > 0 ? ProbeEngineAsync(pipes[0]!).GetAwaiter().GetResult() : EngineReply.NoReply;
            var second = "";
            try
            {
                using var squat = new NamedPipeServerStream(pipes.FirstOrDefault() ?? "none", PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances);
                second = "created";
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException) { second = e.GetType().Name; }
            Add("N4_NoSecondServerBesideTheLiveSession", pipes.Count == 1 && client != EngineReply.Answered && second != "created",
                $"enginePipes={pipes.Count}, secondServerInstance={second}, unsignedClient={client} (not an authentication result)");

            if (Toggle(confirm, "N4_Confirm") && AcceptWarning(window, "N4") && WaitFor(() => ById(window, "review-apply") is { Current.IsEnabled: true } b ? b : null, ControlTimeoutMs) is { } apply)
                Invoke(apply);
            var changed = WaitUntil(() => Real() == op.Value, WriteTimeoutMs);
            WaitUntil(() => Under(window, "review-confirm", DeliveryEntryId) is null, ControlTimeoutMs);
            var report = PlanText(window);
            var changeId = System.Text.RegularExpressions.Regex.Match(report, @"\(change ([^)\s]+)\)") is { Success: true } m ? m.Groups[1].Value : null;
            Add("N4_ApplyThroughRunasEngine", changed, $"before={original}, after={Real()} (target {op.Value})");

            var undone = false;
            if (changeId is not null && Navigate(window, "changes", "N4_Changes") && WaitFor(() => ById(window, changeId) is { Current.IsEnabled: true } u ? u : null, ControlTimeoutMs) is { } undo)
            {
                Invoke(undo);
                undone = WaitUntil(() => Real() == original, WriteTimeoutMs);
            }
            Add("N4_ExactUndoThroughRunasEngine", undone, $"afterUndo={Real()} (original {original}), banner='{NameOf(window, "changes-banner")}'");
            var export = AppPaths.DefaultAppliedChangesPath;
            Add("N4_StandardUserReadsTheResultsFile", File.Exists(export) && File.ReadAllText(export).Contains(DeliveryEntryId, StringComparison.Ordinal), $"exists={File.Exists(export)}");
            var writable = true;
            try { File.WriteAllText(Path.Combine(AppPaths.DefaultExportDirectory, "planted.txt"), "x"); }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException) { writable = false; }
            Add("N4_StandardUserCannotWriteTheResultsFolder", !writable, $"writeSucceeded={writable}");
            CloseAppAndHost(app, "n4");
        }
        catch (Exception ex)
        {
            Add("N4_DriverException", false, ex.ToString());
        }
        // What the shared UI helpers recorded (a control that never appeared, say) belongs in the report too.
        foreach (var r in Results) Add(r.Name, r.Passed, r.Detail);
        return results.All(r => r.Passed) ? 0 : 1;
    }
}
