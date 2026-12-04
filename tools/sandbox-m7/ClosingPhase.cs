using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Windows;
using Revifox.Windows.Security;
using Uia = System.Windows.Automation;

namespace Revifox.M7SandboxLab;

/// <summary>
/// <c>--verify-closing</c>: the closing-review fixes only (F1-F6, F8), against the delivered installer, certificate and shipped trust
/// configuration. Account A is the Sandbox's own administrator, account B a second guest administrator who runs the installed app too.
/// No restart and no person needed. <c>--steps a,b</c> reruns named steps in the same guest.
/// </summary>
internal static partial class Program
{
    private const string ClosingStd = "rvfstd";
    private const string ClosingAdminB = "rvfadmin";
    private const string SecondMachineEntryId = "set-ac-sleep-timeout-30m";
    private const string SecondPerUserEntryId = "disable-game-capture";
    private const string EnOtherAccountRow = "belongs to another Windows account";
    private const string EnKeepForfeits = "Keeping the current setting gives up Undo for this change."; // KeepForfeitsUndo

    private sealed record ClosingState(string StdPassword, string AdminPassword, uint Power, uint SecondPower, string Transparency);
    private sealed record DriverInput(string OwnerMachineChange, string OwnerPerUserChange, string OwnerPendingChange);

    private static ClosingState _closing = null!;
    private static string Msi101 => Work("new.msi");
    private static string Root => AppPaths.DefaultInstallRoot;
    private static string HostExe => Path.Combine(Root, AppPaths.EngineHostExeName);
    private static string AppExe => Path.Combine(Root, AppPaths.AppExeName);
    private static string DataRoot => AppPaths.DefaultProgramDataRoot;

    private static int RunClosingVerification(string[] args)
    {
        Directory.CreateDirectory(SandboxWorkDir);
        if (File.Exists(DonePath)) File.Delete(DonePath);
        var only = args.SkipWhile(a => a != "--steps").Skip(1).FirstOrDefault()?.Split(',');
        var statePath = Work("closing.json");
        try
        {
            if (File.Exists(statePath)) _closing = JsonSerializer.Deserialize<ClosingState>(File.ReadAllText(statePath))!;
            else { _closing = PrepareClosingGuest(); File.WriteAllText(statePath, JsonSerializer.Serialize(_closing)); }
            foreach (var (name, step) in new (string, Action)[]
            {
                ("squat", StepSquattedDataRoot), ("squat100", StepSquattedFolderUnder100), ("legacy", StepChangesMadeBy100),
                ("upgrade", StepUpgrade), ("legacyundo", StepLegacyRows), ("recovery", StepRecovery), ("accounts", StepCrossAccount),
                ("ipc", () => CheckUnsignedCallersRefused(Root)), ("owner", StepEngineRefusesForeignOwner), ("lock", StepUninstallRevertLock),
                ("updater", StepUpdater), ("uninstall", StepUninstallWithRevert),
            })
            {
                if (only is not null && !only.Contains(name)) continue;
                WriteLine("--- step: " + name);
                RunSafe("Closing_" + name, step);
                CloseLeftoverApps();
            }
        }
        catch (Exception ex) { Record("Closing_UnhandledException", false, ex.ToString()); }

        var failed = Results.Count(r => !r.Passed);
        WriteLine($"SUMMARY: {Results.Count - failed}/{Results.Count} passed, {failed} failed.");
        foreach (var log in Directory.EnumerateFiles(SandboxWorkDir, "*.log"))
            File.Copy(log, Path.Combine(SandboxOutDir, Path.GetFileName(log)), overwrite: true);
        File.WriteAllText(DonePath, failed == 0 ? "PASS" : "FAIL", new UTF8Encoding(false));
        return failed == 0 ? ExitPassed : ExitCheckFailed; // the guest stays up so a failure can be examined without a second session
    }

    private static void CloseLeftoverApps()
    {
        foreach (var p in Process.GetProcessesByName("Revifox.App")) CloseAppAndHost(p, "leftover");
    }

    private static ClosingState PrepareClosingGuest()
    {
        File.WriteAllText(LiveLogPath, "", new UTF8Encoding(false));
        WriteLine("=== CLOSING REVIEW: delivered installer, public certificate, shipped trust configuration ===");
        RecordGuestOs();
        var payload = Path.Combine(AppContext.BaseDirectory, "payload");
        _ = CopyPayload("new.msi");
        _ = CopyPayload("old.msi");
        WriteLine($"InstallerSha256: {ComputeSha256(Msi101)}");
        WriteLine($"PreviousInstallerSha256: {ComputeSha256(Work("old.msi"))}");
        ImportReleaseCertificate(payload, Msi101);

        var (std, admin) = (ThrowawayPassword(), ThrowawayPassword());
        _ = RunSystemExe("sc.exe", ["config", "seclogon", "start=", "demand"], 10_000);
        _ = RunSystemExe("net.exe", ["start", "seclogon"], 15_000);
        var made = RunPowerShell($$"""
            New-LocalUser -Name '{{ClosingStd}}' -Password (ConvertTo-SecureString '{{std}}' -AsPlainText -Force) | Out-Null
            New-LocalUser -Name '{{ClosingAdminB}}' -Password (ConvertTo-SecureString '{{admin}}' -AsPlainText -Force) | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member '{{ClosingStd}}'
            Add-LocalGroupMember -SID 'S-1-5-32-544' -Member '{{ClosingAdminB}}'
            'accounts-ready'
            """, elevate: false);
        Record("Closing_Accounts", made.Contains("accounts-ready", StringComparison.Ordinal), $"standard user '{ClosingStd}', second administrator '{ClosingAdminB}'");

        var entries = PayloadEntries();
        var power = PreparePowerValue(PowerOp(entries, DeliveryEntryId)).Start;
        var second = PreparePowerValue(PowerOp(entries, SecondMachineEntryId)).Start;
        var adapter = new WindowsSystemAdapter();
        var transparency = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var found = adapter.Detect(transparency);
        if (!found.Value.EndsWith(":1", StringComparison.Ordinal)) _ = adapter.Apply(transparency with { Value = 1 }, MutationPrecondition.Expecting(found));
        var start = adapter.Detect(transparency).Value;
        Record("Closing_PerUserSettingStartsOn", start.EndsWith(":1", StringComparison.Ordinal), $"visual-effects.transparency={start}");
        return new ClosingState(std, admin, power, second, start);
    }

    // ------------------------------------------------------------ helpers

    private static IReadOnlyList<CatalogEntry> Installed() => WindowsEngineFactory.LoadCatalogEntries(Path.Combine(Root, "catalog", "entries"));
    private static SetPowerSetting PowerOp(IReadOnlyList<CatalogEntry> entries, string id) => (SetPowerSetting)entries.Single(e => e.Id == id).Apply!.Single();
    private static Operation OpOf(string id) => Installed().Single(e => e.Id == id).Apply![0];
    private static uint? PowerNow(string id) => ParsePowerUint(new WindowsSystemAdapter().Detect(OpOf(id)).Value);
    private static string TransparencyNow() => new WindowsSystemAdapter().Detect(OpOf(PerUserEntryId)).Value;
    private static string MySid() { using var me = WindowsIdentity.GetCurrent(); return me.User!.Value; }

    private static T WithJournal<T>(Func<ChangeJournal, T> read)
    {
        using var journal = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true).OpenAuthenticatedJournal();
        return read(journal);
    }

    private static IReadOnlyList<JournalRow> JournalRows() => WithJournal(j => j.Changes());
    private static JournalRow? Row(string id) => JournalRows().FirstOrDefault(r => r.ChangeId == id);
    private static string Describe(JournalRow? r) => r is null ? "(none)" : $"{r.ChangeId} {r.EntryId} {r.State} account={r.Account ?? "(none)"}";

    /// <summary>Puts a lab-made change through the product's own runner: a real write, journalled like any other.</summary>
    private static string ApplyByRunner(string entryId) => WithJournal(j =>
        new ChangeRunner(j, new WindowsSystemAdapter()).Run("lab-" + Guid.NewGuid().ToString("N")[..8],
            [new ChangeSpec(entryId, 0, OpOf(entryId), Reversibility.Reversible)]).Changes[0].ChangeId);

    private static (int ExitCode, string Out) Host(params string[] args)
    {
        var r = RunExe(HostExe, args, 180_000);
        return (r.ExitCode, (r.StdOut + " " + r.StdErr).Trim().Replace(Environment.NewLine, " | "));
    }

    private static string Security(string path) => new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
        .GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Access);

    private static string Owner(string path) => new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))!.Value;

    private static string AsStandardUser(string command) =>
        RunExeAsUser(PowerShellExe, ["-NoProfile", "-Command", command], ClosingStd, _closing.StdPassword, 90_000).StdOut.Trim();

    private static string? RefusalLine(string log) => File.Exists(Work(log))
        ? File.ReadLines(Work(log)).FirstOrDefault(l => l.Contains("Revifox setup:", StringComparison.Ordinal))?.Trim() : null;

    /// <summary>Preview, tick every confirm row, accept the warning if one is shown, apply.</summary>
    private static bool ApplyThroughUi(Uia.AutomationElement window, string prefix, params string[] ids)
    {
        if (!PlanEntry(window, ids[0], prefix, ids.Length > 1 ? ids[1] : null)) return false;
        foreach (var id in ids)
        {
            var row = WaitFor(() => Under(window, "review-confirm", id), PlanTimeoutMs);
            if (row is null || !Toggle(row, prefix + "_Confirm")) { Record(prefix + "_ConfirmRow", false, $"{id}: no confirm row; banner='{NameOf(window, "review-banner")}', plan='{PlanText(window)}'"); return false; }
        }
        if (WaitFor(() => ById(window, "review-accept-warning"), 5_000) is { } accept) _ = Toggle(accept, prefix + "_Accept");
        var apply = WaitFor(() => ById(window, "review-apply") is { Current.IsEnabled: true } b ? b : null, ControlTimeoutMs);
        if (apply is null) { Record(prefix + "_ApplyEnabled", false, "apply not enabled"); return false; }
        Invoke(apply);
        return WaitUntil(() => Under(window, "review-confirm", ids[0]) is null, WriteTimeoutMs);
    }

    private static void ShowChanges(Uia.AutomationElement window)
    {
        if (!Navigate(window, "changes", "Closing_NavigateChanges")) return;
        if (WaitFor(() => ButtonNamed(window, EnRetry), 10_000) is { } again) Invoke(again); // a new session has no engine yet
    }

    private static bool UndoFromUi(Uia.AutomationElement window, string changeId)
    {
        var undo = WaitFor(() => ById(window, changeId) is { Current.IsEnabled: true } b ? b : null, PlanTimeoutMs);
        if (undo is null) return false;
        Invoke(undo);
        return WaitUntil(() => Row(changeId)?.State is not (ChangeState.Verified or ChangeState.Conflict), WriteTimeoutMs);
    }

    private static (Process App, Uia.AutomationElement? Window) OpenApp(string recordName)
    {
        MarkWelcomeDismissed();
        var started = StartAppAsUser(AppExe);
        if (started.Window is null) Record(recordName, false, "no app window");
        return started;
    }

    // ------------------------------------------------------------ F1

    private static void StepSquattedDataRoot()
    {
        var made = AsStandardUser($"New-Item -ItemType Directory '{DataRoot}' | Out-Null; Set-Content '{DataRoot}\\planted.txt' x; 'made'");
        var before = Security(DataRoot);
        var exit = Msiexec($"/i \"{Msi101}\" /qn", "squat-root.log");
        var reason = RefusalLine("squat-root.log");
        Record("F1_UserOwnedDataRoot_InstallRefused", made == "made" && exit == 1603 && AppsEntries().Count == 0 && !File.Exists(AppExe)
            && reason?.Contains("belongs to another account", StringComparison.Ordinal) == true,
            $"made={made}, exit={exit}, apps=[{Show(AppsEntries())}], reason='{reason}'");
        Record("F1_UserOwnedDataRoot_LeftAsItWas", Security(DataRoot) == before && Directory.GetFileSystemEntries(DataRoot).Length == 1,
            $"before={before}, after={Security(DataRoot)}, entries={string.Join(",", Directory.GetFileSystemEntries(DataRoot).Select(Path.GetFileName))}");
        Directory.Delete(DataRoot, recursive: true); // what the refusal asks an administrator to do
    }

    private static void StepSquattedFolderUnder100()
    {
        var old = Msiexec($"/i \"{Work("old.msi")}\" /qn", "install-100.log");
        Record("Upgrade_100_Installed", old == 0 && AppsEntries() is [{ Version: "1.0.0" }], $"exit={old}, apps=[{Show(AppsEntries())}], root={Security(DataRoot)}");
        var export = AppPaths.DefaultExportDirectory;
        var made = AsStandardUser($"New-Item -ItemType Directory '{export}' | Out-Null; 'made'");
        var owner = Owner(export);
        var before = Security(export);
        var exit = Msiexec($"/i \"{Msi101}\" /qn", "squat-export.log");
        var reason = RefusalLine("squat-export.log");
        var probe = ProbeEngineSession("revifox-lab-100-after-refusal");
        Record("F1_UserOwnedSubfolderUnder100_UpgradeRefused", made == "made" && exit == 1603 && Owner(export) == owner
            && reason?.Contains("belongs to another account", StringComparison.Ordinal) == true,
            $"made={made}, exit={exit}, owner {owner} -> {Owner(export)}, SDDL {before} -> {Security(export)}, reason='{reason}'");
        Record("F1_RefusedUpgradeKeeps100Working", AppsEntries() is [{ Version: "1.0.0" }] && probe.Contains("ipc-listening", StringComparison.Ordinal),
            $"apps=[{Show(AppsEntries())}], engine='{probe}'");
        Directory.Delete(export, recursive: true);
    }

    private static void StepChangesMadeBy100()
    {
        var optIn = Host("--set-apply-optin", "on", "--user-confirmed");
        var (app, window) = OpenApp("Legacy_AppWindow");
        var applied = window is not null && ApplyThroughUi(window, "Legacy", DeliveryEntryId, PerUserEntryId);
        var changed = WaitUntil(() => PowerNow(DeliveryEntryId) != _closing.Power && TransparencyNow() != _closing.Transparency, WriteTimeoutMs);
        Record("Upgrade_100_MadeOneMachineAndOnePerUserChange", optIn.ExitCode == 0 && applied && changed,
            $"optIn={optIn.ExitCode}, power {_closing.Power} -> {PowerNow(DeliveryEntryId)}, transparency {_closing.Transparency} -> {TransparencyNow()}");
        CloseAppAndHost(app, "legacy");
    }

    private static void StepUpgrade()
    {
        var exit = Msiexec($"/i \"{Msi101}\" /qn", "upgrade.log");
        Record("Upgrade_100_To_101", exit == 0 && AppsEntries() is [{ Version: "1.0.1" }] && RecordedSemVer() == "1.0.1", $"exit={exit}, apps=[{Show(AppsEntries())}]");
        foreach (var (name, path, profile) in new[]
        {
            ("Root", DataRoot, AclProfile.ExportReadOnly), ("Engine", AppPaths.DefaultEngineDataDirectory, AclProfile.AdminOnlyEngine),
            ("Measurements", AppPaths.DefaultMeasurementsDirectory, AclProfile.MeasurementsShared), ("Export", AppPaths.DefaultExportDirectory, AclProfile.ExportReadOnly),
        })
        {
            var audit = DirectoryAclGuard.VerifyDirectorySecurity(path, profile);
            Record($"F1_{name}_AdminOwnedAndLocked", audit.IsCompliant && DirectoryAclGuard.IsOwnedByAdministrators(path), $"{Security(path)} {string.Join("; ", audit.Violations)}");
        }
        var std = AsStandardUser($"try {{ Set-Content '{DataRoot}\\x.txt' x -ErrorAction Stop; 'WROTE' }} catch {{ 'DENIED' }}; try {{ New-Item -ItemType Directory '{DataRoot}\\x' -ErrorAction Stop | Out-Null; 'MADE' }} catch {{ 'DENIED' }}");
        Record("F1_StandardUserCannotAddToTheDataRoot", std.Split('\n', StringSplitOptions.TrimEntries) is ["DENIED", "DENIED"], std.Replace("\r\n", ","));
        RecordInstalledSignatures(Root);
        CheckWatcherTask("Upgrade_WatcherTaskRunsAndSucceeds", Root, elevate: false);
        var probe = ProbeEngineSession("revifox-lab-after-upgrade");
        Record("Upgrade_EngineLiveWithKeptOptInAndShippedTrust", probe.Contains("apply-mode: live", StringComparison.Ordinal)
            && probe.Contains("source=VerifiedCatalogStore version=2", StringComparison.Ordinal), probe);
        var rows = JournalRows();
        Record("Upgrade_100_JournalIntactAndKept", rows.Count(r => r.State == ChangeState.Verified && r.Account is null) == 2, string.Join("; ", rows.Select(Describe)));
    }

    // ------------------------------------------------------------ F3: rows from 1.0.0

    private static void StepLegacyRows()
    {
        var machine = JournalRows().Single(r => r.EntryId == DeliveryEntryId && r.State == ChangeState.Verified && r.Account is null).ChangeId;
        var perUser = JournalRows().Single(r => r.EntryId == PerUserEntryId && r.State == ChangeState.Verified && r.Account is null).ChangeId;
        var changed = TransparencyNow();
        var (app, window) = OpenApp("LegacyRows_AppWindow");
        if (window is null) return;
        ShowChanges(window);
        var note = WaitFor(() => ById(window, machine), PlanTimeoutMs) is not null && Texts(window).Any(t => t.Contains(EnOtherAccountRow, StringComparison.Ordinal));
        var offered = ById(window, perUser) is { Current.IsEnabled: true };
        CaptureScreenPng("legacy-rows.png");
        Record("F3_LegacyPerUserRowShownButNotUndoable", note && !offered, $"note={note}, undoEnabled={offered}");
        var undone = UndoFromUi(window, machine);
        Record("F3_LegacyMachineRowUndoneExactly", undone && PowerNow(DeliveryEntryId) == _closing.Power && TransparencyNow() == changed,
            $"undone={undone}, power={PowerNow(DeliveryEntryId)} (original {_closing.Power}), perUser untouched={TransparencyNow() == changed}");
        CloseAppAndHost(app, "legacy-rows");
        // The lab puts the per-user value back, as the user would by hand, for the steps that follow.
        var adapter = new WindowsSystemAdapter();
        var restore = (SetRegistryValue)OpOf(PerUserEntryId) with { Value = 1 };
        if (TransparencyNow() != _closing.Transparency) _ = adapter.Apply(restore, MutationPrecondition.Expecting(adapter.Detect(restore)));
        WriteLine($"  per-user value reset by the lab: {TransparencyNow()} (original {_closing.Transparency})");
    }

    // ------------------------------------------------------------ recovery, exact undo, F6, credits

    private static void StepRecovery()
    {
        // A crash after the write: the product's journal and adapter, stopped before the verification step.
        var op = PowerOp(Installed(), DeliveryEntryId);
        var adapter = new WindowsSystemAdapter();
        var interrupted = WithJournal(j =>
        {
            var snapshot = adapter.Detect(op);
            var row = j.Plan("lab-crash", 0, DeliveryEntryId, 0, op, Reversibility.Reversible, [], ChangeOwner.Machine);
            j.RecordOriginal(row.ChangeId, snapshot);
            j.Transition(row.ChangeId, ChangeState.Applying);
            _ = adapter.Apply(op, MutationPrecondition.Expecting(snapshot));
            return row.ChangeId;
        });
        SeedStuckChange();

        var (app, window) = OpenApp("Recovery_AppWindow");
        if (window is null) return;
        // The app launches its engine now: an unsigned client that gets to the pipe first must be turned away by the caller check.
        var race = Task.Run(async () =>
        {
            var sw = Stopwatch.StartNew();
            while (sw.Elapsed < TimeSpan.FromSeconds(60))
            {
                var name = Directory.GetFiles(@"\\.\pipe\").Select(Path.GetFileName).FirstOrDefault(n => n!.StartsWith("Revifox.Engine.", StringComparison.Ordinal));
                if (name is not null) return await ProbeEngineAsync(name);
                await Task.Delay(5);
            }
            return EngineReply.NoReply;
        });
        ShowChanges(window);
        var raced = race.GetAwaiter().GetResult();
        if (raced == EngineReply.NoReply) WriteLine("  NOT REACHED: the unsigned client did not get to the app-launched engine before the app (no result either way).");
        else Record("Ipc_AppLaunchedEngineRefusesUnsignedClient", raced == EngineReply.Refused, $"client={raced}");

        var settled = WaitUntil(() => Row(interrupted)?.State == ChangeState.Verified, PlanTimeoutMs);
        Record("Recovery_InterruptedAppliedChangeVerified", settled, Describe(Row(interrupted)));
        var forfeit = WaitFor(() => KeepButton(window, EnKeep), PlanTimeoutMs) is not null && Texts(window).Contains(EnKeepForfeits);
        CaptureScreenPng("recovery-rows.png");
        Record("F6_KeepSaysItGivesUpUndo", forfeit, $"sentenceShownBesideKeep={forfeit}");
        CheckKeepFromUi(window, adapter);
        var undone = UndoFromUi(window, interrupted);
        Record("Recovery_ThenExactUndo", undone && PowerNow(DeliveryEntryId) == _closing.Power, $"undone={undone}, power={PowerNow(DeliveryEntryId)} (original {_closing.Power})");
        var credits = Navigate(window, "settings", "Closing_NavigateSettings")
            ? WaitUntil(() => Texts(window).Any(t => t.Contains("Founder and owner: Zekky", StringComparison.Ordinal)), ControlTimeoutMs) : false;
        Record("F2_CreditsNameZekky", credits, string.Join(" / ", Texts(window).Where(t => t.Contains("Founder", StringComparison.Ordinal)).Distinct()));
        CloseAppAndHost(app, "recovery");
    }

    // ------------------------------------------------------------ F3: two accounts

    private static void StepCrossAccount()
    {
        var before = JournalRows().Select(r => r.ChangeId).ToHashSet();
        var (app, window) = OpenApp("Accounts_A_AppWindow");
        if (window is null) return;
        var applied = ApplyThroughUi(window, "Accounts", DeliveryEntryId, PerUserEntryId);
        CloseAppAndHost(app, "accounts-a");
        var mine = JournalRows().Where(r => !before.Contains(r.ChangeId) && r.State == ChangeState.Verified).ToList();
        var machine = mine.FirstOrDefault(r => r.EntryId == DeliveryEntryId);
        var perUser = mine.FirstOrDefault(r => r.EntryId == PerUserEntryId);
        Record("F3_RowsRecordTheirOwner", applied && machine?.Account == ChangeOwner.Machine && perUser?.Account == MySid(), $"{Describe(machine)}; {Describe(perUser)}; A={MySid()}");
        if (machine is null || perUser is null) return;

        // A's per-user change that a crash left half-done: B's engine must not settle it.
        var pending = WithJournal(j =>
        {
            var op = OpOf(SecondPerUserEntryId);
            var row = j.Plan("lab-pending", 0, SecondPerUserEntryId, 0, op, Reversibility.Reversible, [], MySid());
            j.RecordOriginal(row.ChangeId, new WindowsSystemAdapter().Detect(op));
            j.Transition(row.ChangeId, ChangeState.Applying);
            return row.ChangeId;
        });
        var aValue = TransparencyNow();

        Directory.CreateDirectory(DriverDir);
        foreach (var f in Directory.GetFiles(AppContext.BaseDirectory)) File.Copy(f, Path.Combine(DriverDir, Path.GetFileName(f)), overwrite: true);
        Directory.CreateDirectory(DriverOut);
        var input = Path.Combine(DriverOut, "closing-input.json");
        var report = Path.Combine(DriverOut, "closing-results.json");
        File.Delete(report);
        File.WriteAllText(Path.Combine(DriverOut, "closing-state.json"), JsonSerializer.Serialize(_closing with { StdPassword = "", AdminPassword = "" }));
        File.WriteAllText(input, JsonSerializer.Serialize(new DriverInput(machine.ChangeId, perUser.ChangeId, pending)));
        var secure = new System.Security.SecureString();
        foreach (var ch in _closing.AdminPassword) secure.AppendChar(ch);
        using (var driver = Process.Start(new ProcessStartInfo(Path.Combine(DriverDir, "Revifox.M7SandboxLab.exe"), $"--closing-driver \"{report}\" \"{input}\"")
        { UserName = ClosingAdminB, Password = secure, LoadUserProfile = true, UseShellExecute = false, WorkingDirectory = DriverDir })!)
        {
            if (!driver.WaitForExit(900_000)) driver.Kill(entireProcessTree: true);
        }
        if (File.Exists(report))
            foreach (var item in JsonSerializer.Deserialize<List<ChildCheckResult>>(File.ReadAllText(report)) ?? []) Record(item.Name, item.Passed, item.Detail);
        else Record("F3_SecondAccountDriverRan", false, "no report");

        Record("F3_OwnersRowsAndSettingUntouchedByOtherAccount", Row(perUser.ChangeId)?.State == ChangeState.Verified && Row(pending)?.State == ChangeState.Applying && TransparencyNow() == aValue,
            $"{Describe(Row(perUser.ChangeId))}; {Describe(Row(pending))}; value={TransparencyNow()} (was {aValue})");
        Record("F3_MachineChangesRevertedByOtherAdministrator", PowerNow(DeliveryEntryId) == _closing.Power && PowerNow(SecondMachineEntryId) == _closing.SecondPower,
            $"power={PowerNow(DeliveryEntryId)}/{_closing.Power}, second={PowerNow(SecondMachineEntryId)}/{_closing.SecondPower}");

        var (again, back) = OpenApp("Accounts_A_Again");
        if (back is null) return;
        ShowChanges(back);
        var settled = WaitUntil(() => Row(pending)?.State is not ChangeState.Applying, PlanTimeoutMs);
        var undone = UndoFromUi(back, perUser.ChangeId);
        Record("F3_OwnerSettlesAndUndoesExactly", settled && undone && TransparencyNow() == _closing.Transparency,
            $"pending={Describe(Row(pending))}, undone={undone}, value={TransparencyNow()} (original {_closing.Transparency})");
        CloseAppAndHost(again, "accounts-a-again");
    }

    /// <summary>Runs as account B (a second administrator) and drives the installed app.</summary>
    private static int RunClosingDriver(string reportPath, string inputPath)
    {
        var results = new List<ChildCheckResult>();
        void Add(string name, bool passed, string detail)
        {
            results.Add(new(name, passed, detail));
            File.WriteAllText(reportPath, JsonSerializer.Serialize(results));
        }
        try
        {
            var input = JsonSerializer.Deserialize<DriverInput>(File.ReadAllText(inputPath))!;
            using (var identity = WindowsIdentity.GetCurrent())
                Add("F3_DriverIsSecondAdministrator", new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) && identity.Name.EndsWith("\\" + ClosingAdminB, StringComparison.OrdinalIgnoreCase), identity.Name);
            var mine = TransparencyNow();

            var (app, window) = OpenApp("F3_B_AppWindow");
            if (window is null) return 1;
            ShowChanges(window);
            var note = WaitFor(() => ById(window, input.OwnerMachineChange), PlanTimeoutMs) is not null && Texts(window).Any(t => t.Contains(EnOtherAccountRow, StringComparison.Ordinal));
            var undoEnabled = ById(window, input.OwnerPerUserChange) is { Current.IsEnabled: true } || ById(window, input.OwnerPendingChange) is { Current.IsEnabled: true };
            var keep = KeepButton(window, EnKeep)?.Current.Name;
            CaptureScreenPng("accounts-b-changes.png");
            Add("F3_OtherAccountSeesNoUndoKeepOrRetry", note && !undoEnabled && keep is null, $"note={note}, undoEnabled={undoEnabled}, keepButton='{keep}', banner='{NameOf(window, "changes-banner")}'");

            var applied = ApplyThroughUi(window, "F3_B", SecondMachineEntryId);
            Add("F3_OtherAccountsPendingRowDoesNotBlockWork", applied && PowerNow(SecondMachineEntryId) != _closing.SecondPower,
                $"applied={applied}, value={PowerNow(SecondMachineEntryId)}, banner='{NameOf(window, "review-banner")}'");

            if (Navigate(window, "settings", "F3_B_Settings") && WaitFor(() => ById(window, "revert-all-preview") is { Current.IsEnabled: true } p ? p : null, ControlTimeoutMs) is { } preview)
            {
                Invoke(preview);
                if (WaitFor(() => ById(window, "revert-all-confirm-check"), PlanTimeoutMs) is { } check && Toggle(check, "F3_B_RevertConfirm")
                    && WaitFor(() => ById(window, "revert-all-execute") is { Current.IsEnabled: true } x ? x : null, ControlTimeoutMs) is { } execute)
                    Invoke(execute);
            }
            var reverted = WaitUntil(() => Row(input.OwnerMachineChange)?.State is not ChangeState.Verified, WriteTimeoutMs);
            Thread.Sleep(5000);
            CaptureScreenPng("accounts-b-revert.png");
            Add("F3_RevertEverythingLeavesOtherAccountsPerUserChange", reverted && Row(input.OwnerPerUserChange)?.State == ChangeState.Verified && TransparencyNow() == mine,
                $"{Describe(Row(input.OwnerMachineChange))}; {Describe(Row(input.OwnerPerUserChange))}; B's own value {mine} -> {TransparencyNow()}");
            CloseAppAndHost(app, "b");

            var cli = Host("--uninstall-revert", "--apply", "--user-confirmed");
            var audit = File.ReadAllText(Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostRunner.UninstallRevertAuditFileName));
            Add("F3_ShippedUninstallRevertAsOtherAccountLeavesIt", Row(input.OwnerPerUserChange)?.State == ChangeState.Verified && TransparencyNow() == mine
                && audit.Contains(input.OwnerPerUserChange, StringComparison.Ordinal), $"exit={cli.ExitCode}, out='{cli.Out}', audit={audit}");
        }
        catch (Exception ex) { Add("F3_DriverException", false, ex.ToString()); }
        foreach (var r in Results) Add(r.Name, r.Passed, r.Detail);
        return results.All(r => r.Passed) ? 0 : 1;
    }

    // ------------------------------------------------------------ F1 at run time, F5, F8

    private static void StepEngineRefusesForeignOwner()
    {
        foreach (var (name, folder) in new[] { ("EngineFolder", AppPaths.DefaultEngineDataDirectory), ("DataRoot", DataRoot) })
        {
            var set = RunSystemExe("icacls.exe", [folder, "/setowner", ClosingStd], 30_000);
            var probe = ProbeEngineSession("revifox-lab-owner-" + name);
            var full = Host("--catalog-sync");
            var restore = RunSystemExe("icacls.exe", [folder, "/setowner", "*S-1-5-32-544"], 30_000);
            Record($"F1_EngineRefuses_UserOwned{name}", set.ExitCode == 0 && !probe.Contains("ipc-listening", StringComparison.Ordinal) && full.ExitCode != 0
                && full.Out.Contains("belongs to another account", StringComparison.Ordinal) && restore.ExitCode == 0,
                $"session='{probe}', catalogSync exit={full.ExitCode} '{full.Out}', restored={restore.ExitCode}");
        }
        var after = ProbeEngineSession("revifox-lab-owner-restored");
        Record("F1_EngineStartsAgainOnceOwnedByAdministrators", after.Contains("ipc-listening", StringComparison.Ordinal), after);
    }

    private static void StepUninstallRevertLock()
    {
        var change = ApplyByRunner(DeliveryEntryId);
        var applied = PowerNow(DeliveryEntryId);
        (int ExitCode, string Out) blocked;
        using (var journal = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true).OpenAuthenticatedJournal())
        using (var held = journal.TryAcquireWriter())
        {
            blocked = Host("--uninstall-revert", "--apply", "--user-confirmed");
            Record("F5_NothingRevertedWhileAnotherHoldsTheLock", held is not null && applied != _closing.Power && blocked.ExitCode != 0 && PowerNow(DeliveryEntryId) == applied
                && Row(change)?.State == ChangeState.Verified && blocked.Out.Contains("Another Revifox session", StringComparison.Ordinal),
                $"exit={blocked.ExitCode}, out='{blocked.Out}', value={PowerNow(DeliveryEntryId)} (applied {applied}), {Describe(Row(change))}");
        }
        var released = Host("--uninstall-revert", "--apply", "--user-confirmed");
        Record("F5_ExactRevertOnceReleased", PowerNow(DeliveryEntryId) == _closing.Power && Row(change)?.State != ChangeState.Verified,
            $"exit={released.ExitCode}, out='{released.Out}', value={PowerNow(DeliveryEntryId)} (original {_closing.Power})");
    }

    private static void StepUpdater()
    {
        var recover = Host("--update-recover", "--installed-version", "1.0.1-rc.1", "--installed-monotonic", "1");
        Record("F8_UpdateRecoverAcceptsAPreReleaseVersion", recover.ExitCode == 0 && recover.Out.Contains("update-recover:", StringComparison.Ordinal), $"exit={recover.ExitCode}, {recover.Out}");
        var updates = AppPaths.DefaultUpdatesDirectory;
        foreach (var (name, version, expected) in new[]
        {
            ("SameVersion", "1.0.1", "DryRunVerified"), ("BuildMetadataIgnored", "1.0.1+lab", "DryRunVerified"),
            ("PreReleaseIsNotTheRelease", "1.0.1-rc.1", "RejectedVersionBindingMismatch"), ("LaterVersion", "1.0.2", "RejectedVersionBindingMismatch"),
        })
        {
            var ready = Path.Combine(updates, "ready", "Revifox-1.0.1-x64.msi");
            Directory.CreateDirectory(Path.GetDirectoryName(ready)!);
            File.Copy(Msi101, ready, overwrite: true);
            File.WriteAllText(Path.Combine(updates, "update-state.json"), JsonSerializer.Serialize(new
            {
                stage = "VerifiedStaged", pendingInstallerFileName = Path.GetFileName(ready), pendingSha256 = ComputeSha256(ready),
                pendingVersion = version, pendingMonotonicVersion = 2,
            }));
            var run = Host("--update-apply-staged", "--dry-run");
            Record("F8_StagedUpdate_" + name, run.Out.Contains("update-apply: " + expected, StringComparison.Ordinal) && RecordedSemVer() == "1.0.1",
                $"manifestVersion={version}, exit={run.ExitCode}, {run.Out}");
        }
    }

    private static void StepUninstallWithRevert()
    {
        var machine = ApplyByRunner(DeliveryEntryId);
        var perUser = WithJournal(j => new ChangeRunner(j, new WindowsSystemAdapter()).Run("lab-uninstall-user",
            [new ChangeSpec(PerUserEntryId, 0, OpOf(PerUserEntryId), Reversibility.Reversible)]).Changes[0].ChangeId);
        // Read while the product is still installed (the catalog goes with it).
        var op = PowerOp(Installed(), DeliveryEntryId);
        var userOp = (SetRegistryValue)OpOf(PerUserEntryId);
        var changed = TransparencyNow();
        var audit = Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostRunner.UninstallRevertAuditFileName);
        File.Delete(audit);
        var exit = Msiexec($"/x \"{Msi101}\" /qn REVERT_ALL_ON_UNINSTALL=1", "uninstall-revert.log");
        var adapter = new WindowsSystemAdapter();
        var power = ParsePowerUint(adapter.Detect(op).Value);
        var text = File.Exists(audit) ? File.ReadAllText(audit) : "(no audit)";
        Record("Uninstall_WithRevert_Succeeds", exit == 0 && AppsEntries().Count == 0 && !File.Exists(AppExe), $"exit={exit}, apps=[{Show(AppsEntries())}]");
        Record("Uninstall_WithRevert_MachineRestoredPerUserLeftAndNamed", power == _closing.Power && adapter.Detect(userOp).Value == changed
            && text.Contains(perUser, StringComparison.Ordinal) && !text.Contains(machine, StringComparison.Ordinal),
            $"power={power} (original {_closing.Power}), perUser={adapter.Detect(userOp).Value} (left at {changed}), audit={text}");
        _ = adapter.Apply(userOp with { Value = 1 }, MutationPrecondition.Expecting(adapter.Detect(userOp)));
    }
}
