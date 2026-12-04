using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Uia = System.Windows.Automation;

namespace Revifox.M7SandboxLab;

/// <summary>
/// <c>--verify-wizard</c>: the delivered installer's own wizard, driven by UI Automation from an unelevated process (the double-click case),
/// into a custom folder with spaces. Phase 1 trusts the certificate and turns UAC on; phase 2 does the rest.
/// </summary>
internal static partial class Program
{
    private const string CustomParent = @"C:\Revifox Apps";
    private const string CustomRoot = CustomParent + @"\Revifox";
    private const string UnsafeRoot = @"C:\MyOwnTools";

    private static IReadOnlyList<CatalogEntry> PayloadEntries() => WindowsEngineFactory.LoadCatalogEntries(Path.Combine(AppContext.BaseDirectory, "payload", "entries"));

    /// <summary>Moves the guest's value off the fix's target, so the fix has something to do. Returns (start value, value found).</summary>
    private static (uint Start, uint Found) PreparePowerValue(SetPowerSetting op)
    {
        var adapter = new WindowsSystemAdapter();
        var snapshot = adapter.Detect(op);
        var found = ParsePowerUint(snapshot.Value) ?? throw new InvalidOperationException($"cannot read {DeliveryEntryId}: {snapshot.Value}");
        if (found != op.Value) return (found, found);
        var set = adapter.Apply(op with { Value = op.Value == 0 ? 1u : 0u }, MutationPrecondition.Expecting(snapshot));
        var start = ParsePowerUint(adapter.Detect(op).Value)!.Value;
        WriteLine($"  guest value of {DeliveryEntryId} PRE-SET by the lab from {found} to {start} ({set.Outcome})");
        return (start, found);
    }

    private static void DecideAcceptance(CatalogEntry entry)
    {
        var facts = WindowsPcEnvironment.Read();
        _uiLiveNeedsAcceptance = ValidationGate.WarningFor(entry, facts.FeatureVersion, facts.Profile.Edition, DateTimeOffset.UtcNow).Needed;
    }

    private static void SaveFirstPhase(uint original, uint found, string gpu, string from = "")
    {
        var failed = Results.Count(r => !r.Passed);
        WriteLine($"SUMMARY 1/2: {Results.Count - failed}/{Results.Count} passed, {failed} failed.");
        File.WriteAllText(DeliveryStatePath, JsonSerializer.Serialize(new DeliveryState(original, found, gpu, failed, from)));
    }

    private static int WizardInstall()
    {
        File.WriteAllText(LiveLogPath, "", new UTF8Encoding(false));
        WriteLine("=== WIZARD 1/2: trust setup, UAC on ===");
        RecordGuestOs();
        var msi = CopyPayload("new.msi");
        WriteLine($"InstallerSha256: {ComputeSha256(msi)}");
        ImportReleaseCertificate(Path.Combine(AppContext.BaseDirectory, "payload"), msi);
        var entries = PayloadEntries();
        var (start, found) = PreparePowerValue((SetPowerSetting)entries.Single(e => e.Id == DeliveryEntryId).Apply!.Single());
        SaveFirstPhase(start, found, new WindowsSystemAdapter().Detect(entries.Single(e => e.Id == GpuId).Apply![0]).Value ?? "absent");
        RestartWithUacOn();
        return ExitPassed;
    }

    private static IEnumerable<Uia.AutomationElement> SetupElements(Uia.ControlType type) =>
        Uia.AutomationElement.RootElement.FindAll(Uia.TreeScope.Children, new Uia.PropertyCondition(Uia.AutomationElement.NameProperty, "Revifox Setup"))
            .Cast<Uia.AutomationElement>().SelectMany(w => FindAll(w, type)).ToList();

    private static Uia.AutomationElement? SetupControl(string name, Uia.ControlType type) =>
        SetupElements(type).FirstOrDefault(e => e.Current.Name == name && e.Current.IsEnabled);

    private static string SetupDump() => string.Join(" | ", new[] { Uia.ControlType.Text, Uia.ControlType.Button, Uia.ControlType.CheckBox, Uia.ControlType.Edit }
        .SelectMany(SetupElements).Select(e => e.Current.Name).Where(n => n.Length > 0).Distinct().Take(40));

    private static Uia.AutomationElement WaitSetup(string name, Uia.ControlType type, int timeoutMs = ControlTimeoutMs) =>
        WaitFor(() => SetupControl(name, type), timeoutMs)
        ?? throw new InvalidOperationException($"wizard: no {type.ProgrammaticName} '{name}'. On screen: {SetupDump()}");

    private static void SetFolderAndNext(string folder)
    {
        var edit = WaitFor(() => SetupElements(Uia.ControlType.Edit).Concat(SetupElements(Uia.ControlType.Document)).FirstOrDefault(), ControlTimeoutMs)
            ?? throw new InvalidOperationException($"wizard: no folder box. On screen: {SetupDump()}");
        edit.SetFocus();
        ((Uia.ValuePattern)edit.GetCurrentPattern(Uia.ValuePattern.Pattern)).SetValue(folder);
        Thread.Sleep(500);
        var next = WaitSetup("Next", Uia.ControlType.Button);
        next.SetFocus(); // the folder box hands its text to setup when it loses focus
        Thread.Sleep(500);
        Invoke(next);
    }

    private static void SetCheck(string name, bool wanted)
    {
        var toggle = (Uia.TogglePattern)WaitSetup(name, Uia.ControlType.CheckBox).GetCurrentPattern(Uia.TogglePattern.Pattern);
        if ((toggle.Current.ToggleState == Uia.ToggleState.On) != wanted) toggle.Toggle();
        Thread.Sleep(300);
    }

    private static bool Denied(Action action)
    {
        try { action(); return false; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { return true; }
    }

    private static void RunWizard(string msi)
    {
        using var setup = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), $"/i \"{msi}\" /l*v \"{Work("wizard.log")}\""))!;
        Invoke(WaitSetup("Next", Uia.ControlType.Button, 600_000)); // offline, the signature check comes before the first page
        WaitSetup("Change...", Uia.ControlType.Button);
        CaptureScreenPng("wizard-folder.png");

        SetFolderAndNext(UnsafeRoot);
        var refusal = WaitFor(() => SetupElements(Uia.ControlType.Text).FirstOrDefault(t => t.Current.Name.Contains("Standard users can change", StringComparison.Ordinal)), ControlTimeoutMs);
        var reason = refusal?.Current.Name ?? "";
        CaptureScreenPng("wizard-refused.png");
        if (refusal is not null) Invoke(WaitSetup("OK", Uia.ControlType.Button));
        Thread.Sleep(1000);
        var stayed = SetupControl("Change...", Uia.ControlType.Button) is not null && SetupControl("Add a Desktop shortcut", Uia.ControlType.CheckBox) is null;
        Record("Wizard_UnsafeFolderRefused", refusal is not null && stayed, $"folder={UnsafeRoot}, message='{reason}', stayedOnFolderPage={stayed}");

        SetFolderAndNext(CustomRoot);
        WaitSetup("Add a Desktop shortcut", Uia.ControlType.CheckBox);
        var defaults = (SetupControl("Add Revifox to the Start menu", Uia.ControlType.CheckBox)?.GetCurrentPattern(Uia.TogglePattern.Pattern) as Uia.TogglePattern)?.Current.ToggleState == Uia.ToggleState.On
            && (SetupControl("Add a Desktop shortcut", Uia.ControlType.CheckBox)?.GetCurrentPattern(Uia.TogglePattern.Pattern) as Uia.TogglePattern)?.Current.ToggleState == Uia.ToggleState.Off;
        Record("Wizard_ShortcutDefaults", defaults, "Start menu ticked, Desktop not ticked");
        CaptureScreenPng("wizard-shortcuts.png");
        SetCheck("Add Revifox to the Start menu", false); // the reverse of the defaults, so both choices are proven
        SetCheck("Add a Desktop shortcut", true);
        Invoke(WaitSetup("Next", Uia.ControlType.Button));
        Invoke(WaitSetup("Install", Uia.ControlType.Button));
        var finish = WaitSetup("Finish", Uia.ControlType.Button, 600_000);
        var launch = SetupControl("Launch Revifox", Uia.ControlType.CheckBox);
        var ticked = launch is not null && ((Uia.TogglePattern)launch.GetCurrentPattern(Uia.TogglePattern.Pattern)).Current.ToggleState == Uia.ToggleState.On;
        CaptureScreenPng("wizard-finish.png");
        Record("Wizard_CompletedWithLaunchOption", ticked, $"launchCheckbox={launch is not null}, ticked={ticked}, onScreen='{SetupDump()}'");
        Invoke(finish);
    }

    private static int WizardUi()
    {
        var state = JsonSerializer.Deserialize<DeliveryState>(File.ReadAllText(DeliveryStatePath))!;
        WriteLine("=== WIZARD 2/2: the wizard, unelevated, into a custom folder ===");
        var lab = InspectProcessToken(Environment.ProcessId);
        Record("Launch_LabIsUnelevated", lab is { Error: null, IsElevated: false, IsAdminEnabled: false }, lab.Format());
        var msi = Work("new.msi");
        Directory.CreateDirectory(UnsafeRoot); // a folder the person made themselves, so they can change it
        RunWizard(msi);

        var launched = WaitForProcess("Revifox.App", AppWindowTimeoutMs);
        var path = launched?.MainModule?.FileName ?? "";
        var token = launched is null ? null : InspectProcessToken(launched.Id);
        Record("Wizard_LaunchesAppAsInteractiveUser", SamePath(path, Path.Combine(CustomRoot, AppPaths.AppExeName))
            && token is { Error: null, IsElevated: false, IsAdminEnabled: false } && token.IntegrityRid <= 0x2000, $"path='{path}', {token?.Format()}");
        CheckInstalledAt("Wizard_CustomFolderAndShortcutChoices", CustomRoot, startMenu: false, desktop: true);
        RecordInstalledSignatures(CustomRoot);

        var denied = (File: Denied(() => File.WriteAllText(Path.Combine(CustomRoot, "probe.tmp"), "x")),
            Exe: Denied(() => File.OpenWrite(Path.Combine(CustomRoot, AppPaths.EngineHostExeName)).Dispose()),
            ParentFile: Denied(() => File.WriteAllText(Path.Combine(CustomParent, "probe.tmp"), "x")),
            Rename: Denied(() => Directory.Move(CustomParent, CustomParent + " moved")));
        Record("Wizard_StandardUserCannotChangeOrReplaceInstall", denied.File && denied.Exe && denied.ParentFile && denied.Rename,
            $"writeInFolder denied={denied.File}, overwriteEngine denied={denied.Exe}, writeInParent denied={denied.ParentFile}, renameParent denied={denied.Rename}");

        if (launched is null) return FinishDelivery();
        var window = WaitFor(() => FindAppWindow(launched.Id), AppWindowTimeoutMs);
        if (window is null || WaitFor(() => NavItem(window, "review"), AppWindowTimeoutMs) is null) { Record("Wizard_AppWindow", false, "no window"); return FinishDelivery(); }
        var later = WaitFor(() => ById(window, "welcome-later"), ControlTimeoutMs);
        if (later is not null) Invoke(later);
        Record("Wizard_WelcomeOnFirstLaunch", later is not null && WaitUntil(() => ById(window, "welcome-later") is null, ControlTimeoutMs), $"shown={later is not null}");
        CheckScan(window);

        var entries = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(CustomRoot, "catalog", "entries"));
        var entry = entries.Single(e => e.Id == DeliveryEntryId);
        var op = (SetPowerSetting)entry.Apply!.Single();
        var adapter = new WindowsSystemAdapter();
        uint? Real() => ParsePowerUint(adapter.Detect(op).Value);
        DecideAcceptance(entry);
        TurnApplyOn(window);
        var applied = PositiveLeg(launched, window, Path.Combine(CustomRoot, AppPaths.EngineHostExeName), ProductVerifier(), adapter, op, entry.Id, entry.Title, state.Original,
            entries.Single(e => e.Id == GpuId), undo: false);
        CloseAppAndHost(launched, "wizard");
        CheckWatcherTask("Wizard_WatcherTaskRunsFromCustomFolder", CustomRoot, elevate: true);

        // A fresh app start has no engine: the earlier change must still be reachable through "Try again" (UAC is auto-answered in this guest).
        var changeId = _lastChangeId ?? "";
        var (again, reopened) = StartAppAsUser(Path.Combine(CustomRoot, AppPaths.AppExeName));
        var retry = reopened is not null && Navigate(reopened, "changes", "Wizard_NavigateChanges")
            ? WaitFor(() => ButtonNamed(reopened, "Try again"), ControlTimeoutMs) : null;
        if (retry is not null) Invoke(retry);
        var listed = retry is not null && changeId.Length > 0 && WaitFor(() => ById(reopened!, changeId) is { Current.IsEnabled: true } b ? b : null, PlanTimeoutMs) is not null;
        CaptureScreenPng("wizard-changes-after-restart.png");
        Record("Wizard_UndoOfferedAfterAppRestart", listed, $"tryAgainShown={retry is not null}, undoButton={listed} (change {changeId})");
        CloseAppAndHost(again, "restarted");

        var exit = Msiexec($"/x \"{msi}\" /qn REVERT_ALL_ON_UNINSTALL=1", "wizard-uninstall.log", elevate: true);
        Record("Wizard_UninstallRevertRestoresValue", applied && exit == 0 && Real() == state.Original, $"applied={applied}, exit={exit}, value={Real()} (original {state.Original}, fix target {op.Value})");
        CheckUninstalled("Wizard_UninstallLeavesNothingInstalled", CustomRoot, elevate: true);
        WriteLine($"  note: '{CustomParent}', created by setup above the install folder, exists after uninstall: {Directory.Exists(CustomParent)}");
        return FinishDelivery();
    }

    /// <summary>The opt-in in Settings (it elevates through the installed engine host).</summary>
    private static void TurnApplyOn(Uia.AutomationElement window)
    {
        if (!Navigate(window, "settings", "OptIn_Navigate") || WaitFor(() => ById(window, "apply-optin"), ControlTimeoutMs) is not { } box) { Record("OptIn_TurnedOnInSettings", false, "no opt-in box"); return; }
        var on = Toggle(box, "OptIn_Toggle");
        var flag = WaitUntil(() => File.Exists(Path.Combine(AppPaths.DefaultEngineDataDirectory, "apply-optin.json")), 5000);
        Thread.Sleep(3000);
        Record("OptIn_TurnedOnInSettings", on, $"ticked={on}, flagVisibleToThisUser={flag}; its effect is checked at the next preview");
    }
}
