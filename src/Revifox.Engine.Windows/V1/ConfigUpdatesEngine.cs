using Revifox.Core;
using System.Diagnostics;
using System.Text.Json;

namespace Revifox.Engine.Windows.V1;

public sealed record WindowsFeatureItem(
    string FeatureId,
    string DisplayName,
    string Description,
    bool IsSupportedOnEdition,
    bool? IsEnabled,
    string AvailabilityNote);

public enum WindowsUpdateProfileId
{
    WindowsDefault,
    RecommendedStable,
    DisableUpdates,
}

public enum WindowsUpdateDetectedState
{
    WindowsDefault,
    RecommendedStable,
    DisableUpdates,
    CustomMixed,
}

public sealed record QuickPanelItem(string Id, string Title, string Executable, string Arguments)
{
    public override string ToString() => Title;
}

public sealed record RevifoxConfigBackup(
    int SchemaVersion,
    string AppVersion,
    string ExportedUtc,
    string UpdateProfile,
    IReadOnlyList<string> AppliedTweakIds,
    IReadOnlyList<string> SelectedAppIds);

/// <summary>
/// Backend service for Tab 4 (Config &amp; Updates):
/// - 5 Windows Optional Features with edition &amp; enabled detection
/// - 6 Windows Repairs (DISM, SFC, Network Reset, Windows Update Repair, WinGet Repair, Create Restore Point)
/// - 3 Reversible Windows Update Profiles (never silently disabling security updates)
/// - Quick Windows Panels
/// - Configuration Export &amp; Import
/// - Restore Point Management
/// </summary>
public sealed class ConfigUpdatesEngine(INativeWindowsBackend backend, RevifoxJournalStore journal)
{
    // A property, not a field: the wording follows the current UI language each time it is read.
    internal static (string FeatureName, string DisplayName, string Description, bool RequiresProOrHigher)[] FeatureSpecs =>
    [
        ("NetFx3", ".NET Framework 3.5", RuntimeText.T("feat.netfx3", "Enables legacy .NET Framework 2.0/3.0/3.5 runtime compatibility."), false),
        ("Microsoft-Windows-Subsystem-Linux", "Windows Subsystem for Linux (WSL)", RuntimeText.T("feat.wsl", "Enables WSL to run Linux distributions natively on Windows 11."), false),
        ("Microsoft-Hyper-V-All", "Hyper-V", RuntimeText.T("feat.hyperv", "Enables Windows hardware virtualization platform (Windows 11 Pro/Enterprise/Education)."), true),
        ("Containers-DisposableClientVM", "Windows Sandbox", RuntimeText.T("feat.sandbox", "Enables lightweight disposable desktop environment for testing apps safely (Pro/Enterprise/Education)."), true),
        ("DirectPlay", "DirectPlay (Legacy Gaming)", RuntimeText.T("feat.directplay", "Enables DirectPlay legacy component required by older PC games."), false),
    ];

    public static IReadOnlyList<QuickPanelItem> QuickPanels { get; } =
    [
        new("devmgmt", "Device Manager", "mmc.exe", "devmgmt.msc"),
        new("control", "Control Panel", "control.exe", ""),
        new("sound", "Sound Settings", "control.exe", "mmsys.cpl"),
        new("network", "Network Connections", "control.exe", "ncpa.cpl"),
        new("power", "Power Options", "control.exe", "powercfg.cpl"),
        new("programs", "Programs & Features", "control.exe", "appwiz.cpl"),
        new("compmgmt", "Computer Management", "mmc.exe", "compmgmt.msc"),
        new("sysprop", "System Properties", "control.exe", "sysdm.cpl"),
        new("firewall", "Windows Defender Firewall", "control.exe", "firewall.cpl"),
        new("rstrui", "System Restore", "rstrui.exe", ""),
    ];

    public IReadOnlyList<WindowsFeatureItem> QueryFeatures(CancellationToken ct = default)
    {
        var edition = backend.ReadWindowsEdition() ?? "Windows 11";
        var isHome = edition.Contains("Core", StringComparison.OrdinalIgnoreCase)
            || edition.Contains("Home", StringComparison.OrdinalIgnoreCase);

        var list = new List<WindowsFeatureItem>(FeatureSpecs.Length);
        foreach (var (feat, name, desc, requiresPro) in FeatureSpecs)
        {
            ct.ThrowIfCancellationRequested();
            if (requiresPro && isHome)
            {
                list.Add(new WindowsFeatureItem(feat, name, desc, IsSupportedOnEdition: false, IsEnabled: false,
                    RuntimeText.T("cfg.notSupported", "Not supported on {0} (requires Windows 11 Pro, Enterprise, or Education).", edition)));
                continue;
            }
            var enabled = backend.ReadOptionalFeatureEnabled(feat, ct);
            var note = enabled switch
            {
                true => "Enabled",
                false => "Disabled (available)",
                null => "Status unavailable",
            };
            list.Add(new WindowsFeatureItem(feat, name, desc, IsSupportedOnEdition: true, IsEnabled: enabled, note));
        }
        return list;
    }

    public (bool Ok, bool RebootRequired, string Message) SetFeatureEnabled(string featureName, bool enable, CancellationToken ct = default)
    {
        var spec = FeatureSpecs.FirstOrDefault(f => f.FeatureName.Equals(featureName, StringComparison.OrdinalIgnoreCase));
        if (string.IsNullOrEmpty(spec.FeatureName))
            return (false, false, RuntimeText.T("cfg.unknownFeature", "Unknown feature '{0}'.", featureName));

        var prior = backend.ReadOptionalFeatureEnabled(featureName, ct) ?? !enable;
        var (ok, reboot, detail) = backend.SetOptionalFeatureEnabled(featureName, enable, ct);

        if (ok)
        {
            var origSnap = new ActionStateSnapshot([], [], [], [], new Dictionary<string, string>
            {
                ["FeatureName"] = featureName,
                ["PriorEnabled"] = prior ? "true" : "false",
            });
            var appSnap = new ActionStateSnapshot([], [], [], [], new Dictionary<string, string>
            {
                ["FeatureName"] = featureName,
                ["PriorEnabled"] = enable ? "true" : "false",
            });
            journal.RecordApply(
                $"feature.{featureName}",
                $"{(enable ? "Enable" : "Disable")} Windows Feature: {spec.DisplayName}",
                "Windows Features",
                "Config & Updates",
                ActionReversibility.Reversible,
                ActionRecordState.Applied,
                origSnap.ToJson(),
                appSnap.ToJson(),
                detail);
        }

        return (ok, reboot, detail);
    }

    public Task<(bool Ok, bool RebootRequired, string Message)> RunRepairAsync(
        string repairId,
        Func<CancellationToken, Task<(bool Ok, string Message)>>? repairWinGetAsync = null,
        CancellationToken ct = default) =>
        Task.Run(async () =>
        {
            switch (repairId.ToLowerInvariant())
            {
                case "dism":
                {
                    var (exit, _, err) = backend.RunSystemTool("dism.exe", ["/Online", "/Cleanup-Image", "/RestoreHealth"], TimeSpan.FromMinutes(45), ct);
                    var ok = exit is 0 or 3010 or 1641;
                    var reboot = exit is 3010 or 1641;
                    var msg = ok
                        ? (reboot ? RuntimeText.T("cfg.dismReboot", "DISM RestoreHealth succeeded (restart required).") : RuntimeText.T("cfg.dismOk", "DISM RestoreHealth completed successfully."))
                        : RuntimeText.T("cfg.dismFailed", "DISM failed (exit {0}): {1}", exit, err.Trim());
                    RecordRepair("repair.dism", "DISM Component Store Repair", ok, msg);
                    return (ok, reboot, msg);
                }
                case "sfc":
                {
                    var (exit, _, err) = backend.RunSystemTool("sfc.exe", ["/scannow"], TimeSpan.FromMinutes(30), ct);
                    var ok = exit is 0 or 3010;
                    var reboot = exit == 3010;
                    var msg = ok
                        ? (reboot ? RuntimeText.T("cfg.sfcReboot", "SFC scan completed (restart required).") : RuntimeText.T("cfg.sfcOk", "SFC /scannow completed successfully."))
                        : RuntimeText.T("cfg.sfcFailed", "SFC exited with code {0}: {1}", exit, err.Trim());
                    RecordRepair("repair.sfc", "System File Checker (SFC)", ok, msg);
                    return (ok, reboot, msg);
                }
                case "network":
                {
                    var (e1, _, err1) = backend.RunSystemTool("netsh.exe", ["winsock", "reset"], TimeSpan.FromMinutes(2), ct);
                    var (e2, _, err2) = backend.RunSystemTool("netsh.exe", ["int", "ip", "reset", "NUL"], TimeSpan.FromMinutes(2), ct);
                    _ = backend.RunSystemTool("ipconfig.exe", ["/flushdns"], TimeSpan.FromSeconds(20), ct);
                    var ok = e1 == 0 && e2 == 0;
                    var msg = ok
                        ? RuntimeText.T("cfg.netOk", "Network stack reset completed. Restart Windows to finish.")
                        : RuntimeText.T("cfg.netFailed", "Network reset reported errors: {0} {1}", err1, err2).Trim();
                    RecordRepair("repair.network", "Network Reset", ok, msg);
                    return (ok, ok, msg);
                }
                case "windowsupdate":
                {
                    if (backend is not LiveWindowsBackend)
                    {
                        var simMsg = RuntimeText.T("cfg.wuCacheSim", "Windows Update download cache reset completed (simulated).");
                        RecordRepair("repair.windowsupdate", "Windows Update Repair", true, simMsg);
                        return (true, false, simMsg);
                    }
                    var res = WindowsServiceControlStore.ResetWindowsUpdateDownloadCache();
                    var ok = res.IsOk;
                    var msg = ok ? RuntimeText.T("cfg.wuCacheOk", "Windows Update download cache reset completed.") : res.Reason;
                    RecordRepair("repair.windowsupdate", "Windows Update Repair", ok, msg);
                    return (ok, false, msg);
                }
                case "winget":
                {
                    if (repairWinGetAsync is not null)
                    {
                        var (ok, msg) = await repairWinGetAsync(ct).ConfigureAwait(false);
                        RecordRepair("repair.winget", "WinGet Source Repair", ok, msg);
                        return (ok, false, msg);
                    }
                    return (false, false, RuntimeText.T("cfg.wingetNoHandler", "WinGet repair handler is not configured."));
                }
                case "restorepoint":
                {
                    var rp = backend.AttemptCreateRestorePoint("Revifox Restore Point", enableProtectionIfOff: true);
                    RecordRepair("repair.restorepoint", "Create Windows Restore Point", rp.RestorePointCreated, rp.Explanation);
                    return (rp.RestorePointCreated, false, rp.Explanation);
                }
                default:
                    return (false, false, RuntimeText.T("cfg.unknownRepair", "Unknown repair '{0}'.", repairId));
            }
        }, ct);

    internal static readonly string[] WindowsUpdateServices =
    [
        "wuauserv",
        "bits",
        "UsoSvc",
        "WaaSMedicSvc",
    ];

    // Windows 11 renames and adds update tasks between builds, so whole task folders are handled (as WinUtil does), not a fixed list.
    internal static readonly string[] UpdateTaskFolders =
    [
        @"\Microsoft\Windows\InstallService\",
        @"\Microsoft\Windows\UpdateOrchestrator\",
        @"\Microsoft\Windows\UpdateAssistant\",
        @"\Microsoft\Windows\WaaSMedic\",
        @"\Microsoft\Windows\WindowsUpdate\",
        @"\Microsoft\WindowsUpdate\",
    ];

    /// <summary>Windows guards these against changes even from an administrator; failing to change one is reported but does not fail the profile.</summary>
    private static bool IsWindowsProtected(string name) =>
        name.Equals("WaaSMedicSvc", StringComparison.OrdinalIgnoreCase) || name.StartsWith(@"\Microsoft\Windows\WaaSMedic\", StringComparison.OrdinalIgnoreCase);

    internal static bool IsUpdateTask(string taskPath) =>
        UpdateTaskFolders.Any(f => taskPath.StartsWith(f, StringComparison.OrdinalIgnoreCase)) || WindowsUpdateTasks.Contains(taskPath, StringComparer.OrdinalIgnoreCase);

    internal static readonly string[] WindowsUpdateTasks =
    [
        @"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
        @"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan",
        @"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan Static Task",
        @"\Microsoft\Windows\UpdateOrchestrator\UpdateModelTask",
        @"\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker",
        @"\Microsoft\Windows\WaaSMedic\PerformRemediation",
    ];

    private const string WuPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    private const string WuAuPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    private const string WuUxSettingsPath = @"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";

    internal static readonly RegEntrySpec[] TrackedUpdateRegs =
        [
            new("HKLM", WuPolicyPath, "DeferFeatureUpdates", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuPolicyPath, "DeferFeatureUpdatesPeriodInDays", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuPolicyPath, "DeferQualityUpdates", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuPolicyPath, "DeferQualityUpdatesPeriodInDays", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuPolicyPath, "ExcludeWUDriversInQualityUpdate", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuPolicyPath, "SetDisableUXWUAccess", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuPolicyPath, "DoNotConnectToWindowsUpdateInternetLocations", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuAuPolicyPath, "AUOptions", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuAuPolicyPath, "NoAutoUpdate", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuAuPolicyPath, "NoAutoRebootWithLoggedOnUsers", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuUxSettingsPath, "BranchReadinessLevel", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuUxSettingsPath, "DeferFeatureUpdatesPeriodInDays", "DWord", "0", "<RemoveEntry>"),
            new("HKLM", WuUxSettingsPath, "DeferQualityUpdatesPeriodInDays", "DWord", "0", "<RemoveEntry>"),
        ];

    /// <summary>
    /// Read-only inspection of actual Windows Update services, scheduled tasks, and policies
    /// (including configurations previously applied by WinUtil). Never modifies any Windows setting.
    /// </summary>
    public WindowsUpdateDetectedState DetectActiveUpdateProfileState()
    {
        var wuauserv = backend.ReadService("wuauserv");
        var usoSvc = backend.ReadService("UsoSvc");

        var noAutoUpdate = backend.ReadRegistry("HKLM", WuAuPolicyPath, "NoAutoUpdate");
        var auOptions = backend.ReadRegistry("HKLM", WuAuPolicyPath, "AUOptions");
        var disableUxAccess = backend.ReadRegistry("HKLM", WuPolicyPath, "SetDisableUXWUAccess");
        var noInternetLoc = backend.ReadRegistry("HKLM", WuPolicyPath, "DoNotConnectToWindowsUpdateInternetLocations");

        var deferFeaturePol = backend.ReadRegistry("HKLM", WuPolicyPath, "DeferFeatureUpdatesPeriodInDays");
        var deferQualityPol = backend.ReadRegistry("HKLM", WuPolicyPath, "DeferQualityUpdatesPeriodInDays");
        var excludeDrivers = backend.ReadRegistry("HKLM", WuPolicyPath, "ExcludeWUDriversInQualityUpdate");
        var deferFeatureUx = backend.ReadRegistry("HKLM", WuUxSettingsPath, "DeferFeatureUpdatesPeriodInDays");
        var deferQualityUx = backend.ReadRegistry("HKLM", WuUxSettingsPath, "DeferQualityUpdatesPeriodInDays");

        // 1. Disable Updates: the Windows Update service itself must be off (UsoSvc stands in only where wuauserv does not exist).
        var coreDisabled = wuauserv.Existed ? wuauserv.StartType == 4 : (usoSvc.Existed && usoSvc.StartType == 4);
        var anyServiceDisabled = (wuauserv.Existed && wuauserv.StartType == 4) || (usoSvc.Existed && usoSvc.StartType == 4);
        var policyDisabled = (noAutoUpdate.Existed && noAutoUpdate.Value == "1")
            || (disableUxAccess.Existed && disableUxAccess.Value == "1")
            || (noInternetLoc.Existed && noInternetLoc.Value == "1")
            || (auOptions.Existed && auOptions.Value == "1");

        // A policy alone, or only one of the services off, is not the Disable profile: updates can still be fetched, so say "custom" instead of claiming it.
        if (coreDisabled)
            return WindowsUpdateDetectedState.DisableUpdates;
        if (policyDisabled || anyServiceDisabled)
            return WindowsUpdateDetectedState.CustomMixed;

        // 2. Recommended (Stable): 365-day feature deferral + 4-day quality deferral or driver exclusion
        var has365Feature = (deferFeaturePol.Existed && deferFeaturePol.Value == "365")
            || (deferFeatureUx.Existed && deferFeatureUx.Value == "365");
        var has4Quality = (deferQualityPol.Existed && deferQualityPol.Value == "4")
            || (deferQualityUx.Existed && deferQualityUx.Value == "4");
        var hasDriverExcl = excludeDrivers.Existed && excludeDrivers.Value == "1";

        if (has365Feature && (has4Quality || hasDriverExcl))
            return WindowsUpdateDetectedState.RecommendedStable;

        // 3. If detection of core service failed or mixed/custom deferral policies exist, never falsely claim Default
        if (!wuauserv.Existed)
            return WindowsUpdateDetectedState.CustomMixed;

        var hasAnyCustomOverride =
            (deferFeaturePol.Existed && deferFeaturePol.Value != "0")
            || (deferQualityPol.Existed && deferQualityPol.Value != "0")
            || (deferFeatureUx.Existed && deferFeatureUx.Value != "0")
            || (deferQualityUx.Existed && deferQualityUx.Value != "0")
            || hasDriverExcl
            || (auOptions.Existed && !string.IsNullOrWhiteSpace(auOptions.Value));

        if (hasAnyCustomOverride)
            return WindowsUpdateDetectedState.CustomMixed;

        return WindowsUpdateDetectedState.WindowsDefault;
    }

    public WindowsUpdateProfileId DetectActiveUpdateProfile() =>
        DetectActiveUpdateProfileState() switch
        {
            WindowsUpdateDetectedState.RecommendedStable => WindowsUpdateProfileId.RecommendedStable,
            WindowsUpdateDetectedState.DisableUpdates => WindowsUpdateProfileId.DisableUpdates,
            _ => WindowsUpdateProfileId.WindowsDefault,
        };

    /// <summary>
    /// Applies one of the 3 WinUtil-matching Windows Update profiles (Windows Default, Recommended (Stable),
    /// or Disable Updates (NOT RECOMMENDED)). Preserves unrelated Windows or organization-managed policies.
    /// Every registry value, service and scheduled task is checked: the result and the journal row say what really changed and what did not.
    /// </summary>
    public TweakExecutionResult ApplyWindowsUpdateProfile(WindowsUpdateProfileId profile)
    {
        var trackedRegs = TrackedUpdateRegs;
        var tasks = WindowsUpdateTasks
            .Concat(UpdateTaskFolders.SelectMany(backend.EnumerateTaskPaths))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var origRegs = trackedRegs.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        var origSvcs = WindowsUpdateServices.Select(s => backend.ReadService(s)).ToList();
        var origTasks = tasks.Select(t => backend.ReadScheduledTask(t)).ToList();

        // Keep each service's true pre-Revifox enabled start type (e.g. Windows 11 BITS = 2 Auto Delayed) and each task's true state:
        // going back to Default must not turn a task Windows ships disabled into an enabled one, nor trigger a false Undo conflict.
        var priorApplied = journal.GetAction("config.updateprofile");
        var earliest = priorApplied is { State: ActionRecordState.Applied or ActionRecordState.Failed or ActionRecordState.Conflict }
            ? ActionStateSnapshot.FromJson(priorApplied.OriginalSnapshotJson)
            : null;

        int ResolveEnabledStartType(string svcName, ServiceStateSnapshot current)
        {
            var first = earliest?.Services.FirstOrDefault(s => s.ServiceName.Equals(svcName, StringComparison.OrdinalIgnoreCase));
            if (first is { Existed: true, StartType: 2 or 3 })
                return first.StartType;
            if (current.Existed && current.StartType is 2 or 3)
                return current.StartType;
            return svcName.Equals("bits", StringComparison.OrdinalIgnoreCase) ? 2 : 3;
        }

        bool TaskWasEnabledBefore(string task)
        {
            var first = earliest?.Tasks.FirstOrDefault(t => t.TaskPath.Equals(task, StringComparison.OrdinalIgnoreCase));
            return first is null || first.Enabled; // no record: only the fixed list is ever re-enabled below
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        void Issue(string name) => (IsWindowsProtected(name) ? warnings : failures).Add(name);

        void Reg(string path, string name, string? value)
        {
            var written = value is null
                ? backend.WriteRegistry("HKLM", path, name, "Remove", null, removeValue: true)
                : backend.WriteRegistry("HKLM", path, name, "DWord", value);
            if (!written) Issue($"{path}\\{name}");
        }

        void Service(string svc, int target, bool stop)
        {
            var cur = backend.ReadService(svc);
            if (!cur.Existed || cur.StartType == target) return;
            var first = earliest?.Services.FirstOrDefault(s => s.ServiceName.Equals(svc, StringComparison.OrdinalIgnoreCase));
            var set = backend.SetServiceStartType(svc, target, stopIfDisabling: stop, startIfEnabling: false, delayedAutoStart: first?.StartType == 2 ? first.DelayedAutoStart : null);
            var now = backend.ReadService(svc).StartType;
            var bitsEquivalent = svc.Equals("bits", StringComparison.OrdinalIgnoreCase) && target is 2 or 3 && now is 2 or 3;
            if (!set || (now != target && !bitsEquivalent)) Issue(svc);
        }

        void Task(string task, bool enable)
        {
            var cur = backend.ReadScheduledTask(task);
            if (!cur.Existed || cur.Enabled == enable) return;
            if (!backend.SetScheduledTaskEnabled(task, enable)) Issue(task);
        }

        void EnableUpdateMachinery()
        {
            foreach (var svc in WindowsUpdateServices)
                Service(svc, ResolveEnabledStartType(svc, backend.ReadService(svc)), stop: false);
            foreach (var task in tasks)
                if (WindowsUpdateTasks.Contains(task, StringComparer.OrdinalIgnoreCase) || (earliest is not null && TaskWasEnabledBefore(task)))
                    Task(task, enable: true);
        }

        string note;
        switch (profile)
        {
            case WindowsUpdateProfileId.WindowsDefault:
                // Remove only policies managed by Revifox/WinUtil; preserve unrelated/org policies.
                foreach (var r in trackedRegs) Reg(r.Path, r.Name, null);
                EnableUpdateMachinery();
                note = RuntimeText.T("wu.default", "Restored Windows Default update behavior: removed managed update policies, restored update services, and re-enabled Windows Update scheduled tasks.");
                break;

            case WindowsUpdateProfileId.RecommendedStable:
                // Ensure update services & tasks are not left disabled from a prior Disable Updates profile.
                EnableUpdateMachinery();
                // Clear Disable-mode locks
                Reg(WuPolicyPath, "SetDisableUXWUAccess", null);
                Reg(WuPolicyPath, "DoNotConnectToWindowsUpdateInternetLocations", null);
                Reg(WuAuPolicyPath, "NoAutoUpdate", null);
                // Apply Recommended (Stable) deferral & driver exclusion policies
                Reg(WuPolicyPath, "DeferFeatureUpdates", "1");
                Reg(WuPolicyPath, "DeferFeatureUpdatesPeriodInDays", "365");
                Reg(WuPolicyPath, "DeferQualityUpdates", "1");
                Reg(WuPolicyPath, "DeferQualityUpdatesPeriodInDays", "4");
                Reg(WuPolicyPath, "ExcludeWUDriversInQualityUpdate", "1");
                Reg(WuAuPolicyPath, "AUOptions", "3"); // Auto download & notify before install
                Reg(WuAuPolicyPath, "NoAutoRebootWithLoggedOnUsers", "1");
                Reg(WuUxSettingsPath, "BranchReadinessLevel", "20");
                Reg(WuUxSettingsPath, "DeferFeatureUpdatesPeriodInDays", "365");
                Reg(WuUxSettingsPath, "DeferQualityUpdatesPeriodInDays", "4");
                note = RuntimeText.T("wu.recommended", "Applied Recommended (Stable): defers feature updates 365 days, quality updates 4 days, excludes driver updates, downloads automatically and notifies before install (deferral policies apply to Pro, Enterprise, and Education editions).");
                break;

            case WindowsUpdateProfileId.DisableUpdates:
                // Remove deferral-only keys and apply WinUtil-matching Disable Updates policies
                Reg(WuPolicyPath, "DeferFeatureUpdates", null);
                Reg(WuPolicyPath, "DeferFeatureUpdatesPeriodInDays", null);
                Reg(WuPolicyPath, "DeferQualityUpdates", null);
                Reg(WuPolicyPath, "DeferQualityUpdatesPeriodInDays", null);
                Reg(WuPolicyPath, "ExcludeWUDriversInQualityUpdate", null);
                Reg(WuUxSettingsPath, "BranchReadinessLevel", null);
                Reg(WuUxSettingsPath, "DeferFeatureUpdatesPeriodInDays", null);
                Reg(WuUxSettingsPath, "DeferQualityUpdatesPeriodInDays", null);

                Reg(WuAuPolicyPath, "NoAutoUpdate", "1");
                Reg(WuAuPolicyPath, "AUOptions", "1");
                Reg(WuPolicyPath, "SetDisableUXWUAccess", "1");
                Reg(WuPolicyPath, "DoNotConnectToWindowsUpdateInternetLocations", "1");

                foreach (var svc in WindowsUpdateServices) Service(svc, 4, stop: true); // Disabled + Stop
                foreach (var task in tasks) Task(task, enable: false);

                // Clear downloaded Windows Update cache safely on live Windows (skipping locked files)
                if (backend is LiveWindowsBackend)
                {
                    var downloadCache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SoftwareDistribution", "Download");
                    if (Directory.Exists(downloadCache))
                        _ = LiveWindowsBackend.CleanDirectorySafe(downloadCache);
                }

                note = RuntimeText.T("wu.disable", "Applied Disable Updates (NOT RECOMMENDED): disabled automatic updates, stopped/disabled Windows Update services and tasks, and cleared downloaded update files. Security updates are blocked while this profile is active.");
                break;

            default:
                return new("config.updateprofile", "Windows Update Profile", false, false, RuntimeText.T("wu.unknown", "Unknown profile."), ActionRecordState.Failed);
        }

        var ok = failures.Count == 0;
        if (!ok)
            note = RuntimeText.T("wu.partial", "Only part of the {0} profile was applied. Could not change: {1}. Undo restores what was there before.", profile, string.Join(", ", failures));
        if (warnings.Count > 0)
            note += " " + RuntimeText.T("wu.protected", "Windows protects these, so they were left as they are: {0}.", string.Join(", ", warnings));

        var appliedRegs = trackedRegs.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        var appliedSvcs = WindowsUpdateServices.Select(s => backend.ReadService(s)).ToList();
        var appliedTasks = tasks.Select(t => backend.ReadScheduledTask(t)).ToList();

        var state = ok ? ActionRecordState.Applied : ActionRecordState.Failed;
        journal.RecordApply(
            "config.updateprofile",
            $"Windows Update Profile: {profile}",
            "Windows Updates",
            "Config & Updates",
            ActionReversibility.Reversible,
            state,
            new ActionStateSnapshot(origRegs, origSvcs, origTasks, []).ToJson(),
            new ActionStateSnapshot(appliedRegs, appliedSvcs, appliedTasks, []).ToJson(),
            note);

        return new("config.updateprofile", $"Windows Update Profile: {profile}", ok, RestartRecommended: false, note, state);
    }

    public static bool LaunchQuickPanel(string panelId)
    {
        var panel = QuickPanels.FirstOrDefault(p => p.Id.Equals(panelId, StringComparison.OrdinalIgnoreCase));
        if (panel is null) return false;
        var exe = Path.Combine(Environment.SystemDirectory, panel.Executable);
        if (!File.Exists(exe)) return false;

        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = true,
            WorkingDirectory = Environment.SystemDirectory,
        };
        if (!string.IsNullOrEmpty(panel.Arguments))
            psi.Arguments = panel.Arguments;

        Process.Start(psi);
        return true;
    }

    public string ExportConfigJson(IReadOnlyList<string> selectedAppIds)
    {
        var appliedTweaks = journal.GetLatestActions()
            .Where(a => a.Source == "Tweaks" && a.State == ActionRecordState.Applied && a.ActionId.StartsWith("tweak.", StringComparison.Ordinal))
            .Select(a => a.ActionId["tweak.".Length..])
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();

        var backup = new RevifoxConfigBackup(
            SchemaVersion: 1,
            AppVersion: BuildInfo.Version,
            ExportedUtc: DateTimeOffset.UtcNow.ToString("O"),
            UpdateProfile: DetectActiveUpdateProfile().ToString(),
            AppliedTweakIds: appliedTweaks,
            SelectedAppIds: selectedAppIds.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList());

        return JsonSerializer.Serialize(backup, RevifoxV1JsonContext.Default.RevifoxConfigBackup);
    }

    public RevifoxConfigBackup? ParseConfigJson(string json)
    {
        try
        {
            var doc = JsonSerializer.Deserialize(json, RevifoxV1JsonContext.Default.RevifoxConfigBackup);
            if (doc is null || doc.SchemaVersion != 1) return null;
            return doc;
        }
        catch { return null; }
    }

    public IReadOnlyList<RestorePointEntry> ListRestorePoints() => backend.ListRestorePoints();

    public RestorePointBatchDecision CreateRestorePoint(string description, bool enableProtectionIfOff) =>
        backend.AttemptCreateRestorePoint(string.IsNullOrWhiteSpace(description) ? "Revifox Restore Point" : description, enableProtectionIfOff);

    public bool DeleteRestorePoint(uint sequenceNumber) => backend.DeleteRestorePoint(sequenceNumber);

        private void RecordRepair(string id, string title, bool ok, string message)
    {
        journal.RecordApply(
            id, title, "Windows Repairs", "Config & Updates",
            ActionReversibility.NotReversible,
            ok ? ActionRecordState.NotReversible : ActionRecordState.Failed,
            null, null, message);
    }
}
