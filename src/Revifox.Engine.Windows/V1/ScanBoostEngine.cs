using Revifox.Core;
using System.Text.Json;

namespace Revifox.Engine.Windows.V1;

public enum ScanAreaStatus
{
    ActionNeeded,
    Recommended,
    Optional,
    Maintenance,
    Healthy,
    Informational,
    Unavailable,
}

public sealed record ScannedAreaResult(
    string AreaId,
    string Title,
    ScanAreaStatus Status,
    string Summary,
    int IssueCount);

public enum OptimizationCategory
{
    Performance,
    Debloating,
    StorageCleanup,
}

public sealed record DetectedOptimizationIssue(
    string ActionId,
    string AreaId,
    string Title,
    string Detail,
    ActionReversibility Reversibility,
    long EstimatedBytesReclaimable = 0,
    string? TargetKey = null,
    OptimizationCategory Category = OptimizationCategory.Performance,
    ScanAreaStatus Status = ScanAreaStatus.Optional);

public sealed record ScanBoostSnapshot(
    DateTimeOffset ScannedAtUtc,
    IReadOnlyList<DetectedOptimizationIssue> Issues,
    IReadOnlyList<ScannedAreaResult> ScannedAreas,
    DiagnosticsSnapshot Diagnostics,
    long ReclaimableTempBytes,
    int UnwantedAppsCount,
    int StartupItemsCount,
    int GamingIssuesCount,
    int ServicesTasksCount,
    int VisualEffectsIssuesCount);

public sealed record BeforeAfterReport(
    string ReportId,
    DateTimeOffset CompletedAtUtc,
    ScanBoostSnapshot Before,
    ScanBoostSnapshot After,
    long ActualDiskSpaceRecoveredBytes,
    IReadOnlyList<string> AppsRemoved,
    IReadOnlyList<string> ServicesChanged,
    IReadOnlyList<string> StartupItemsChanged,
    int SucceededCount,
    int FailedCount,
    IReadOnlyList<string> CompletedOperations,
    IReadOnlyList<string> FailedOperations,
    bool RestartRecommended,
    int SkippedCount = 0,
    IReadOnlyList<string>? SkippedOperations = null);

/// <summary>
/// Intelligent system scanner and one-click safe optimizer for the Scan &amp; Boost tab.
/// Enforces strict safety boundaries:
/// - Never auto-applies privacy settings, Search Indexing disable, BitLocker/Edge/MPO, or Power Plan changes.
/// - Never scans for outdated drivers.
/// - Never removes user-installed apps, personal files, Recycle Bin, Game Pass/controllers, or anti-cheat.
/// - Never terminates running processes.
/// </summary>
public sealed class ScanBoostEngine(INativeWindowsBackend backend, RevifoxJournalStore journal)
{
    // Verified unwanted preinstalled inbox apps (strictly excludes Game Pass, Xbox Identity, Gaming Services, Controllers, Store, Security).
    private static readonly (string Pattern, string DisplayName)[] UnwantedInboxApps =
    [
        ("Microsoft.Copilot", "Microsoft Copilot"),
        ("Microsoft.Windows.Ai.Copilot.Provider", "Copilot Provider"),
        ("Clipchamp.Clipchamp", "Microsoft Clipchamp"),
        ("Microsoft.XboxSpeechToTextOverlay", "Xbox Speech To Text Overlay"),
        ("Microsoft.BingNews", "Microsoft News"),
        ("Microsoft.BingWeather", "Microsoft Weather"),
        ("Microsoft.Getstarted", "Windows Tips (Get Started)"),
        ("Microsoft.WindowsFeedbackHub", "Windows Feedback Hub"),
        ("Microsoft.MicrosoftSolitaireCollection", "Microsoft Solitaire Collection"),
    ];

    // Verified-safe unnecessary Windows/background services (set to Manual, preserving security, updates, Game Pass, controllers, anti-cheat).
    private static readonly (string ServiceName, string DisplayName)[] SafeManualServices =
    [
        ("Fax", "Windows Fax Service"),
        ("MapsBroker", "Downloaded Maps Manager"),
        ("RetailDemo", "Retail Demo Service"),
        ("RemoteRegistry", "Remote Registry"),
        ("WMPNetworkSvc", "Windows Media Player Network Sharing"),
        ("WerSvc", "Windows Error Reporting Service"),
    ];

    // Verified-safe unnecessary scheduled tasks (never touching Defender, Updates, or system health).
    private static readonly (string TaskPath, string DisplayName)[] SafeDisableTasks =
    [
        (@"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator", "CEIP Consolidator Task"),
        (@"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip", "USB CEIP Task"),
        (@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", "Compatibility Appraiser Task"),
        (@"\Microsoft\Windows\Application Experience\ProgramDataUpdater", "Program Data Updater Task"),
        (@"\Microsoft\Windows\Maps\MapsToastTask", "Maps Toast Notification Task"),
    ];

    // Verified-safe visual animation tweaks (reversible).
    private static readonly RegEntrySpec[] SafeVisualEffectsRegs =
    [
        new("HKCU", @"Control Panel\Desktop\WindowMetrics", "MinAnimate", "String", "0", "1"),
        new("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAnimations", "DWord", "0", "1"),
        new("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ListviewAlphaSelect", "DWord", "0", "1"),
        new("HKCU", @"Software\Microsoft\Windows\DWM", "EnableAeroPeek", "DWord", "0", "1"),
    ];

    private static readonly RegEntrySpec[] GameDvrRegs =
    [
        new("HKCU", @"System\GameConfigStore", "GameDVR_Enabled", "DWord", "0", "1"),
        new("HKCU", @"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", "DWord", "0", "1"),
        new("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", "DWord", "0", "<RemoveEntry>"),
    ];

    private static readonly RegEntrySpec[] GameModeRegs =
    [
        new("HKCU", @"Software\Microsoft\GameBar", "AllowAutoGameMode", "DWord", "1", "0"),
        new("HKCU", @"Software\Microsoft\GameBar", "AutoGameModeEnabled", "DWord", "1", "0"),
    ];

    /// <summary>Every registry value, service and task this engine may change: the only targets Undo will accept for a "scan.*" journal row.</summary>
    internal static IEnumerable<RegEntrySpec> KnownRegistryTargets => GameDvrRegs.Concat(GameModeRegs).Concat(SafeVisualEffectsRegs);
    internal static IEnumerable<string> KnownServices => SafeManualServices.Select(s => s.ServiceName);
    internal static IEnumerable<string> KnownTasks => SafeDisableTasks.Select(t => t.TaskPath);

    public Task<ScanBoostSnapshot> ScanAsync(IProgress<(int Percent, string Stage)>? progress = null, CancellationToken ct = default) =>
        Task.Run(() => ScanCore(progress, ct), ct);

    private ScanBoostSnapshot ScanCore(IProgress<(int Percent, string Stage)>? progress, CancellationToken ct)
    {
        var issues = new List<DetectedOptimizationIssue>();
        var areas = new List<ScannedAreaResult>();

        // 1. Preinstalled inbox apps — optional debloating, NEVER classified as a system problem (0 -> 15%)
        ct.ThrowIfCancellationRequested();
        progress?.Report((10, RuntimeText.T("sb.scanningPreinstalledInboxApps", "Scanning preinstalled inbox apps...")));
        var installedAppx = backend.EnumerateAppxPackages();
        var detectedBloat = new List<(string Name, string Display)>();
        foreach (var (pattern, display) in UnwantedInboxApps)
        {
            if (installedAppx.Any(p => p.Name.Equals(pattern, StringComparison.OrdinalIgnoreCase)))
                detectedBloat.Add((pattern, display));
        }
        foreach (var (pkgName, display) in detectedBloat)
        {
            issues.Add(new DetectedOptimizationIssue(
                ActionId: $"scan.appx.{pkgName}",
                AreaId: "bloat",
                Title: RuntimeText.T("sb.removePreinstalledApp", "Remove preinstalled app: {0}", display),
                Detail: RuntimeText.T("sb.optionalDebloatingRemovesPreinstalled", "Optional debloating: removes preinstalled inbox app '{0}'. Installed apps are not a system problem; removal frees clutter and does not automatically increase gaming FPS.", pkgName),
                Reversibility: ActionReversibility.NotReversible,
                TargetKey: pkgName,
                Category: OptimizationCategory.Debloating,
                Status: ScanAreaStatus.Optional));
        }
        areas.Add(new ScannedAreaResult(
            "bloat", RuntimeText.T("sb.preinstalledInboxApps", "Preinstalled Inbox Apps"),
            detectedBloat.Count > 0 ? ScanAreaStatus.Optional : ScanAreaStatus.Healthy,
            detectedBloat.Count > 0 ? RuntimeText.T("sb.optionalPreinstalledAppS", "{0} optional preinstalled app(s) available for removal (not a system problem).", detectedBloat.Count) : RuntimeText.T("sb.noOptionalPreinstalledApps", "No optional preinstalled apps detected."),
            detectedBloat.Count));

        // 2. Safe temp, prefetch & Windows cache cleanup — Maintenance vs Optional (15 -> 30%)
        ct.ThrowIfCancellationRequested();
        progress?.Report((25, RuntimeText.T("sb.measuringTemporaryFilesPrefetch", "Measuring temporary files, Prefetch, and Windows caches...")));
        var cleanupCategories = backend.MeasureCleanupCategories();
        var tempBytes = cleanupCategories.Sum(c => c.Bytes);
        var cleanupIssueCount = 0;
        var routineCleanupCount = 0;
        foreach (var cat in cleanupCategories)
        {
            if (cat.Bytes <= 0) continue;
            cleanupIssueCount++;
            // Prefetch and DirectX Shader Cache remain available for manual selection,
            // but must NOT be routinely recommended (Optional rather than Maintenance/Recommended).
            var isOptionalCache = cat.Id is "windows_prefetch" or "d3d_cache";
            if (!isOptionalCache) routineCleanupCount++;
            issues.Add(new DetectedOptimizationIssue(
                ActionId: $"scan.cleanup.{cat.Id}",
                AreaId: "cleanup",
                Title: $"Clean {cat.Label} ({WinUtilTweakEngine.FormatBytes(cat.Bytes)})",
                Detail: DescribeCleanupCategory(cat),
                Reversibility: ActionReversibility.NotReversible,
                EstimatedBytesReclaimable: cat.Bytes,
                TargetKey: cat.Id,
                Category: OptimizationCategory.StorageCleanup,
                Status: isOptionalCache ? ScanAreaStatus.Optional : ScanAreaStatus.Maintenance));
        }
        if (cleanupIssueCount > 0)
        {
            var cleanupStatus = routineCleanupCount > 0 ? ScanAreaStatus.Maintenance : ScanAreaStatus.Optional;
            var cleanupSummary = routineCleanupCount > 0
                ? RuntimeText.T("sb.reclaimableAcrossStorageLocation", "{0} reclaimable across {1} storage location(s) (disk space maintenance only, not an FPS boost).", WinUtilTweakEngine.FormatBytes(tempBytes), cleanupIssueCount)
                : RuntimeText.T("sb.inOptionalCachesPrefetch", "{0} in optional caches (Prefetch / Shader Cache; not routinely recommended).", WinUtilTweakEngine.FormatBytes(tempBytes));
            areas.Add(new ScannedAreaResult("cleanup", RuntimeText.T("sb.temporaryFilesPrefetchCaches", "Temporary Files, Prefetch & Caches"), cleanupStatus, cleanupSummary, cleanupIssueCount));
        }
        else
        {
            areas.Add(new ScannedAreaResult("cleanup", RuntimeText.T("sb.temporaryFilesPrefetchCaches", "Temporary Files, Prefetch & Caches"), ScanAreaStatus.Healthy,
                RuntimeText.T("sb.cleanInTempCache", "Clean ({0} in temp & cache folders).", WinUtilTweakEngine.FormatBytes(tempBytes)), 0));
        }

        // 3. Startup applications — user-dependent Optional review; never call them "unnecessary" without evidence (30 -> 45%)
        ct.ThrowIfCancellationRequested();
        progress?.Report((40, RuntimeText.T("sb.checkingStartupApplications", "Checking startup applications...")));
        var startupApps = backend.EnumerateStartupApps()
            .Where(s => s.IsEnabled && !s.IsMicrosoft)
            .ToList();
        foreach (var st in startupApps)
        {
            issues.Add(new DetectedOptimizationIssue(
                ActionId: $"scan.startup.{st.Scope}.{SanitizeId(st.Name)}",
                AreaId: "startup",
                Title: RuntimeText.T("sb.reviewStartupApp", "Review startup app: {0}", st.Name),
                Detail: DescribeStartupApp(st),
                Reversibility: ActionReversibility.Reversible,
                TargetKey: $"{st.Scope}|{st.Name}",
                Category: OptimizationCategory.Performance,
                Status: ScanAreaStatus.Optional));
        }
        areas.Add(new ScannedAreaResult("startup", RuntimeText.T("sb.startupApplications", "Startup Applications"),
            startupApps.Count > 0 ? ScanAreaStatus.Optional : ScanAreaStatus.Healthy,
            startupApps.Count > 0 ? RuntimeText.T("sb.nonMicrosoftStartupApp", "{0} non-Microsoft startup app(s) enabled — optional review; disable only apps you do not need at sign-in.", startupApps.Count) : RuntimeText.T("sb.noNonMicrosoftStartup", "No non-Microsoft startup apps enabled."),
            startupApps.Count));

        // 4. Gaming optimization: Game DVR (only when background recording is enabled), Game Mode (45 -> 60%)
        ct.ThrowIfCancellationRequested();
        progress?.Report((55, RuntimeText.T("sb.checkingGameDvrBackground", "Checking Game DVR, background recording, and Game Mode...")));
        var gamingIssues = 0;
        var policyGameDvr = backend.ReadRegistry("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR");
        var gameDvr = backend.ReadRegistry("HKCU", @"System\GameConfigStore", "GameDVR_Enabled");
        var appCap = backend.ReadRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled");
        var histCap = backend.ReadRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\GameDVR", "HistoricalCaptureEnabled");

        var dvrDisabledByPolicy = policyGameDvr.Existed && policyGameDvr.Value == "0";
        var dvrMasterEnabled = !gameDvr.Existed || gameDvr.Value != "0";
        var backgroundRecordingEnabled = !dvrDisabledByPolicy
            && dvrMasterEnabled
            && ((appCap.Existed && appCap.Value == "1") || (histCap.Existed && histCap.Value == "1"));

        if (backgroundRecordingEnabled)
        {
            gamingIssues++;
            issues.Add(new DetectedOptimizationIssue(
                ActionId: "scan.gaming.gamedvr",
                AreaId: "gaming",
                Title: RuntimeText.T("sb.disableGameDvrBackground", "Disable Game DVR background recording"),
                Detail: RuntimeText.T("sb.backgroundVideoCaptureGame", "Background video capture (Game DVR) is currently enabled. Disabling avoids continuous background encoding overhead during gameplay. Reversible."),
                Reversibility: ActionReversibility.Reversible,
                Category: OptimizationCategory.Performance,
                Status: ScanAreaStatus.Recommended));
        }

        var gameMode = backend.ReadRegistry("HKCU", @"Software\Microsoft\GameBar", "AutoGameModeEnabled");
        var allowGameMode = backend.ReadRegistry("HKCU", @"Software\Microsoft\GameBar", "AllowAutoGameMode");
        if (gameMode.Value == "0" || allowGameMode.Value == "0")
        {
            gamingIssues++;
            issues.Add(new DetectedOptimizationIssue(
                ActionId: "scan.gaming.gamemode",
                AreaId: "gaming",
                Title: RuntimeText.T("sb.enableWindowsGameMode", "Enable Windows Game Mode"),
                Detail: RuntimeText.T("sb.gameModeIsCurrently", "Game Mode is currently disabled. Enabling helps Windows prioritize active game processes and reduce background interruptions. Reversible."),
                Reversibility: ActionReversibility.Reversible,
                Category: OptimizationCategory.Performance,
                Status: ScanAreaStatus.Recommended));
        }
        areas.Add(new ScannedAreaResult("gaming", RuntimeText.T("sb.gamingSettingsGameMode", "Gaming Settings (Game Mode & Game DVR)"),
            gamingIssues > 0 ? ScanAreaStatus.Recommended : ScanAreaStatus.Healthy,
            gamingIssues > 0 ? RuntimeText.T("sb.recommendedGamingOptimizationS", "{0} recommended gaming optimization(s) available.", gamingIssues) : RuntimeText.T("sb.gameModeEnabledAnd", "Game Mode enabled and Game DVR background recording is off."),
            gamingIssues));

        // 5. Verified-safe services (Recommended) & CEIP/Maps scheduled tasks (Optional) (60 -> 75%)
        ct.ThrowIfCancellationRequested();
        progress?.Report((70, RuntimeText.T("sb.inspectingBackgroundServicesAnd", "Inspecting background services and scheduled tasks...")));
        var svcCount = 0;
        var taskCount = 0;
        foreach (var (svcName, display) in SafeManualServices)
        {
            var snap = backend.ReadService(svcName);
            if (snap.Existed && snap.StartType == 2) // Automatic -> Manual
            {
                svcCount++;
                issues.Add(new DetectedOptimizationIssue(
                    ActionId: $"scan.service.{svcName}",
                    AreaId: "services",
                    Title: RuntimeText.T("sb.setServiceToManual", "Set service to Manual: {0} ({1})", display, svcName),
                    Detail: RuntimeText.T("sb.switchesNonEssentialService", "Switches non-essential service from Automatic to Manual startup so it only runs when needed. Preserves Windows security, updates, and gaming dependencies. Reversible."),
                    Reversibility: ActionReversibility.Reversible,
                    TargetKey: svcName,
                    Category: OptimizationCategory.Performance,
                    Status: ScanAreaStatus.Recommended));
            }
        }
        foreach (var (taskPath, display) in SafeDisableTasks)
        {
            var snap = backend.ReadScheduledTask(taskPath);
            if (snap.Existed && snap.Enabled)
            {
                taskCount++;
                issues.Add(new DetectedOptimizationIssue(
                    ActionId: $"scan.task.{SanitizeId(taskPath)}",
                    AreaId: "services",
                    Title: RuntimeText.T("sb.disableScheduledTask", "Disable scheduled task: {0}", display),
                    Detail: DescribeScheduledTask(taskPath),
                    Reversibility: ActionReversibility.Reversible,
                    TargetKey: taskPath,
                    Category: OptimizationCategory.Debloating,
                    Status: ScanAreaStatus.Optional));
            }
        }
        var svcTaskCount = svcCount + taskCount;
        var servicesStatus = svcCount > 0
            ? ScanAreaStatus.Recommended
            : taskCount > 0
                ? ScanAreaStatus.Optional
                : ScanAreaStatus.Healthy;
        var servicesSummary = (svcCount, taskCount) switch
        {
            ( > 0, > 0) => RuntimeText.T("sb.recommendedServiceOptimizationS", "{0} recommended service optimization(s) and {1} optional scheduled task(s).", svcCount, taskCount),
            ( > 0, 0) => RuntimeText.T("sb.recommendedAutomaticServiceS", "{0} recommended automatic service(s) can be switched to Manual.", svcCount),
            (0, > 0) => RuntimeText.T("sb.optionalTelemetryNotificationScheduled", "{0} optional telemetry/notification scheduled task(s) enabled.", taskCount),
            _ => RuntimeText.T("sb.allCheckedBackgroundServices", "All checked background services and tasks are already tuned."),
        };
        areas.Add(new ScannedAreaResult("services", RuntimeText.T("sb.backgroundServicesScheduledTasks", "Background Services & Scheduled Tasks"),
            servicesStatus, servicesSummary, svcTaskCount));

        // 6. Visual effects & animations — user preference (Optional) (75 -> 85%)
        ct.ThrowIfCancellationRequested();
        progress?.Report((82, RuntimeText.T("sb.checkingWindowsVisualEffects", "Checking Windows visual effects and animations...")));
        var visualNeedsChange = SafeVisualEffectsRegs.Any(r =>
        {
            var cur = backend.ReadRegistry(r.Hive, r.Path, r.Name);
            return !cur.Existed || !string.Equals(cur.Value, r.ApplyValue, StringComparison.OrdinalIgnoreCase);
        });
        var visualCount = visualNeedsChange ? 1 : 0;
        if (visualNeedsChange)
        {
            issues.Add(new DetectedOptimizationIssue(
                ActionId: "scan.visual.animations",
                AreaId: "visual",
                Title: RuntimeText.T("sb.reduceWindowsAnimationsVisual", "Reduce Windows animations & visual effects"),
                Detail: RuntimeText.T("sb.optionalDesktopResponsivenessTweak", "Optional desktop responsiveness tweak: disables window minimize/maximize animation, taskbar animations, and Aero Peek. Does not increase in-game FPS. Reversible."),
                Reversibility: ActionReversibility.Reversible,
                Category: OptimizationCategory.Performance,
                Status: ScanAreaStatus.Optional));
        }
        areas.Add(new ScannedAreaResult("visual", RuntimeText.T("sb.windowsVisualEffectsAnimations", "Windows Visual Effects & Animations"),
            visualNeedsChange ? ScanAreaStatus.Optional : ScanAreaStatus.Healthy,
            visualNeedsChange ? RuntimeText.T("sb.defaultUiAnimationsAre", "Default UI animations are enabled (optional desktop preference).") : RuntimeText.T("sb.visualEffectsAreAlready", "Visual effects are already tuned for minimal animation."),
            visualCount));

        // 7. Embedded Diagnostics + Informational Power Plan Check (85 -> 100%)
        ct.ThrowIfCancellationRequested();
        progress?.Report((92, RuntimeText.T("sb.readingSystemDiagnosticsAnd", "Reading system diagnostics and hardware sensors...")));
        var diag = backend.CollectDiagnostics();

        areas.Add(new ScannedAreaResult("power", RuntimeText.T("sb.windowsPowerPlanInformational", "Windows Power Plan (Informational)"),
            ScanAreaStatus.Informational,
            diag.UltimatePerformanceAvailable
                ? RuntimeText.T("sb.activeUltimatePerformanceIs", "Active: {0}. Ultimate Performance is available in Tweaks (never changed automatically).", diag.ActivePowerPlanName)
                : $"Active: {diag.ActivePowerPlanName}.",
            0));

        areas.Add(new ScannedAreaResult("diagnostics", RuntimeText.T("sb.hardwareSystemDiagnostics", "Hardware & System Diagnostics"),
            ScanAreaStatus.Informational,
            string.Create(System.Globalization.CultureInfo.InvariantCulture,
                $"CPU {diag.CpuUsagePercent:0}% · RAM {diag.RamUsedGb:0.0}/{diag.RamTotalGb:0.0} GB · {diag.SystemDriveSummary}"),
            0));

        progress?.Report((100, RuntimeText.T("sb.scanComplete", "Scan complete.")));
        return new ScanBoostSnapshot(
            DateTimeOffset.UtcNow,
            issues,
            areas,
            diag,
            tempBytes,
            detectedBloat.Count,
            startupApps.Count,
            gamingIssues,
            svcTaskCount,
            visualCount);
    }

    /// <summary>
    /// Applies ONLY the user-selected verified-safe fixes from <paramref name="beforeScan"/>
    /// (or all detected issues when <paramref name="selectedActionIds"/> is null for headless verification),
    /// records reversible entries in the deduplicated journal, automatically rescans,
    /// and returns a real measured Before &amp; After report.
    /// </summary>
    public Task<BeforeAfterReport> ApplyChangesAsync(
        ScanBoostSnapshot beforeScan,
        IProgress<(int Percent, string Stage)>? progress = null,
        CancellationToken ct = default,
        IReadOnlySet<string>? selectedActionIds = null) =>
        Task.Run(() => ApplyChangesCore(beforeScan, progress, ct, selectedActionIds), ct);

    private BeforeAfterReport ApplyChangesCore(
        ScanBoostSnapshot beforeScan,
        IProgress<(int Percent, string Stage)>? progress,
        CancellationToken ct,
        IReadOnlySet<string>? selectedActionIds)
    {
        var appsRemoved = new List<string>();
        var servicesChanged = new List<string>();
        var startupsChanged = new List<string>();
        var completed = new List<string>();
        var failed = new List<string>();
        var skippedOps = new List<string>();
        long diskRecovered = 0;
        var restartRecommended = false;

        var toApply = selectedActionIds is null
            ? beforeScan.Issues.ToList()
            : beforeScan.Issues.Where(i => selectedActionIds.Contains(i.ActionId)).ToList();
        if (selectedActionIds is not null)
        {
            foreach (var issue in beforeScan.Issues)
            {
                if (!selectedActionIds.Contains(issue.ActionId))
                    skippedOps.Add(issue.Title);
            }
        }

        var total = Math.Max(1, toApply.Count);
        for (var i = 0; i < toApply.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var issue = toApply[i];
            var pct = (int)((i / (double)total) * 75);
            progress?.Report((pct, issue.Title));

            try
            {
                if (issue.ActionId.StartsWith("scan.appx.", StringComparison.Ordinal) && issue.TargetKey is { } pkg)
                {
                    if (backend.RemoveAppxPackage(pkg))
                    {
                        appsRemoved.Add(pkg);
                        completed.Add(issue.Title);
                        journal.RecordApply(issue.ActionId, issue.Title, "Bloatware", "Scan & Boost",
                            ActionReversibility.NotReversible, ActionRecordState.NotReversible,
                            null, null, RuntimeText.T("sb.removedPreinstalledPackage", "Removed preinstalled package {0}.", pkg));
                    }
                    else
                    {
                        failed.Add(issue.Title);
                    }
                }
                else if (issue.ActionId.StartsWith("scan.cleanup.", StringComparison.Ordinal))
                {
                    var (freed, deleted, skipped) = issue.TargetKey is { } catId
                        ? backend.CleanCleanupCategory(catId)
                        : backend.CleanSafeTempAndCaches();
                    diskRecovered += freed;
                    var note = RuntimeText.T("sb.recoveredFilesRemovedIn", "Recovered {0} ({1} files removed, {2} in-use skipped).", WinUtilTweakEngine.FormatBytes(freed), deleted, skipped);
                    completed.Add($"{issue.Title} ({WinUtilTweakEngine.FormatBytes(freed)} freed)");
                    journal.RecordApply(issue.ActionId, issue.Title, "Cleanup", "Scan & Boost",
                        ActionReversibility.NotReversible, ActionRecordState.NotReversible,
                        null, null, note);
                }
                else if (issue.ActionId.StartsWith("scan.startup.", StringComparison.Ordinal) && issue.TargetKey is { } stKey)
                {
                    var parts = stKey.Split('|', 2);
                    var scope = parts[0];
                    var name = parts[1];
                    var orig = backend.ReadStartupState(scope, name);
                    if (backend.SetStartupEnabled(scope, name, enabled: false))
                    {
                        var app = backend.ReadStartupState(scope, name);
                        startupsChanged.Add(name);
                        completed.Add(issue.Title);
                        journal.RecordApply(issue.ActionId, issue.Title, "Startup", "Scan & Boost",
                            ActionReversibility.Reversible, ActionRecordState.Applied,
                            new ActionStateSnapshot([], [], [], [orig]).ToJson(),
                            new ActionStateSnapshot([], [], [], [app]).ToJson(),
                            RuntimeText.T("sb.disabledStartupEntry", "Disabled startup entry '{0}'.", name));
                    }
                    else
                    {
                        failed.Add(issue.Title);
                    }
                }
                else if (issue.ActionId == "scan.gaming.gamedvr")
                {
                    if (ApplyRegistryGroup(issue.ActionId, issue.Title, "Gaming", GameDvrRegs))
                        completed.Add(issue.Title);
                    else
                        failed.Add(issue.Title);
                }
                else if (issue.ActionId == "scan.gaming.gamemode")
                {
                    if (ApplyRegistryGroup(issue.ActionId, issue.Title, "Gaming", GameModeRegs))
                        completed.Add(issue.Title);
                    else
                        failed.Add(issue.Title);
                }
                else if (issue.ActionId.StartsWith("scan.service.", StringComparison.Ordinal) && issue.TargetKey is { } svcName)
                {
                    var orig = backend.ReadService(svcName);
                    if (backend.SetServiceStartType(svcName, 3)) // Manual
                    {
                        var app = backend.ReadService(svcName);
                        servicesChanged.Add(svcName);
                        restartRecommended = true;
                        completed.Add(issue.Title);
                        journal.RecordApply(issue.ActionId, issue.Title, "Services", "Scan & Boost",
                            ActionReversibility.Reversible, ActionRecordState.Applied,
                            new ActionStateSnapshot([], [orig], [], []).ToJson(),
                            new ActionStateSnapshot([], [app], [], []).ToJson(),
                            RuntimeText.T("sb.setServiceToManual2", "Set service '{0}' to Manual startup.", svcName));
                    }
                    else
                    {
                        failed.Add(issue.Title);
                    }
                }
                else if (issue.ActionId.StartsWith("scan.task.", StringComparison.Ordinal) && issue.TargetKey is { } taskPath)
                {
                    var orig = backend.ReadScheduledTask(taskPath);
                    if (backend.SetScheduledTaskEnabled(taskPath, enabled: false))
                    {
                        var app = backend.ReadScheduledTask(taskPath);
                        servicesChanged.Add(taskPath);
                        completed.Add(issue.Title);
                        journal.RecordApply(issue.ActionId, issue.Title, "Scheduled Tasks", "Scan & Boost",
                            ActionReversibility.Reversible, ActionRecordState.Applied,
                            new ActionStateSnapshot([], [], [orig], []).ToJson(),
                            new ActionStateSnapshot([], [], [app], []).ToJson(),
                            RuntimeText.T("sb.disabledScheduledTask", "Disabled scheduled task '{0}'.", taskPath));
                    }
                    else
                    {
                        failed.Add(issue.Title);
                    }
                }
                else if (issue.ActionId == "scan.visual.animations")
                {
                    if (ApplyRegistryGroup(issue.ActionId, issue.Title, "Visual Effects", SafeVisualEffectsRegs))
                    {
                        backend.BroadcastSettingsChange();
                        completed.Add(issue.Title);
                    }
                    else
                    {
                        failed.Add(issue.Title);
                    }
                }
            }
            catch (Exception ex)
            {
                failed.Add($"{issue.Title}: {ex.Message}");
            }
        }

        // Allow short settle window on live Windows after spawning system tools so Before vs After
        // CPU/RAM measurements reflect comparable idle conditions rather than transient tool spikes.
        if (toApply.Count > 0 && backend is LiveWindowsBackend)
            ct.WaitHandle.WaitOne(600);

        // Automatic rescan after optimization (75 -> 100%)
        progress?.Report((80, RuntimeText.T("sb.rescanningSystemToVerify", "Rescanning system to verify Before & After results...")));
        var afterScan = ScanCore(new Progress<(int Percent, string Stage)>(p =>
            progress?.Report((80 + (int)(p.Percent * 0.2), p.Stage))), ct);

        var reportId = "scan-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff", System.Globalization.CultureInfo.InvariantCulture);
        var report = new BeforeAfterReport(
            reportId,
            DateTimeOffset.UtcNow,
            beforeScan,
            afterScan,
            diskRecovered,
            appsRemoved,
            servicesChanged,
            startupsChanged,
            completed.Count,
            failed.Count,
            completed,
            failed,
            restartRecommended,
            skippedOps.Count,
            skippedOps);

        var summary = RuntimeText.T("sb.summary", "Recovered {0}, removed {1} app(s), updated {2} service/task(s), disabled {3} startup item(s). {4} completed, {5} failed.",
            WinUtilTweakEngine.FormatBytes(diskRecovered), appsRemoved.Count, servicesChanged.Count, startupsChanged.Count, completed.Count, failed.Count);
        var detailsJson = JsonSerializer.Serialize(
            new ScanBoostDetailsPayload(completed, failed, appsRemoved, servicesChanged, startupsChanged),
            RevifoxV1JsonContext.Default.ScanBoostDetailsPayload);
        journal.SaveScanReport(new ScanBoostReportRecord(
            reportId,
            report.CompletedAtUtc.ToString("O"),
            diskRecovered,
            appsRemoved.Count,
            servicesChanged.Count,
            startupsChanged.Count,
            completed.Count,
            failed.Count,
            restartRecommended,
            summary,
            detailsJson));

        return report;
    }

    private bool ApplyRegistryGroup(string actionId, string title, string category, IReadOnlyList<RegEntrySpec> specs)
    {
        var orig = specs.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        var writtenCount = 0;
        var allOk = true;
        foreach (var r in specs)
        {
            if (backend.WriteRegistry(r.Hive, r.Path, r.Name, r.ValueKind, r.ApplyValue, r.RemoveOnApply))
                writtenCount++;
            else
                allOk = false;
        }
        if (!allOk)
        {
            // Roll back any partial writes so no unjournaled changes are left behind.
            if (writtenCount > 0)
            {
                foreach (var o in orig)
                {
                    _ = o.Existed
                        ? backend.WriteRegistry(o.Hive, o.Path, o.Name, o.ValueKind, o.Value, removeValue: false)
                        : backend.WriteRegistry(o.Hive, o.Path, o.Name, "Remove", null, removeValue: true);
                }
            }
            return false;
        }
        var applied = specs.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        journal.RecordApply(actionId, title, category, "Scan & Boost",
            ActionReversibility.Reversible, ActionRecordState.Applied,
            new ActionStateSnapshot(orig, [], [], []).ToJson(),
            new ActionStateSnapshot(applied, [], [], []).ToJson(),
            RuntimeText.T("sb.appliedVerifiedSafeOptimization", "Applied verified safe optimization."));
        return true;
    }

    private static string DescribeCleanupCategory(CleanupCategoryInfo cat) =>
        cat.Id switch
        {
            "d3d_cache" =>
                RuntimeText.T("sb.storageCleanupReclaimsDisk", "Storage cleanup ({0}) · Reclaims disk space only. Note: games will rebuild compiled shaders on next launch, which can cause temporary stuttering until shaders finish compiling.", cat.Path),
            "windows_prefetch" =>
                RuntimeText.T("sb.storageCleanupNotRecommended", "Storage cleanup ({0}) · Not recommended for routine clearing: Windows uses Prefetch to speed up app launches and automatically rebuilds it. Clear only if troubleshooting or reclaiming space.", cat.Path),
            "windows_temp" or "user_temp" =>
                RuntimeText.T("sb.storageCleanupReclaimsDisk2", "Storage cleanup ({0}) · Reclaims disk space from temporary files (not an FPS boost). Locked and in-use files are skipped safely. Recycle Bin and personal files untouched.", cat.Path),
            _ =>
                RuntimeText.T("sb.storageCleanupReclaimsDisk3", "Storage cleanup ({0}) · Reclaims disk space from Windows caches. Locked and in-use files are skipped safely. Recycle Bin and personal files untouched.", cat.Path),
        };

    private static readonly string[] PeripheralCompanionHints =
    [
        "lghub", "logi", "logitech", "ghub", "razer", "synapse", "icue", "corsair",
        "steelseries", "armoury", "nzxt", "hyperx", "roccat", "streamdeck", "elgato", "wacom",
    ];

    private static string DescribeStartupApp(StartupAppInfo st)
    {
        var combined = $"{st.Name} {st.Command}";
        if (PeripheralCompanionHints.Any(h => combined.Contains(h, StringComparison.OrdinalIgnoreCase)))
        {
            return RuntimeText.T("sb.runsAtSignIn", "Runs at sign-in ({0}). Peripheral companion software — keep enabled if you need its hardware profiles, DPI, macros, or lighting (e.g., Logitech G HUB). Reversible via Windows StartupApproved.", st.Scope);
        }
        if (combined.Contains("idman", StringComparison.OrdinalIgnoreCase))
        {
            return RuntimeText.T("sb.runsAtSignIn2", "Runs at sign-in ({0}). Disabling reduces sign-in and background memory overhead; you can still launch Internet Download Manager manually when needed. Reversible via Windows StartupApproved.", st.Scope);
        }
        return RuntimeText.T("sb.optionalStartupReviewRuns", "Optional startup review ({0}). Runs automatically at sign-in — keep enabled if you use this app regularly, or disable to reduce sign-in and idle background overhead. Reversible via Windows StartupApproved.", st.Scope);
    }

    private static string DescribeScheduledTask(string taskPath)
    {
        if (taskPath.Contains("Customer Experience Improvement Program", StringComparison.OrdinalIgnoreCase)
            || taskPath.Contains("Ceip", StringComparison.OrdinalIgnoreCase))
        {
            return RuntimeText.T("sb.debloatingTelemetryScheduledTask", "Debloating: telemetry scheduled task '{0}'. Reduces background telemetry activity; does not produce meaningful gaming or FPS improvements. Reversible.", taskPath);
        }
        if (taskPath.Contains("MapsToastTask", StringComparison.OrdinalIgnoreCase))
        {
            return RuntimeText.T("sb.debloatingWindowsMapsNotification", "Debloating: Windows Maps notification task '{0}'. Removes unneeded Maps toast notifications; minimal performance impact. Reversible.", taskPath);
        }
        return RuntimeText.T("sb.debloatingBackgroundDiagnosticMaintenance", "Debloating: background diagnostic/maintenance task '{0}'. Reduces periodic background telemetry scans; does not directly increase gaming FPS. Reversible.", taskPath);
    }

    private static string SanitizeId(string input)
    {
        var chars = input.Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-').ToArray();
        return chars.Length > 0 ? new string(chars) : "item";
    }
}
