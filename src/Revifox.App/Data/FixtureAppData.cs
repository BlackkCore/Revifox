using Revifox.App.Design;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;

namespace Revifox.App.Data;

public enum FixtureScenario { Healthy, OneFinding, NotScanned, Partial, NoCatalog }

/// <summary>
/// Made-up data for the gallery-style launch (<c>--fixture</c>) and for tests. Every number goes through the REAL calculators (health score, findings engine,
/// comparison, timeline model), so the screens show exactly what real data would produce; only the inputs are invented, and only fake app names are used.
/// Nothing is read from or written to the PC. The scan and the live check are simulated (short delays) and say so.
/// </summary>
public sealed class FixtureAppData(FixtureScenario scenario, Func<TimeSpan, CancellationToken, Task>? delay = null) : IAppData
{
    private static readonly DateTimeOffset Now = new(2026, 11, 28, 9, 0, 0, TimeSpan.Zero);
    private readonly HashSet<string> _kept = new(StringComparer.Ordinal);
    private readonly Func<TimeSpan, CancellationToken, Task> _delay = delay ?? ((t, ct) => Task.Delay(t, ct));

    public DataSource Source => DataSource.Fixture;

    private bool Finding => scenario == FixtureScenario.OneFinding;
    private bool Scanned => scenario != FixtureScenario.NotScanned || _scanned;
    private bool _scanned;

    // --- inputs -------------------------------------------------------------------------------------------------

    private HealthScoreResult Health() => HealthScoreCalculator.Compute(new HealthScoreInput(
        HealthScoreStorageClass.Nvme, HealthScoreRamClass.Gb16,
        ResponsivenessMs: new HealthScoreMetric(Finding ? 520 : 380, 5, 40),
        BootSeconds: new HealthScoreMetric(Finding ? 41 : 24, 10, Finding ? 3 : 2),
        MemoryCommitRatio: new HealthScoreMetric(Finding ? 0.55 : 0.42, 5, 0.03),
        SystemDriveFreePercent: new HealthScoreMetric(Finding ? 38 : 46, 1),
        DiskLatencyMs: new HealthScoreMetric(Finding ? 1.8 : 1.5, 5, 0.5),
        Stability: Finding || scenario == FixtureScenario.Partial ? null : new HealthScoreStabilityInput(0, 0, 0, 30),
        BackgroundCpuPercent: new HealthScoreMetric(Finding ? 3 : 1, 5, 0.5)));

    private IReadOnlyList<MetricFact> Metrics() =>
    [
        new(MetricKeys.BootSeconds, Finding ? 41 : 24, "s", EvidenceBasis.Measured, Finding ? 3 : 2),
        new(MetricKeys.FreePercent, Finding ? 38 : 46, "%", EvidenceBasis.Measured),
        new(MetricKeys.LatencyMs, Finding ? 1.8 : 1.5, "ms", EvidenceBasis.Measured, 0.5),
        new(MetricKeys.MemoryCommit, Finding ? 55 : 42, "%", EvidenceBasis.Measured, 3),
        new(MetricKeys.StartupItems, Finding ? 23 : 9, "", EvidenceBasis.ObservedCount),
        new(MetricKeys.InstalledApps, Finding ? 84 : 61, "", EvidenceBasis.ObservedCount),
    ];

    private static readonly TimelineEvent Installed = new(Now.AddDays(-8).AddHours(-3), TimelineEventKind.SoftwareInstalled, "Example Photo Editor 4.2", null);

    private IReadOnlyList<Finding> Findings()
    {
        var health = Health();
        StepChange? step = null;
        AttributionResult? attribution = null;
        if (Finding)
        {
            step = new StepChange(Now.AddDays(-8), Now.AddDays(-9), Now.AddDays(-8), 27, 41, 14, StepDirection.Degradation, 1.0);
            attribution = new AttributionResult(CauseLabel.Suspected, AttributionReason.RecordedEventsBeforeChange, null, null, [Installed], 1);
        }

        return FindingsEngine.Evaluate(new FindingsInput(
            Health: health, StartupItemCount: Finding ? 23 : 9, InstalledAppCount: Finding ? 84 : 61,
            SystemDriveFreePercent: Finding ? 38 : 46, SystemDriveLatencyMs: Finding ? 1.8 : 1.5,
            Memory: new MemoryPressureResult(Finding ? 0.55 : 0.42, MemoryPressureLevel.Normal),
            StorageClass: HealthScoreStorageClass.Nvme, RamClass: HealthScoreRamClass.Gb16,
            StepChange: step, Attribution: attribution, Suppressions: _kept));
    }

    // --- IAppData -----------------------------------------------------------------------------------------------

    public HomeModel LoadHome() => Scanned
        ? new(new ScoreModel(Health(), Now), Metrics(), LastRunHealth.Ok, DatabaseError: false, NoDatabase: false, Now)
        : new(null, [], LastRunHealth.NoRun, DatabaseError: false, NoDatabase: true, null);

    public async Task<ScanOutcome> ScanAsync(IProgress<string>? progress, CancellationToken ct)
    {
        foreach (var stage in ((IAppData)this).ScanStages(ScanMode.Quick))
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report($"stage|{stage}|");
            await _delay(TimeSpan.FromMilliseconds(500), ct).ConfigureAwait(false);
            progress?.Report($"stage|{stage}|{ScanStageStatus.Completed}");
        }
        _scanned = true;

        var items = new List<ScanItem>
        {
            new(ScanRunner.InputBoot, ScanItemStatus.Collected), new(ScanRunner.InputMemory, ScanItemStatus.Collected),
            new(ScanRunner.InputFreeSpace, ScanItemStatus.Collected), new(ScanRunner.InputLatency, ScanItemStatus.Collected),
            new(ScanRunner.InputResponsiveness, ScanItemStatus.Collected),
            Finding || scenario == FixtureScenario.Partial ? new(ScanRunner.InputStability, ScanItemStatus.Missing, "an event log could not be read") : new(ScanRunner.InputStability, ScanItemStatus.Collected),
        };
        return new ScanOutcome(Now, items, Simulated: true);
    }

    public FindingsModel LoadFindings()
    {
        if (!Scanned) return new FindingsModel([], [], null, NoScanYet: true);
        var all = Findings();
        // The engine already removed nothing: suppressed findings carry Suppressed=true and stay in the list so the user can restore them.
        return new FindingsModel([.. all.Where(f => !f.Suppressed)], [.. all.Where(f => f.Suppressed)], Health(), NoScanYet: false);
    }

    public bool SetKeptAsIs(string findingId, bool kept)
    {
        if (kept) _kept.Add(findingId); else _kept.Remove(findingId);
        return true;
    }

    // The Library lists every change whether or not a scan recommends it, so the sample set is the same for a healthy PC.
    public ReviewModel LoadReview() => scenario == FixtureScenario.NoCatalog ? new([], CatalogAvailable: false) : new(
        [
            new("fixture-startup-helper", string.Format(System.Globalization.CultureInfo.CurrentCulture, Strings.Get("ItemStartupTitle"), Presenters.Fmt.Name("Example Sync Helper")), Strings.Get("ItemStartupBody"),
                ReversibilityClass.Reversible, ActionTier.NeedsOk, "startup.count.high", FixCategory.Startup, Catalog: Sample("fixture-startup-helper", "DisableStartupEntry", "Example Sync Helper", "Disabled")),
            new("fixture-remove-old-tool", string.Format(System.Globalization.CultureInfo.CurrentCulture, Strings.Get("ItemRemoveTitle"), Presenters.Fmt.Name("Example Old Tool 2.0")), Strings.Get("ItemRemoveBody"),
                ReversibilityClass.PartlyReversible, ActionTier.NeedsOk, "startup.count.high", Catalog: Sample("fixture-remove-old-tool", "RemoveAppPackage", "Example.OldTool", "")),
            new("fixture-delete-leftovers", string.Format(System.Globalization.CultureInfo.CurrentCulture, Strings.Get("ItemLeftoversTitle"), Presenters.Fmt.Name("Example Old Tool 2.0")), Strings.Get("ItemLeftoversBody"),
                ReversibilityClass.NotReversible, ActionTier.NeedsOk, null, FixCategory.Cleanup, Catalog: Sample("fixture-delete-leftovers", "CleanRegenerableLocation", "TempSystem", "")),
        ], CatalogAvailable: true, TemplateEntryId: FixtureStartupTemplate);

    private static Revifox.CatalogView.CatalogEntryInfo Sample(string id, string kind, string target, string value) =>
        new(id, id, "", Revifox.CatalogView.CatalogTier.NeedsOk, Revifox.CatalogView.CatalogReversibility.Reversible, Revifox.CatalogView.CatalogValidation.FakeTested,
            Revifox.CatalogView.CatalogCategory.Other, [target], false, [])
        { Operations = [new(kind, target, value)] };

    public IReadOnlyList<SystemFact> LoadSystemFacts() =>
    [
        new("SystemWindows", "Windows 11 Pro (sample)"), new("SystemProcessor", "Example CPU 8-core (sample)"),
        new("SystemMemory", "16 GB"), new("SystemDrive", "C: 190 / 500 GB"),
    ];

    public ResultsModel LoadResults()
    {
        if (!Finding) return new ResultsModel([], NothingAppliedYet: true);
        static IReadOnlyList<ComparisonSample> S(DateTimeOffset start, params double[] values) =>
            [.. values.Select((v, i) => new ComparisonSample(start.AddDays(i), v, "s", null))];
        var boot = Comparison.Compare(S(Now.AddDays(-30), 41, 40, 43, 39, 42), S(Now.AddDays(-2), 28, 27, 29));
        var latency = Comparison.Compare(
            [.. new[] { 4.0, 4, 5, 4 }.Select((v, i) => new ComparisonSample(Now.AddDays(-30 + i), v, "ms", null))],
            [.. new[] { 9.0, 10, 9 }.Select((v, i) => new ComparisonSample(Now.AddDays(-2 + i), v, "ms", null))]);
        var startup = Comparison.Compare(
            [new ComparisonSample(Now.AddDays(-30), 23, "items", null), new ComparisonSample(Now.AddDays(-29), 23, "items", null)],
            [new ComparisonSample(Now.AddDays(-2), 14, "items", null)], kind: MeasurementKind.Measured);
        return new ResultsModel(
            [new(MetricKeys.BootSeconds, boot), new(MetricKeys.LatencyMs, latency), new(MetricKeys.StartupItems, startup)], NothingAppliedYet: false,
            Pending: [new PendingResult("fixture-startup-helper", string.Format(System.Globalization.CultureInfo.CurrentCulture, Strings.Get("ItemStartupTitle"), Presenters.Fmt.Name("Example Sync Helper")), Now.AddDays(-1), BootsSeen: 2, BootsNeeded: 5)]);
    }

    // --- screens: invented rows, shown under the fixture label like everything else ----------------------------

    public StartupModel LoadStartup()
    {
        static StartupRow R(string name, string? publisher, StartupSource source, bool? on, double? cost, string? catalogId, StartupEligibility eligibility) =>
            new(StartupItem.MakeId(source, name), name, publisher, source, on, cost, catalogId, eligibility);
        StartupRow[] rows =
        [
            R("Example Sync Helper", "Example Software Ltd", StartupSource.RunKeyUser, true, 2.4, "fixture-startup-helper", StartupEligibility.EligibleRunEntry),
            R("Example Cloud Drive", "Example Cloud Inc", StartupSource.RunKeyMachine, true, null, null, StartupEligibility.EligibleRunEntry),
            R("Example Updater", "Example Software Ltd", StartupSource.RunKey32, true, null, null, StartupEligibility.EligibleRunEntry),
            R("Example Tray Tool", null, StartupSource.StartupFolderUser, true, null, null, StartupEligibility.ExplainedOnly),
            R("Windows Security notification", "Microsoft Corporation", StartupSource.RunKeyMachine, true, null, null, StartupEligibility.MicrosoftPublisher),
            R("Example Old Launcher", "Example Software Ltd", StartupSource.RunKeyUser, false, null, null, StartupEligibility.AlreadyDisabled),
            R("Example Sync Service", "Example Software Ltd", StartupSource.ServiceAuto, true, null, null, StartupEligibility.ExplainedOnly),
        ];
        if (!Scanned) return new StartupModel([], NoScanYet: true);
        // Without a catalog nothing can be offered for any row, as in the real data.
        if (scenario == FixtureScenario.NoCatalog) return new StartupModel([.. rows.Take(3).Select(r => r with { CatalogEntryId = null })], NoScanYet: false);
        return new StartupModel([.. rows.Take(Finding ? rows.Length : 3)], NoScanYet: false, TemplateEntryId: FixtureStartupTemplate);
    }

    /// <summary>The fixture stand-in for the catalog's "discovered startup item" template (see FixtureEngine).</summary>
    public const string FixtureStartupTemplate = "fixture-discovered-run-entry";

    public ProfilesModel LoadProfiles() => !Finding ? new([], CatalogAvailable: scenario != FixtureScenario.NoCatalog) : new(
    [
        new("gaming", Strings.Get("FixProfileGamingTitle"), Strings.Get("FixProfileGamingBody"), ["fixture-startup-helper"]),
        new("laptop-battery", Strings.Get("FixProfileBatteryTitle"), Strings.Get("FixProfileBatteryBody"), ["fixture-startup-helper", "fixture-delete-leftovers"]),
        new("work", Strings.Get("FixProfileWorkTitle"), Strings.Get("FixProfileWorkBody"), ["fixture-startup-helper"]),
    ], CatalogAvailable: true);

    public AttributionModel LoadAttribution() => !Finding ? new([], NoData: false) : new(
    [
        new(Now.AddDays(-8), AttributionCause.WindowsUpdate, "Cumulative Update for Windows 11 (KB5000001)", MetricKeys.BootSeconds, EvidenceBasis.Estimated),
        new(Now.AddDays(-9), AttributionCause.Driver, "Example Audio Driver 1.0.7", MetricKeys.LatencyMs, EvidenceBasis.Measured),
    ], NoData: false);

    private static readonly WinGetApp[] SampleApps =
    [
        new("Example.PhotoEditor", "Example Photo Editor", "4.2", "4.3"),
        new("Example.Notes", "Example Notes", "2.0", null),
        new("Example.VideoEncoder", "Example Video Encoder", "9.1", "9.2"),
        new("Example.Archiver", "Example Archiver", "1.7", null),
    ];

    public WinGetModel LoadWinGet() => new(SampleApps, WinGetStatus.Ok);

    public HardwareModel LoadHardware() => new(Now,
        [
            new("gpu0", "sample-integrated", "8086", null, "Example Integrated Graphics", 128L << 20, "1.0", false, Revifox.Core.TriStateCapability.Unknown, Revifox.Core.EvidenceQuality.Reported, "sample"),
            new("gpu1", "sample-dedicated", "10DE", null, "Example Dedicated Graphics", 8L << 30, "2.0", false, Revifox.Core.TriStateCapability.Unknown, Revifox.Core.EvidenceQuality.Reported, "sample"),
        ],
        [new("disk0", Revifox.Core.StorageMediaType.Ssd, Revifox.Core.StorageBusType.Nvme, 1L << 40, 3, 35, 0, Revifox.Core.SourceStatus.Ok) { DeviceReportedHealthy = true }],
        [new("net0", "Ethernet", true, 1_000_000_000, 2, true, false)],
        "Example Board", "Example Firmware 1.0", new Revifox.Core.PowerState(true, null, null, null), 26100);

    public IReadOnlyList<Revifox.Core.GameLibraryEntry> LoadGames() => [new("sample-game", "Example Game", "example.exe", "sample", Revifox.Core.GameDiscoverySource.UserAdded)];

    // Made-up frame times, nearly equal before and after, run through the real evaluator. The third run is too short on purpose.
    public IReadOnlyList<GameCapture> LoadGameCaptures() => [Capture("CaptureBefore", 11.1, 70), Capture("CaptureAfter", 11.0, 70), Capture("CaptureShort", 11.0, 8)];

    private static GameCapture Capture(string label, double typicalMs, double seconds)
    {
        var samples = new List<Revifox.Core.PresentMonFrameSample>();
        for (double t = 0; t < seconds;)
        {
            var i = samples.Count;
            var ms = typicalMs + (i * 7 % 11) * 0.15 + (i % 997 == 500 ? 24 : 0);
            samples.Add(new(t, 1, "0x1", "sample", ms, ms, null, null, false, Revifox.Core.FrameKind.ApplicationRendered));
            t += ms / 1000;
        }
        return new(label, Now, samples);
    }

    public Revifox.Core.SoftwareInventoryAttributionReport LoadSoftwareAttribution() =>
        new(Now,
        [
            App("sample.photo", "Example Photo Editor", "Example Software", "4.2", Revifox.Core.SoftwareProtectionCategory.None, startup: "Example Sync Helper"),
            App("sample.notes", "Example Notes", "Example Software", "2.0", Revifox.Core.SoftwareProtectionCategory.None),
            App("sample.audio", "Example Audio Driver", "Example Hardware", "1.0.7", Revifox.Core.SoftwareProtectionCategory.DriverOrHardwareUtility),
            App("sample.edge", "Microsoft Edge", "Microsoft Corporation", "(sample)", Revifox.Core.SoftwareProtectionCategory.None),
            App("Example.Weather_sample", "Example Weather", "Example Software", "3.1", Revifox.Core.SoftwareProtectionCategory.None) with { Kind = Revifox.Core.SoftwarePackageKind.AppXMsix, IsMachineWide = false, IsProvisionedForFutureUsers = true },
        ], [], Revifox.Core.SourceStatus.Ok, Revifox.Core.SourceStatus.Ok, Revifox.Core.SourceStatus.Ok, ReadOnly: true,
            StoreAppsStatus: Revifox.Core.SourceStatus.Ok, ProvisionedStatus: Revifox.Core.SourceStatus.Ok);

    private static Revifox.Core.SoftwarePackageRecord App(string id, string name, string publisher, string version, Revifox.Core.SoftwareProtectionCategory protection, string? startup = null) =>
        new(id, name, publisher, version, Revifox.Core.SoftwarePackageKind.Win32Arp, true, null, false, null, null, protection,
            Revifox.Core.SoftwareRecommendationKind.KeepOrUnknownAttribution, "", Revifox.Core.ObservedActivityState.NotObservedInSample, [],
            startup is null ? [] : [new(Revifox.Core.SoftwareComponentKind.StartupEntry, Revifox.Core.StartupItem.MakeId(Revifox.Core.StartupSource.RunKeyUser, startup), startup, null, true, Revifox.Core.ObservedActivityState.NotObservedInSample, Revifox.Core.AttributionConfidence.Verified, "")],
            [], []);

    public Task<Revifox.WinGet.WinGetSearchResult> SearchWinGetAsync(string query, string sourceName = "winget", CancellationToken ct = default) =>
        Task.FromResult(new Revifox.WinGet.WinGetSearchResult(Revifox.WinGet.WinGetDiscoveryStatus.Ok, query, sourceName,
        [
            new("Example.PhotoEditor", "Example Photo Editor", "4.3", sourceName, "Example Software", Revifox.WinGet.WinGetInstallScope.Machine, Revifox.WinGet.WinGetPackageState.UpdateAvailable, "4.2", "4.3", null, true),
            new("Example.PhotoViewer", "Example Photo Viewer", "1.1", sourceName, "Example Software", Revifox.WinGet.WinGetInstallScope.User, Revifox.WinGet.WinGetPackageState.NotInstalled, null, null, null, true),
        ], ""));

    public async Task<Revifox.WinGet.WinGetPackageDetailResult> InspectWinGetPackageAsync(string packageId, string sourceName = "winget", CancellationToken ct = default)
    {
        var found = await SearchWinGetAsync(packageId, sourceName, ct).ConfigureAwait(false);
        var package = found.Packages.FirstOrDefault(p => p.Id == packageId);
        return new(package is null ? Revifox.WinGet.WinGetDiscoveryStatus.PackageNotFound : Revifox.WinGet.WinGetDiscoveryStatus.Ok, package, "");
    }

    public async Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct)
    {
        await _delay(TimeSpan.FromMilliseconds(300), ct).ConfigureAwait(false);
        return LoadWinGet();
    }

    public TimelineScreen LoadTimeline()
    {
        var boots = new List<BootRecord>();
        var seconds = Finding
            ? new[] { 27, 26, 29, 27, 31, 25, 28, 27, 28, 25, 27, 30, 26, 41, 40, 43, 39, 42, 41, 44, 40 }
            : new[] { 27, 26, 29, 27, 31, 25, 28, 27, 28, 25, 27, 30, 26, 27 };
        var start = Now.AddDays(-seconds.Length);
        for (var i = 0; i < seconds.Length; i++) boots.Add(new BootRecord(start.AddDays(i), BootType.Cold, seconds[i] * 1000, null, null, null));
        var events = new List<TimelineEvent>
        {
            new(Now.AddDays(-22), TimelineEventKind.WindowsUpdateInstalled, "Cumulative Update for Windows 11 (KB5000001)", null),
            new(Now.AddDays(-20), TimelineEventKind.DriverInstalled, "Example Audio Driver 1.0.7", null),
        };
        if (Finding) events.Add(Installed);
        var vm = new TimelineViewModel(new FixtureReader(boots, events, Now), Findings(), Now);
        vm.Load();
        return new TimelineScreen(vm, DatabaseError: false);
    }

    public async Task<LiveModel> RunLiveAsync(CancellationToken ct)
    {
        await _delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
        var statements = Finding
            ? new List<LiveStatement>
            {
                new("disk.busy.indexing", EvidenceBasis.Estimated, EvidenceLabel.Suspected, FindingSeverity.Notice,
                    "Disk at 96%: Windows Search is probably indexing files on a hard drive, which is slow at that.", ["96%"]),
                new("cpu.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Notice,
                    "The CPU is busy (93%). The busiest program is Example Video Encoder, using about 61% of it.", ["93%", "Example Video Encoder", "61%"]),
            }
            : [new("live.healthy", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Info,
                "Nothing wrong found: the CPU, memory and disk show no problem in this short check.")];
        return new LiveModel(new LiveExplanation(statements, Finding ? ["gpu"] : []), Now, TimeSpan.FromSeconds(10), Simulated: true);
    }

    public SettingsFacts LoadSettingsFacts() => new(true, Now, LastRunHealth.Ok, "CatalogIncluded");

    private sealed class FixtureReader(IReadOnlyList<BootRecord> boots, IReadOnlyList<TimelineEvent> events, DateTimeOffset runAt) : IMeasurementReader
    {
        public IReadOnlyList<BootRecord> GetBoots() => boots;
        public RunRecord? GetLastRun() => new(runAt, SourceStatus.Ok, boots.Count, boots.Count);
        public LastRunHealth GetLastRunHealth() => LastRunHealth.Ok;
        public IReadOnlyList<TimelineEvent> GetTimelineEvents(DateTimeOffset? fromUtc = null, DateTimeOffset? toUtc = null) => events;
    }
}
