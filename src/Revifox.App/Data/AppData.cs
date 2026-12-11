using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Core.Apps;
using Revifox.Diagnostics;
using Revifox.CatalogView;
using Revifox.Storage;
using Revifox.WinGet;

namespace Revifox.App.Data;

/// <summary>Whether the numbers on screen were read from this PC or are made-up fixture data. Shown on every screen: illustrative numbers are never shown as results.</summary>
public enum DataSource { Live, Fixture }

/// <summary>A measured or counted value for the metric tiles. <see cref="Key"/> is one of <see cref="MetricKeys"/>.</summary>
public sealed record MetricFact(string Key, double Value, string Unit, EvidenceBasis Basis, double? Spread = null);

public static class MetricKeys
{
    public const string BootSeconds = "boot", FreePercent = "free", LatencyMs = "latency", StartupItems = "startup", InstalledApps = "apps", MemoryCommit = "memory";
}

public sealed record ScoreModel(HealthScoreResult Result, DateTimeOffset RunAtUtc);

public sealed record HomeModel(ScoreModel? Score, IReadOnlyList<MetricFact> Metrics, LastRunHealth LastRun, bool DatabaseError, bool NoDatabase, DateTimeOffset? LastScanUtc, bool Stale = false);

public sealed record ScanOutcome(
    DateTimeOffset RunAtUtc,
    IReadOnlyList<ScanItem> Items,
    bool Simulated,
    ScanMode Mode = ScanMode.Quick,
    BoundedScanReport? BoundedReport = null,
    IReadOnlyList<string>? DeferredStages = null);

/// <summary>Findings the user can see (suppressed ones are listed separately so "Keep as is" can be undone).</summary>
public sealed record FindingsModel(IReadOnlyList<Finding> Findings, IReadOnlyList<Finding> KeptAsIs, HealthScoreResult? Health, bool NoScanYet, IReadOnlyList<RuleFindingV1>? TypedFindings = null);

/// <summary>
/// One fix the user could approve. Title and body are already localised plain text (never markup). The reversibility class and tier come from the signed
/// catalog in the real product; until then they are fixture data and the screen says so.
/// </summary>
public sealed record FixOption(string EntryId, string Title, string Body, ReversibilityClass Reversibility, ActionTier Tier, string? FindingId = null, FixCategory Category = FixCategory.Other, Revifox.CatalogView.AvailabilityKind? Availability = null, Revifox.CatalogView.CatalogEntryInfo? Catalog = null);

public enum FixCategory { Other, Startup, Debloat, Gaming, Cleanup }

/// <param name="TemplateEntryId">The entry the engine binds to any other startup item; it has no fixed target, so it is not among the options.</param>
public sealed record ReviewModel(IReadOnlyList<FixOption> Options, bool CatalogAvailable, string? TemplateEntryId = null, bool CatalogRejected = false)
{
    /// <summary>The template entries that run one game the user chooses on a chosen graphics card. Each needs a path from a file picker, so none is among the options.</summary>
    public IReadOnlyList<FixOption> GameOptions { get; init; } = [];
}

public sealed record ComparisonRow(
    string MetricKey,
    ComparisonResult Result,
    string? EntryId = null,
    string? FixTitle = null,
    DateTimeOffset? AppliedAtUtc = null,
    bool IsReverted = false,
    bool SharedBatchWindow = false);

/// <summary>Before/after results of real verified applied changes plus the fixture examples when running on fixtures.</summary>
public sealed record ResultsModel(
    IReadOnlyList<ComparisonRow> Rows,
    bool NothingAppliedYet,
    IReadOnlyList<PendingResult>? Pending = null,
    IReadOnlyList<BootExperimentReport>? Experiments = null);

/// <summary>A real applied change still collecting boots. Only real, committed applies count; dry-run rows never appear here.</summary>
public sealed record PendingResult(string EntryId, string Title, DateTimeOffset AppliedAtUtc, int BootsSeen, int BootsNeeded);

/// <summary>One startup item. <see cref="CostSeconds"/> is null when Windows recorded no boot cost for it (the usual case: it needs admin and a threshold), never a guess.</summary>
public sealed record StartupRow(string Id, string Name, string? Publisher, StartupSource Source, bool? Enabled, double? CostSeconds, string? CatalogEntryId, StartupEligibility Eligibility, RuleFindingV1? EvidenceFinding = null, bool Recommended = false, StartupCatalogDecision? Decision = null, StartupSelection? Selection = null);

/// <summary>
/// <see cref="TemplateEntryId"/> is the catalog id of the "turn off a discovered startup item" template, when the signed catalog has one. Null means discovered
/// items cannot be previewed yet (the screen says so); it is never guessed.
/// </summary>
public sealed record StartupModel(IReadOnlyList<StartupRow> Rows, bool NoScanYet, string? TemplateEntryId = null, bool AuthoritativeDecisions = false);

public sealed record ProfileOption(string Id, string Title, string Body, IReadOnlyList<string> EntryIds);

public sealed record ProfilesModel(IReadOnlyList<ProfileOption> Profiles, bool CatalogAvailable);

public enum AttributionCause { WindowsUpdate, Driver, Other }

/// <summary>"Slower since update/driver X". <see cref="Evidence"/> is Confirmed or Suspected, never stronger than the attribution rules allow.</summary>
public sealed record AttributionLine(DateTimeOffset AtUtc, AttributionCause Cause, string Title, string MetricKey, EvidenceBasis Evidence);

public sealed record AttributionModel(IReadOnlyList<AttributionLine> Lines, bool NoData);

public enum WinGetStatus { Ok, NotInstalled, Failed, NotChecked }

public sealed record WinGetApp(string Id, string Name, string Version, string? AvailableVersion);

public sealed record WinGetModel(IReadOnlyList<WinGetApp> Apps, WinGetStatus Status);

public sealed record LiveModel(LiveExplanation Explanation, DateTimeOffset At, TimeSpan Duration, bool Simulated);

/// <summary>One line of "this PC". The label is a resource key; the value is already display text.</summary>
public sealed record SystemFact(string LabelKey, string Value);

public sealed record SettingsFacts(bool DatabaseFound, DateTimeOffset? LastWatcherRunUtc, LastRunHealth LastRun, string CatalogStatusKey);

/// <summary>Read-only facts about this PC's hardware; each source says on its own whether it could be read.</summary>
public sealed record HardwareModel(
    DateTimeOffset ObservedAtUtc,
    IReadOnlyList<GpuAdapterInfo> Gpus,
    IReadOnlyList<StorageHealth> Drives,
    IReadOnlyList<NetworkAdapterSummary> Network,
    string? Board,
    string? Firmware,
    PowerState Power,
    int OsBuild);

/// <summary>One recorded run of frame samples. <see cref="Label"/> is a resource key.</summary>
public sealed record GameCapture(string Label, DateTimeOffset ObservedAtUtc, IReadOnlyList<PresentMonFrameSample> Samples);

/// <summary>Everything the screens read. Read-only except the scan (the app's own measurement database) and "Keep as is" (a suppression row in it).</summary>
public interface IAppData
{
    DataSource Source { get; }
    HomeModel LoadHome();
    Task<ScanOutcome> ScanAsync(IProgress<string>? progress, CancellationToken ct);
    Task<ScanOutcome> ScanAsync(ScanMode mode, IProgress<string>? progress, CancellationToken ct) => ScanAsync(progress, ct);
    /// <summary>The stages a scan of this depth really runs, in order. Progress reports them as <c>stage|id|status</c>; an empty status means started.</summary>
    IReadOnlyList<string> ScanStages(ScanMode mode) => mode == ScanMode.Quick
        ? ["policy-security", "quick-health", "startup-evidence"]
        : ["policy-security", "startup-evidence", "deep-pdh-and-probes"];
    FindingsModel LoadFindings();
    bool SetKeptAsIs(string findingId, bool kept);
    ReviewModel LoadReview();
    ResultsModel LoadResults();
    TimelineScreen LoadTimeline();
    Task<LiveModel> RunLiveAsync(CancellationToken ct);
    SettingsFacts LoadSettingsFacts();

    // screens. Defaults are the honest "nothing yet" answer; each data source overrides them.
    IReadOnlyList<SystemFact> LoadSystemFacts() => [];
    StartupModel LoadStartup() => new([], NoScanYet: true);
    HardwareModel LoadHardware() => new(DateTimeOffset.MinValue, [], [], [], null, null, new PowerState(null, null, null, null), 0);
    /// <summary>No source of games or captures exists for real data yet; only the labelled sample data has them.</summary>
    IReadOnlyList<GameLibraryEntry> LoadGames() => [];
    IReadOnlyList<GameCapture> LoadGameCaptures() => [];
    ProfilesModel LoadProfiles() => new([], CatalogAvailable: false);
    AttributionModel LoadAttribution() => new([], NoData: true);
    WinGetModel LoadWinGet() => new([], WinGetStatus.NotChecked);
    /// <summary>"Check now": reads the app list again (read-only; nothing is installed or updated). The default answers with what is known, which for a source without a reader is "not checked".</summary>
    Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct) => Task.FromResult(LoadWinGet());

    /// <summary>Read-only installed software inventory and package attribution report (never removes or modifies applications).</summary>
    SoftwareInventoryAttributionReport LoadSoftwareAttribution() =>
        new(DateTimeOffset.MinValue, [], [], SourceStatus.NotAvailable, SourceStatus.NotAvailable, SourceStatus.NotAvailable, ReadOnly: true);

    /// <summary>Read-only hardware and driver fault diagnostics with official OEM-first advisory links (never downloads or installs drivers).</summary>
    DriverDiagnosticsReport LoadDriverDiagnostics() =>
        new(DateTimeOffset.MinValue, null, null, false, [], SourceStatus.NotAvailable, SourceStatus.NotAvailable, SourceStatus.NotAvailable, OnlineLookupAvailable: false, ReadOnly: true, "Read-only offline diagnostics.");

    /// <summary>Intelligent Debloat advisory combining attribution with reversible-first impact ordering.</summary>
    IntelligentDebloatReport LoadDebloatAdvisory(
        IReadOnlyDictionary<string, DebloatEvidenceContext>? evidenceByPackageId = null,
        ISet<string>? userExcludedPackageIds = null) =>
        new(DateTimeOffset.MinValue, []);

    /// <summary>Read-only verified WinGet source search.</summary>
    Task<WinGetSearchResult> SearchWinGetAsync(string query, string sourceName = "winget", CancellationToken ct = default) =>
        Task.FromResult(new WinGetSearchResult(WinGetDiscoveryStatus.NotInstalled, query, sourceName, [], "WinGet discovery is unavailable on this data source."));

    /// <summary>Read-only exact WinGet package metadata inspection.</summary>
    Task<WinGetPackageDetailResult> InspectWinGetPackageAsync(string packageId, string sourceName = "winget", CancellationToken ct = default) =>
        Task.FromResult(new WinGetPackageDetailResult(WinGetDiscoveryStatus.NotInstalled, null, "WinGet discovery is unavailable on this data source."));

    /// <summary>Reports whether WinGet lifecycle execution is admitted.</summary>
    Task<WinGetBatchResult> ExecuteWinGetBatchAsync(IReadOnlyList<WinGetAuthorizedBinding> items, IProgress<WinGetBatchProgress>? progress = null, CancellationToken ct = default) =>
        Task.FromResult(WinGetBatchResult.ProviderNotAdmitted(items));

    /// <summary>Hardware-aware per-game graphics feasibility evaluation.</summary>
    PerGameGraphicsEvaluation EvaluatePerGameGraphics(
        string gameExecutablePathFingerprint,
        IReadOnlyList<GpuAdapterInfo> gpus,
        PowerState power,
        int osBuild,
        WindowsGpuPreference? requestedPreference = null,
        string? effectiveRenderingAdapterFingerprint = null,
        bool isLegacyDx9OrDx11Title = false) =>
        HardwareGraphicsAdvisor.EvaluateForGame(gameExecutablePathFingerprint, gpus, power, osBuild, requestedPreference, effectiveRenderingAdapterFingerprint, isLegacyDx9OrDx11Title);

    /// <summary>Global vs per-game optimization plan resolution.</summary>
    ResolvedGameOptimizationPlan ResolveGameOptimizationPlan(
        GameLibraryEntry game,
        GlobalGamingPreferences globalPrefs,
        PerGameProfileOverride? perGameOverride,
        PowerState power,
        GamingBottleneckEvidence? bottleneck = null) =>
        GamingOptimizationPlanner.Resolve(game, globalPrefs, perGameOverride, power, bottleneck);

    /// <summary>User-controlled compute benchmark with session-monitor suspension.</summary>
    Task<BenchmarkRunResult> RunComputeBenchmarkAsync(
        int workIterations = 256,
        int sampleCount = 5,
        bool? isOnAcPower = null,
        BenchmarkEnvironmentGuard? environment = null,
        IProgress<string>? progress = null,
        CancellationToken ct = default) =>
        Task.FromResult(new BenchmarkRunResult(BenchmarkDomain.Compute, BenchmarkRunner.ComputeWorkloadVersion, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, DateTimeOffset.UtcNow, [], 0, 0, 0, 0, "ms", false, 0, null, null, null, "Unavailable on fixture source."));

    /// <summary>User-controlled memory benchmark with session-monitor suspension.</summary>
    Task<BenchmarkRunResult> RunMemoryBenchmarkAsync(
        int bufferBytes = 8 * 1024 * 1024,
        int passesPerSample = 4,
        int sampleCount = 5,
        bool? isOnAcPower = null,
        BenchmarkEnvironmentGuard? environment = null,
        IProgress<string>? progress = null,
        CancellationToken ct = default) =>
        Task.FromResult(new BenchmarkRunResult(BenchmarkDomain.Memory, BenchmarkRunner.MemoryWorkloadVersion, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, DateTimeOffset.UtcNow, [], 0, 0, 0, 0, "MiB/s", true, 0, null, null, null, "Unavailable on fixture source."));

    /// <summary>Unified cross-domain benchmark outcome evaluation.</summary>
    CrossDomainOutcomeReport EvaluateCrossDomainOutcome(
        AppliedChange change,
        BenchmarkDomain domain,
        IReadOnlyList<BenchmarkRunResult> runs,
        ExperimentEnvironmentV1 environment,
        IReadOnlyList<AppliedChange>? allChanges = null,
        IReadOnlyList<string>? adverseSignals = null) =>
        CrossDomainOutcomeEvaluator.EvaluateBenchmarkOutcome(change, domain, runs, environment, DateTimeOffset.UtcNow, allChanges, adverseSignals);
}
