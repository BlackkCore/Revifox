using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;

namespace Revifox.App.Data;

/// <summary>Whether the numbers on screen were read from this PC or are made-up fixture data. Shown on every screen: illustrative numbers are never shown as results.</summary>
public enum DataSource { Live, Fixture }

/// <summary>A measured or counted value for the metric tiles. <see cref="Key"/> is one of <see cref="MetricKeys"/>.</summary>
public sealed record MetricFact(string Key, double Value, string Unit, EvidenceBasis Basis, double? Spread = null);

public static class MetricKeys
{
    public const string BootSeconds = "boot", FreePercent = "free", LatencyMs = "latency", StartupItems = "startup", InstalledApps = "apps";
}

public sealed record ScoreModel(HealthScoreResult Result, DateTimeOffset RunAtUtc);

public sealed record HomeModel(ScoreModel? Score, IReadOnlyList<MetricFact> Metrics, LastRunHealth LastRun, bool DatabaseError, bool NoDatabase, DateTimeOffset? LastScanUtc);

public sealed record ScanOutcome(DateTimeOffset RunAtUtc, IReadOnlyList<ScanItem> Items, bool Simulated);

/// <summary>Findings the user can see (suppressed ones are listed separately so "Keep as is" can be undone).</summary>
public sealed record FindingsModel(IReadOnlyList<Finding> Findings, IReadOnlyList<Finding> KeptAsIs, HealthScoreResult? Health, bool NoScanYet);

/// <summary>
/// One fix the user could approve. Title and body are already localised plain text (never markup). The reversibility class and tier come from the signed
/// catalog in the real product (M6); until then they are fixture data and the screen says so.
/// </summary>
public sealed record FixOption(string EntryId, string Title, string Body, ReversibilityClass Reversibility, ActionTier Tier, string? FindingId = null, FixCategory Category = FixCategory.Other, Revifox.CatalogView.AvailabilityKind? Availability = null);

public enum FixCategory { Other, Startup, Debloat, Gaming, Cleanup }

public sealed record ReviewModel(IReadOnlyList<FixOption> Options, bool CatalogAvailable);

public sealed record ComparisonRow(
    string MetricKey,
    ComparisonResult Result,
    string? EntryId = null,
    string? FixTitle = null,
    DateTimeOffset? AppliedAtUtc = null,
    bool IsReverted = false,
    bool SharedBatchWindow = false);

/// <summary>Before/after results of real verified applied changes plus the fixture examples when running on fixtures.</summary>
public sealed record ResultsModel(IReadOnlyList<ComparisonRow> Rows, bool NothingAppliedYet, IReadOnlyList<PendingResult>? Pending = null);

/// <summary>A real applied change still collecting boots. Only real, committed applies count; dry-run rows never appear here.</summary>
public sealed record PendingResult(string EntryId, string Title, DateTimeOffset AppliedAtUtc, int BootsSeen, int BootsNeeded);

/// <summary>One startup item. <see cref="CostSeconds"/> is null when Windows recorded no boot cost for it (the usual case: it needs admin and a threshold), never a guess.</summary>
public sealed record StartupRow(string Id, string Name, string? Publisher, StartupSource Source, bool? Enabled, double? CostSeconds, string? CatalogEntryId, StartupEligibility Eligibility);

/// <summary>
/// <see cref="TemplateEntryId"/> is the catalog id of the "turn off a discovered startup item" template, when the signed catalog has one. Null means discovered
/// items cannot be previewed yet (the screen says so); it is never guessed.
/// </summary>
public sealed record StartupModel(IReadOnlyList<StartupRow> Rows, bool NoScanYet, string? TemplateEntryId = null);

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

public sealed record SettingsFacts(bool DatabaseFound, DateTimeOffset? LastWatcherRunUtc, LastRunHealth LastRun, string CatalogStatusKey);

/// <summary>Everything the screens read. Read-only except the scan (the app's own measurement database) and "Keep as is" (a suppression row in it).</summary>
public interface IAppData
{
    DataSource Source { get; }
    HomeModel LoadHome();
    Task<ScanOutcome> ScanAsync(IProgress<string>? progress, CancellationToken ct);
    FindingsModel LoadFindings();
    bool SetKeptAsIs(string findingId, bool kept);
    ReviewModel LoadReview();
    ResultsModel LoadResults();
    TimelineScreen LoadTimeline();
    Task<LiveModel> RunLiveAsync(CancellationToken ct);
    SettingsFacts LoadSettingsFacts();

    // Phase 1 screens. Defaults are the honest "nothing yet" answer; each data source overrides them.
    StartupModel LoadStartup() => new([], NoScanYet: true);
    ProfilesModel LoadProfiles() => new([], CatalogAvailable: false);
    AttributionModel LoadAttribution() => new([], NoData: true);
    WinGetModel LoadWinGet() => new([], WinGetStatus.NotChecked);
    /// <summary>"Check now": reads the app list again (read-only; nothing is installed or updated). The default answers with what is known, which for a source without a reader is "not checked".</summary>
    Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct) => Task.FromResult(LoadWinGet());
}
