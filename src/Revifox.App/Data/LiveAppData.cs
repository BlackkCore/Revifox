using System.IO;
using Microsoft.Data.Sqlite;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;
using Revifox.Windows;
using Revifox.Windows.Wmi;

namespace Revifox.App.Data;

/// <summary>
/// The real data of this PC.
/// <para>
/// In installed mode, <paramref name="databasePath"/> is the admin-owned shared measurement store
/// (<c>%ProgramData%\Revifox\measurements\measurements.db</c>), which is ALWAYS opened strictly read-only so standard users
/// never need write permissions there. User-initiated Scan results and "Keep as is" suppressions are stored in the per-user
/// writable overlay database <paramref name="userStateDatabasePath"/> (<c>%LOCALAPPDATA%\Revifox\user-state.db</c>, threat T16).
/// In portable/dev mode, both default to the same local file for backward compatibility.
/// </para>
/// </summary>
public sealed partial class LiveAppData(
    string databasePath,
    Func<ReaderResult<IReadOnlyList<StorageHealth>>>? readStorage = null,
    string? userStateDatabasePath = null,
    Func<string?>? readSystemDiskId = null,
    Func<StartupReadResult>? readStartup = null) : IAppData
{
    private readonly string _sharedPath = databasePath;
    private readonly string _userStatePath = string.IsNullOrWhiteSpace(userStateDatabasePath) ? databasePath : userStateDatabasePath;

    private bool UsesSplitUserStore => !string.Equals(Path.GetFullPath(_sharedPath), Path.GetFullPath(_userStatePath), StringComparison.OrdinalIgnoreCase);

    public string SharedDatabasePath => _sharedPath;
    public string UserStateDatabasePath => _userStatePath;

    // The approved read-only storage source: drive type, bus and size from WMI SELECT queries (no serials, no names, nothing written) plus
    // a zero-access volume-extent lookup matched to MSFT_PhysicalDisk via documented MSFT_Disk (Number -> UniqueId + UniqueIdFormat).
    // A refused, failed, or ambiguous read leaves the hardware class unknown instead of guessing.
    private IHardwareInfoSource Hardware()
    {
        if (readStorage is not null)
            return new HardwareInfoSource(readStorage(), readSystemDiskId?.Invoke());

        var inventory = StorageHealthReader.ReadWithSystemDisk(new WmiQuery(), SystemVolumeDiskReader.ReadSystemDiskNumber());
        return new HardwareInfoSource(inventory.Drives, readSystemDiskId is not null ? readSystemDiskId() : inventory.SystemDiskId);
    }

    public DataSource Source => DataSource.Live;

    private static MeasurementStore? OpenReadIfExists(string path) =>
        File.Exists(path) ? MeasurementStore.Open(path, readOnly: true) : null;

    private static MeasurementStore? OpenReadOrNull(string path)
    {
        try { return OpenReadIfExists(path); }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>
    /// Selects the store that holds the latest completed scan: checks the per-user store first (where standard-user Scans write),
    /// then falls back to the shared read-only store (e.g. seeded or single-DB dev runs).
    /// </summary>
    private (MeasurementStore Store, StoredHealthScore Score)? OpenLatestScanStore(MeasurementStore? userRead, MeasurementStore? sharedRead)
    {
        var userScore = userRead is not null ? new HealthScoreService(userRead).Compute() : null;
        var sharedScore = sharedRead is not null ? new HealthScoreService(sharedRead).Compute() : null;

        if (userScore is not null && sharedScore is not null)
            return userScore.RunAtUtc >= sharedScore.RunAtUtc ? (userRead!, userScore) : (sharedRead!, sharedScore);
        if (userScore is not null) return (userRead!, userScore);
        if (sharedScore is not null) return (sharedRead!, sharedScore);
        return null;
    }

    public HomeModel LoadHome()
    {
        var sharedExists = File.Exists(_sharedPath);
        var userExists = UsesSplitUserStore && File.Exists(_userStatePath);
        if (!sharedExists && !userExists)
            return new HomeModel(null, [], LastRunHealth.NoRun, false, NoDatabase: true, null);

        try
        {
            using var shared = OpenReadIfExists(_sharedPath);
            using var user = UsesSplitUserStore ? OpenReadIfExists(_userStatePath) : null;

            var latest = OpenLatestScanStore(user, shared);
            var lastRun = shared?.GetLastRunHealth() ?? user?.GetLastRunHealth() ?? LastRunHealth.NoRun;
            return new HomeModel(
                latest is null ? null : new ScoreModel(latest.Value.Score.Result, latest.Value.Score.RunAtUtc),
                latest is null ? [] : Metrics(latest.Value.Store, latest.Value.Score.RunAtUtc),
                lastRun,
                DatabaseError: false,
                NoDatabase: false,
                latest?.Score.RunAtUtc);
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return new HomeModel(null, [], LastRunHealth.NoRun, DatabaseError: true, NoDatabase: false, null);
        }
    }

    /// <summary>The sample this exact scan stored under <paramref name="name"/>; a same-named sample of another scan is never used (same rule as <see cref="HealthScoreService"/>).</summary>
    public static MetricSample? SampleOf(MeasurementStore store, string name, DateTimeOffset scanUtc) =>
        store.GetMetrics(name, scanUtc, scanUtc).LastOrDefault(m => (m.RunAtUtc ?? m.MeasuredAtUtc) == scanUtc);

    private static IReadOnlyList<MetricFact> Metrics(MeasurementStore store, DateTimeOffset scanUtc)
    {
        var list = new List<MetricFact>();
        void Add(string key, string name, string unit)
        {
            if (SampleOf(store, name, scanUtc) is { } m) list.Add(new MetricFact(key, m.Value, unit, EvidenceBasis.Measured, m.Spread > 0 ? m.Spread : null));
        }
        Add(MetricKeys.BootSeconds, MetricNames.BootSeconds, "s");
        Add(MetricKeys.FreePercent, MetricNames.FreePercent, "%");
        Add(MetricKeys.LatencyMs, MetricNames.ReadLatencyP95Ms, "ms");
        return list;
    }

    public async Task<ScanOutcome> ScanAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.Report("scan");
        // The real, read-only scan (PDH counters, event logs, a short probe run).
        // In installed mode, reads machine boots/events strictly read-only from shared ProgramData measurements.db
        // and writes scan aggregates strictly to the user's own writable %LOCALAPPDATA%\Revifox\user-state.db.
        return await Task.Run(() =>
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_userStatePath))!);
            using var writableUserStore = MeasurementStore.Open(_userStatePath);
            using var sharedReadOnly = UsesSplitUserStore ? OpenReadOrNull(_sharedPath) : null;
            IMeasurementReader historyReader = sharedReadOnly is not null
                ? sharedReadOnly
                : writableUserStore;

            var counters = new PdhCounterReader();
            var runner = new ScanRunner(
                writableUserStore,
                counters,
                new WindowsEventSource(),
                new SystemDriveSpaceSource(),
                Hardware(),
                new ProbeRunner(new ProcessLauncher(), new CounterIdleGate(counters), AppContext.BaseDirectory),
                new SystemConditionsSource(new WindowsRegistryReader(), historyReader),
                historyReader: historyReader);
            var scan = runner.Run(ct);
            return new ScanOutcome(scan.RunAtUtc, scan.Items, Simulated: false);
        }, ct).ConfigureAwait(false);
    }

    public FindingsModel LoadFindings()
    {
        using var shared = OpenReadOrNull(_sharedPath);
        using var user = UsesSplitUserStore ? OpenReadOrNull(_userStatePath) : null;

        var latest = OpenLatestScanStore(user, shared);
        if (latest is null) return new FindingsModel([], [], null, NoScanYet: true);

        var kept = CollectSuppressions(user, shared);
        var findings = FindingsEngine.Evaluate(InputFor(latest.Value.Store, latest.Value.Score, kept));
        return new FindingsModel([.. findings.Where(f => !f.Suppressed)], [.. findings.Where(f => f.Suppressed)], latest.Value.Score.Result, NoScanYet: false);
    }

    private IReadOnlyList<string> CollectSuppressions(MeasurementStore? user, MeasurementStore? shared)
    {
        if (UsesSplitUserStore)
            return user?.GetSuppressions().Select(s => s.FindingId).ToList() ?? [];
        return shared?.GetSuppressions().Select(s => s.FindingId).ToList() ?? [];
    }

    private FindingsInput InputFor(MeasurementStore store, StoredHealthScore stored, IEnumerable<string> kept)
    {
        double? Latest(string name) => SampleOf(store, name, stored.RunAtUtc)?.Value;
        MemoryPressureResult? memory = Latest(MetricNames.MemoryCommitRatio) is { } ratio and >= 0
            ? MemoryPressure.Compute((long)(ratio * 1_000_000), 1_000_000, null) : null;
        ManagedPcAssessment? managed = null;
        try
        {
            managed = ManagedPcClassifier.Classify(ManagedPcReader.ReadThisPc().Data); // same answer as the review screen and the engine
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* unknown stays null: the engine then treats the PC as unmanaged-unknown */ }
        // Startup count comes from the exact same read-only StartupItemReader sources shown on the Startup screen (only when all implemented sources read cleanly).
        // Installed-app count is not read here yet, so it stays null.
        return new FindingsInput(Health: stored.Result, StartupItemCount: ReadVerifiedStartupCount(), SystemDriveFreePercent: Latest(MetricNames.FreePercent), SystemDriveLatencyMs: Latest(MetricNames.ReadLatencyP95Ms),
            Memory: memory, StorageClass: stored.Hardware.Storage, RamClass: stored.Hardware.Ram, Managed: managed, Suppressions: kept);
    }

    private StartupReadResult ReadStartupItems() =>
        readStartup is not null
            ? readStartup()
            : StartupItemReader.ReadDetailed(new WindowsRegistryReader(), new WindowsDirectoryLister());

    private int? ReadVerifiedStartupCount()
    {
        try
        {
            var read = ReadStartupItems();
            var complete = read.Status == SourceStatus.Ok
                && StartupItemReader.ImplementedSources.All(src => read.SourceStatuses.GetValueOrDefault(src) == SourceStatus.Ok);
            return complete ? read.Items.Count : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public bool SetKeptAsIs(string findingId, bool kept)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_userStatePath))!);
            using var store = MeasurementStore.Open(_userStatePath);
            if (kept) store.AddSuppression(findingId, DateTimeOffset.UtcNow); else store.RemoveSuppression(findingId);
            return true;
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }


    public TimelineScreen LoadTimeline()
    {
        if (!File.Exists(_sharedPath)) return TimelineLoader.Load(_sharedPath);
        try
        {
            using var shared = MeasurementStore.Open(_sharedPath, readOnly: true);
            using var user = UsesSplitUserStore ? OpenReadOrNull(_userStatePath) : null;
            var latest = OpenLatestScanStore(user, shared);
            var kept = CollectSuppressions(user, shared);
            var findings = latest is null ? [] : FindingsEngine.Evaluate(InputFor(latest.Value.Store, latest.Value.Score, kept)).Where(f => !f.Suppressed).ToList();
            var vm = new TimelineViewModel(shared, findings, latest?.Score.RunAtUtc);
            vm.Load();
            return new TimelineScreen(vm, DatabaseError: false);
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return new TimelineScreen(new TimelineViewModel(new NoReader()), DatabaseError: true);
        }
    }

    public async Task<LiveModel> RunLiveAsync(CancellationToken ct) =>
        await Task.Run(() =>
        {
            var snapshot = new LiveSnapshot(new PdhCounterReader(), Hardware());
            var data = snapshot.Run(null, ct);
            return new LiveModel(LiveDiagnosis.Explain(data), DateTimeOffset.UtcNow, data.Duration, Simulated: false);
        }, ct).ConfigureAwait(false);

    public SettingsFacts LoadSettingsFacts()
    {
        var catalog = Revifox.CatalogView.ShippedCatalog.Current.Available ? "CatalogIncluded" : "CatalogNone";
        if (!File.Exists(_sharedPath)) return new SettingsFacts(false, null, LastRunHealth.NoRun, catalog);
        try
        {
            using var store = MeasurementStore.Open(_sharedPath, readOnly: true);
            return new SettingsFacts(true, store.GetLastRun()?.RunAtUtc, store.GetLastRunHealth(), catalog);
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return new SettingsFacts(true, null, LastRunHealth.NoRun, catalog);
        }
    }

    private sealed class NoReader : IMeasurementReader
    {
        public IReadOnlyList<BootRecord> GetBoots() => [];
        public RunRecord? GetLastRun() => null;
        public LastRunHealth GetLastRunHealth() => LastRunHealth.NoRun;
        public IReadOnlyList<TimelineEvent> GetTimelineEvents(DateTimeOffset? fromUtc = null, DateTimeOffset? toUtc = null) => [];
    }
}
