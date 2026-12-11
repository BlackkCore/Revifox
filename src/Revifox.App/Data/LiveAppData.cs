using System.IO;
using Microsoft.Data.Sqlite;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;
using Revifox.Windows;
using Revifox.Windows.Wmi;
using Revifox.CatalogView;

namespace Revifox.App.Data;

/// <summary>
/// The real data of this PC.
/// <para>
/// In installed mode, <paramref name="databasePath"/> is the admin-owned shared measurement store
/// (<c>%ProgramData%\Revifox\measurements\measurements.db</c>), which is ALWAYS opened strictly read-only so standard users
/// never need write permissions there. User-initiated Scan results and "Keep as is" suppressions are stored in the per-user
/// writable overlay database <paramref name="userStateDatabasePath"/> (<c>%LOCALAPPDATA%\Revifox\user-state.db</c>).
/// In portable/dev mode, both default to the same local file for backward compatibility.
/// </para>
/// </summary>
public sealed partial class LiveAppData(
    string databasePath,
    Func<ReaderResult<IReadOnlyList<StorageHealth>>>? readStorage = null,
    string? userStateDatabasePath = null,
    Func<string?>? readSystemDiskId = null,
    Func<StartupReadResult>? readStartup = null,
    IRegistryReader? registry = null,
    IDirectoryLister? startupFolders = null,
    IEventSource? events = null,
    ISessionIdentityProvider? sessionIdentity = null,
    IProcessCounterSource? processCounters = null,
    TimeProvider? clock = null,
    Func<long>? uptimeSeconds = null,
    Func<UserIntentProfileV1?>? readOptimizationProfile = null,
    Func<WindowsPolicySecurityInventory?>? readPolicy = null,
    CatalogSnapshot? startupCatalog = null) : IAppData
{
    private readonly string _sharedPath = databasePath;
    private readonly string _userStatePath = string.IsNullOrWhiteSpace(userStateDatabasePath) ? databasePath : userStateDatabasePath;
    private readonly IRegistryReader _registry = registry ?? new WindowsRegistryReader();
    private readonly IDirectoryLister _startupFolders = startupFolders ?? new WindowsDirectoryLister();
    private readonly IEventSource _events = events ?? new WindowsEventSource();
    private readonly ISessionIdentityProvider _sessionIdentity = sessionIdentity ?? new WindowsSessionIdentityProvider();
    private readonly IProcessCounterSource _processCounters = processCounters ?? new WindowsProcessCounterSource();
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly Func<long> _uptimeSeconds = uptimeSeconds ?? (static () => Environment.TickCount64 / 1000);
    private readonly ScanFingerprintCache _scanCache = new();
    internal Func<ScanMode, IReadOnlyList<IScanStage>>? ScanStagesOverride { get; init; }
    internal BoundedScanOptions? ScanOptionsOverride { get; init; }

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

    /// <summary>Older than this, a stored scan is shown with its date but no longer drives a recommendation step.</summary>
    internal static readonly TimeSpan StaleAfter = TimeSpan.FromDays(7);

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
                latest?.Score.RunAtUtc,
                Stale: latest?.Score.RunAtUtc is { } at && _clock.GetUtcNow() - at > StaleAfter);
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
        if (SampleOf(store, MetricNames.MemoryCommitRatio, scanUtc) is { Value: >= 0 } ratio)
            list.Add(new MetricFact(MetricKeys.MemoryCommit, ratio.Value * 100, "%", EvidenceBasis.Measured, ratio.Spread > 0 ? ratio.Spread * 100 : null));
        return list;
    }

    public Task<ScanOutcome> ScanAsync(IProgress<string>? progress, CancellationToken ct) =>
        ScanAsync(ScanMode.Quick, progress, ct);

    public async Task<ScanOutcome> ScanAsync(ScanMode mode, IProgress<string>? progress, CancellationToken ct)
    {
        // Bounded Quick (<=8 s) / Deep (<=30 s) read-only scan orchestrated via BoundedScanCoordinator.
        // In installed mode, reads machine boots/events strictly read-only from shared ProgramData measurements.db
        // and writes scan aggregates/evidence strictly to the user's own writable %LOCALAPPDATA%\Revifox\user-state.db.
        return await Task.Run(async () =>
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_userStatePath))!);
            using var writableUserStore = MeasurementStore.Open(_userStatePath);
            using var sharedReadOnly = UsesSplitUserStore ? OpenReadOrNull(_sharedPath) : null;
            IMeasurementReader historyReader = sharedReadOnly is not null
                ? sharedReadOnly
                : writableUserStore;

            var runAt = _clock.GetUtcNow();
            var items = new List<ScanItem>();
            var deferred = new List<string>();
            var envFingerprint = BuildScanFingerprint();

            var options = ScanOptionsOverride ?? new BoundedScanOptions
            {
                QuickDeadline = TimeSpan.FromSeconds(8),
                DeepDeadline = TimeSpan.FromSeconds(30),
                PerStageCap = mode == ScanMode.Quick ? TimeSpan.FromSeconds(4) : TimeSpan.FromSeconds(22),
                EnforceStoreCapOnPersist = true,
            };

            IReadOnlyList<IScanStage> stages = ScanStagesOverride?.Invoke(mode) ??
            [
                new DelegateScanStage("policy-security", isDeepOnly: false, isCacheable: false, isSafetyCritical: true, TimeSpan.Zero, (_, _) =>
                {
                    var policy = readPolicy?.Invoke() ?? WindowsPolicySecurityReader.Read(_registry, clock: _clock);
                    var ev = new EvidenceRecord(
                        Id: $"policy:{runAt.ToUnixTimeMilliseconds()}",
                        Schema: EvidenceRecord.CurrentSchema,
                        ScanId: "policy",
                        ObservedAtUtc: runAt,
                        Duration: TimeSpan.Zero,
                        ExpiresAtUtc: runAt.AddMinutes(30),
                        CollectorVersion: "1.1.0",
                        Capability: "windows.policy.security",
                        TargetRef: "host:policy",
                        Scope: EvidenceScope.Machine,
                        Source: "WindowsPolicySecurityReader",
                        Value: $"pendingReboot={policy.PendingReboot.AnyRebootPending};managed={policy.ManagedPc.State}",
                        Unit: "state",
                        Quality: EvidenceQuality.Measured);
                    return Task.FromResult(new ScanStageResult(ScanStageStatus.Completed, [ev]));
                }),
                new DelegateScanStage("quick-health", isDeepOnly: false, isCacheable: false, isSafetyCritical: false, TimeSpan.Zero, (_, stageCt) =>
                {
                    if (mode == ScanMode.Quick)
                    {
                        var quickResult = RunQuickHealthInputs(writableUserStore, historyReader, runAt, stageCt);
                        items.AddRange(quickResult.Items);
                        deferred.Add("pdh-memory-background");
                        deferred.Add("responsiveness-probes");
                        items.Add(new ScanItem(ScanRunner.InputMemory, ScanItemStatus.Missing, "deferred to Deep scan"));
                        items.Add(new ScanItem(ScanRunner.InputBackground, ScanItemStatus.Missing, "deferred to Deep scan"));
                        items.Add(new ScanItem(ScanRunner.InputResponsiveness, ScanItemStatus.Missing, "deferred to Deep scan"));
                        items.Add(new ScanItem(ScanRunner.InputLatency, ScanItemStatus.Missing, "deferred to Deep scan"));
                    }
                    return Task.FromResult(new ScanStageResult(ScanStageStatus.Completed, []));
                }),
                new DelegateScanStage("startup-evidence", isDeepOnly: false, isCacheable: false, isSafetyCritical: false, TimeSpan.Zero, (_, stageCt) =>
                {
                    var report = CollectAndPersistStartupEvidence(writableUserStore, sharedReadOnly, stageCt);
                    var st = report.Canceled ? ScanStageStatus.Canceled : ScanStageStatus.Completed;
                    return Task.FromResult(new ScanStageResult(st, []));
                }),
                new DelegateScanStage("deep-pdh-and-probes", isDeepOnly: true, isCacheable: false, isSafetyCritical: false, TimeSpan.Zero, (_, stageCt) =>
                {
                    var counters = new PdhCounterReader();
                    var runner = new ScanRunner(
                        writableUserStore,
                        counters,
                        _events,
                        new SystemDriveSpaceSource(),
                        Hardware(),
                        new ProbeRunner(new ProcessLauncher(), new CounterIdleGate(counters), AppContext.BaseDirectory),
                        new SystemConditionsSource(_registry, historyReader),
                        time: _clock,
                        historyReader: historyReader);
                    var scan = runner.Run(stageCt);
                    items.Clear();
                    items.AddRange(scan.Items);
                    runAt = scan.RunAtUtc;
                    return Task.FromResult(new ScanStageResult(ScanStageStatus.Completed, []));
                }),
            ];

            var coordinator = new BoundedScanCoordinator(stages, _scanCache, _clock, options);
            var shownStages = ((IAppData)this).ScanStages(mode);
            var bounded = await coordinator.RunAsync(mode, envFingerprint, writableUserStore, cancellationToken: ct,
                onStage: (id, status) => { if (shownStages.Contains(id)) progress?.Report($"stage|{id}|{status}"); }).ConfigureAwait(false);
            if (bounded.Canceled) throw new OperationCanceledException(ct);

            foreach (var stage in bounded.Stages)
            {
                if (stage.Status is ScanStageStatus.TimedOut or ScanStageStatus.Denied or ScanStageStatus.Failed)
                    items.Add(new ScanItem(stage.StageId, ScanItemStatus.Missing, stage.Detail ?? stage.Status.ToString()));
            }

            return new ScanOutcome(runAt, items, Simulated: false, Mode: mode, BoundedReport: bounded, DeferredStages: deferred);
        }, ct).ConfigureAwait(false);
    }

    private ScanResult RunQuickHealthInputs(MeasurementStore store, IMeasurementReader history, DateTimeOffset runAt, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var items = new List<ScanItem>();
        var samples = new List<MetricSample>();
        var hw = new HardwareClass(null, null);
        try { hw = HardwareClassifier.Classify(Hardware().Read()); } catch (Exception ex) when (ex is not OperationCanceledException) { }

        var stored = history.GetBoots();
        var updateTimes = history.GetTimelineEvents()
            .Where(e => e.Kind == TimelineEventKind.WindowsUpdateInstalled && ServicingRelevance.IsRelevant(e)).Select(e => e.TimeUtc);
        var boots = BootSelector.SelectComparable(stored, updateTimes).TakeLast(ScanRunner.BootWindowSize).Select(b => b.TotalMs!.Value / 1000.0).ToList();
        if (boots.Count > 0)
        {
            samples.Add(new MetricSample(MetricNames.BootSeconds, Stats.Median(boots)!.Value, "s", runAt, MetricKind.Aggregate, boots.Count, Stats.Spread(boots), runAt));
            items.Add(new ScanItem(ScanRunner.InputBoot, ScanItemStatus.Collected));
        }
        else items.Add(new ScanItem(ScanRunner.InputBoot, ScanItemStatus.Missing, "no comparable boots stored"));

        try
        {
            var crashes = CrashEventReader.ReadDetailed(_events);
            if (crashes.Result.Status == SourceStatus.Ok && crashes.ApplicationLog == SourceStatus.Ok && crashes.SystemLog == SourceStatus.Ok
                && LogCoverage.Days(_events) is { } coveredDays)
            {
                var stability = StabilityInputs.From(crashes.Result.Data, runAt, coveredDays);
                samples.Add(new MetricSample(MetricNames.AppCrashes, stability.AppCrashes, "count", runAt, MetricKind.Single, 1, 0, runAt));
                samples.Add(new MetricSample(MetricNames.BlueScreens, stability.BlueScreens, "count", runAt, MetricKind.Single, 1, 0, runAt));
                samples.Add(new MetricSample(MetricNames.UnexpectedShutdowns, stability.UnexpectedShutdowns, "count", runAt, MetricKind.Single, 1, 0, runAt));
                samples.Add(new MetricSample(MetricNames.DaysObserved, stability.DaysObserved, "days", runAt, MetricKind.Single, 1, 0, runAt));
                items.Add(new ScanItem(ScanRunner.InputStability, ScanItemStatus.Collected));
            }
            else items.Add(new ScanItem(ScanRunner.InputStability, ScanItemStatus.Missing, "an event log could not be read"));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            items.Add(new ScanItem(ScanRunner.InputStability, ScanItemStatus.Missing, ScanRunner.UnavailableReason));
        }

        try
        {
            var drive = new SystemDriveSpaceSource().ReadSystemDrive();
            if (drive.Status == SourceStatus.Ok && drive.Data is { TotalBytes: > 0 } space)
            {
                samples.Add(new MetricSample(MetricNames.FreePercent, 100.0 * space.FreeBytes / space.TotalBytes, "percent", runAt, MetricKind.Single, 1, 0, runAt));
                items.Add(new ScanItem(ScanRunner.InputFreeSpace, ScanItemStatus.Collected));
            }
            else items.Add(new ScanItem(ScanRunner.InputFreeSpace, ScanItemStatus.Missing, "system drive size could not be read"));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            items.Add(new ScanItem(ScanRunner.InputFreeSpace, ScanItemStatus.Missing, ScanRunner.UnavailableReason));
        }

        try
        {
            var cond = new SystemConditionsSource(_registry, history).Read(runAt);
            if (cond is not null) store.RecordConditions(runAt, cond);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { }

        samples.Add(new MetricSample(MetricNames.StorageClass, hw.Storage is { } sc ? (int)sc : MetricNames.UnknownClass, "class", runAt, MetricKind.Single, 1, 0, runAt));
        samples.Add(new MetricSample(MetricNames.RamClass, hw.Ram is { } rc ? (int)rc : MetricNames.UnknownClass, "class", runAt, MetricKind.Single, 1, 0, runAt));
        store.RecordMetrics(samples);
        return new ScanResult(runAt, hw, items, samples.Count);
    }

    private string BuildScanFingerprint()
    {
        var os = OsInfoReader.Read(_registry, _uptimeSeconds);
        return os is { Status: SourceStatus.Ok, Data: { } d }
            ? $"{d.Build}.{d.Ubr}:{d.Edition}"
            : "unknown-env";
    }

    private sealed class DelegateScanStage(
        string stageId,
        bool isDeepOnly,
        bool isCacheable,
        bool isSafetyCritical,
        TimeSpan cacheTtl,
        Func<ScanExecutionContext, CancellationToken, Task<ScanStageResult>> execute) : IScanStage
    {
        public string StageId => stageId;
        public bool IsDeepOnly => isDeepOnly;
        public bool IsCacheable => isCacheable;
        public bool IsSafetyCritical => isSafetyCritical;
        public TimeSpan CacheTtl => cacheTtl;
        public Task<ScanStageResult> ExecuteAsync(ScanExecutionContext context, CancellationToken cancellationToken) => execute(context, cancellationToken);
    }

    public FindingsModel LoadFindings()
    {
        using var shared = OpenReadOrNull(_sharedPath);
        using var user = UsesSplitUserStore ? OpenReadOrNull(_userStatePath) : null;

        var latest = OpenLatestScanStore(user, shared);
        var hasStoredStartupObs = HasStoredStartupObservations(user, shared);
        if (latest is null && !hasStoredStartupObs)
            return new FindingsModel([], [], null, NoScanYet: true, TypedFindings: []);

        var startupRows = hasStoredStartupObs ? LoadStartup(user, shared).Rows : [];
        var typedFindings = startupRows.Select(r => r.EvidenceFinding).OfType<RuleFindingV1>().ToList();

        var kept = CollectSuppressions(user, shared);
        var keptSet = kept.ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Once real startup observations exist, real evidence-backed BOOT.STARTUP findings supersede the legacy count-only notice.
        var baseFindings = latest is null
            ? new List<Finding>()
            : FindingsEngine.Evaluate(InputFor(latest.Value.Store, latest.Value.Score, kept))
                .Where(f => !hasStoredStartupObs || !string.Equals(f.Id, "startup.count.high", StringComparison.Ordinal))
                .ToList();

        foreach (var row in startupRows.Where(r => r.Recommended
            || r.Decision?.RecommendationStatus == RecommendationStatus.SuppressedByDismissal))
        {
            if (row.EvidenceFinding is not { Confidence: EvidenceConfidence.Confirmed } tf) continue;
            var id = $"boot.startup.{tf.TargetRef}";
            var suppressed = row.Decision?.RecommendationStatus == RecommendationStatus.SuppressedByDismissal
                || keptSet.Contains(id) || keptSet.Contains($"{tf.RuleId}:{tf.TargetRef}");
            var facts = new List<FindingFact>();
            if (tf.MeasuredFacts is not null)
            {
                if (tf.MeasuredFacts.TryGetValue("medianCpuMs", out var cpuStr) && double.TryParse(cpuStr, System.Globalization.CultureInfo.InvariantCulture, out var cpuVal))
                    facts.Add(FindingFact.Num("startup.median_cpu_ms", cpuVal, "ms"));
                if (tf.MeasuredFacts.TryGetValue("observations", out var obsStr) && double.TryParse(obsStr, System.Globalization.CultureInfo.InvariantCulture, out var obsVal))
                    facts.Add(FindingFact.Num("startup.observations", obsVal));
            }
            baseFindings.Add(new Finding(
                id,
                FindingKind.StartupLoad,
                FindingSeverity.Notice,
                EvidenceBasis.Measured,
                tf.EvidenceIds,
                facts,
                nameof(HealthScoreKind.Boot),
                FindingActionability.Actionable,
                null,
                suppressed));
        }

        return new FindingsModel(
            [.. baseFindings.Where(f => !f.Suppressed)],
            [.. baseFindings.Where(f => f.Suppressed)],
            latest?.Score.Result,
            NoScanYet: latest is null && typedFindings.Count == 0,
            TypedFindings: typedFindings);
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
            : StartupItemReader.ReadDetailed(_registry, _startupFolders);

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
