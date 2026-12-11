using Revifox.App.Resources;
using System.IO;
using Microsoft.Data.Sqlite;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;
using Revifox.Windows;
using Revifox.CatalogView;
using Revifox.App.Engine;

namespace Revifox.App.Data;

// Measured results, startup cost and update/driver attribution. The honesty rules live in Core (ChangeMeasurement, StartupCosts, UpdateDriverAttribution); this only reads and maps.
public sealed partial class LiveAppData
{
    private IAppliedChangeSource? _appliedChanges;
    internal IAppliedChangeSource AppliedChanges
    {
        get => _appliedChanges ??= new EngineJournalAppliedChangeSource(AppPaths.AppliedChangesPathFor(_sharedPath),
            UsesSplitUserStore ? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(_userStatePath))!, AppPaths.AppliedChangesFileName) : null);
        init => _appliedChanges = value;
    }

    /// <summary>Real committed applies only: dry-run rows never create or appear in a result. Pending ones still collect comparable boots.</summary>
    public ResultsModel LoadResults()
    {
        var real = AppliedChanges.Read().Where(c => c.IsRealCommit).ToList();
        if (real.Count == 0) return new([], NothingAppliedYet: true, [], []);

        IReadOnlyList<BootRecord> boots = [];
        IReadOnlyList<TimelineEvent> events = [];
        IReadOnlyList<StartupObservationRecord> observations = [];
        try
        {
            using var shared = OpenReadOrNull(_sharedPath);
            using var user = UsesSplitUserStore ? OpenReadOrNull(_userStatePath) : null;
            if (shared is not null) { boots = shared.GetBoots(); events = shared.GetTimelineEvents(); }
            observations = LoadHistoricalStartupObservations(user, shared);
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException) { /* no boots: every change reads as pending */ }

        var servicingTimes = events
            .Where(e => e.Kind == TimelineEventKind.WindowsUpdateInstalled && ServicingRelevance.IsRelevant(e))
            .Select(e => e.TimeUtc)
            .ToArray();

        var measured = ChangeMeasurement.Measure(real, boots, servicingTimes);
        var experiments = BootExperimentEvaluator.EvaluateChanges(
            real,
            boots,
            servicingTimes,
            observations,
            nowUtc: _clock.GetUtcNow());
        var timestampCounts = real
            .GroupBy(c => c.AppliedAtUtc)
            .ToDictionary(g => g.Key, g => g.Count());
        return new ResultsModel(
            [.. measured.Where(m => !m.IsPending).Select(m => new ComparisonRow(
                MetricKeys.BootSeconds,
                m.Result!,
                EntryId: m.Change.EntryId,
                FixTitle: CatalogText.Title(m.Change.EntryId, m.Change.Title),
                AppliedAtUtc: m.Change.AppliedAtUtc,
                IsReverted: m.Change.IsReverted,
                SharedBatchWindow: timestampCounts.GetValueOrDefault(m.Change.AppliedAtUtc, 1) > 1))],
            NothingAppliedYet: false,
            [.. measured.Where(m => m.IsPending).Select(m => new PendingResult(m.Change.EntryId, CatalogText.Title(m.Change.EntryId, m.Change.Title), m.Change.AppliedAtUtc, m.BootsSeen, m.BootsNeeded))],
            experiments);
    }

    /// <summary>
    /// The current startup items (a few registry values and two folder listings, no scan) with the cost Windows recorded for each, null = not measured.
    /// The degradation log is admin-only and only fires above a threshold, so most rows are null. <c>CatalogEntryId</c> stays null until the catalog maps entries.
    /// </summary>
    public StartupModel LoadStartup()
    {
        using var shared = OpenReadOrNull(_sharedPath);
        using var user = UsesSplitUserStore ? OpenReadOrNull(_userStatePath) : null;
        return LoadStartup(user, shared);
    }

    private StartupModel LoadStartup(MeasurementStore? user, MeasurementStore? shared)
    {
        var read = ReadStartupItems();
        var rows = StartupCosts.For(read.Items, new DegradationEventReader(_events).Read());
        var catalog = startupCatalog ?? ShippedCatalog.Current;
        var templateId = catalog.Entries.FirstOrDefault(e => e.Template == "DiscoveredRunEntry")?.Id;
        var session = _sessionIdentity.Read();
        var sid = session.Status == SourceStatus.Ok ? session.UserSid : null;
        var now = _clock.GetUtcNow();
        var policy = readPolicy is null ? WindowsPolicySecurityReader.Read(_registry, clock: _clock) : readPolicy();
        var profile = readOptimizationProfile?.Invoke();
        var intent = profile is null ? UserIntentPreferences.Default
            : UserIntentProfileCodec.ValidateAndImport(UserIntentProfileCodec.ExportJson(profile),
                catalog.Entries.Select(e => e.Id).ToHashSet(StringComparer.Ordinal)).Preferences ?? UserIntentPreferences.Default;
        var dismissed = CollectSuppressions(user, shared).Select(id => id.StartsWith("boot.startup.", StringComparison.Ordinal) ? id[13..] : id);
        intent = intent with { DismissedRecommendationKeys = intent.DismissedRecommendationKeys.Concat(dismissed).ToHashSet(StringComparer.OrdinalIgnoreCase) };
        var pipeline = EvaluateStartupEvidencePipeline(user, shared, CancellationToken.None);
        var evidenceByToken = new Dictionary<string, (TypedStartupTarget Target, RuleFindingV1 Finding)>(StringComparer.Ordinal);
        for (var i = 0; i < pipeline.Targets.Count && i < pipeline.Findings.Count; i++)
        {
            var t = pipeline.Targets[i];
            evidenceByToken.TryAdd(t.TargetRef, (t, pipeline.Findings[i]));
        }

        return new StartupModel(
            [.. rows.Select(r =>
            {
                var scope = StartupTargetToken.ScopeOf(r.Item.Source);
                var token = scope is { } sc ? StartupTargetToken.For(sc, r.Item.Name) : null;
                var evidence = token is not null ? evidenceByToken.GetValueOrDefault(token) : default;
                var entryId = scope is { } s ? catalog.ForRunValue(s, r.Item.Name)?.Id : null;
                StartupCatalogDecision? decision = null;
                StartupSelection? selection = null;
                if (token is not null && (entryId ?? templateId) is { } candidateEntry
                    && read.SourceStatuses.GetValueOrDefault(r.Item.Source) == SourceStatus.Ok
                    && StartupDiscoveryCollector.ResolveRunRegistration(_registry, r.Item, sid) is { } resolved)
                {
                    decision = catalog.EvaluateStartup(candidateEntry, resolved.Target, resolved.Command, evidence.Finding, intent, policy, now);
                    if (decision?.IsManuallyEligible == true && entryId is null)
                        selection = new StartupSelection(candidateEntry, token);
                }
                return new StartupRow(
                    r.Item.Id, r.Item.Name, r.Item.Publisher, r.Item.Source, r.Item.Enabled, r.CostSeconds,
                    entryId,
                    r.Eligibility,
                    EvidenceFinding: evidence.Finding,
                    Recommended: decision?.IsRecommended == true,
                    Decision: decision,
                    Selection: selection);
            }).OrderByDescending(r => r.Recommended)],
            NoScanYet: read.Status != SourceStatus.Ok,
            TemplateEntryId: templateId,
            AuthoritativeDecisions: true);
    }

    /// <summary>
    /// Collects current typed startup discovery + bounded process counters, joins with boot/logon identity,
    /// and persists observations + canonical evidence records into <paramref name="writableUserStore"/>. Never fabricates missing data.
    /// </summary>
    internal StartupEvidenceJoinReport CollectAndPersistStartupEvidence(
        MeasurementStore writableUserStore,
        MeasurementStore? sharedReadOnly,
        CancellationToken ct)
    {
        var discovery = StartupDiscoveryCollector.Collect(
            _registry,
            _startupFolders,
            _events,
            sessionProvider: _sessionIdentity,
            clock: _clock,
            uptimeSeconds: _uptimeSeconds,
            cancellationToken: ct);
        if (discovery.Canceled)
            return new StartupEvidenceJoinReport(discovery.ScanId, _clock.GetUtcNow(), 60_000, TimeSpan.Zero, 0, true, discovery.Context, [], [], []);

        var samples = _processCounters.ReadBounded(discovery.Context, _clock, ct);
        var readiness = TryReadinessFromBoots(discovery.Context, writableUserStore, sharedReadOnly, _clock.GetUtcNow());
        var conditions = ReadStartupConditions(discovery.Context);
        var report = StartupEvidenceJoiner.Join(discovery, samples, readiness: readiness, conditions: conditions, clock: _clock, cancellationToken: ct);
        if (!report.Canceled)
        {
            writableUserStore.RecordEvidence(discovery.Evidence);
            StartupEvidenceJoiner.Persist(report, writableUserStore);
            writableUserStore.PruneRoutineObservations(_clock.GetUtcNow());
        }
        return report;
    }

    /// <summary>
    /// Runs the complete read-only production recommendation pipeline:
    /// Windows startup discovery -> trusted boot/logon identity -> bounded process observation ->
    /// historical retrieval from MeasurementStore -> deterministic <see cref="StartupRuleEvaluator"/>.
    /// </summary>
    internal (IReadOnlyList<TypedStartupTarget> Targets, IReadOnlyList<RuleFindingV1> Findings) EvaluateStartupEvidencePipeline(
        MeasurementStore? userStore,
        MeasurementStore? sharedStore,
        CancellationToken ct)
    {
        var now = _clock.GetUtcNow();
        var discovery = StartupDiscoveryCollector.Collect(
            _registry,
            _startupFolders,
            _events,
            sessionProvider: _sessionIdentity,
            clock: _clock,
            uptimeSeconds: _uptimeSeconds,
            cancellationToken: ct);
        if (discovery.Canceled || discovery.Targets.Count == 0)
            return ([], []);

        var joined = StartupEvidenceJoiner.Join(discovery, ReaderResult<IReadOnlyList<ProcessCounterSample>>.NotAvailable([]),
            clock: _clock, cancellationToken: ct);
        if (joined.Canceled)
            return ([], []);

        var historical = LoadHistoricalStartupObservations(userStore, sharedStore);
        var findings = new List<RuleFindingV1>(joined.Targets.Count);
        var targets = new List<TypedStartupTarget>(joined.Targets.Count);
        foreach (var targetEv in joined.Targets)
        {
            targets.Add(targetEv.Target);
            var live = StartupRuleEvaluator.FindCurrentObservation(targetEv.Target, discovery.Context, historical, now) ?? targetEv;
            findings.Add(StartupRuleEvaluator.Evaluate(live, historical, now));
        }
        return (targets, findings);
    }

    private static bool HasStoredStartupObservations(MeasurementStore? userStore, MeasurementStore? sharedStore) =>
        (userStore?.GetStartupObservations(limit: 1).Count ?? 0) > 0
        || (sharedStore?.GetStartupObservations(limit: 1).Count ?? 0) > 0;

    private static IReadOnlyList<StartupObservationRecord> LoadHistoricalStartupObservations(
        MeasurementStore? userStore,
        MeasurementStore? sharedStore)
    {
        var merged = new List<StartupObservationRecord>();
        var seen = new HashSet<(string BootId, string TargetRef, string Owner)>();
        void AddFrom(MeasurementStore? s)
        {
            if (s is null) return;
            foreach (var rec in s.GetStartupObservations())
            {
                if (seen.Add((rec.BootId, rec.TargetRef, rec.OwnerPseudoKey)))
                    merged.Add(rec);
            }
        }
        AddFrom(userStore);
        AddFrom(sharedStore);
        return merged;
    }

    private static ReadinessTimingSample? TryReadinessFromBoots(
        BootLogonIdentity ctx,
        MeasurementStore? userStore,
        MeasurementStore? sharedStore,
        DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(ctx.BootId) || ctx.BootTimeUtc is null) return null;
        var boots = (sharedStore?.GetBoots() ?? []).Concat(userStore?.GetBoots() ?? []);
        var match = boots.FirstOrDefault(b => b.BootTimeUtc == ctx.BootTimeUtc.Value && b.Type == ctx.BootType && b.TotalMs is > 0);
        return match?.TotalMs is { } ms && ms > 0
            ? new ReadinessTimingSample(ms, "Diagnostics-Performance/100", ctx.BootId, match.Type, nowUtc, SourceStatus.Ok)
            : null;
    }

    private MeasurementConditions? ReadStartupConditions(BootLogonIdentity context)
    {
        if (context.BootTimeUtc is not { } boot || context.BootType != BootType.Cold) return null;
        var os = OsInfoReader.Read(_registry, _uptimeSeconds);
        var power = PowerStateReader.Read();
        var servicing = WindowsUpdateEventReader.Read(_events);
        if (os is not { Status: SourceStatus.Ok, Data: { } facts }
            || power.Status != SourceStatus.Ok || servicing.Status != SourceStatus.Ok)
            return null;
        return ConditionsReader.Read(facts, power.Data,
            WindowsUpdateEventReader.InstallTimes(servicing.Data, WindowsUpdateEventReader.IsServicingRelevant), boot);
    }

    /// <summary>"Slower since update/driver X" from the stored boots and events. NoData only when there are no stored boots to judge a slowdown on.</summary>
    public AttributionModel LoadAttribution()
    {
        try
        {
            using var shared = OpenReadOrNull(_sharedPath);
            var boots = shared?.GetBoots() ?? [];
            if (shared is null || boots.Count == 0) return new([], NoData: true);
            var degradations = new DegradationEventReader(new WindowsEventSource()).Read();
            var facts = UpdateDriverAttribution.Build(boots, shared.GetTimelineEvents(), degradations.Status == SourceStatus.Ok ? degradations.Data : []);
            return new AttributionModel([.. facts.Select(Line)], NoData: false);
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return new([], NoData: true);
        }
    }

    private static AttributionLine Line(AttributionFact f) => new(f.AtUtc,
        f.Kind switch { TimelineEventKind.WindowsUpdateInstalled => AttributionCause.WindowsUpdate, TimelineEventKind.DriverInstalled => AttributionCause.Driver, _ => AttributionCause.Other },
        f.Title, MetricKeys.BootSeconds,
        // EvidenceBasis has no Confirmed/Suspected; Windows' own measured cost is Measured, a mere recorded event nearby is never above Estimated.
        f.Label == CauseLabel.Confirmed ? EvidenceBasis.Measured : EvidenceBasis.Estimated);
}
