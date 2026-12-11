using System.Globalization;

namespace Revifox.Core;

/// <summary>
/// cross-domain outcome projection pairing a committed <see cref="AppliedChange"/> with its canonical
/// <see cref="ExperimentV1"/> and score-free three-dimension <see cref="OutcomeV1"/> (<c>State</c>, <c>Stability</c>, <c>Performance</c>)
/// across Compute, Memory, Storage, and Responsiveness benchmark domains.
/// </summary>
public sealed record CrossDomainOutcomeReport(
    AppliedChange Change,
    BenchmarkDomain Domain,
    ExperimentV1 Experiment,
    OutcomeV1 Outcome,
    bool SharedBatchWindow,
    int SamplesRemaining,
    string AttributionLabel,
    string Summary);

/// <summary>
/// cross-domain outcome integrator reusing frozen <see cref="ExperimentV1"/>, <see cref="OutcomeV1"/>,
/// and <see cref="BootExperimentEvaluator.EvaluateExperiment"/> rules across all benchmark domains.
/// Enforces >=3 comparable valid runs per condition, matching workload versions, explicit exclusion of noisy/aborted
/// runs, pending-reboot guards, stability-window adverse signals, and honest batch vs single-target attribution.
/// </summary>
public static class CrossDomainOutcomeEvaluator
{
    public const int DefaultMinSamplesPerCondition = Comparison.MinSamples;
    public const int DefaultStabilityWindowHours = BootExperimentEvaluator.DefaultStabilityWindowHours;

    public static double DefaultPracticalThreshold(BenchmarkDomain domain) => domain switch
    {
        BenchmarkDomain.Compute => 5.0,          // ms
        BenchmarkDomain.Memory => 250.0,         // MiB/s
        BenchmarkDomain.Storage => 25.0,         // MiB/s
        BenchmarkDomain.Responsiveness => 2.0,   // ms (p95)
        _ => 1.0,
    };

    /// <summary>
    /// post-Undo comparison: compares runs collected while the change was active (<c>AppliedAtUtc..RevertedAtUtc</c>)
    /// against runs collected after Undo (<c>&gt; RevertedAtUtc</c>), preserving original baseline history untouched.
    /// </summary>
    public static CrossDomainOutcomeReport EvaluatePostUndoOutcome(
        AppliedChange revertedChange,
        BenchmarkDomain domain,
        IReadOnlyList<BenchmarkRunResult> benchmarkRuns,
        ExperimentEnvironmentV1 environment,
        DateTimeOffset nowUtc,
        int minSamplesPerCondition = DefaultMinSamplesPerCondition)
    {
        ArgumentNullException.ThrowIfNull(revertedChange);
        if (!revertedChange.IsRealCommit || revertedChange.RevertedAtUtc is not { } revertTime
            || revertTime <= revertedChange.AppliedAtUtc || revertTime > nowUtc)
            return EvaluateBenchmarkOutcome(revertedChange, domain, [], environment, nowUtc,
                minSamplesPerCondition: minSamplesPerCondition);

        var postApplyAndPostUndoRuns = benchmarkRuns
            .Where(r => r.ObservedAtUtc >= revertedChange.AppliedAtUtc)
            .ToList();
        var pivot = revertedChange with
        {
            AppliedAtUtc = revertTime,
            State = "Verified",
            RevertedAtUtc = null,
        };
        return EvaluateBenchmarkOutcome(
            pivot, domain, postApplyAndPostUndoRuns, environment, nowUtc,
            allChanges: [pivot], minSamplesPerCondition: minSamplesPerCondition);
    }

    public static CrossDomainOutcomeReport EvaluateBenchmarkOutcome(
        AppliedChange change,
        BenchmarkDomain domain,
        IReadOnlyList<BenchmarkRunResult> benchmarkRuns,
        ExperimentEnvironmentV1 environment,
        DateTimeOffset nowUtc,
        IReadOnlyList<AppliedChange>? allChanges = null,
        IReadOnlyList<string>? adverseSignals = null,
        double? practicalEffectThreshold = null,
        int minSamplesPerCondition = DefaultMinSamplesPerCondition,
        int stabilityWindowHours = DefaultStabilityWindowHours)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(benchmarkRuns);
        ArgumentNullException.ThrowIfNull(environment);

        var state = !change.IsRealCommit ? ExperimentStateStatus.Unknown
            : change.IsReverted ? ExperimentStateStatus.Reverted : MapState(change.State);
        var isReverted = state == ExperimentStateStatus.Reverted;
        var siblings = allChanges ?? [change];

        // Detect shared-batch window (multiple changes applied within 5 minutes) and next distinct treatment cutoff.
        var batchWindow = TimeSpan.FromMinutes(5);
        var batchSiblings = siblings
            .Where(c => Math.Abs((c.AppliedAtUtc - change.AppliedAtUtc).TotalMinutes) <= batchWindow.TotalMinutes)
            .ToList();
        var sharedBatch = batchSiblings.Count > 1;
        var batchEndUtc = batchSiblings.Select(c => c.AppliedAtUtc).Append(change.AppliedAtUtc).Max();

        DateTimeOffset? nextTreatmentCutoff = siblings
            .Where(c => c.AppliedAtUtc > batchEndUtc)
            .Select(c => (DateTimeOffset?)c.AppliedAtUtc)
            .OrderBy(t => t)
            .FirstOrDefault();

        var domainRuns = benchmarkRuns
            .Where(r => r.Domain == domain)
            .OrderBy(r => r.ObservedAtUtc)
            .ToList();

        var duplicateTimes = domainRuns.GroupBy(r => r.ObservedAtUtc.ToUnixTimeMilliseconds())
            .Where(group => group.Skip(1).Any()).Select(group => group.Key).ToHashSet();
        var referenceRun = domainRuns.LastOrDefault(r => r.Status == BenchmarkRunStatus.Completed
            && r.ObservedAtUtc <= nowUtc && r.ObservedAtUtc < change.RevertedAtUtc.GetValueOrDefault(DateTimeOffset.MaxValue)
            && !duplicateTimes.Contains(r.ObservedAtUtc.ToUnixTimeMilliseconds()));
        var targetVersion = referenceRun?.WorkloadVersion ?? DefaultWorkloadVersion(domain);
        var unit = DefaultUnit(domain);
        var direction = IsHigherBetter(domain) ? ComparisonDirection.HigherIsBetter : ComparisonDirection.LowerIsBetter;
        var threshold = practicalEffectThreshold ?? DefaultPracticalThreshold(domain);

        var baseline = new List<ExperimentSampleV1>();
        var postChange = new List<ExperimentSampleV1>();
        var excluded = new List<ExcludedObservationV1>();

        foreach (var run in domainRuns)
        {
            var obsId = $"{domain.ToString().ToLowerInvariant()}:{run.ObservedAtUtc.ToUnixTimeMilliseconds()}";
            var exclusionReason = run.ObservedAtUtc > nowUtc ? "future-observation"
                : duplicateTimes.Contains(run.ObservedAtUtc.ToUnixTimeMilliseconds()) ? "duplicate-observation"
                : change.RevertedAtUtc is { } revertedAt && run.ObservedAtUtc >= revertedAt ? "after-undo"
                : referenceRun is not null && run.Context != referenceRun.Context ? "run-context-mismatch"
                : referenceRun is not null && run.WorkloadVersion == targetVersion
                    && (run.WorkUnitsOrBytes != referenceRun.WorkUnitsOrBytes
                        || run.CacheMode != referenceRun.CacheMode
                        || run.ChecksumHex != referenceRun.ChecksumHex
                        || run.Samples.Count != referenceRun.Samples.Count)
                    && run.Status == BenchmarkRunStatus.Completed ? "workload-configuration-mismatch"
                : null;
            if (exclusionReason is not null)
            {
                excluded.Add(new ExcludedObservationV1
                {
                    ObservedAtUnix = run.ObservedAtUtc.ToUnixTimeSeconds(),
                    Reason = exclusionReason,
                    BootOrSessionId = obsId,
                });
                continue;
            }


            if (!string.Equals(run.WorkloadVersion, targetVersion, StringComparison.Ordinal))
            {
                excluded.Add(new ExcludedObservationV1
                {
                    ObservedAtUnix = run.ObservedAtUtc.ToUnixTimeSeconds(),
                    Reason = $"workload-version-mismatch:{run.WorkloadVersion}",
                    BootOrSessionId = obsId,
                });
                continue;
            }

            if (run.Status != BenchmarkRunStatus.Completed || run.Samples.Count == 0)
            {
                excluded.Add(new ExcludedObservationV1
                {
                    ObservedAtUnix = run.ObservedAtUtc.ToUnixTimeSeconds(),
                    Reason = $"benchmark-status:{run.Status}",
                    BootOrSessionId = obsId,
                });
                continue;
            }

            var value = domain == BenchmarkDomain.Responsiveness ? run.P95Value : run.MedianValue;
            var sample = new ExperimentSampleV1
            {
                ObservedAtUnix = run.ObservedAtUtc.ToUnixTimeSeconds(),
                Value = value,
                Unit = run.Unit,
                BootOrSessionId = obsId,
            };

            if (run.ObservedAtUtc < change.AppliedAtUtc)
            {
                baseline.Add(sample);
            }
            else if (state == ExperimentStateStatus.PendingReboot)
            {
                excluded.Add(new ExcludedObservationV1
                {
                    ObservedAtUnix = run.ObservedAtUtc.ToUnixTimeSeconds(),
                    Reason = "reboot-pending-before-effect",
                    BootOrSessionId = obsId,
                });
            }
            else if (nextTreatmentCutoff.HasValue && run.ObservedAtUtc >= nextTreatmentCutoff.Value)
            {
                excluded.Add(new ExcludedObservationV1
                {
                    ObservedAtUnix = run.ObservedAtUtc.ToUnixTimeSeconds(),
                    Reason = "after-subsequent-change-window",
                    BootOrSessionId = obsId,
                });
            }
            else if (run.ObservedAtUtc >= batchEndUtc
                && state is ExperimentStateStatus.Applied or ExperimentStateStatus.Reverted)
            {
                postChange.Add(sample);
            }
        }

        var receiptIds = batchSiblings
            .Select(c => string.IsNullOrWhiteSpace(c.ChangeId) ? c.EntryId : c.ChangeId!)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var experiment = new ExperimentV1
        {
            SchemaVersion = ExperimentV1.CurrentSchemaVersion,
            ExperimentId = $"exp-{domain.ToString().ToLowerInvariant()}-{(string.IsNullOrWhiteSpace(change.ChangeId) ? change.EntryId : change.ChangeId)}",
            SessionId = string.IsNullOrWhiteSpace(change.ChangeId) ? $"session-{change.AppliedAtUtc.ToUnixTimeSeconds()}" : change.ChangeId!,
            CreatedAtUnix = change.AppliedAtUtc.ToUnixTimeSeconds(),
            WorkloadId = $"meas-01b.{domain.ToString().ToLowerInvariant()}",
            WorkloadVersion = ExtractSemVer(targetVersion),
            PrimaryEndpoint = $"benchmark.{domain.ToString().ToLowerInvariant()}",
            Unit = unit,
            Direction = direction,
            MinSamplesPerCondition = Math.Max(Comparison.MinSamples, minSamplesPerCondition),
            PracticalEffectThreshold = threshold,
            StabilityWindowHours = Math.Max(1, stabilityWindowHours),
            TargetRef = string.IsNullOrWhiteSpace(change.TargetRef) ? change.EntryId : change.TargetRef!,
            ReceiptIds = receiptIds,
            Environment = environment,
            BaselineSamples = baseline,
            PostChangeSamples = postChange,
            ExcludedObservations = excluded,
        };

        // Only claim single-target attribution when no sibling change shares the treatment window.
        var attributionVerified = !sharedBatch && state == ExperimentStateStatus.Applied;
        var outcome = BootExperimentEvaluator.EvaluateExperiment(
            experiment: experiment,
            state: state,
            appliedAtUtc: change.AppliedAtUtc,
            nowUtc: nowUtc,
            adverseSignals: adverseSignals,
            attributionVerified: attributionVerified,
            isReverted: isReverted);

        var remaining = Math.Max(0, experiment.MinSamplesPerCondition - outcome.ValidAfterCount);
        var attributionLabel = sharedBatch ? "batch" : "target";
        var summary = BuildSummary(domain, outcome, sharedBatch, remaining, unit);

        return new CrossDomainOutcomeReport(
            Change: change,
            Domain: domain,
            Experiment: experiment,
            Outcome: outcome,
            SharedBatchWindow: sharedBatch,
            SamplesRemaining: remaining,
            AttributionLabel: attributionLabel,
            Summary: summary);
    }

    private static ExperimentStateStatus MapState(string? raw) => raw?.Trim().ToLowerInvariant() switch
    {
        "verified" or "applied" => ExperimentStateStatus.Applied,
        "rebootpending" or "pendingreboot" => ExperimentStateStatus.PendingReboot,
        "reverted" => ExperimentStateStatus.Reverted,
        "conflict" => ExperimentStateStatus.Conflict,
        "failed" => ExperimentStateStatus.Failed,
        _ => ExperimentStateStatus.Applied,
    };

    private static bool IsHigherBetter(BenchmarkDomain domain) =>
        domain is BenchmarkDomain.Memory or BenchmarkDomain.Storage;

    private static string DefaultUnit(BenchmarkDomain domain) =>
        IsHigherBetter(domain) ? "MiB/s" : "ms";

    private static string ExtractSemVer(string raw)
    {
        var slash = raw.LastIndexOf('/');
        var candidate = slash >= 0 && slash + 1 < raw.Length ? raw[(slash + 1)..] : raw;
        return SemanticVersion.TryParse(candidate, out _) ? candidate : "1.1.0";
    }

    private static string DefaultWorkloadVersion(BenchmarkDomain domain) => domain switch
    {
        BenchmarkDomain.Compute => "meas-01b-c/1.1.0",
        BenchmarkDomain.Memory => "meas-01b-m/1.1.0",
        BenchmarkDomain.Storage => "meas-01b-s/1.1.0",
        BenchmarkDomain.Responsiveness => "meas-01b-u/1.1.0",
        _ => "1.1.0",
    };

    private static string BuildSummary(BenchmarkDomain domain, OutcomeV1 outcome, bool sharedBatch, int remaining, string unit)
    {
        var scope = sharedBatch ? "batch" : "single target";
        if (outcome.State == ExperimentStateStatus.PendingReboot)
            return $"{domain}: waiting for reboot before measuring post-change effect ({scope}).";
        if (outcome.State == ExperimentStateStatus.Reverted)
            return $"{domain}: change reverted; previous state restored.";
        if (outcome.Performance == ExperimentPerformanceStatus.Pending)
            return $"{domain}: pending ({outcome.ValidAfterCount}/{outcome.ValidAfterCount + remaining} post-change runs, {remaining} remaining; {scope}).";
        var deltaText = outcome.Delta.HasValue ? outcome.Delta.Value.ToString("+0.0;-0.0;0.0", CultureInfo.InvariantCulture) + " " + unit : "n/a";
        return $"{domain}: {outcome.Performance} ({deltaText}, stability={outcome.Stability}, attribution={scope}).";
    }
}
