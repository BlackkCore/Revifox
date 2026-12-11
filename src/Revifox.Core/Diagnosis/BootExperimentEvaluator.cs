using System.Globalization;
using System.Text.RegularExpressions;

namespace Revifox.Core;

/// <summary>
/// Predeclared experimental configuration for comparable cold-boot readiness evaluation.
/// Preserves the canonical minimums (3 comparable boots per condition, 1,500 ms practical benefit threshold,
/// 72-hour stability window) and versioned workload identity.
/// </summary>
public sealed record BootExperimentConfig
{
    public const string DefaultWorkloadId = "meas-01a.startup-boot";
    public const string DefaultWorkloadVersion = "1.0.0";
    public const string DefaultPrimaryEndpoint = "boot.readiness";
    public const string UnitMs = "ms";

    public static readonly BootExperimentConfig Default = new();

    public string WorkloadId { get; init; } = DefaultWorkloadId;
    public string WorkloadVersion { get; init; } = DefaultWorkloadVersion;
    public string PrimaryEndpoint { get; init; } = DefaultPrimaryEndpoint;
    public int MinSamplesPerCondition { get; init; } = Comparison.MinSamples;
    public double PracticalEffectThresholdMs { get; init; } = BootExperimentEvaluator.DefaultPracticalBenefitThresholdMs;
    public int StabilityWindowHours { get; init; } = BootExperimentEvaluator.DefaultStabilityWindowHours;
    public int MaxWindowSamples { get; init; } = StepChangeOptions.DefaultWindowSize;
}

/// <summary>
/// Evaluated report for one real committed change, pairing the canonical <see cref="ExperimentV1"/>
/// envelope and score-free three-dimension <see cref="OutcomeV1"/> with UI-ready metadata.
/// </summary>
public sealed record BootExperimentReport(
    AppliedChange Change,
    ExperimentV1 Experiment,
    OutcomeV1 Outcome,
    ComparisonResult Comparison,
    IReadOnlyList<string> ConditionWarnings,
    bool SharedBatchWindow,
    int BootsRemaining,
    string? SummaryReason);

/// <summary>
/// Deterministic comparable-boot evaluator.
/// Enforces >=3 comparable cold boots per condition, noise + practical benefit threshold (1,500 ms),
/// consistent direction, condition matching, servicing exclusion, non-overlapping treatment windows,
/// independent state/stability/performance dimensions, and honest target vs batch attribution.
/// Never fabricates improvements or upgrades inconclusive/pending data.
/// </summary>
public static partial class BootExperimentEvaluator
{
    public const double DefaultPracticalBenefitThresholdMs = 1_500.0;
    public const double DefaultPracticalBenefitThresholdSeconds = DefaultPracticalBenefitThresholdMs / 1000.0;
    public const int DefaultStabilityWindowHours = 72;

    [GeneratedRegex(@"[^A-Za-z0-9._:-]+")]
    private static partial Regex NonTokenCharsRegex();

    /// <summary>
    /// Evaluates a frozen <see cref="ExperimentV1"/> into a canonical <see cref="OutcomeV1"/> separating
    /// state, stability and performance independently.
    /// </summary>
    public static OutcomeV1 EvaluateExperiment(
        ExperimentV1 experiment,
        ExperimentStateStatus state,
        DateTimeOffset appliedAtUtc,
        DateTimeOffset nowUtc,
        IReadOnlyList<string>? adverseSignals = null,
        bool attributionVerified = false,
        bool isReverted = false,
        IReadOnlyList<string>? conditionWarnings = null)
    {
        ArgumentNullException.ThrowIfNull(experiment);
        if (!ExperimentCodec.Validate(experiment, out var error))
            throw new ArgumentException("Invalid ExperimentV1: " + error, nameof(experiment));

        var signals = adverseSignals?.Where(s => !string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.Ordinal).Take(64).ToList() ?? [];
        var warnings = conditionWarnings ?? [];

        var stability = DetermineStability(state, appliedAtUtc, nowUtc, experiment.StabilityWindowHours, signals, isReverted);
        var beforeSamples = experiment.BaselineSamples
            .Select(s => new ComparisonSample(DateTimeOffset.FromUnixTimeSeconds(s.ObservedAtUnix), s.Value, s.Unit, null))
            .ToList();
        var afterSamples = experiment.PostChangeSamples
            .Select(s => new ComparisonSample(DateTimeOffset.FromUnixTimeSeconds(s.ObservedAtUnix), s.Value, s.Unit, null))
            .ToList();

        var validBefore = beforeSamples.Count;
        var validAfter = afterSamples.Count;
        var excludedCount = experiment.ExcludedObservations.Count;

        if (validAfter < experiment.MinSamplesPerCondition)
        {
            var perf = isReverted || state == ExperimentStateStatus.Reverted
                ? ExperimentPerformanceStatus.Inconclusive
                : ExperimentPerformanceStatus.Pending;
            return new OutcomeV1
            {
                SchemaVersion = OutcomeV1.CurrentSchemaVersion,
                ExperimentId = experiment.ExperimentId,
                State = state,
                Stability = stability,
                Performance = perf,
                ValidBeforeCount = validBefore,
                ValidAfterCount = validAfter,
                ExcludedCount = excludedCount,
                BeforeMedian = validBefore > 0 ? Stats.Median(beforeSamples.Select(s => s.Value).ToList()) : null,
                AfterMedian = validAfter > 0 ? Stats.Median(afterSamples.Select(s => s.Value).ToList()) : null,
                BeforeSpread = validBefore >= 2 ? Stats.Spread(beforeSamples.Select(s => s.Value).ToList()) : null,
                AfterSpread = validAfter >= 2 ? Stats.Spread(afterSamples.Select(s => s.Value).ToList()) : null,
                Delta = null,
                AttributionVerified = attributionVerified,
                AdverseSignals = signals,
            };
        }

        if (validBefore < experiment.MinSamplesPerCondition || warnings.Count > 0)
        {
            var bMed = validBefore > 0 ? Stats.Median(beforeSamples.Select(s => s.Value).ToList()) : null;
            var aMed = Stats.Median(afterSamples.Select(s => s.Value).ToList());
            return new OutcomeV1
            {
                SchemaVersion = OutcomeV1.CurrentSchemaVersion,
                ExperimentId = experiment.ExperimentId,
                State = state,
                Stability = stability,
                Performance = ExperimentPerformanceStatus.Inconclusive,
                ValidBeforeCount = validBefore,
                ValidAfterCount = validAfter,
                ExcludedCount = excludedCount,
                BeforeMedian = bMed,
                AfterMedian = aMed,
                BeforeSpread = validBefore >= 2 ? Stats.Spread(beforeSamples.Select(s => s.Value).ToList()) : null,
                AfterSpread = Stats.Spread(afterSamples.Select(s => s.Value).ToList()),
                Delta = bMed.HasValue && aMed.HasValue ? aMed.Value - bMed.Value : null,
                AttributionVerified = attributionVerified,
                AdverseSignals = signals,
            };
        }

        var cmp = Comparison.Compare(
            beforeSamples,
            afterSamples,
            experiment.Direction,
            MeasurementKind.Measured,
            experiment.PracticalEffectThreshold);

        var performance = MapPerformance(cmp, experiment.Direction, afterSamples);

        return new OutcomeV1
        {
            SchemaVersion = OutcomeV1.CurrentSchemaVersion,
            ExperimentId = experiment.ExperimentId,
            State = state,
            Stability = stability,
            Performance = performance,
            ValidBeforeCount = validBefore,
            ValidAfterCount = validAfter,
            ExcludedCount = excludedCount,
            BeforeMedian = cmp.BeforeMedian,
            AfterMedian = cmp.AfterMedian,
            BeforeSpread = cmp.BeforeSpread,
            AfterSpread = cmp.AfterSpread,
            Delta = cmp.Delta,
            AttributionVerified = attributionVerified,
            AdverseSignals = signals,
        };
    }

    /// <summary>
    /// Evaluates all real committed changes against stored boots, servicing installs, and optional startup observations.
    /// Dry-run rows are dropped first and never produce an experiment or outcome.
    /// </summary>
    public static IReadOnlyList<BootExperimentReport> EvaluateChanges(
        IReadOnlyList<AppliedChange> changes,
        IReadOnlyList<BootRecord> boots,
        IEnumerable<DateTimeOffset> servicingInstallTimesUtc,
        IReadOnlyList<StartupObservationRecord>? startupObservations = null,
        DateTimeOffset? nowUtc = null,
        ExperimentEnvironmentV1? environment = null,
        BootExperimentConfig? config = null,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? adverseSignalsByChangeKey = null)
    {
        ArgumentNullException.ThrowIfNull(changes);
        ArgumentNullException.ThrowIfNull(boots);
        ArgumentNullException.ThrowIfNull(servicingInstallTimesUtc);

        var cfg = config ?? BootExperimentConfig.Default;
        var minSamples = Math.Max(Comparison.MinSamples, cfg.MinSamplesPerCondition);
        var now = (nowUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var real = changes.Where(c => c.IsRealCommit).OrderBy(c => c.AppliedAtUtc).ToList();
        if (real.Count == 0) return [];

        var updates = servicingInstallTimesUtc.ToArray();
        var obs = startupObservations ?? [];
        var obsByBootTime = BuildObservationLookup(obs);

        var batchCounts = real
            .GroupBy(BatchWindowKey, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        var reports = new List<BootExperimentReport>(real.Count);
        foreach (var change in real)
        {
            var nextWindowEnd = real
                .Where(x => x.AppliedAtUtc > change.AppliedAtUtc
                    && (string.IsNullOrEmpty(change.BatchId) || !string.Equals(x.BatchId, change.BatchId, StringComparison.Ordinal)))
                .Select(x => x.AppliedAtUtc)
                .DefaultIfEmpty(DateTimeOffset.MaxValue)
                .Min();
            if (change.RevertedAtUtc is { } rev && rev < nextWindowEnd)
                nextWindowEnd = rev;

            var sharedBatch = batchCounts.GetValueOrDefault(BatchWindowKey(change), 1) > 1;
            var excluded = new List<ExcludedObservationV1>();
            var beforeCandidates = new List<(BootRecord Boot, string? Context, string BootId)>();
            var afterCandidates = new List<(BootRecord Boot, string? Context, string BootId)>();
            var seenBootTimes = new HashSet<long>();

            foreach (var boot in boots.OrderBy(b => b.BootTimeUtc))
            {
                var unix = boot.BootTimeUtc.ToUnixTimeSeconds();
                var bootId = $"boot:{boot.BootTimeUtc.ToUnixTimeMilliseconds()}:{boot.Type}";

                if (!seenBootTimes.Add(boot.BootTimeUtc.ToUnixTimeMilliseconds()))
                {
                    AddExcluded(excluded, unix, "duplicate-boot", bootId);
                    continue;
                }
                if (boot.Type != BootType.Cold)
                {
                    AddExcluded(excluded, unix, "non-cold-boot", bootId);
                    continue;
                }
                if (boot.TotalMs is not > 0)
                {
                    AddExcluded(excluded, unix, "missing-readiness-timing", bootId);
                    continue;
                }
                if (ServicingRule.OverlapsBoot(updates, boot.BootTimeUtc))
                {
                    AddExcluded(excluded, unix, "update-servicing-overlap", bootId);
                    continue;
                }

                var context = obsByBootTime.TryGetValue(boot.BootTimeUtc.ToUnixTimeMilliseconds(), out var ctx) ? ctx : null;

                if (boot.BootTimeUtc < change.AppliedAtUtc)
                {
                    beforeCandidates.Add((boot, context, bootId));
                }
                else if (boot.BootTimeUtc > change.AppliedAtUtc && boot.BootTimeUtc < nextWindowEnd)
                {
                    afterCandidates.Add((boot, context, bootId));
                }
            }

            // Determine the baseline comparability context from the newest baseline boot that carries one.
            var baselineWindow = beforeCandidates.TakeLast(cfg.MaxWindowSamples).ToList();
            var baselineContext = baselineWindow.LastOrDefault(x => !string.IsNullOrWhiteSpace(x.Context)).Context;
            var conditionWarnings = new List<string>();

            var validBefore = new List<ExperimentSampleV1>();
            foreach (var item in baselineWindow)
            {
                if (baselineContext is not null && item.Context is not null && !string.Equals(item.Context, baselineContext, StringComparison.Ordinal))
                {
                    AddExcluded(excluded, item.Boot.BootTimeUtc.ToUnixTimeSeconds(), "mismatched-baseline-context", item.BootId);
                    continue;
                }
                validBefore.Add(new ExperimentSampleV1
                {
                    ObservedAtUnix = Math.Max(1, item.Boot.BootTimeUtc.ToUnixTimeSeconds()),
                    Value = item.Boot.TotalMs!.Value,
                    Unit = BootExperimentConfig.UnitMs,
                    BootOrSessionId = item.BootId,
                });
            }

            var validAfter = new List<ExperimentSampleV1>();
            var mismatchedAfter = 0;
            foreach (var item in afterCandidates)
            {
                if (validAfter.Count >= cfg.MaxWindowSamples) break;
                if (baselineContext is not null && item.Context is not null && !string.Equals(item.Context, baselineContext, StringComparison.Ordinal))
                {
                    mismatchedAfter++;
                    AddExcluded(excluded, item.Boot.BootTimeUtc.ToUnixTimeSeconds(), "mismatched-comparable-context", item.BootId);
                    continue;
                }
                validAfter.Add(new ExperimentSampleV1
                {
                    ObservedAtUnix = Math.Max(1, item.Boot.BootTimeUtc.ToUnixTimeSeconds()),
                    Value = item.Boot.TotalMs!.Value,
                    Unit = BootExperimentConfig.UnitMs,
                    BootOrSessionId = item.BootId,
                });
            }

            if (mismatchedAfter > 0 && validAfter.Count < minSamples)
                conditionWarnings.Add($"Excluded {mismatchedAfter} post-change boot(s) whose power, OS build, or workload context did not match the baseline.");

            var env = environment ?? DefaultEnvironment();
            var receiptId = SanitizeToken(change.ChangeId ?? change.EntryId, "receipt");
            var sessionId = SanitizeToken(change.BatchId ?? $"session-{change.AppliedAtUtc.ToUnixTimeSeconds()}", "session");
            var experimentId = SanitizeToken($"exp-{sessionId}-{change.EntryId}", "exp");
            var targetRef = !string.IsNullOrWhiteSpace(change.TargetRef) ? change.TargetRef! : change.EntryId;

            var experiment = new ExperimentV1
            {
                SchemaVersion = ExperimentV1.CurrentSchemaVersion,
                ExperimentId = experimentId,
                SessionId = sessionId,
                CreatedAtUnix = Math.Max(1, change.AppliedAtUtc.ToUnixTimeSeconds()),
                WorkloadId = cfg.WorkloadId,
                WorkloadVersion = cfg.WorkloadVersion,
                PrimaryEndpoint = cfg.PrimaryEndpoint,
                Unit = BootExperimentConfig.UnitMs,
                Direction = ComparisonDirection.LowerIsBetter,
                MinSamplesPerCondition = minSamples,
                PracticalEffectThreshold = cfg.PracticalEffectThresholdMs,
                StabilityWindowHours = cfg.StabilityWindowHours,
                TargetRef = targetRef.Length <= 160 ? targetRef : targetRef[..160],
                ReceiptIds = [receiptId],
                Environment = env,
                BaselineSamples = validBefore,
                PostChangeSamples = validAfter,
                ExcludedObservations = excluded.Take(ExperimentCodec.MaxSamplesPerSeries).ToList(),
            };

            var state = ParseState(change);
            var attributionVerified = !sharedBatch && HasVerifiedTargetAttribution(change, obs);
            var signals = ResolveAdverseSignals(change, state, adverseSignalsByChangeKey);

            var outcome = EvaluateExperiment(
                experiment,
                state,
                change.AppliedAtUtc,
                now,
                signals,
                attributionVerified,
                change.IsReverted,
                conditionWarnings);

            var secondsBefore = validBefore.Select(s => new ComparisonSample(DateTimeOffset.FromUnixTimeSeconds(s.ObservedAtUnix), s.Value / 1000.0, "s", null)).ToList();
            var secondsAfter = validAfter.Select(s => new ComparisonSample(DateTimeOffset.FromUnixTimeSeconds(s.ObservedAtUnix), s.Value / 1000.0, "s", null)).ToList();
            var cmpSeconds = Comparison.Compare(secondsBefore, secondsAfter, ComparisonDirection.LowerIsBetter, MeasurementKind.Measured, cfg.PracticalEffectThresholdMs / 1000.0);

            var remaining = Math.Max(0, minSamples - validAfter.Count);
            var summaryReason = BuildSummaryReason(outcome, remaining, sharedBatch, cfg.PracticalEffectThresholdMs, conditionWarnings);

            reports.Add(new BootExperimentReport(change, experiment, outcome, cmpSeconds, conditionWarnings, sharedBatch, remaining, summaryReason));
        }

        return reports;
    }

    private static ExperimentPerformanceStatus MapPerformance(
        ComparisonResult cmp,
        ComparisonDirection direction,
        IReadOnlyList<ComparisonSample> afterSamples)
    {
        if (cmp.Outcome == ComparisonOutcome.NotEnoughData || cmp.BeforeMedian is null)
            return ExperimentPerformanceStatus.Inconclusive;

        if (cmp.Outcome == ComparisonOutcome.NoMeasurableChange)
            return ExperimentPerformanceStatus.NoMeasurableChange;

        var bMed = cmp.BeforeMedian.Value;
        var lowerIsBetter = direction == ComparisonDirection.LowerIsBetter;

        if (cmp.Outcome == ComparisonOutcome.Improved)
        {
            // Require consistent direction across post-change samples relative to the baseline median.
            var consistent = lowerIsBetter
                ? afterSamples.All(s => s.Value < bMed)
                : afterSamples.All(s => s.Value > bMed);
            return consistent ? ExperimentPerformanceStatus.Improved : ExperimentPerformanceStatus.Inconclusive;
        }

        if (cmp.Outcome == ComparisonOutcome.Regressed)
        {
            var consistent = lowerIsBetter
                ? afterSamples.All(s => s.Value > bMed)
                : afterSamples.All(s => s.Value < bMed);
            return consistent ? ExperimentPerformanceStatus.Regressed : ExperimentPerformanceStatus.Inconclusive;
        }

        return ExperimentPerformanceStatus.NoMeasurableChange;
    }

    private static ExperimentStabilityStatus DetermineStability(
        ExperimentStateStatus state,
        DateTimeOffset appliedAtUtc,
        DateTimeOffset nowUtc,
        int stabilityWindowHours,
        IReadOnlyList<string> adverseSignals,
        bool isReverted)
    {
        if (adverseSignals.Count > 0 || state is ExperimentStateStatus.Conflict or ExperimentStateStatus.Failed)
            return ExperimentStabilityStatus.AdverseSignal;
        if (isReverted || state == ExperimentStateStatus.Reverted)
            return ExperimentStabilityStatus.Unknown;
        if (nowUtc < appliedAtUtc.AddHours(stabilityWindowHours))
            return ExperimentStabilityStatus.PendingWindow;
        return ExperimentStabilityStatus.Stable;
    }

    private static ExperimentStateStatus ParseState(AppliedChange change)
    {
        if (change.IsReverted) return ExperimentStateStatus.Reverted;
        return change.State switch
        {
            "Verified" or "Kept" => ExperimentStateStatus.Applied,
            "Conflict" => ExperimentStateStatus.Conflict,
            "Reverted" => ExperimentStateStatus.Reverted,
            "PendingReboot" => ExperimentStateStatus.PendingReboot,
            "Failed" or "VerifyFailed" => ExperimentStateStatus.Failed,
            _ => ExperimentStateStatus.Applied,
        };
    }

    private static bool HasVerifiedTargetAttribution(AppliedChange change, IReadOnlyList<StartupObservationRecord> observations)
    {
        if (observations.Count == 0) return false;
        var targetRef = change.TargetRef;
        return observations.Any(o =>
            o.LaunchMatched
            && o.Quality == EvidenceQuality.Measured
            && !string.IsNullOrWhiteSpace(o.ComparableContext)
            && o.ObservedAtUtc <= change.AppliedAtUtc
            && MatchesTarget(o.TargetRef, targetRef, change.EntryId));
    }

    private static bool MatchesTarget(string observationTargetRef, string? changeTargetRef, string entryId)
    {
        if (!string.IsNullOrWhiteSpace(changeTargetRef))
        {
            if (string.Equals(observationTargetRef, changeTargetRef, StringComparison.OrdinalIgnoreCase))
                return true;
            if (string.Equals(StartupTargetToken.BoundTargetId(observationTargetRef), changeTargetRef, StringComparison.OrdinalIgnoreCase))
                return true;
            if (StartupTargetToken.ScopeOf(observationTargetRef) is { } scope
                && string.Equals(StartupTargetToken.For(scope, changeTargetRef), observationTargetRef, StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }
        return observationTargetRef.Contains(entryId, StringComparison.OrdinalIgnoreCase);
    }

    private static IReadOnlyList<string> ResolveAdverseSignals(
        AppliedChange change,
        ExperimentStateStatus state,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? map)
    {
        var list = new List<string>();
        if (state == ExperimentStateStatus.Conflict)
            list.Add("external-state-conflict");
        else if (state == ExperimentStateStatus.Failed)
            list.Add("apply-or-verify-failed");

        if (map is not null)
        {
            if (change.ChangeId is not null && map.TryGetValue(change.ChangeId, out var byChange))
                list.AddRange(byChange);
            if (map.TryGetValue(change.EntryId, out var byEntry))
                list.AddRange(byEntry);
        }
        return list.Where(s => !string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.Ordinal).ToList();
    }

    private static Dictionary<long, string> BuildObservationLookup(IReadOnlyList<StartupObservationRecord> observations)
    {
        var map = new Dictionary<long, string>();
        foreach (var o in observations)
        {
            if (string.IsNullOrWhiteSpace(o.ComparableContext) || string.IsNullOrWhiteSpace(o.BootId)) continue;
            // BootId format from StartupDiscoveryCollector: "boot:{unixMs}:{BootType}"
            var parts = o.BootId.Split(':');
            if (parts.Length >= 2 && long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var bootMs))
                map.TryAdd(bootMs, o.ComparableContext);
        }
        return map;
    }

    private static void AddExcluded(List<ExcludedObservationV1> excluded, long unix, string reason, string bootId)
    {
        if (excluded.Count >= ExperimentCodec.MaxSamplesPerSeries) return;
        excluded.Add(new ExcludedObservationV1
        {
            ObservedAtUnix = Math.Max(1, unix),
            Reason = reason,
            BootOrSessionId = bootId,
        });
    }

    private static string BatchWindowKey(AppliedChange c) =>
        !string.IsNullOrWhiteSpace(c.BatchId)
            ? "batch:" + c.BatchId
            : "at:" + c.AppliedAtUtc.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);

    private static string SanitizeToken(string? raw, string fallbackPrefix)
    {
        var cleaned = NonTokenCharsRegex().Replace(raw ?? "", "-").Trim('-');
        if (string.IsNullOrEmpty(cleaned) || !char.IsLetterOrDigit(cleaned[0]))
            cleaned = $"{fallbackPrefix}-{cleaned}";
        return cleaned.Length <= 128 ? cleaned : cleaned[..128];
    }

    private static ExperimentEnvironmentV1 DefaultEnvironment() => new()
    {
        OsBuild = 26200,
        Edition = "Unknown",
        Architecture = "Unknown",
        BootType = nameof(BootType.Cold),
        PowerSource = "Unknown",
        UserSidHash = "unknown",
        ServicingPending = false,
    };

    private static string? BuildSummaryReason(
        OutcomeV1 outcome,
        int remaining,
        bool sharedBatch,
        double thresholdMs,
        IReadOnlyList<string> conditionWarnings)
    {
        if (outcome.Performance == ExperimentPerformanceStatus.Pending)
            return $"Pending {remaining} more comparable cold boot(s) (minimum {Comparison.MinSamples} required; threshold {thresholdMs:F0} ms).";
        if (conditionWarnings.Count > 0)
            return string.Join(" ", conditionWarnings);
        if (sharedBatch)
            return "Multiple changes share this boot window; measured outcome is attributed at batch scope.";
        if (outcome.Performance == ExperimentPerformanceStatus.NoMeasurableChange)
            return $"Observed change did not exceed both measurement noise and the {thresholdMs:F0} ms practical benefit threshold.";
        if (outcome.Performance == ExperimentPerformanceStatus.Inconclusive)
            return "Insufficient comparable baseline/post-change samples or inconsistent direction across boots.";
        return null;
    }
}
