namespace Revifox.Core;

public sealed class BootExperimentEvaluatorTests
{
    private static readonly DateTimeOffset Day0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Applied = Day0.AddDays(5).AddHours(12);
    private const string BaselineContext = "ctx-ac-balanced-26200-v1";
    private const string MismatchedContext = "ctx-dc-saver-26200-v1";

    private static IReadOnlyList<BootRecord> ColdBoots(int firstDay, params int[] totalMs) =>
        totalMs.Select((ms, i) => new BootRecord(Day0.AddDays(firstDay + i), BootType.Cold, ms, null, null, null)).ToList();

    private static StartupObservationRecord MatchedObservation(DateTimeOffset bootTime, string targetRef, string context = BaselineContext) =>
        new(
            RunAtUtc: bootTime.AddSeconds(45),
            BootId: $"boot:{bootTime.ToUnixTimeMilliseconds()}:Cold",
            LogonSessionId: "0000000000001234",
            BootType: BootType.Cold,
            OwnerPseudoKey: "owner-a",
            TargetRef: targetRef,
            CommandFingerprint: "cmd-fp-1",
            ObservedAtUtc: bootTime.AddSeconds(45),
            WindowMs: 60_000,
            ReadinessMs: 25_000,
            ReadinessSource: "Diagnostics-Performance/100",
            CpuMs: 950,
            ReadBytes: 12L * 1024 * 1024,
            WriteBytes: 4096,
            LaunchMatched: true,
            ProcessCreationUtc: bootTime.AddSeconds(12),
            Quality: EvidenceQuality.Measured,
            ComparableContext: context);

    [Fact]
    public void Confirmed_improvement_requires_three_comparable_boots_exceeding_noise_and_1500ms_threshold()
    {
        var token = StartupTargetToken.For(RunScope.CurrentUser, "HeavyTrayHelper");
        var boundId = StartupTargetToken.BoundTargetId(token);
        var before = ColdBoots(0, 26_000, 26_200, 25_900);
        var after = ColdBoots(6, 23_800, 23_900, 23_700);
        var obs = before.Select(b => MatchedObservation(b.BootTimeUtc, token))
            .Concat(after.Select(b => MatchedObservation(b.BootTimeUtc, token)))
            .ToList();
        var change = new AppliedChange("disable-discovered-startup-item", "Disable HeavyTrayHelper", Applied, ApplyMode.Committed,
            BatchId: "batch-1", ChangeId: "chg-1", State: "Verified", TargetRef: boundId);

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], [.. before, .. after], [], obs, nowUtc: Applied.AddHours(96)));

        Assert.True(ExperimentCodec.Validate(report.Experiment, out var expErr), expErr);
        Assert.True(ExperimentCodec.Validate(report.Outcome, out var outErr), outErr);
        Assert.Equal(ExperimentStateStatus.Applied, report.Outcome.State);
        Assert.Equal(ExperimentStabilityStatus.Stable, report.Outcome.Stability);
        Assert.Equal(ExperimentPerformanceStatus.Improved, report.Outcome.Performance);
        Assert.Equal(3, report.Outcome.ValidBeforeCount);
        Assert.Equal(3, report.Outcome.ValidAfterCount);
        Assert.Equal(0, report.Outcome.ExcludedCount);
        Assert.Equal(0, report.BootsRemaining);
        Assert.True(report.Outcome.AttributionVerified);
        Assert.False(report.SharedBatchWindow);
        Assert.True(report.Outcome.Delta <= -1_500.0);
    }

    [Fact]
    public void Sub_threshold_improvement_below_1500ms_is_no_measurable_change()
    {
        var before = ColdBoots(0, 25_000, 25_100, 24_900);
        var after = ColdBoots(6, 24_000, 24_100, 23_900); // 1,000 ms faster, spread 200 ms, below 1,500 ms practical threshold
        var change = new AppliedChange("disable-spotify-startup", "Disable Spotify", Applied, ApplyMode.Committed, BatchId: "b1", ChangeId: "c1", State: "Verified");

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], [.. before, .. after], [], nowUtc: Applied.AddHours(80)));
        Assert.Equal(ExperimentPerformanceStatus.NoMeasurableChange, report.Outcome.Performance);
        Assert.Equal(ComparisonOutcome.NoMeasurableChange, report.Comparison.Outcome);

        // ChangeMeasurement default also enforces the 1.5 s practical threshold.
        var measured = Assert.Single(ChangeMeasurement.Measure([change], [.. before, .. after], []));
        Assert.False(measured.IsPending);
        Assert.Equal(ComparisonOutcome.NoMeasurableChange, measured.Result!.Outcome);
    }

    [Fact]
    public void Large_median_delta_inside_baseline_noise_spread_is_no_measurable_change()
    {
        var before = ColdBoots(0, 22_000, 26_000, 30_000); // median 26,000, spread 8,000
        var after = ColdBoots(6, 23_000, 23_500, 24_000);  // delta -2,500 ms (< spread 8,000 ms)
        var change = new AppliedChange("disable-spotify-startup", "Disable Spotify", Applied, ApplyMode.Committed, BatchId: "b1", ChangeId: "c1", State: "Verified");

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], [.. before, .. after], [], nowUtc: Applied.AddHours(80)));
        Assert.Equal(ExperimentPerformanceStatus.NoMeasurableChange, report.Outcome.Performance);
    }

    [Fact]
    public void Inconsistent_direction_across_post_change_boots_is_inconclusive()
    {
        var before = ColdBoots(0, 26_000, 26_100, 25_900); // median 26,000, spread 200
        var after = ColdBoots(6, 23_500, 23_600, 26_500);  // median 23,600 (-2,400 ms), but one boot regressed above baseline median
        var change = new AppliedChange("disable-spotify-startup", "Disable Spotify", Applied, ApplyMode.Committed, BatchId: "b1", ChangeId: "c1", State: "Verified");

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], [.. before, .. after], [], nowUtc: Applied.AddHours(80)));
        Assert.Equal(ExperimentPerformanceStatus.Inconclusive, report.Outcome.Performance);
    }

    [Fact]
    public void Consistent_regression_beyond_noise_and_threshold_is_regressed()
    {
        var before = ColdBoots(0, 24_000, 24_100, 23_900);
        var after = ColdBoots(6, 26_200, 26_300, 26_100);
        var change = new AppliedChange("disable-spotify-startup", "Disable Spotify", Applied, ApplyMode.Committed, BatchId: "b1", ChangeId: "c1", State: "Verified");

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], [.. before, .. after], [], nowUtc: Applied.AddHours(80)));
        Assert.Equal(ExperimentPerformanceStatus.Regressed, report.Outcome.Performance);
        Assert.True(report.Comparison.IsRegression);
    }

    [Fact]
    public void Fewer_than_three_post_change_boots_stays_pending_with_remaining_count()
    {
        var before = ColdBoots(0, 26_000, 26_200, 25_900);
        var after = ColdBoots(6, 22_000, 22_100);
        var change = new AppliedChange("disable-spotify-startup", "Disable Spotify", Applied, ApplyMode.Committed, BatchId: "b1", ChangeId: "c1", State: "Verified");

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], [.. before, .. after], [], nowUtc: Applied.AddHours(24)));
        Assert.Equal(ExperimentPerformanceStatus.Pending, report.Outcome.Performance);
        Assert.Equal(ExperimentStabilityStatus.PendingWindow, report.Outcome.Stability);
        Assert.Equal(2, report.Outcome.ValidAfterCount);
        Assert.Equal(1, report.BootsRemaining);
    }

    [Fact]
    public void Reverted_before_three_boots_is_inconclusive_not_pending_forever()
    {
        var before = ColdBoots(0, 26_000, 26_200, 25_900);
        var after = ColdBoots(6, 22_000);
        var change = new AppliedChange("disable-spotify-startup", "Disable Spotify", Applied, ApplyMode.Committed,
            RevertedAtUtc: Day0.AddDays(7), BatchId: "b1", ChangeId: "c1", State: "Reverted");

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], [.. before, .. after], [], nowUtc: Day0.AddDays(10)));
        Assert.Equal(ExperimentStateStatus.Reverted, report.Outcome.State);
        Assert.Equal(ExperimentStabilityStatus.Unknown, report.Outcome.Stability);
        Assert.Equal(ExperimentPerformanceStatus.Inconclusive, report.Outcome.Performance);
    }

    [Fact]
    public void Fewer_than_three_baseline_boots_is_inconclusive_even_with_three_after_boots()
    {
        var before = ColdBoots(0, 26_000, 26_200);
        var after = ColdBoots(6, 22_000, 22_100, 21_900);
        var change = new AppliedChange("disable-spotify-startup", "Disable Spotify", Applied, ApplyMode.Committed, BatchId: "b1", ChangeId: "c1", State: "Verified");

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], [.. before, .. after], [], nowUtc: Applied.AddHours(80)));
        Assert.Equal(ExperimentPerformanceStatus.Inconclusive, report.Outcome.Performance);
        Assert.Equal(2, report.Outcome.ValidBeforeCount);
    }

    [Fact]
    public void Non_cold_servicing_missing_duplicate_and_mismatched_context_boots_are_excluded_transparently()
    {
        var token = StartupTargetToken.For(RunScope.CurrentUser, "HeavyTrayHelper");
        var before = ColdBoots(0, 26_000, 26_100, 25_900);
        var afterValid = ColdBoots(6, 23_500, 23_600); // only 2 matched cold boots
        var mismatchedAfter = new BootRecord(Day0.AddDays(8), BootType.Cold, 23_400, null, null, null);
        var fastStartupBoot = new BootRecord(Day0.AddDays(9), BootType.FastStartup, 14_000, null, null, null);
        var servicingBoot = new BootRecord(Day0.AddDays(10), BootType.Cold, 35_000, null, null, null);
        var missingTiming = new BootRecord(Day0.AddDays(11), BootType.Cold, null, null, null, null);
        var duplicateBoot = afterValid[0];

        var obs = before.Concat(afterValid).Select(b => MatchedObservation(b.BootTimeUtc, token, BaselineContext))
            .Append(MatchedObservation(mismatchedAfter.BootTimeUtc, token, MismatchedContext))
            .ToList();

        var change = new AppliedChange("disable-discovered-startup-item", "Disable HeavyTrayHelper", Applied, ApplyMode.Committed,
            BatchId: "b1", ChangeId: "c1", State: "Verified", TargetRef: StartupTargetToken.BoundTargetId(token));

        var allBoots = before.Concat(afterValid).Concat([mismatchedAfter, fastStartupBoot, servicingBoot, missingTiming, duplicateBoot]).ToList();
        var servicingInstall = servicingBoot.BootTimeUtc.AddMinutes(-30);

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges([change], allBoots, [servicingInstall], obs, nowUtc: Applied.AddHours(200)));

        Assert.Equal(ExperimentPerformanceStatus.Pending, report.Outcome.Performance);
        Assert.Equal(2, report.Outcome.ValidAfterCount);
        Assert.Equal(1, report.BootsRemaining);
        Assert.Equal(5, report.Outcome.ExcludedCount);
        Assert.Contains(report.Experiment.ExcludedObservations, e => e.Reason == "non-cold-boot");
        Assert.Contains(report.Experiment.ExcludedObservations, e => e.Reason == "update-servicing-overlap");
        Assert.Contains(report.Experiment.ExcludedObservations, e => e.Reason == "missing-readiness-timing");
        Assert.Contains(report.Experiment.ExcludedObservations, e => e.Reason == "duplicate-boot");
        Assert.Contains(report.Experiment.ExcludedObservations, e => e.Reason == "mismatched-comparable-context");
        Assert.NotEmpty(report.ConditionWarnings);
    }

    [Fact]
    public void Unrelated_target_and_shared_batch_do_not_claim_verified_individual_attribution()
    {
        var observedTarget = StartupTargetToken.For(RunScope.CurrentUser, "HeavyTrayHelper");
        var unrelatedTarget = StartupTargetToken.For(RunScope.CurrentUser, "UnrelatedApp");
        var before = ColdBoots(0, 26_000, 26_200, 25_900);
        var after = ColdBoots(6, 23_500, 23_600, 23_400);
        var obs = before.Select(b => MatchedObservation(b.BootTimeUtc, observedTarget)).ToList();

        var unrelatedChange = new AppliedChange("disable-discovered-startup-item", "Disable UnrelatedApp", Applied, ApplyMode.Committed,
            BatchId: "b-single", ChangeId: "c-unrel", State: "Verified", TargetRef: StartupTargetToken.BoundTargetId(unrelatedTarget));
        var unrelatedReport = Assert.Single(BootExperimentEvaluator.EvaluateChanges([unrelatedChange], [.. before, .. after], [], obs, nowUtc: Applied.AddHours(80)));
        Assert.False(unrelatedReport.Outcome.AttributionVerified);

        var batchA = new AppliedChange("entry-a", "A", Applied, ApplyMode.Committed, BatchId: "b-shared", ChangeId: "c-a", State: "Verified", TargetRef: StartupTargetToken.BoundTargetId(observedTarget));
        var batchB = new AppliedChange("entry-b", "B", Applied, ApplyMode.Committed, BatchId: "b-shared", ChangeId: "c-b", State: "Verified", TargetRef: StartupTargetToken.BoundTargetId(unrelatedTarget));
        var batchReports = BootExperimentEvaluator.EvaluateChanges([batchA, batchB], [.. before, .. after], [], obs, nowUtc: Applied.AddHours(80));
        Assert.All(batchReports, r =>
        {
            Assert.True(r.SharedBatchWindow);
            Assert.False(r.Outcome.AttributionVerified);
        });
    }

    [Fact]
    public void Adverse_stability_signals_and_dry_run_exclusions_are_enforced_independently()
    {
        var before = ColdBoots(0, 26_000, 26_200, 25_900);
        var after = ColdBoots(6, 23_500, 23_600, 23_400);
        var dryRun = new AppliedChange("dry-entry", "Dry", Applied, ApplyMode.DryRun);
        var conflictChange = new AppliedChange("real-entry", "Real", Applied, ApplyMode.Committed, BatchId: "b1", ChangeId: "c-conflict", State: "Conflict");

        var report = Assert.Single(BootExperimentEvaluator.EvaluateChanges(
            [dryRun, conflictChange],
            [.. before, .. after],
            [],
            nowUtc: Applied.AddHours(96),
            adverseSignalsByChangeKey: new Dictionary<string, IReadOnlyList<string>> { ["c-conflict"] = ["app-crash-observed"] }));

        Assert.Equal("real-entry", report.Change.EntryId);
        Assert.Equal(ExperimentStateStatus.Conflict, report.Outcome.State);
        Assert.Equal(ExperimentStabilityStatus.AdverseSignal, report.Outcome.Stability);
        Assert.Equal(ExperimentPerformanceStatus.Improved, report.Outcome.Performance);
        Assert.Contains("external-state-conflict", report.Outcome.AdverseSignals);
        Assert.Contains("app-crash-observed", report.Outcome.AdverseSignals);
    }
}
