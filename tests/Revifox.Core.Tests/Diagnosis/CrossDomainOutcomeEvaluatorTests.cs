using Revifox.Core;
using Xunit;

namespace Revifox.Core.Tests.Diagnosis;

public sealed class CrossDomainOutcomeEvaluatorTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);

    private static readonly ExperimentEnvironmentV1 Env = new()
    {
        OsBuild = 26100,
        Edition = "Pro",
        Architecture = "X64",
        BootType = "Cold",
        PowerSource = "AC",
        UserSidHash = "user-hash-01",
        ServicingPending = false,
    };

    [Fact]
    public void Post_undo_compares_runs_only_with_matching_device_and_platform()
    {
        var domain = BenchmarkDomain.Storage;
        var context = new BenchmarkRunContext(Env, "platform", "system-disk");
        var change = new AppliedChange("entry.a", "Change", T0, ApplyMode.Committed,
            RevertedAtUtc: T0.AddHours(3), State: "Reverted");
        var active = MakeRun(domain, T0.AddHours(1), 200, "MiB/s", true) with { Context = context };
        var reverted = active with { ObservedAtUtc = T0.AddHours(4) };
        var differentDevice = active with { ObservedAtUtc = T0.AddHours(2), Context = context with { DeviceFingerprint = "other-disk" } };
        var report = CrossDomainOutcomeEvaluator.EvaluatePostUndoOutcome(change, domain,
            [active, differentDevice, reverted], Env, T0.AddHours(5));

        Assert.Single(report.Experiment.BaselineSamples);
        Assert.Single(report.Experiment.PostChangeSamples);
        Assert.Equal("run-context-mismatch", Assert.Single(report.Experiment.ExcludedObservations).Reason);
    }

    [Fact]
    public void Mismatched_duplicate_future_and_post_undo_runs_do_not_count_as_treated_observations()
    {
        var change = new AppliedChange("entry.a", "Change", T0, ApplyMode.Committed,
            RevertedAtUtc: T0.AddHours(4), State: "Reverted");
        var domain = BenchmarkDomain.Compute;
        var before = MakeRun(domain, T0.AddHours(-2), 40, "ms", false);
        var after = MakeRun(domain, T0.AddHours(3), 20, "ms", false);
        var duplicate = after with { ObservedAtUtc = T0.AddHours(2) };
        var report = CrossDomainOutcomeEvaluator.EvaluateBenchmarkOutcome(change, domain,
            [before, before with { ObservedAtUtc = T0.AddHours(-1), WorkUnitsOrBytes = 512 }, duplicate, duplicate,
                after, after with { ObservedAtUtc = T0.AddHours(5) },
                after with { ObservedAtUtc = T0.AddHours(7) }], Env, T0.AddHours(6));

        Assert.Single(report.Experiment.BaselineSamples);
        Assert.Single(report.Experiment.PostChangeSamples);
        Assert.Equal(5, report.Experiment.ExcludedObservations.Count);
    }

    [Fact]
    public void Missing_undo_receipt_does_not_create_a_comparison_pivot()
    {
        var change = new AppliedChange("entry.a", "Change", T0, ApplyMode.Committed, State: "Verified");
        var domain = BenchmarkDomain.Compute;
        var now = T0.AddHours(6);
        var run = MakeRun(domain, now, 20, "ms", false);
        var report = CrossDomainOutcomeEvaluator.EvaluatePostUndoOutcome(change, domain, [run], Env, now);

        Assert.Empty(report.Experiment.PostChangeSamples);
        Assert.False(report.Outcome.AttributionVerified && report.Outcome.ValidAfterCount > 0);
    }

    [Fact]
    public void MemoryThroughput_with_3_comparable_before_and_after_runs_reports_Improved_and_Stable()
    {
        var change = new AppliedChange("entry.mem.1", "Memory tweak", T0, ApplyMode.Committed, ChangeId: "chg-1", State: "Verified", TargetRef: "target:mem");
        var runs = new[]
        {
            MakeRun(BenchmarkDomain.Memory, T0.AddHours(-6), 12000, "MiB/s", true),
            MakeRun(BenchmarkDomain.Memory, T0.AddHours(-4), 12100, "MiB/s", true),
            MakeRun(BenchmarkDomain.Memory, T0.AddHours(-2), 11950, "MiB/s", true),
            MakeRun(BenchmarkDomain.Memory, T0.AddHours(2), 13400, "MiB/s", true),
            MakeRun(BenchmarkDomain.Memory, T0.AddHours(4), 13550, "MiB/s", true),
            MakeRun(BenchmarkDomain.Memory, T0.AddHours(6), 13480, "MiB/s", true),
        };

        var report = CrossDomainOutcomeEvaluator.EvaluateBenchmarkOutcome(
            change, BenchmarkDomain.Memory, runs, Env, T0.AddHours(80));

        Assert.Equal(ExperimentStateStatus.Applied, report.Outcome.State);
        Assert.Equal(ExperimentStabilityStatus.Stable, report.Outcome.Stability);
        Assert.Equal(ExperimentPerformanceStatus.Improved, report.Outcome.Performance);
        Assert.True(report.Outcome.AttributionVerified);
        Assert.False(report.SharedBatchWindow);
        Assert.Equal("target", report.AttributionLabel);
        Assert.Equal(0, report.SamplesRemaining);
    }

    [Fact]
    public void ResponsivenessRegression_with_adverse_signal_reports_Regressed_and_AdverseSignal()
    {
        var change = new AppliedChange("entry.ui.1", "UI tweak", T0, ApplyMode.Committed, ChangeId: "chg-2", State: "Verified", TargetRef: "target:ui");
        var runs = new[]
        {
            MakeRun(BenchmarkDomain.Responsiveness, T0.AddHours(-6), 12.0, "ms", false),
            MakeRun(BenchmarkDomain.Responsiveness, T0.AddHours(-4), 12.4, "ms", false),
            MakeRun(BenchmarkDomain.Responsiveness, T0.AddHours(-2), 11.8, "ms", false),
            MakeRun(BenchmarkDomain.Responsiveness, T0.AddHours(2), 22.0, "ms", false),
            MakeRun(BenchmarkDomain.Responsiveness, T0.AddHours(4), 23.1, "ms", false),
            MakeRun(BenchmarkDomain.Responsiveness, T0.AddHours(6), 21.8, "ms", false),
        };

        var report = CrossDomainOutcomeEvaluator.EvaluateBenchmarkOutcome(
            change, BenchmarkDomain.Responsiveness, runs, Env, T0.AddHours(8),
            adverseSignals: ["BugCheck 0x00000116"]);

        Assert.Equal(ExperimentStateStatus.Applied, report.Outcome.State);
        Assert.Equal(ExperimentStabilityStatus.AdverseSignal, report.Outcome.Stability);
        Assert.Equal(ExperimentPerformanceStatus.Regressed, report.Outcome.Performance);
        Assert.Single(report.Outcome.AdverseSignals);
    }

    [Fact]
    public void PendingReboot_and_NoisyRuns_are_excluded_and_keep_performance_Pending()
    {
        var change = new AppliedChange("entry.svc.1", "Service tweak", T0, ApplyMode.Committed, ChangeId: "chg-3", State: "RebootPending", TargetRef: "target:svc");
        var runs = new[]
        {
            MakeRun(BenchmarkDomain.Compute, T0.AddHours(-5), 40.0, "ms", false),
            MakeRun(BenchmarkDomain.Compute, T0.AddHours(-4), 41.0, "ms", false),
            MakeRun(BenchmarkDomain.Compute, T0.AddHours(-3), 39.5, "ms", false),
            MakeRun(BenchmarkDomain.Compute, T0.AddHours(-1), 40.0, "ms", false, BenchmarkRunStatus.HighNoiseInconclusive),
            MakeRun(BenchmarkDomain.Compute, T0.AddHours(1), 30.0, "ms", false),
            MakeRun(BenchmarkDomain.Compute, T0.AddHours(2), 29.0, "ms", false),
            MakeRun(BenchmarkDomain.Compute, T0.AddHours(3), 30.5, "ms", false),
        };

        var report = CrossDomainOutcomeEvaluator.EvaluateBenchmarkOutcome(
            change, BenchmarkDomain.Compute, runs, Env, T0.AddHours(4));

        Assert.Equal(ExperimentStateStatus.PendingReboot, report.Outcome.State);
        Assert.Equal(ExperimentPerformanceStatus.Pending, report.Outcome.Performance);
        Assert.Equal(0, report.Outcome.ValidAfterCount);
        Assert.Equal(4, report.Outcome.ExcludedCount); // 1 noisy + 3 pre-reboot
        Assert.Equal(3, report.SamplesRemaining);
    }

    [Fact]
    public void SharedBatchWindow_attributes_to_batch_not_single_target()
    {
        var c1 = new AppliedChange("entry.a", "Change A", T0, ApplyMode.Committed, ChangeId: "chg-a", State: "Verified", TargetRef: "target:a");
        var c2 = new AppliedChange("entry.b", "Change B", T0.AddMinutes(1), ApplyMode.Committed, ChangeId: "chg-b", State: "Verified", TargetRef: "target:b");
        var runs = new[]
        {
            MakeRun(BenchmarkDomain.Storage, T0.AddHours(-6), 500, "MiB/s", true),
            MakeRun(BenchmarkDomain.Storage, T0.AddHours(-4), 510, "MiB/s", true),
            MakeRun(BenchmarkDomain.Storage, T0.AddHours(-2), 495, "MiB/s", true),
            MakeRun(BenchmarkDomain.Storage, T0.AddHours(2), 620, "MiB/s", true),
            MakeRun(BenchmarkDomain.Storage, T0.AddHours(4), 630, "MiB/s", true),
            MakeRun(BenchmarkDomain.Storage, T0.AddHours(6), 625, "MiB/s", true),
        };

        var report = CrossDomainOutcomeEvaluator.EvaluateBenchmarkOutcome(
            c1, BenchmarkDomain.Storage, runs, Env, T0.AddHours(80), allChanges: [c1, c2]);

        Assert.True(report.SharedBatchWindow);
        Assert.Equal("batch", report.AttributionLabel);
        Assert.False(report.Outcome.AttributionVerified);
        Assert.Equal(2, report.Experiment.ReceiptIds.Count);
        Assert.Equal(ExperimentPerformanceStatus.Improved, report.Outcome.Performance);
    }

    private static BenchmarkRunResult MakeRun(
        BenchmarkDomain domain,
        DateTimeOffset atUtc,
        double value,
        string unit,
        bool higherIsBetter,
        BenchmarkRunStatus status = BenchmarkRunStatus.Completed) =>
        new(
            Domain: domain,
            WorkloadVersion: domain switch
            {
                BenchmarkDomain.Compute => "meas-01b-c/1.1.0",
                BenchmarkDomain.Memory => "meas-01b-m/1.1.0",
                BenchmarkDomain.Storage => "meas-01b-s/1.1.0",
                _ => "meas-01b-u/1.1.0",
            },
            Status: status,
            ObservedAtUtc: atUtc,
            Samples: status == BenchmarkRunStatus.Completed ? [value, value, value] : [],
            MedianValue: value,
            P95Value: value,
            Spread: 0.1,
            CoefficientOfVariation: 0.01,
            Unit: unit,
            HigherIsBetter: higherIsBetter,
            WorkUnitsOrBytes: 1024,
            ChecksumHex: "abc",
            CacheMode: "test",
            CaptureOverheadMs: domain == BenchmarkDomain.Responsiveness ? 0.02 : null,
            Reason: "test");
}
