using Revifox.Core;

namespace Revifox.Core.Tests.Diagnosis;

public sealed class MeasurementContractTests
{
    private static ExperimentEnvironmentV1 Env => new()
    {
        OsBuild = 26100,
        Edition = "Pro",
        Architecture = "X64",
        BootType = "ColdBoot",
        PowerSource = "Ac",
        UserSidHash = "sid:test",
        ServicingPending = false,
    };

    private static FrameCaptureReport ValidCapture(string id, DateTimeOffset at, double onePctLow) =>
        new(
            id, at, "2.6.1", CaptureQualityStatus.Valid, 65.0, 0, 4000, ["Hardware: Independent Flip"],
            Presented: new FrameSeriesSummary(4000, 0, 0, 0, 0, 120.0, onePctLow, 8.2, 10.5, 13.0, 0.0),
            Displayed: new FrameSeriesSummary(4000, 0, 0, 0, 0, 120.0, onePctLow, 8.2, 10.5, 13.0, 0.0),
            Reason: "ok");

    [Fact]
    public void T_MEAS_01C_excludes_driver_resolution_and_preset_mismatches_before_evaluating_experiment()
    {
        var appliedAt = new DateTimeOffset(2026, 12, 7, 1, 0, 0, TimeSpan.Zero);
        var change = new AppliedChange("disable-game-dvr", "Disable Game DVR", appliedAt, ApplyMode.Committed, ChangeId: "c1", State: "Verified");
        var ctx = new GameCaptureContext("fp:game", "2560x1440", "preset:high", "32.0.15.6603");

        var captures = new[]
        {
            new GameCaptureWithContext(ValidCapture("b1", appliedAt.AddMinutes(-30), 70), ctx),
            new GameCaptureWithContext(ValidCapture("b2", appliedAt.AddMinutes(-20), 71), ctx),
            new GameCaptureWithContext(ValidCapture("b3", appliedAt.AddMinutes(-10), 70), ctx),
            // Mismatched driver version & resolution must be excluded
            new GameCaptureWithContext(ValidCapture("bad-drv", appliedAt.AddMinutes(5), 95), ctx with { GpuDriverVersion = "32.0.15.7000" }),
            new GameCaptureWithContext(ValidCapture("bad-res", appliedAt.AddMinutes(10), 99), ctx with { ResolutionKey = "1920x1080" }),
            new GameCaptureWithContext(ValidCapture("a1", appliedAt.AddMinutes(20), 78), ctx),
            new GameCaptureWithContext(ValidCapture("a2", appliedAt.AddMinutes(30), 79), ctx),
            new GameCaptureWithContext(ValidCapture("a3", appliedAt.AddMinutes(40), 78), ctx),
        };

        var (report, mismatches) = GameExperimentEvaluator.EvaluateWithContext(change, captures, ctx, Env, appliedAt.AddHours(2));
        Assert.Equal(2, mismatches.Count);
        Assert.Equal(ExperimentPerformanceStatus.Improved, report.Outcome.Performance);
    }

    [Fact]
    public void T_MEAS_02_post_undo_comparison_measures_recovery_and_excludes_stale_workload_versions()
    {
        var appliedAt = new DateTimeOffset(2026, 12, 7, 1, 0, 0, TimeSpan.Zero);
        var revertedAt = appliedAt.AddHours(2);
        var revertedChange = new AppliedChange("chg-1", "Test Change", appliedAt, ApplyMode.Committed, RevertedAtUtc: revertedAt, ChangeId: "c1", State: "Reverted");

        static BenchmarkRunResult Run(DateTimeOffset at, double ms, string ver = "meas-01b-c/1.1.0") =>
            new(BenchmarkDomain.Compute, ver, BenchmarkRunStatus.Completed, at, [ms, ms, ms], ms, ms, 0.0, 0.0, "ms", false, 256, "abc", null, null, "ok");

        var runs = new[]
        {
            // Stale workload version from v1.0.0 must be excluded
            Run(appliedAt.AddMinutes(10), 500.0, "meas-01b-c/1.0.0"),
            // While applied (regressed to ~200 ms)
            Run(appliedAt.AddMinutes(20), 200.0),
            Run(appliedAt.AddMinutes(30), 201.0),
            Run(appliedAt.AddMinutes(40), 199.0),
            // After Undo (recovered back to ~150 ms — lower is better -> Improved after Undo!)
            Run(revertedAt.AddMinutes(10), 150.0),
            Run(revertedAt.AddMinutes(20), 149.0),
            Run(revertedAt.AddMinutes(30), 151.0),
        };

        var report = CrossDomainOutcomeEvaluator.EvaluatePostUndoOutcome(revertedChange, BenchmarkDomain.Compute, runs, Env, revertedAt.AddHours(1));
        Assert.Equal(ExperimentPerformanceStatus.Improved, report.Outcome.Performance);
        Assert.Contains(report.Experiment.ExcludedObservations, e => e.Reason.Contains("workload-version-mismatch", StringComparison.Ordinal));
    }
}
