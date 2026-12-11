using System.Globalization;
using System.Text;
using Revifox.Core;
using Xunit;

namespace Revifox.Core.Tests.Gaming;

public sealed class FrameMetricsAndGameExperimentTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 5, 18, 0, 0, TimeSpan.Zero);

    private static readonly ExperimentEnvironmentV1 Env = new()
    {
        OsBuild = 26100,
        Edition = "Pro",
        Architecture = "X64",
        BootType = "Cold",
        PowerSource = "AC",
        UserSidHash = "gamer-hash-01",
        ServicingPending = false,
    };

    [Fact]
    public void PresentMonCsvParser_and_FrameMetricsEvaluator_compute_exact_formulas_and_separate_presented_displayed_and_frame_types()
    {
        // Build a deterministic 100-frame trace after 5s warmup spanning 60s (frame times: 98 frames @ 10ms, 1 @ 40ms, 1 @ 50ms -> dropped).
        var sb = new StringBuilder();
        sb.AppendLine("Application,ProcessID,SwapChainAddress,PresentMode,TimeInSeconds,FrameTime,DisplayedTime,CPUBusy,GPUBusy,Dropped,FrameType");
        // Warmup frame at t=0.0 (trimmed out).
        sb.AppendLine("game.exe,4200,0x1000,Hardware: Independent Flip,0.0,16.6,16.6,4.0,9.0,0,Application");

        for (var i = 0; i < 100; i++)
        {
            var t = 5.0 + (i * (60.0 / 99.0));
            var ft = i == 98 ? 40.0 : i == 99 ? 50.0 : 10.0;
            var dropped = i == 99 ? 1 : 0;
            var disp = dropped == 1 ? "NA" : (ft + 1.0).ToString("F1", CultureInfo.InvariantCulture);
            var ftype = i switch { 0 => "Generated", 1 => "Repeated", 2 => "NA", _ => "Application" };
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
                $"game.exe,4200,0x1000,Hardware: Independent Flip,{t:F4},{ft:F1},{disp},3.5,8.2,{dropped},{ftype}"));
        }

        var samples = PresentMonCsvParser.Parse(sb.ToString());
        Assert.Equal(101, samples.Count);
        Assert.Null(samples[^1].DisplayedTimeMs); // Dropped frame NEVER zero-filled!

        var report = FrameMetricsEvaluator.Evaluate(
            "cap-1", T0, "2.6.1", samples, lostEventCount: 0,
            new FrameMetricsOptions { MinDurationSeconds = 59.0, WarmupSeconds = 5.0, MinValidFrames = 50, SpikeThresholdMs = 33.33 });

        Assert.Equal(CaptureQualityStatus.Valid, report.Quality);
        Assert.False(report.IncludesKernelDpcIsrLatency);
        Assert.NotNull(report.Presented);
        Assert.NotNull(report.Displayed);

        // Presented: 98*10 + 40 + 50 = 1070 ms / 100 = 10.7 ms -> Mean FPS = 1000 / 10.7 = 93.4579...
        // 1% low: ceil(0.01 * 100) = 1 largest interval = 50 ms -> 1000 / 50 = 20.0 FPS.
        Assert.Equal(100, report.Presented!.ValidFrameCount);
        Assert.Equal(1, report.Presented.DroppedFrameCount);
        Assert.Equal(1, report.Presented.GeneratedFrameCount);
        Assert.Equal(1, report.Presented.RepeatedFrameCount);
        Assert.Equal(1, report.Presented.UnknownFrameTypeCount);
        Assert.Equal(1000.0 / 10.7, report.Presented.MeanFps, 2);
        Assert.Equal(20.0, report.Presented.OnePercentLowFps, 2);
        Assert.Equal(2.0, report.Presented.SpikesPerMinute, 1);

        // Displayed: 99 non-dropped frames (dropped 50ms excluded, not zero-filled).
        Assert.Equal(99, report.Displayed!.ValidFrameCount);
        Assert.Equal(0, report.Displayed.DroppedFrameCount);
    }

    [Fact]
    public void FrameMetricsEvaluator_marks_trace_loss_short_capture_and_mixed_stream_as_inconclusive()
    {
        var baseSamples = Enumerable.Range(0, 100)
            .Select(i => new PresentMonFrameSample(5.0 + i * 0.65, 1000, "0x1", "Flip", 10.0, 10.0, 3.0, 7.0, false, FrameKind.ApplicationRendered))
            .ToList();

        var lossy = FrameMetricsEvaluator.Evaluate("cap-loss", T0, "2.6.1", baseSamples, lostEventCount: 5,
            new FrameMetricsOptions { MinValidFrames = 50, WarmupSeconds = 0 });
        Assert.Equal(CaptureQualityStatus.InconclusiveTraceLoss, lossy.Quality);
        Assert.Null(lossy.Presented);

        var shortCap = FrameMetricsEvaluator.Evaluate("cap-short", T0, "2.6.1", baseSamples.Take(10).ToList(),
            options: new FrameMetricsOptions { MinDurationSeconds = 60.0, MinValidFrames = 5, WarmupSeconds = 0 });
        Assert.Equal(CaptureQualityStatus.InconclusiveShortCapture, shortCap.Quality);

        var mixedSamples = baseSamples.ToList();
        mixedSamples[50] = mixedSamples[50] with { ProcessId = 2000 };
        var mixed = FrameMetricsEvaluator.Evaluate("cap-mixed", T0, "2.6.1", mixedSamples,
            options: new FrameMetricsOptions { MinValidFrames = 50, WarmupSeconds = 0 });
        Assert.Equal(CaptureQualityStatus.InconclusiveMixedStream, mixed.Quality);
    }

    [Fact]
    public void GameExperimentEvaluator_distinguishes_Improved_ValidNull_Regressed_and_excludes_inconclusive_captures()
    {
        var change = new AppliedChange("entry.game.1", "Scoped GPU preference", T0, ApplyMode.Committed, ChangeId: "g-1", State: "Verified", TargetRef: "game:demo");

        // 1. Improved 1% low FPS (+12 FPS across 3 valid before/after runs) + 1 inconclusive excluded.
        var improvedCaps = new[]
        {
            MakeCapture("b1", T0.AddHours(-6), onePctLow: 70.0),
            MakeCapture("b2", T0.AddHours(-4), onePctLow: 71.0),
            MakeCapture("b3", T0.AddHours(-2), onePctLow: 69.5),
            MakeCapture("bad", T0.AddHours(-1), onePctLow: 20.0, CaptureQualityStatus.InconclusiveTraceLoss),
            MakeCapture("a1", T0.AddHours(2), onePctLow: 82.0),
            MakeCapture("a2", T0.AddHours(4), onePctLow: 83.0),
            MakeCapture("a3", T0.AddHours(6), onePctLow: 81.5),
        };
        var imp = GameExperimentEvaluator.Evaluate(change, improvedCaps, Env, T0.AddHours(80));
        Assert.Equal(ExperimentPerformanceStatus.Improved, imp.Outcome.Performance);
        Assert.Equal(ExperimentStabilityStatus.Stable, imp.Outcome.Stability);
        Assert.Equal(1, imp.Outcome.ExcludedCount);

        // 2. Valid null (difference < 3.0 FPS practical threshold).
        var nullCaps = new[]
        {
            MakeCapture("b1", T0.AddHours(-6), onePctLow: 70.0),
            MakeCapture("b2", T0.AddHours(-4), onePctLow: 70.5),
            MakeCapture("b3", T0.AddHours(-2), onePctLow: 69.8),
            MakeCapture("a1", T0.AddHours(2), onePctLow: 70.2),
            MakeCapture("a2", T0.AddHours(4), onePctLow: 70.6),
            MakeCapture("a3", T0.AddHours(6), onePctLow: 70.1),
        };
        var validNull = GameExperimentEvaluator.Evaluate(change, nullCaps, Env, T0.AddHours(80));
        Assert.Equal(ExperimentPerformanceStatus.NoMeasurableChange, validNull.Outcome.Performance);

        // 3. Regressed P99 frame time (lower is better; increased from 12 ms to 24 ms).
        var regCaps = new[]
        {
            MakeCapture("b1", T0.AddHours(-6), p99Ms: 12.0),
            MakeCapture("b2", T0.AddHours(-4), p99Ms: 12.2),
            MakeCapture("b3", T0.AddHours(-2), p99Ms: 11.9),
            MakeCapture("a1", T0.AddHours(2), p99Ms: 24.0),
            MakeCapture("a2", T0.AddHours(4), p99Ms: 25.1),
            MakeCapture("a3", T0.AddHours(6), p99Ms: 23.8),
        };
        var reg = GameExperimentEvaluator.Evaluate(change, regCaps, Env, T0.AddHours(80), GameExperimentEndpoint.P99FrameTimeMs, practicalEffectThreshold: 2.0);
        Assert.Equal(ExperimentPerformanceStatus.Regressed, reg.Outcome.Performance);
    }

    private static FrameCaptureReport MakeCapture(
        string id,
        DateTimeOffset atUtc,
        double onePctLow = 70.0,
        CaptureQualityStatus quality = CaptureQualityStatus.Valid,
        double p99Ms = 14.0) =>
        new(
            CaptureId: id,
            ObservedAtUtc: atUtc,
            CaptureToolVersion: "2.6.1",
            Quality: quality,
            CaptureDurationSeconds: 60.0,
            LostEventCount: quality == CaptureQualityStatus.Valid ? 0 : 25,
            TotalEventCount: 3600,
            ObservedPresentModes: ["Hardware: Independent Flip"],
            Presented: quality == CaptureQualityStatus.Valid
                ? new FrameSeriesSummary(3600, 0, 0, 0, 0, onePctLow + 20.0, onePctLow, 10.0, 12.5, p99Ms, 0.5)
                : null,
            Displayed: null,
            Reason: "fixture");
}
