namespace Revifox.Core;

/// <summary>
/// Deterministic frame-metric evaluator.
/// Separates Presented vs Displayed intervals, separates ApplicationRendered vs Generated vs Repeated vs Unknown
/// frame types, computes Mean FPS, 1% low FPS, p50/p95/p99 frame times, and spikes/minute, and classifies
/// lossy, mixed-stream, short, or low-frame captures as Inconclusive rather than zero-filling.
/// </summary>
public static class FrameMetricsEvaluator
{
    public static FrameCaptureReport Evaluate(
        string captureId,
        DateTimeOffset observedAtUtc,
        string captureToolVersion,
        IReadOnlyList<PresentMonFrameSample> rawSamples,
        int lostEventCount = 0,
        FrameMetricsOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(rawSamples);
        var opts = options ?? new FrameMetricsOptions();
        var totalEvents = rawSamples.Count + Math.Max(0, lostEventCount);

        if (totalEvents > 0 && lostEventCount > 0 && ((double)lostEventCount / totalEvents) > opts.MaxLostEventRatio)
        {
            return Inconclusive(captureId, observedAtUtc, captureToolVersion, CaptureQualityStatus.InconclusiveTraceLoss,
                0, lostEventCount, totalEvents, [],
                $"Trace event loss ({lostEventCount}/{totalEvents}) exceeded tolerance ({opts.MaxLostEventRatio:P1}).");
        }

        if (rawSamples.Count == 0)
        {
            return Inconclusive(captureId, observedAtUtc, captureToolVersion, CaptureQualityStatus.InconclusiveInsufficientFrames,
                0, lostEventCount, totalEvents, [], "No frame samples were captured.");
        }

        var ordered = rawSamples.OrderBy(s => s.TimeInSeconds).ToList();
        var startTime = ordered[0].TimeInSeconds;
        var trimmed = ordered.Where(s => s.TimeInSeconds >= startTime + opts.WarmupSeconds).ToList();
        if (trimmed.Count < 2)
        {
            return Inconclusive(captureId, observedAtUtc, captureToolVersion, CaptureQualityStatus.InconclusiveShortCapture,
                0, lostEventCount, totalEvents, [], "Capture did not exceed warm-up window.");
        }

        var durationSec = trimmed[^1].TimeInSeconds - trimmed[0].TimeInSeconds;
        var modes = trimmed.Select(s => s.PresentMode).Where(m => !string.IsNullOrWhiteSpace(m)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        if (opts.RequireSingleProcessAndSwapChain)
        {
            var pids = trimmed.Select(s => s.ProcessId).Distinct().Count();
            var swaps = trimmed.Select(s => s.SwapChainAddress).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (pids > 1 || swaps > 1)
            {
                return Inconclusive(captureId, observedAtUtc, captureToolVersion, CaptureQualityStatus.InconclusiveMixedStream,
                    durationSec, lostEventCount, totalEvents, modes,
                    $"Mixed stream detected ({pids} process(es), {swaps} swap chain(s)); capture marked inconclusive.");
            }
        }

        if (durationSec < opts.MinDurationSeconds)
        {
            return Inconclusive(captureId, observedAtUtc, captureToolVersion, CaptureQualityStatus.InconclusiveShortCapture,
                durationSec, lostEventCount, totalEvents, modes,
                $"Capture duration ({durationSec:F1} s) is below minimum ({opts.MinDurationSeconds:F1} s).");
        }

        var validPresented = trimmed.Where(s => s.FrameTimeMs > 0 && double.IsFinite(s.FrameTimeMs)).ToList();
        if (validPresented.Count < opts.MinValidFrames)
        {
            return Inconclusive(captureId, observedAtUtc, captureToolVersion, CaptureQualityStatus.InconclusiveInsufficientFrames,
                durationSec, lostEventCount, totalEvents, modes,
                $"Valid frame count ({validPresented.Count}) is below minimum ({opts.MinValidFrames}).");
        }

        var presentedSummary = ComputeSeries(
            intervalsMs: validPresented.Select(s => s.FrameTimeMs).ToArray(),
            samples: trimmed,
            durationSec: durationSec,
            spikeThresholdMs: opts.SpikeThresholdMs);

        // Displayed series excludes dropped/missing displayed intervals (NEVER zero-filled).
        var validDisplayed = trimmed.Where(s => !s.Dropped && s.DisplayedTimeMs is > 0 && double.IsFinite(s.DisplayedTimeMs.Value)).ToList();
        FrameSeriesSummary? displayedSummary = validDisplayed.Count > 0
            ? ComputeSeries(
                intervalsMs: validDisplayed.Select(s => s.DisplayedTimeMs!.Value).ToArray(),
                samples: validDisplayed,
                durationSec: durationSec,
                spikeThresholdMs: opts.SpikeThresholdMs)
            : null;

        return new FrameCaptureReport(
            CaptureId: captureId,
            ObservedAtUtc: observedAtUtc,
            CaptureToolVersion: captureToolVersion,
            Quality: CaptureQualityStatus.Valid,
            CaptureDurationSeconds: durationSec,
            LostEventCount: lostEventCount,
            TotalEventCount: totalEvents,
            ObservedPresentModes: modes,
            Presented: presentedSummary,
            Displayed: displayedSummary,
            Reason: $"Valid capture: {validPresented.Count} presented frames over {durationSec:F1} s (Mean={presentedSummary.MeanFps:F1} FPS, 1% low={presentedSummary.OnePercentLowFps:F1} FPS).");
    }

    private static FrameSeriesSummary ComputeSeries(
        double[] intervalsMs,
        IReadOnlyList<PresentMonFrameSample> samples,
        double durationSec,
        double spikeThresholdMs)
    {
        Array.Sort(intervalsMs);
        var n = intervalsMs.Length;
        var meanMs = intervalsMs.Average();
        var meanFps = meanMs > 1e-9 ? 1000.0 / meanMs : 0.0;

        // 1% low = 1000 / arithmetic mean of the largest ceil(0.01 * N) valid intervals.
        var tailCount = Math.Max(1, (int)Math.Ceiling(0.01 * n));
        var tailSum = 0.0;
        for (var i = n - tailCount; i < n; i++)
            tailSum += intervalsMs[i];
        var tailMeanMs = tailSum / tailCount;
        var onePercentLowFps = tailMeanMs > 1e-9 ? 1000.0 / tailMeanMs : 0.0;

        var spikes = intervalsMs.Count(v => v > spikeThresholdMs);
        var spikesPerMin = durationSec > 1e-9 ? spikes / (durationSec / 60.0) : 0.0;

        return new FrameSeriesSummary(
            ValidFrameCount: n,
            DroppedFrameCount: samples.Count(s => s.Dropped),
            GeneratedFrameCount: samples.Count(s => s.FrameKind == FrameKind.Generated),
            RepeatedFrameCount: samples.Count(s => s.FrameKind == FrameKind.Repeated),
            UnknownFrameTypeCount: samples.Count(s => s.FrameKind == FrameKind.Unknown),
            MeanFps: meanFps,
            OnePercentLowFps: onePercentLowFps,
            P50Ms: Percentile(intervalsMs, 0.50),
            P95Ms: Percentile(intervalsMs, 0.95),
            P99Ms: Percentile(intervalsMs, 0.99),
            SpikesPerMinute: spikesPerMin);
    }

    private static FrameCaptureReport Inconclusive(
        string id,
        DateTimeOffset observedAtUtc,
        string version,
        CaptureQualityStatus quality,
        double durationSec,
        int lost,
        int total,
        IReadOnlyList<string> modes,
        string reason) =>
        new(id, observedAtUtc, version, quality, durationSec, lost, total, modes, null, null, reason);

    private static double Percentile(double[] sorted, double p)
    {
        if (sorted.Length == 0) return 0;
        if (sorted.Length == 1) return sorted[0];
        var idx = p * (sorted.Length - 1);
        var lo = (int)Math.Floor(idx);
        var hi = (int)Math.Ceiling(idx);
        return lo == hi ? sorted[lo] : sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo);
    }
}
