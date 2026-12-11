namespace Revifox.Core;

/// <summary>Frame generation classification reported by PresentMon (PM_METRIC_FRAME_TYPE).</summary>
public enum FrameKind
{
    Unknown = 0,
    ApplicationRendered = 1,
    Generated = 2,
    Repeated = 3,
}

/// <summary>Quality and completeness classification of a PresentMon capture stream.</summary>
public enum CaptureQualityStatus
{
    Valid = 0,
    InconclusiveTraceLoss = 1,
    InconclusiveShortCapture = 2,
    InconclusiveMixedStream = 3,
    InconclusiveInsufficientFrames = 4,
}

/// <summary>One parsed PresentMon frame sample. Dropped or missing displayed intervals stay null (never zero-filled).</summary>
public sealed record PresentMonFrameSample(
    double TimeInSeconds,
    int ProcessId,
    string SwapChainAddress,
    string PresentMode,
    double FrameTimeMs,
    double? DisplayedTimeMs,
    double? CpuBusyMs,
    double? GpuBusyMs,
    bool Dropped,
    FrameKind FrameKind);

/// <summary>Predeclared eligibility, warm-up, loss, and spike rules for frame evaluation.</summary>
public sealed record FrameMetricsOptions
{
    public double MinDurationSeconds { get; init; } = 60.0;
    public double WarmupSeconds { get; init; } = 5.0;
    public int MinValidFrames { get; init; } = 300;
    public double MaxLostEventRatio { get; init; } = 0.01;
    public double SpikeThresholdMs { get; init; } = 33.33;
    public bool RequireSingleProcessAndSwapChain { get; init; } = true;
}

/// <summary>
/// Computed frame-time series metrics:
/// Mean FPS = 1000 / arithmetic mean of valid intervals;
/// 1% low = 1000 / arithmetic mean of largest ceil(0.01 * N) valid intervals.
/// </summary>
public sealed record FrameSeriesSummary(
    int ValidFrameCount,
    int DroppedFrameCount,
    int GeneratedFrameCount,
    int RepeatedFrameCount,
    int UnknownFrameTypeCount,
    double MeanFps,
    double OnePercentLowFps,
    double P50Ms,
    double P95Ms,
    double P99Ms,
    double SpikesPerMinute);

/// <summary>Complete capture evaluation report keeping Presented, Displayed, and DPC/ISR strictly distinct.</summary>
public sealed record FrameCaptureReport(
    string CaptureId,
    DateTimeOffset ObservedAtUtc,
    string CaptureToolVersion,
    CaptureQualityStatus Quality,
    double CaptureDurationSeconds,
    int LostEventCount,
    int TotalEventCount,
    IReadOnlyList<string> ObservedPresentModes,
    FrameSeriesSummary? Presented,
    FrameSeriesSummary? Displayed,
    string Reason)
{
    /// <summary>DPC/ISR kernel latency is always evaluated separately and never equated to frame or input latency.</summary>
    public bool IncludesKernelDpcIsrLatency => false;
}
