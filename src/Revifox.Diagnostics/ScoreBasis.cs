using Revifox.Core;
using Revifox.Storage;

namespace Revifox.Diagnostics;

/// <summary>
/// Dead-band bookkeeping (spec section 22), from stored data only. Each scan stores, next to a metric's raw sample, its BASIS: the value its published score is based on
/// (the held previous basis, or the observation itself). The next scan feeds the previous COMPLETE scan's basis in as <see cref="HealthScoreMetric.Previous"/>, so the same stored
/// rows always give the same score. A metric missing from the previous scan simply has no dead band this time (nothing stale is reused).
/// </summary>
internal static class ScoreBasis
{
    public static string NameOf(string metric) => metric + ".basis";

    /// <summary>The six banded metrics of the score with their band for this hardware class; a null band means the class is unknown (no score, so no basis).</summary>
    public static IReadOnlyList<(string Metric, HealthBand? Band)> Banded(HardwareClass hw)
    {
        (HealthBand Boot, HealthBand Responsiveness, HealthBand Latency)? storage = hw.Storage is { } s ? HealthScoreBands.ForStorage(s) : null;
        HealthBand? ram = hw.Ram is { } r ? HealthScoreBands.ForRam(r) : null;
        return
        [
            (MetricNames.ResponsivenessTotalMs, storage?.Responsiveness),
            (MetricNames.BootSeconds, storage?.Boot),
            (MetricNames.MemoryCommitRatio, ram),
            (MetricNames.FreePercent, HealthScoreBands.FreeSpace),
            (MetricNames.ReadLatencyP95Ms, storage?.Latency),
            (MetricNames.BackgroundCpuPercent, HealthScoreBands.BackgroundCpu),
        ];
    }

    /// <summary>The run of the newest complete scan (class marker present) strictly before <paramref name="run"/>, or null.</summary>
    public static DateTimeOffset? PreviousRun(MeasurementStore store, DateTimeOffset run) =>
        store.GetMetrics(MetricNames.StorageClass, null, run).Select(m => m.RunAtUtc ?? m.MeasuredAtUtc).Where(r => r < run).Select(r => (DateTimeOffset?)r).LastOrDefault();

    public static double? PreviousBasis(MeasurementStore store, string metric, DateTimeOffset? previousRun) =>
        previousRun is { } p ? store.GetMetrics(NameOf(metric), p, p).LastOrDefault(m => (m.RunAtUtc ?? m.MeasuredAtUtc) == p)?.Value : null;

    public static HealthScoreMetric ToMetric(MetricSample m, double? previous) => new(m.Value, m.Samples ?? 1, m.Spread ?? 0, previous);
}
