using Revifox.Core;
using Revifox.Storage;

namespace Revifox.Diagnostics;

/// <param name="RunAtUtc">The scan the score is computed from.</param>
public sealed record StoredHealthScore(DateTimeOffset RunAtUtc, HardwareClass Hardware, HealthScoreResult Result);

/// <summary>
/// Computes the health score from STORED samples only (nothing is read from the PC), so the same stored scan and the same formula version always give the same score.
/// The dead band (spec section 22) uses the previous complete scan's stored basis rows (<see cref="ScoreBasis"/>), so it is part of the stored data too.
/// </summary>
public sealed class HealthScoreService(MeasurementStore store)
{
    /// <summary>The score of the latest complete scan, or of <paramref name="runAtUtc"/>; null when no such scan is stored.</summary>
    public StoredHealthScore? Compute(DateTimeOffset? runAtUtc = null)
    {
        var storageClass = runAtUtc is { } at ? Find(MetricNames.StorageClass, at) : store.GetLatestMetric(MetricNames.StorageClass);
        if (storageClass is null) return null;
        var run = storageClass.RunAtUtc ?? storageClass.MeasuredAtUtc;
        var ramClass = Find(MetricNames.RamClass, run);

        var previousRun = ScoreBasis.PreviousRun(store, run);

        HealthScoreMetric? Metric(string name) => Find(name, run) is { } m ? ScoreBasis.ToMetric(m, ScoreBasis.PreviousBasis(store, name, previousRun)) : null;

        HealthScoreStabilityInput? stability = null;
        if (Find(MetricNames.AppCrashes, run) is { } crashes && Find(MetricNames.BlueScreens, run) is { } blue
            && Find(MetricNames.UnexpectedShutdowns, run) is { } shutdowns && Find(MetricNames.DaysObserved, run) is { } days)
            stability = new HealthScoreStabilityInput((int)crashes.Value, (int)blue.Value, (int)shutdowns.Value, (int)days.Value);

        var hardware = new HardwareClass(
            ClassOf<HealthScoreStorageClass>(storageClass.Value) is { } s ? s : null,
            ramClass is null ? null : ClassOf<HealthScoreRamClass>(ramClass.Value));
        var input = new HealthScoreInput(hardware.Storage, hardware.Ram,
            ResponsivenessMs: Metric(MetricNames.ResponsivenessTotalMs),
            BootSeconds: Metric(MetricNames.BootSeconds),
            MemoryCommitRatio: Metric(MetricNames.MemoryCommitRatio),
            SystemDriveFreePercent: Metric(MetricNames.FreePercent),
            DiskLatencyMs: Metric(MetricNames.ReadLatencyP95Ms),
            Stability: stability,
            BackgroundCpuPercent: Metric(MetricNames.BackgroundCpuPercent));
        return new StoredHealthScore(run, hardware, HealthScoreCalculator.Compute(input));
    }

    /// <summary>The sample of this exact scan; a same-named sample of another scan is never used.</summary>
    private MetricSample? Find(string name, DateTimeOffset run) =>
        store.GetMetrics(name, run, run).LastOrDefault(m => (m.RunAtUtc ?? m.MeasuredAtUtc) == run);

    private static T? ClassOf<T>(double value) where T : struct, Enum =>
        value >= 0 && value == Math.Floor(value) && Enum.IsDefined(typeof(T), (int)value) ? (T)Enum.ToObject(typeof(T), (int)value) : null;
}
