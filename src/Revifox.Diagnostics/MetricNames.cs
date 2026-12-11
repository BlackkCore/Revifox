namespace Revifox.Diagnostics;

/// <summary>
/// Names of the metric samples a scan stores. Fixed code constants: aggregates only, never a counter path, process name or any user data.
/// Every sample of one scan has MeasuredAtUtc == RunAtUtc == the scan start; the two class samples are written LAST and double as the "scan is complete" marker
/// (value = the enum number, or for an unknown class). A scan is written in one transaction, so it is visible completely or not at all.
/// Each banded metric also gets a "name.basis" sample (see <see cref="ScoreBasis"/>): the value its score is based on, kept for the dead band.
/// </summary>
public static class MetricNames
{
    public const string BootSeconds = "boot.median_seconds";
    public const string MemoryCommitRatio = "memory.commit_ratio";
    public const string BackgroundCpuPercent = "background.cpu_percent";
    public const string FreePercent = "storage.free_percent";
    public const string ReadLatencyP95Ms = "storage.read_p95_ms";
    public const string AppCrashes = "stability.app_crashes";
    public const string BlueScreens = "stability.blue_screens";
    public const string UnexpectedShutdowns = "stability.unexpected_shutdowns";
    public const string DaysObserved = "stability.days_observed";
    public const string ResponsivenessTotalMs = "responsiveness.total_ms";
    public const string ProbeStartMs = "responsiveness.start_ms";
    public const string ProbeWindowMs = "responsiveness.window_ms";
    public const string ProbeFileMs = "responsiveness.file_ms";
    public const string StorageClass = "hardware.storage_class";
    public const string RamClass = "hardware.ram_class";
    public const string BenchmarkComputeMs = "benchmark.compute_ms";
    public const string BenchmarkMemoryMiBps = "benchmark.memory_mib_per_sec";
    public const string BenchmarkStorageMiBps = "benchmark.storage_mib_per_sec";
    public const string BenchmarkResponsivenessP95Ms = "benchmark.responsiveness_p95_ms";

    public const double UnknownClass = -1;

    public static readonly IReadOnlyList<string> All =
    [
        BootSeconds, MemoryCommitRatio, BackgroundCpuPercent, FreePercent, ReadLatencyP95Ms, AppCrashes, BlueScreens, UnexpectedShutdowns, DaysObserved,
        ResponsivenessTotalMs, ProbeStartMs, ProbeWindowMs, ProbeFileMs, StorageClass, RamClass,
        BenchmarkComputeMs, BenchmarkMemoryMiBps, BenchmarkStorageMiBps, BenchmarkResponsivenessP95Ms,
        ScoreBasis.NameOf(BootSeconds), ScoreBasis.NameOf(MemoryCommitRatio), ScoreBasis.NameOf(BackgroundCpuPercent), ScoreBasis.NameOf(FreePercent),
        ScoreBasis.NameOf(ReadLatencyP95Ms), ScoreBasis.NameOf(ResponsivenessTotalMs),
    ];
}
