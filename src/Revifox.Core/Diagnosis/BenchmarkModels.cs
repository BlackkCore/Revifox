namespace Revifox.Core;

/// <summary>Calibrated local benchmark workload domain.</summary>
public enum BenchmarkDomain
{
    Compute = 0,
    Memory = 1,
    Storage = 2,
    Responsiveness = 3,
}

/// <summary>Honest outcome status of a single local benchmark workload execution.</summary>
public enum BenchmarkRunStatus
{
    Completed = 0,
    HighNoiseInconclusive = 1,
    AbortedPower = 2,
    AbortedLowMemory = 3,
    SkippedUnsupportedOrDamaged = 4,
    ChecksumMismatch = 5,
    Canceled = 6,
    AbortedSafety = 7,
}

/// <summary>Power requirement policy for reproducible benchmark runs.</summary>
public enum BenchmarkPowerPolicy
{
    RequireAcPower = 0,
    AllowAnyPower = 1,
}

/// <summary>Safety, memory, storage, and repeatability bounds for benchmark workloads.</summary>
public sealed record BenchmarkSafetyLimits
{
    public long MinAvailableMemoryBytes { get; init; } = 512L * 1024 * 1024;
    public long MinFreeStorageBytes { get; init; } = 2L * 1024 * 1024 * 1024;
    public double MaxCoefficientOfVariation { get; init; } = 0.25;
    public double MaxBackgroundCpuPercent { get; init; } = 30.0;
    public TimeSpan MaxRunDuration { get; init; } = TimeSpan.FromSeconds(15);
    public BenchmarkPowerPolicy PowerPolicy { get; init; } = BenchmarkPowerPolicy.RequireAcPower;
}

/// <summary>Optional pre-run environment checks for comparability and safety.</summary>
public sealed record BenchmarkEnvironmentGuard(
    bool ThermalThrottlingObserved = false,
    double? BackgroundCpuPercent = null,
    MemoryPressureLevel MemoryPressure = MemoryPressureLevel.Normal,
    string? StorageDeviceFingerprint = null,
    bool RenderedCompletionVerified = false);

public sealed record BenchmarkRunContext(ExperimentEnvironmentV1 Environment, string PlatformFingerprint, string? DeviceFingerprint = null);

/// <summary>
/// Result of one calibrated benchmark run.
/// Reports raw samples, median, p95, spread, coefficient of variation, exact work units/bytes,
/// integrity checksum (where applicable), cache mode, and capture overhead without synthetic score substitution.
/// </summary>
public sealed record BenchmarkRunResult(
    BenchmarkDomain Domain,
    string WorkloadVersion,
    BenchmarkRunStatus Status,
    DateTimeOffset ObservedAtUtc,
    IReadOnlyList<double> Samples,
    double MedianValue,
    double P95Value,
    double Spread,
    double CoefficientOfVariation,
    string Unit,
    bool HigherIsBetter,
    long WorkUnitsOrBytes,
    string? ChecksumHex,
    string? CacheMode,
    double? CaptureOverheadMs,
    string Reason,
    BenchmarkRunContext? Context = null,
    DateTimeOffset? CompletedAtUtc = null);
