using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.Diagnostics;

/// <summary>
/// Calibrated, non-mutating local benchmark workloads
/// with safety-abort guards, deterministic checksum verification, repeatability/noise gates, and
/// persistence into the existing <see cref="MeasurementStore"/>.
/// </summary>
public static class BenchmarkRunner
{
    public const string ComputeWorkloadVersion = "meas-01b-c/1.1.0";
    public const string MemoryWorkloadVersion = "meas-01b-m/1.1.0";
    public const string StorageWorkloadVersion = "meas-01b-s/1.2.0";
    public const string ResponsivenessWorkloadVersion = "meas-01b-u/1.1.0";

    private const int MaxMemoryBufferBytes = 64 * 1024 * 1024;
    private const int MaxStorageReadBytes = 64 * 1024 * 1024;

    /// <summary>
    /// Fixed checked compute workload (deterministic iterative SHA-256 chain) with checksum verification,
    /// power-policy guard, cancellation, and repeatability/noise gate.
    /// </summary>
    public static BenchmarkRunResult RunCompute(
        int workIterations = 256,
        int sampleCount = 5,
        bool? isOnAcPower = true,
        BenchmarkSafetyLimits? limits = null,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default,
        BenchmarkEnvironmentGuard? environment = null)
    {
        var opts = limits ?? new BenchmarkSafetyLimits();
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        workIterations = Math.Clamp(workIterations, 16, 100_000);
        sampleCount = Math.Clamp(sampleCount, 3, 25);

        if (opts.PowerPolicy == BenchmarkPowerPolicy.RequireAcPower && isOnAcPower != true)
            return Aborted(BenchmarkDomain.Compute, ComputeWorkloadVersion, BenchmarkRunStatus.AbortedPower, now, "ms", false, workIterations,
                "Aborted: compute benchmark requires AC power for reproducible comparisons.");

        if (environment?.ThermalThrottlingObserved == true)
            return Aborted(BenchmarkDomain.Compute, ComputeWorkloadVersion, BenchmarkRunStatus.AbortedSafety, now, "ms", false, workIterations,
                "Aborted: thermal throttling observed; compute benchmark withheld to avoid invalid measurements.");

        if (environment?.BackgroundCpuPercent is { } bg && bg > opts.MaxBackgroundCpuPercent)
            return Aborted(BenchmarkDomain.Compute, ComputeWorkloadVersion, BenchmarkRunStatus.HighNoiseInconclusive, now, "ms", false, workIterations,
                $"Inconclusive: background CPU load ({bg:F0}%) exceeds comparability limit ({opts.MaxBackgroundCpuPercent:F0}%).");

        var seed = BuildDeterministicBuffer(64 * 1024);
        string? expectedChecksum = null;
        var samples = new List<double>(sampleCount);
        var overall = Stopwatch.StartNew();

        // Warm-up iteration (not recorded).
        if (cancellationToken.IsCancellationRequested)
            return Aborted(BenchmarkDomain.Compute, ComputeWorkloadVersion, BenchmarkRunStatus.Canceled, now, "ms", false, workIterations, "Canceled before warmup.");
        expectedChecksum = ExecuteCheckedCompute(seed, workIterations);

        for (var i = 0; i < sampleCount; i++)
        {
            if (cancellationToken.IsCancellationRequested)
                return Aborted(BenchmarkDomain.Compute, ComputeWorkloadVersion, BenchmarkRunStatus.Canceled, now, "ms", false, workIterations, "Canceled during compute benchmark.");
            if (overall.Elapsed > opts.MaxRunDuration)
                return Aborted(BenchmarkDomain.Compute, ComputeWorkloadVersion, BenchmarkRunStatus.AbortedSafety, now, "ms", false, workIterations, "Aborted: exceeded maximum run duration.");

            var sw = Stopwatch.StartNew();
            var checksum = ExecuteCheckedCompute(seed, workIterations);
            sw.Stop();

            if (!string.Equals(checksum, expectedChecksum, StringComparison.Ordinal))
                return Aborted(BenchmarkDomain.Compute, ComputeWorkloadVersion, BenchmarkRunStatus.ChecksumMismatch, now, "ms", false, workIterations,
                    $"Checksum mismatch on sample {i + 1}: expected {expectedChecksum}, got {checksum}.");

            samples.Add(Math.Max(0.001, sw.Elapsed.TotalMilliseconds));
        }

        return FinalizeResult(
            BenchmarkDomain.Compute, ComputeWorkloadVersion, now, samples, "ms", HigherIsBetter: false,
            workUnitsOrBytes: workIterations, checksumHex: expectedChecksum, cacheMode: null, captureOverheadMs: null, opts);
    }

    /// <summary>
    /// Bounded buffer-copy memory workload with declared buffer reuse, exact bytes transferred,
    /// available-memory safety guard, and observed throughput (MiB/s).
    /// </summary>
    public static BenchmarkRunResult RunMemory(
        int bufferBytes = 8 * 1024 * 1024,
        int passesPerSample = 4,
        int sampleCount = 5,
        long? availableMemoryBytes = null,
        bool? isOnAcPower = true,
        BenchmarkSafetyLimits? limits = null,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default,
        BenchmarkEnvironmentGuard? environment = null)
    {
        var opts = limits ?? new BenchmarkSafetyLimits();
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        bufferBytes = Math.Clamp(bufferBytes, 64 * 1024, MaxMemoryBufferBytes);
        passesPerSample = Math.Clamp(passesPerSample, 1, 64);
        sampleCount = Math.Clamp(sampleCount, 3, 25);
        var bytesPerSample = (long)bufferBytes * passesPerSample;

        if (opts.PowerPolicy == BenchmarkPowerPolicy.RequireAcPower && isOnAcPower != true)
            return Aborted(BenchmarkDomain.Memory, MemoryWorkloadVersion, BenchmarkRunStatus.AbortedPower, now, "MiB/s", true, bytesPerSample,
                "Aborted: memory benchmark requires AC power for reproducible comparisons.");

        if (environment?.MemoryPressure == MemoryPressureLevel.High)
            return Aborted(BenchmarkDomain.Memory, MemoryWorkloadVersion, BenchmarkRunStatus.AbortedLowMemory, now, "MiB/s", true, bytesPerSample,
                "Aborted: system memory pressure is High; memory benchmark withheld to prevent exhaustion.");

        var physical = availableMemoryBytes is null ? PhysicalMemoryReader.ReadAvailableBytes() : null;
        if (physical is { Status: not SourceStatus.Ok })
            return Aborted(BenchmarkDomain.Memory, MemoryWorkloadVersion, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, now, "MiB/s", true, bytesPerSample,
                "Skipped: available physical memory could not be verified.");
        var avail = availableMemoryBytes ?? physical!.Data;
        if (avail < opts.MinAvailableMemoryBytes + (long)bufferBytes * 2)
            return Aborted(BenchmarkDomain.Memory, MemoryWorkloadVersion, BenchmarkRunStatus.AbortedLowMemory, now, "MiB/s", true, bytesPerSample,
                $"Aborted: available memory ({avail / (1024 * 1024)} MiB) is below safety floor.");

        // Declared reusable buffers: allocation occurs once before timing so copy throughput is isolated.
        var src = BuildDeterministicBuffer(bufferBytes);
        var dst = new byte[bufferBytes];
        var samples = new List<double>(sampleCount);
        var overall = Stopwatch.StartNew();

        // Warmup.
        Buffer.BlockCopy(src, 0, dst, 0, bufferBytes);

        for (var i = 0; i < sampleCount; i++)
        {
            if (cancellationToken.IsCancellationRequested)
                return Aborted(BenchmarkDomain.Memory, MemoryWorkloadVersion, BenchmarkRunStatus.Canceled, now, "MiB/s", true, bytesPerSample, "Canceled during memory benchmark.");
            if (overall.Elapsed > opts.MaxRunDuration)
                return Aborted(BenchmarkDomain.Memory, MemoryWorkloadVersion, BenchmarkRunStatus.AbortedSafety, now, "MiB/s", true, bytesPerSample, "Aborted: exceeded maximum run duration.");

            var sw = Stopwatch.StartNew();
            for (var p = 0; p < passesPerSample; p++)
            {
                Buffer.BlockCopy(src, 0, dst, 0, bufferBytes);
                // Prevent dead-store elimination by touching boundary bytes.
                dst[0] ^= (byte)(p & 0xFF);
            }
            sw.Stop();

            var seconds = Math.Max(1e-6, sw.Elapsed.TotalSeconds);
            var mibPerSec = (bytesPerSample / (1024.0 * 1024.0)) / seconds;
            samples.Add(mibPerSec);
        }

        return FinalizeResult(
            BenchmarkDomain.Memory, MemoryWorkloadVersion, now, samples, "MiB/s", HigherIsBetter: true,
            workUnitsOrBytes: bytesPerSample, checksumHex: null, cacheMode: "reusable-heap-buffers", captureOverheadMs: null, opts);
    }

    /// <summary>
    /// Fixed read-only storage workload with declared cache mode, skipping damaged or low-space
    /// devices and unsupported conditions. Never writes to disk.
    /// </summary>
    public static BenchmarkRunResult RunStorageRead(
        string readOnlyFilePath,
        int maxBytesToRead = 8 * 1024 * 1024,
        int sampleCount = 5,
        string cacheMode = "os-sequential-read-only",
        bool storageHealthDegraded = false,
        long? freeStorageBytes = null,
        BenchmarkSafetyLimits? limits = null,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default)
    {
        var opts = limits ?? new BenchmarkSafetyLimits();
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        maxBytesToRead = Math.Clamp(maxBytesToRead, 4096, MaxStorageReadBytes);
        sampleCount = Math.Clamp(sampleCount, 3, 25);

        if (storageHealthDegraded)
            return Aborted(BenchmarkDomain.Storage, StorageWorkloadVersion, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, now, "MiB/s", true, 0,
                "Skipped: storage device reports degraded/damaged health.");

        if (freeStorageBytes.HasValue && freeStorageBytes.Value < opts.MinFreeStorageBytes)
            return Aborted(BenchmarkDomain.Storage, StorageWorkloadVersion, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, now, "MiB/s", true, 0,
                $"Skipped: free storage space ({freeStorageBytes.Value / (1024 * 1024)} MiB) is below safety floor.");

        if (string.IsNullOrWhiteSpace(readOnlyFilePath) || !File.Exists(readOnlyFilePath))
            return Aborted(BenchmarkDomain.Storage, StorageWorkloadVersion, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, now, "MiB/s", true, 0,
                "Skipped: read-only dataset file is missing or inaccessible.");

        try
        {
            using var file = new FileStream(readOnlyFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan);
            return RunStorageRead(file, maxBytesToRead, sampleCount, cacheMode, limits, clock, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return StorageUnavailable(now, "Skipped: read-only dataset could not be opened.");
        }
    }

    public static BenchmarkRunResult StorageUnavailable(DateTimeOffset now, string reason) =>
        Aborted(BenchmarkDomain.Storage, StorageWorkloadVersion, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, now, "MiB/s", true, 0, reason);

    public static BenchmarkRunResult RunStorageRead(Stream dataset, int maxBytesToRead = 8 * 1024 * 1024, int sampleCount = 5,
        string cacheMode = "os-sequential-read-only", BenchmarkSafetyLimits? limits = null, TimeProvider? clock = null,
        CancellationToken cancellationToken = default, string? expectedChecksum = null, bool warmCache = false)
    {
        var opts = limits ?? new BenchmarkSafetyLimits();
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        if (!dataset.CanRead || !dataset.CanSeek || dataset.Length <= 0)
            return StorageUnavailable(now, "Skipped: the dataset is empty or cannot be read as a fixed byte range.");
        sampleCount = Math.Clamp(sampleCount, 3, 25);
        var targetBytes = (int)Math.Min(dataset.Length, Math.Clamp(maxBytesToRead, 4096, MaxStorageReadBytes));
        var buf = new byte[targetBytes];
        var samples = new List<double>(sampleCount);
        var overall = Stopwatch.StartNew();

        try
        {
            for (var i = warmCache ? -1 : 0; i < sampleCount; i++)
            {
                if (cancellationToken.IsCancellationRequested)
                    return Aborted(BenchmarkDomain.Storage, StorageWorkloadVersion, BenchmarkRunStatus.Canceled, now, "MiB/s", true, targetBytes, "Canceled during storage benchmark.");
                if (overall.Elapsed > opts.MaxRunDuration)
                    return Aborted(BenchmarkDomain.Storage, StorageWorkloadVersion, BenchmarkRunStatus.AbortedSafety, now, "MiB/s", true, targetBytes, "Aborted: exceeded maximum run duration.");

                dataset.Position = 0;
                var sw = Stopwatch.StartNew();
                dataset.ReadExactly(buf);
                sw.Stop();
                var checksum = Convert.ToHexStringLower(SHA256.HashData(buf));
                expectedChecksum ??= checksum;
                if (!string.Equals(checksum, expectedChecksum, StringComparison.Ordinal))
                    return Aborted(BenchmarkDomain.Storage, StorageWorkloadVersion, BenchmarkRunStatus.ChecksumMismatch, now, "MiB/s", true, targetBytes,
                        "Dataset checksum changed during read-only benchmark.");

                if (i < 0) continue;
                var seconds = Math.Max(1e-6, sw.Elapsed.TotalSeconds);
                samples.Add((targetBytes / (1024.0 * 1024.0)) / seconds);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Aborted(BenchmarkDomain.Storage, StorageWorkloadVersion, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, now, "MiB/s", true, 0,
                $"Skipped: storage read error ({ex.GetType().Name}).");
        }

        return FinalizeResult(
            BenchmarkDomain.Storage, StorageWorkloadVersion, now, samples, "MiB/s", HigherIsBetter: true,
            workUnitsOrBytes: targetBytes, checksumHex: expectedChecksum, cacheMode: cacheMode, captureOverheadMs: null, opts);
    }

    /// <summary>
    /// Scripted local responsiveness workload through rendered/completion callback with fixed state,
    /// calibrated capture overhead measurement, and latency distribution (median / p95 ms) without score substitution.
    /// </summary>
    public static async Task<BenchmarkRunResult> RunResponsivenessAsync(
        Func<CancellationToken, ValueTask> scriptedActionToCompletion,
        int sampleCount = 7,
        BenchmarkSafetyLimits? limits = null,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default,
        BenchmarkEnvironmentGuard? environment = null,
        string? renderedWorkloadVersion = null,
        string cacheMode = "fixed-local-state")
    {
        ArgumentNullException.ThrowIfNull(scriptedActionToCompletion);
        var opts = limits ?? new BenchmarkSafetyLimits();
        var version = renderedWorkloadVersion ?? ResponsivenessWorkloadVersion;
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        sampleCount = Math.Clamp(sampleCount, 3, 50);

        if (environment?.RenderedCompletionVerified != true)
            return Aborted(BenchmarkDomain.Responsiveness, version, BenchmarkRunStatus.SkippedUnsupportedOrDamaged, now, "ms", false, 0,
                "Skipped: responsiveness measurement requires rendered-frame completion (not dispatcher enqueue alone) and is distinct from gaming input-to-display latency.");

        // Measure harness capture overhead baseline.
        var overheadSw = Stopwatch.StartNew();
        for (var k = 0; k < 10; k++) await ValueTask.CompletedTask;
        overheadSw.Stop();
        var captureOverheadMs = overheadSw.Elapsed.TotalMilliseconds / 10.0;

        // Warm-up action.
        if (cancellationToken.IsCancellationRequested)
            return Aborted(BenchmarkDomain.Responsiveness, version, BenchmarkRunStatus.Canceled, now, "ms", false, sampleCount, "Canceled before warmup.");
        await scriptedActionToCompletion(cancellationToken).ConfigureAwait(false);

        var samples = new List<double>(sampleCount);
        var overall = Stopwatch.StartNew();

        for (var i = 0; i < sampleCount; i++)
        {
            if (cancellationToken.IsCancellationRequested)
                return Aborted(BenchmarkDomain.Responsiveness, version, BenchmarkRunStatus.Canceled, now, "ms", false, i, "Canceled during responsiveness benchmark.");
            if (overall.Elapsed > opts.MaxRunDuration)
                return Aborted(BenchmarkDomain.Responsiveness, version, BenchmarkRunStatus.AbortedSafety, now, "ms", false, i, "Aborted: exceeded maximum run duration.");

            var sw = Stopwatch.StartNew();
            await scriptedActionToCompletion(cancellationToken).ConfigureAwait(false);
            sw.Stop();
            samples.Add(Math.Max(0.001, sw.Elapsed.TotalMilliseconds));
        }

        return FinalizeResult(
            BenchmarkDomain.Responsiveness, version, now, samples, "ms", HigherIsBetter: false,
            workUnitsOrBytes: sampleCount, checksumHex: null, cacheMode: cacheMode, captureOverheadMs: captureOverheadMs, opts);
    }

    /// <summary>Persists a benchmark result as a metric sample (when Completed) + canonical EvidenceRecord in the existing MeasurementStore.</summary>
    public static void PersistResult(MeasurementStore store, BenchmarkRunResult result)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(result);

        var metricName = result.Domain switch
        {
            BenchmarkDomain.Compute => MetricNames.BenchmarkComputeMs,
            BenchmarkDomain.Memory => MetricNames.BenchmarkMemoryMiBps,
            BenchmarkDomain.Storage => MetricNames.BenchmarkStorageMiBps,
            BenchmarkDomain.Responsiveness => MetricNames.BenchmarkResponsivenessP95Ms,
            _ => MetricNames.BenchmarkComputeMs,
        };

        var primaryValue = result.Domain == BenchmarkDomain.Responsiveness ? result.P95Value : result.MedianValue;
        if (result.Status == BenchmarkRunStatus.Completed && result.Samples.Count > 0)
        {
            store.RecordMetrics(
            [
                new MetricSample(
                    Name: metricName,
                    Value: primaryValue,
                    Unit: result.Unit,
                    MeasuredAtUtc: result.ObservedAtUtc,
                    Kind: MetricKind.Aggregate,
                    Samples: result.Samples.Count,
                    Spread: result.Spread,
                    RunAtUtc: result.ObservedAtUtc),
            ]);
        }

        var ev = new EvidenceRecord(
            Id: $"bench:{result.Domain.ToString().ToLowerInvariant()}:{result.ObservedAtUtc.ToUnixTimeMilliseconds()}",
            Schema: EvidenceRecord.CurrentSchema,
            ScanId: $"bench-{result.Domain.ToString().ToLowerInvariant()}",
            ObservedAtUtc: result.ObservedAtUtc,
            Duration: TimeSpan.Zero,
            ExpiresAtUtc: result.ObservedAtUtc.AddDays(30),
            CollectorVersion: result.WorkloadVersion,
            Capability: $"benchmark.{result.Domain.ToString().ToLowerInvariant()}",
            TargetRef: $"host:{result.Domain.ToString().ToLowerInvariant()}",
            Scope: EvidenceScope.Machine,
            Source: "BenchmarkRunner",
            Value: $"status={result.Status};median={result.MedianValue:F3};p95={result.P95Value:F3};cv={result.CoefficientOfVariation:F3};work={result.WorkUnitsOrBytes}",
            Unit: result.Unit,
            Quality: result.Status == BenchmarkRunStatus.Completed ? EvidenceQuality.Measured : EvidenceQuality.Unknown);
        store.RecordEvidence([ev]);
        var safeResult = result with { Reason = "" };
        store.RecordEvidence([ev with
        {
            Id = $"benchmark-run:{Guid.NewGuid():N}",
            Capability = "benchmark.run.v1",
            Value = JsonSerializer.Serialize(safeResult, BenchmarkHistoryJson.Default.BenchmarkRunResult),
        }]);
    }

    public static IReadOnlyList<BenchmarkRunResult> ReadHistory(MeasurementStore store, DateTimeOffset now, int limit = 120)
    {
        var history = new List<BenchmarkRunResult>();
        foreach (var row in store.GetEvidence("benchmark.run.v1", fromUtc: now.AddDays(-30), limit: Math.Clamp(limit, 1, 200)))
        {
            if (row.ObservedAtUtc > now || row.Value is not { Length: > 0 and <= 16384 } json) continue;
            try
            {
                if (JsonSerializer.Deserialize(json, BenchmarkHistoryJson.Default.BenchmarkRunResult) is { } run
                    && run.ObservedAtUtc == row.ObservedAtUtc && Enum.IsDefined(run.Domain) && Enum.IsDefined(run.Status)
                    && run.Samples is { Count: <= 50 } && run.Samples.All(double.IsFinite))
                    history.Add(run);
            }
            catch (JsonException) { }
        }
        return history;
    }

    private static string ExecuteCheckedCompute(byte[] seed, int iterations)
    {
        var current = SHA256.HashData(seed);
        for (var i = 0; i < iterations; i++)
            current = SHA256.HashData(current);
        return Convert.ToHexString(current).ToLowerInvariant();
    }

    private static byte[] BuildDeterministicBuffer(int length)
    {
        var buf = new byte[length];
        for (var i = 0; i < length; i++)
            buf[i] = (byte)((i * 31 + 17) & 0xFF);
        return buf;
    }

    private static BenchmarkRunResult FinalizeResult(
        BenchmarkDomain domain,
        string version,
        DateTimeOffset observedAtUtc,
        List<double> samples,
        string unit,
        bool HigherIsBetter,
        long workUnitsOrBytes,
        string? checksumHex,
        string? cacheMode,
        double? captureOverheadMs,
        BenchmarkSafetyLimits limits)
    {
        var sorted = samples.OrderBy(v => v).ToArray();
        var median = Percentile(sorted, 0.50);
        var p95 = Percentile(sorted, 0.95);
        var spread = sorted[^1] - sorted[0];
        var mean = sorted.Average();
        var variance = sorted.Average(v => Math.Pow(v - mean, 2));
        var cv = mean > 1e-9 ? Math.Sqrt(variance) / mean : 0.0;

        var status = cv > limits.MaxCoefficientOfVariation
            ? BenchmarkRunStatus.HighNoiseInconclusive
            : BenchmarkRunStatus.Completed;
        var reason = status == BenchmarkRunStatus.Completed
            ? $"Completed {samples.Count} calibrated samples (median={median:F2} {unit}, p95={p95:F2} {unit}, CV={cv:P1})."
            : $"High run variance (CV={cv:P1} > {limits.MaxCoefficientOfVariation:P0}); marked inconclusive rather than claiming a clean baseline.";

        return new BenchmarkRunResult(
            Domain: domain,
            WorkloadVersion: version,
            Status: status,
            ObservedAtUtc: observedAtUtc,
            Samples: samples,
            MedianValue: median,
            P95Value: p95,
            Spread: spread,
            CoefficientOfVariation: cv,
            Unit: unit,
            HigherIsBetter: HigherIsBetter,
            WorkUnitsOrBytes: workUnitsOrBytes,
            ChecksumHex: checksumHex,
            CacheMode: cacheMode,
            CaptureOverheadMs: captureOverheadMs,
            Reason: reason);
    }

    private static BenchmarkRunResult Aborted(
        BenchmarkDomain domain,
        string version,
        BenchmarkRunStatus status,
        DateTimeOffset observedAtUtc,
        string unit,
        bool higherIsBetter,
        long workUnitsOrBytes,
        string reason) =>
        new(domain, version, status, observedAtUtc, [], 0, 0, 0, 0, unit, higherIsBetter, workUnitsOrBytes, null, null, null, reason);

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
