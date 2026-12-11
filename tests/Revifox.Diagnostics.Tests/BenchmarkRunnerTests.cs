using System.IO;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;
using Xunit;

namespace Revifox.Diagnostics.Tests;

public sealed class BenchmarkRunnerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-bench-" + Guid.NewGuid().ToString("N"));

    public BenchmarkRunnerTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void ComputeBenchmark_produces_deterministic_checksum_persists_to_store_and_enforces_power_policy()
    {
        var ct = TestContext.Current.CancellationToken;
        var limits = new BenchmarkSafetyLimits { MaxCoefficientOfVariation = 1.0 }; // generous CV for busy CI runners
        var r1 = BenchmarkRunner.RunCompute(workIterations: 64, sampleCount: 3, isOnAcPower: true, limits: limits, cancellationToken: ct);
        var r2 = BenchmarkRunner.RunCompute(workIterations: 64, sampleCount: 3, isOnAcPower: true, limits: limits, cancellationToken: ct);

        Assert.Equal(BenchmarkRunStatus.Completed, r1.Status);
        Assert.Equal(BenchmarkRunStatus.Completed, r2.Status);
        Assert.Equal(r1.ChecksumHex, r2.ChecksumHex);
        Assert.Equal(3, r1.Samples.Count);
        Assert.True(r1.MedianValue > 0);

        var batteryAborted = BenchmarkRunner.RunCompute(workIterations: 64, sampleCount: 3, isOnAcPower: false, limits: limits, cancellationToken: ct);
        Assert.Equal(BenchmarkRunStatus.AbortedPower, batteryAborted.Status);

        using var store = MeasurementStore.Open(Path.Combine(_dir, "bench.db"));
        BenchmarkRunner.PersistResult(store, r1);
        var stored = store.GetMetrics(MetricNames.BenchmarkComputeMs, r1.ObservedAtUtc.AddMinutes(-1), r1.ObservedAtUtc.AddMinutes(1));
        Assert.Single(stored);
        Assert.Equal(r1.MedianValue, stored[0].Value, 3);
    }

    [Fact]
    public void MemoryBenchmark_measures_throughput_and_aborts_cleanly_on_low_available_memory()
    {
        var ct = TestContext.Current.CancellationToken;
        // Task.Delay jitter on a loaded machine can exceed any ratio; the noise gate has its own tests.
        var limits = new BenchmarkSafetyLimits { MaxCoefficientOfVariation = double.MaxValue };
        var ok = BenchmarkRunner.RunMemory(bufferBytes: 512 * 1024, passesPerSample: 4, sampleCount: 3, availableMemoryBytes: 4L * 1024 * 1024 * 1024, isOnAcPower: true, limits: limits, cancellationToken: ct);
        Assert.Equal(BenchmarkRunStatus.Completed, ok.Status);
        Assert.True(ok.MedianValue > 0);
        Assert.Equal("MiB/s", ok.Unit);
        Assert.Equal(512 * 1024 * 4, ok.WorkUnitsOrBytes);

        var lowMem = BenchmarkRunner.RunMemory(bufferBytes: 512 * 1024, passesPerSample: 4, sampleCount: 3, availableMemoryBytes: 128L * 1024 * 1024, isOnAcPower: true, limits: limits, cancellationToken: ct);
        Assert.Equal(BenchmarkRunStatus.AbortedLowMemory, lowMem.Status);
    }

    [Fact]
    public void StorageReadBenchmark_reads_dataset_with_checksum_and_skips_damaged_or_low_space_devices()
    {
        var ct = TestContext.Current.CancellationToken;
        var file = Path.Combine(_dir, "dataset.bin");
        File.WriteAllBytes(file, new byte[256 * 1024]);
        // Task.Delay jitter on a loaded machine can exceed any ratio; the noise gate has its own tests.
        var limits = new BenchmarkSafetyLimits { MaxCoefficientOfVariation = double.MaxValue };

        var ok = BenchmarkRunner.RunStorageRead(file, maxBytesToRead: 256 * 1024, sampleCount: 3, freeStorageBytes: 20L * 1024 * 1024 * 1024, limits: limits, cancellationToken: ct);
        Assert.Equal(BenchmarkRunStatus.Completed, ok.Status);
        Assert.NotNull(ok.ChecksumHex);
        Assert.True(ok.MedianValue > 0);
        Assert.Equal(256 * 1024, ok.WorkUnitsOrBytes);

        var damaged = BenchmarkRunner.RunStorageRead(file, storageHealthDegraded: true, limits: limits, cancellationToken: ct);
        Assert.Equal(BenchmarkRunStatus.SkippedUnsupportedOrDamaged, damaged.Status);

        var lowSpace = BenchmarkRunner.RunStorageRead(file, freeStorageBytes: 100L * 1024 * 1024, limits: limits, cancellationToken: ct);
        Assert.Equal(BenchmarkRunStatus.SkippedUnsupportedOrDamaged, lowSpace.Status);
    }

    [Fact]
    public async Task ResponsivenessBenchmark_measures_latency_distribution_and_capture_overhead_without_score_substitution()
    {
        // Task.Delay jitter on a loaded machine can exceed any ratio; the noise gate has its own tests.
        var limits = new BenchmarkSafetyLimits { MaxCoefficientOfVariation = double.MaxValue };
        var count = 0;
        var res = await BenchmarkRunner.RunResponsivenessAsync(
            async ct =>
            {
                count++;
                await Task.Delay(5, ct);
            },
            sampleCount: 4,
            limits: limits,
            environment: new BenchmarkEnvironmentGuard(RenderedCompletionVerified: true),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(BenchmarkRunStatus.Completed, res.Status);
        Assert.Equal(5, count); // 1 warmup + 4 measured
        Assert.Equal(4, res.Samples.Count);
        Assert.True(res.P95Value >= res.MedianValue);
        Assert.NotNull(res.CaptureOverheadMs);
        Assert.Equal("ms", res.Unit);
    }
}
