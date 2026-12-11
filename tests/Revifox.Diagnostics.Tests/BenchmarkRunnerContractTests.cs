using Revifox.Core;
using Revifox.Diagnostics;
using Xunit;

namespace Revifox.Diagnostics.Tests;

public sealed class BenchmarkRunnerContractTests
{
    [Fact]
    public void Fixed_read_workload_refuses_an_incorrect_expected_digest()
    {
        using var dataset = new MemoryStream(new byte[4096], writable: false);
        var result = BenchmarkRunner.RunStorageRead(dataset, cancellationToken: TestContext.Current.CancellationToken,
            expectedChecksum: new string('0', 64));
        Assert.Equal(BenchmarkRunStatus.ChecksumMismatch, result.Status);
        Assert.Empty(result.Samples);
    }
    [Fact]
    public void T_MEAS_01B_C_and_M_enforce_thermal_background_load_and_memory_pressure_guards()
    {
        var thermal = BenchmarkRunner.RunCompute(
            workIterations: 32, sampleCount: 3, isOnAcPower: true,
            environment: new BenchmarkEnvironmentGuard(ThermalThrottlingObserved: true),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(BenchmarkRunStatus.AbortedSafety, thermal.Status);

        var noisyBg = BenchmarkRunner.RunCompute(
            workIterations: 32, sampleCount: 3, isOnAcPower: true,
            environment: new BenchmarkEnvironmentGuard(BackgroundCpuPercent: 65.0),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(BenchmarkRunStatus.HighNoiseInconclusive, noisyBg.Status);

        var highMem = BenchmarkRunner.RunMemory(
            bufferBytes: 128 * 1024, passesPerSample: 2, sampleCount: 3, isOnAcPower: true,
            environment: new BenchmarkEnvironmentGuard(MemoryPressure: MemoryPressureLevel.High),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(BenchmarkRunStatus.AbortedLowMemory, highMem.Status);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(null)]
    public async Task T_MEAS_01B_U_rejects_unverified_dispatcher_only_callback(bool? renderVerified)
    {
        var skipped = await BenchmarkRunner.RunResponsivenessAsync(
            _ => throw new InvalidOperationException("Unverified callback must not run."),
            sampleCount: 5,
            environment: renderVerified is { } verified ? new BenchmarkEnvironmentGuard(RenderedCompletionVerified: verified) : null,
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(BenchmarkRunStatus.SkippedUnsupportedOrDamaged, skipped.Status);
        Assert.Contains("rendered-frame completion", skipped.Reason, StringComparison.OrdinalIgnoreCase);
    }
}
