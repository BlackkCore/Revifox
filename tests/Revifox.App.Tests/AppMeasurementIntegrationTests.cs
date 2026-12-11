using System.IO;
using Revifox.App.Data;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;

namespace Revifox.App.Tests;

public sealed class AppMeasurementIntegrationTests
{
    [Fact]
    public async Task Wpf_benchmark_reads_completed_pixels_and_persists_its_distinct_workload()
    {
        var folder = Directory.CreateTempSubdirectory("revifox-wpf-bench-");
        try
        {
            var data = new LiveAppData(Path.Combine(folder.FullName, "measurements.db"));
            var completion = new TaskCompletionSource<BenchmarkRunResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var ct = TestContext.Current.CancellationToken;
            var thread = new Thread(() =>
            {
                var dispatcher = System.Windows.Threading.Dispatcher.CurrentDispatcher;
                _ = dispatcher.InvokeAsync(async () =>
                {
                    try { completion.SetResult(await data.RunWpfRenderBenchmarkAsync(dispatcher, ct)); }
                    catch (Exception ex) { completion.SetException(ex); }
                    finally { dispatcher.InvokeShutdown(); }
                });
                System.Windows.Threading.Dispatcher.Run();
            }) { IsBackground = true };
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            var result = await completion.Task.WaitAsync(TimeSpan.FromSeconds(25), ct);
            Assert.Equal("wpf-offscreen-bitmap", result.CacheMode);
            Assert.Equal(7, result.Samples.Count);
            Assert.Equal(result.WorkloadVersion, Assert.Single(data.LoadBenchmarkHistory()).WorkloadVersion);
        }
        finally { folder.Delete(recursive: true); }
    }
    [Fact]
    public async Task Desktop_compute_benchmark_uses_live_background_cpu_before_starting_work()
    {
        var path = Path.Combine(Path.GetTempPath(), "revifox-p7-" + Guid.NewGuid().ToString("N") + ".db");
        var data = new LiveAppData(path) { ReadBenchmarkAcPower = () => true, ReadSessionCpu = _ => 85 };
        var result = await data.RunComputeBenchmarkAsync(ct: TestContext.Current.CancellationToken);
        Assert.Equal(BenchmarkRunStatus.HighNoiseInconclusive, result.Status);
        Assert.Empty(result.Samples);
    }

    [Fact]
    public async Task Desktop_monitor_drains_an_active_sample_before_benchmark_and_releases_it_on_stop()
    {
        var path = Path.Combine(Path.GetTempPath(), "revifox-p7-" + Guid.NewGuid().ToString("N") + ".db");
        var ct = TestContext.Current.CancellationToken;
        using var sampleRelease = new ManualResetEventSlim();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var sampling = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var data = new LiveAppData(path)
        {
            ReadBenchmarkAcPower = () => true,
            ReadSessionCpu = token => { sampling.TrySetResult(); sampleRelease.Wait(token); return 42; }
        };
        var pendingMonitor = data.RunSessionMonitorAsync(new Progress<double?>(), stop.Token);
        await sampling.Task.WaitAsync(ct);
        var monitor = Assert.IsType<SessionMonitorController>(data.ActiveSessionMonitor);
        var ran = false;
        var benchmark = data.RunLocalBenchmarkAsync(BenchmarkDomain.Compute, token =>
        {
            ran = true;
            Assert.True(monitor.IsSuspended);
            return ValueTask.FromResult(BenchmarkRunner.RunCompute(isOnAcPower: false, cancellationToken: token));
        }, ct: ct);
        Assert.False(ran);
        sampleRelease.Set();
        await benchmark;
        Assert.True(ran);
        Assert.False(monitor.IsSuspended);
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pendingMonitor);
        Assert.Equal(0, monitor.ActiveWorkers);
        Assert.Null(data.ActiveSessionMonitor);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(null)]
    public async Task Desktop_benchmarks_require_observed_ac_without_an_explicit_power_value(bool? observedAc)
    {
        var dbPath = Path.Combine(Path.GetTempPath(), "revifox-p7-" + Guid.NewGuid().ToString("N") + ".db");
        var data = new LiveAppData(dbPath) { ReadBenchmarkAcPower = () => observedAc };
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal(BenchmarkRunStatus.AbortedPower, (await data.RunComputeBenchmarkAsync(ct: ct)).Status);
        Assert.Equal(BenchmarkRunStatus.AbortedPower, (await data.RunMemoryBenchmarkAsync(ct: ct)).Status);
    }

    [Fact]
    public async Task Overlapping_benchmark_and_failed_progress_cannot_leave_monitor_in_wrong_state()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), "revifox-p7-" + Guid.NewGuid().ToString("N") + ".db");
        await using var monitor = new SessionMonitorController(_ => Task.CompletedTask, () => true,
            new SessionMonitorOptions { SuspendDuringBenchmark = true });
        var data = new LiveAppData(dbPath) { ActiveSessionMonitor = monitor };
        var workload = new TaskCompletionSource<BenchmarkRunResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var ct = TestContext.Current.CancellationToken;
        var active = data.RunLocalBenchmarkAsync(BenchmarkDomain.Compute,
            token => new ValueTask<BenchmarkRunResult>(workload.Task.WaitAsync(token)), ct: ct);
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => data.RunComputeBenchmarkAsync(ct: ct));
            Assert.True(monitor.IsSuspended);
        }
        finally
        {
            workload.SetResult(BenchmarkRunner.RunCompute(isOnAcPower: false, cancellationToken: ct));
            await active;
        }

        Assert.False(monitor.IsSuspended);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            data.RunComputeBenchmarkAsync(progress: new ThrowingProgress(), ct: ct));
        Assert.False(monitor.IsSuspended);
        Assert.Equal(BenchmarkRunStatus.AbortedPower, (await data.RunComputeBenchmarkAsync(isOnAcPower: false, ct: ct)).Status);
    }

    private sealed class ThrowingProgress : IProgress<string>
    {
        public void Report(string value) => throw new InvalidOperationException("Progress subscriber failed.");
    }

    [Fact]
    public async Task T_MEAS_01B_and_02_LiveAppData_suspends_session_monitor_persists_benchmark_and_evaluates_outcome()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), "revifox-p7-" + Guid.NewGuid().ToString("N") + ".db");
        var monitorSuspendedDuringRun = false;

        await using var monitor = new SessionMonitorController(
            _ => Task.CompletedTask,
            () => true,
            new SessionMonitorOptions { SuspendDuringBenchmark = true });

        var data = new LiveAppData(dbPath) { ActiveSessionMonitor = monitor };

        var result = await data.RunLocalBenchmarkAsync(
            BenchmarkDomain.Compute,
            ct =>
            {
                monitorSuspendedDuringRun = monitor.IsSuspended;
                return ValueTask.FromResult(BenchmarkRunner.RunCompute(
                    workIterations: 32,
                    sampleCount: 3,
                    isOnAcPower: true,
                    limits: new BenchmarkSafetyLimits { MaxCoefficientOfVariation = 2 },
                    cancellationToken: ct));
            },
            progress: null,
            TestContext.Current.CancellationToken);

        Assert.True(monitorSuspendedDuringRun);
        Assert.False(monitor.IsSuspended); // Resumed cleanly in finally block
        Assert.Equal(BenchmarkRunStatus.Completed, result.Status);
        Assert.NotNull(result.ChecksumHex);

        // Verify persisted into MeasurementStore
        using var store = MeasurementStore.Open(dbPath);
        var metrics = store.GetMetrics(MetricNames.BenchmarkComputeMs, result.ObservedAtUtc.AddMinutes(-1), result.ObservedAtUtc.AddMinutes(1));
        Assert.Single(metrics);
        Assert.Equal(result.MedianValue, metrics[0].Value, 3);
    }
}
