using Revifox.Core;
using Revifox.Windows;
using Xunit;

namespace Revifox.Diagnostics.Tests;

/// <summary>
/// Optional session monitor defaults OFF, adapts AC vs battery cadence, suspends on minimize
/// and benchmark, leaves zero orphan work on exit; plus local IP Helper inventory and consent-gated
/// allowlisted endpoint diagnostic probe.
/// </summary>
public sealed class SessionMonitorAndNetworkTests
{
    [Fact]
    public async Task Session_monitor_defaults_off_adapts_ac_battery_suspends_and_leaves_zero_orphan_work()
    {
        var onAc = true;
        var opts = new SessionMonitorOptions
        {
            AcInterval = TimeSpan.FromMilliseconds(20),
            BatteryInterval = TimeSpan.FromMilliseconds(100),
        };
        Assert.False(opts.EnabledByDefault);

        await using var monitor = new SessionMonitorController(
            _ => Task.CompletedTask,
            () => onAc,
            opts);

        // 1. Off by default: zero active workers, zero samples.
        Assert.False(monitor.IsRunning);
        Assert.Equal(0, monitor.ActiveWorkers);
        Assert.Equal(0, monitor.SamplesCompleted);
        Assert.Equal(TimeSpan.FromMilliseconds(20), monitor.CurrentInterval);

        // 2. Battery slows cadence.
        onAc = false;
        Assert.Equal(TimeSpan.FromMilliseconds(100), monitor.CurrentInterval);
        onAc = true;

        // 3. Start -> collects samples on AC.
        monitor.Start();
        await Task.Delay(80, TestContext.Current.CancellationToken);
        Assert.True(monitor.IsRunning);
        Assert.True(monitor.SamplesCompleted >= 1);

        // 4. Suspend during benchmark and on minimize -> zero additional samples while suspended!
        monitor.SetBenchmarkActive(true);
        Assert.True(monitor.IsSuspended);
        await Task.Delay(50, TestContext.Current.CancellationToken);
        var countWhileBench = monitor.SamplesCompleted;
        await Task.Delay(70, TestContext.Current.CancellationToken);
        Assert.Equal(countWhileBench, monitor.SamplesCompleted);

        monitor.SetBenchmarkActive(false);
        monitor.SetMinimized(true);
        Assert.True(monitor.IsSuspended);

        // 5. StopAsync -> zero orphan workers and zero samples after stop!
        await monitor.StopAsync();
        Assert.False(monitor.IsRunning);
        Assert.Equal(0, monitor.ActiveWorkers);
        var afterStop = monitor.SamplesCompleted;
        await Task.Delay(60, TestContext.Current.CancellationToken);
        Assert.Equal(afterStop, monitor.SamplesCompleted);
    }

    [Fact]
    public async Task Network_probe_requires_explicit_consent_enforces_endpoint_allowlist_and_computes_real_metrics()
    {
        // 1. Without consent -> refused fail-closed, backend never called.
        var called = false;
        var backend = new ScriptedProbeBackend((_, _) => { called = true; return Task.FromResult<double?>(10.0); });
        var noConsent = await NetworkDiagnosticsReader.ProbeApprovedEndpointAsync(
            "cloudflare-dns", userConsented: false, backend: backend, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(noConsent.Executed);
        Assert.Equal(EvidenceQuality.Denied, noConsent.Quality);
        Assert.False(called);

        // 2. Arbitrary untrusted endpoint -> refused fail-closed even with consent.
        var arbitrary = await NetworkDiagnosticsReader.ProbeApprovedEndpointAsync(
            "evil.example.com", userConsented: true, backend: backend, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(arbitrary.Executed);
        Assert.Equal(EvidenceQuality.Unsupported, arbitrary.Quality);
        Assert.False(called);

        // 3. Approved endpoint with consent -> computes real median latency, jitter, and loss percent.
        double?[] script = [10.0, 14.0, null, 12.0];
        var idx = 0;
        var scripted = new ScriptedProbeBackend((_, _) => Task.FromResult(script[idx++]));
        var ok = await NetworkDiagnosticsReader.ProbeApprovedEndpointAsync(
            "cloudflare-dns", userConsented: true, probeCount: 4, backend: scripted, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(ok.Executed);
        Assert.Equal(4, ok.ProbesSent);
        Assert.Equal(3, ok.ProbesSucceeded);
        Assert.Equal(1, ok.Timeouts);
        Assert.Equal(25.0, ok.LossPercent);
        Assert.Equal(12.0, ok.MedianLatencyMs);
        Assert.Equal(3.0, ok.JitterMs); // |14-10|=4, |12-14|=2 -> avg 3.0
        Assert.Equal(EvidenceQuality.Measured, ok.Quality);

        // 4. Local IP Helper inventory runs read-only without error.
        var inv = NetworkDiagnosticsReader.ReadLocalInventory();
        Assert.NotEqual(EvidenceQuality.Denied, inv.Quality);
    }

    private sealed class ScriptedProbeBackend(Func<string, TimeSpan, Task<double?>> handler) : IEndpointProbeBackend
    {
        public Task<double?> PingOnceAsync(string ipAddress, TimeSpan timeout, CancellationToken cancellationToken) =>
            handler(ipAddress, timeout);
    }
}
