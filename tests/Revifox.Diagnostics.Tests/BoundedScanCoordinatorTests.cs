using Revifox.Core;
using Revifox.Storage;
using Xunit;

namespace Revifox.Diagnostics.Tests;

/// <summary>
/// Bounded Quick/Deep scan orchestration, fingerprint cache invalidation, live bypass
/// for safety-critical facts, partial/timeout/denied isolation, prompt cancellation, and MeasurementStore persistence.
/// </summary>
public sealed class BoundedScanCoordinatorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-scan02-" + Guid.NewGuid().ToString("N")[..10]);
    private string DbPath => Path.Combine(_dir, "measurements.db");

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); }
        catch { /* best effort */ }
    }

    [Fact]
    public async Task Quick_vs_deep_caching_fingerprint_invalidation_and_safety_critical_live_bypass_work()
    {
        var now = new DateTimeOffset(2026, 12, 6, 17, 0, 0, TimeSpan.Zero);
        var hwStage = new StubStage("hw", deepOnly: false, cacheable: true, safetyCritical: false, now);
        var safetyStage = new StubStage("policy-safety", deepOnly: false, cacheable: true, safetyCritical: true, now);
        var deepStage = new StubStage("deep-io", deepOnly: true, cacheable: false, safetyCritical: false, now);

        var cache = new ScanFingerprintCache();
        var coordinator = new BoundedScanCoordinator([hwStage, safetyStage, deepStage], cache, new FixedClock(now));

        // 1. First Quick scan: hw + safety run, deep skipped.
        using var store = MeasurementStore.Open(DbPath);
        var r1 = await coordinator.RunAsync(ScanMode.Quick, "fp-boot-1", store, "s1", TestContext.Current.CancellationToken);
        Assert.False(r1.Canceled);
        Assert.False(r1.IsPartial);
        Assert.Equal(1, hwStage.Calls);
        Assert.Equal(1, safetyStage.Calls);
        Assert.Equal(0, deepStage.Calls);
        Assert.Equal(2, store.GetEvidence().Count);

        // 2. Second Quick scan with SAME fingerprint: hw hits cache, safety-critical STILL runs live!
        var r2 = await coordinator.RunAsync(ScanMode.Quick, "fp-boot-1", store, "s2", TestContext.Current.CancellationToken);
        Assert.Equal(1, hwStage.Calls); // cached!
        Assert.Equal(2, safetyStage.Calls); // safety-critical never served from cache!
        Assert.Equal(ScanStageStatus.Cached, r2.Stages.Single(s => s.StageId == "hw").Status);

        // 3. Fingerprint changes (boot/driver/policy change) + Deep mode: cache invalidated and deep stage runs!
        var r3 = await coordinator.RunAsync(ScanMode.Deep, "fp-boot-2", store, "s3", TestContext.Current.CancellationToken);
        Assert.Equal(2, hwStage.Calls);
        Assert.Equal(3, safetyStage.Calls);
        Assert.Equal(1, deepStage.Calls);
        Assert.Equal(3, r3.Stages.Count);
    }

    [Fact]
    public async Task Delayed_probe_times_out_gracefully_with_partials_denied_stage_stays_scoped_and_cancel_writes_nothing()
    {
        var now = new DateTimeOffset(2026, 12, 6, 17, 5, 0, TimeSpan.Zero);
        var fastStage = new StubStage("fast", deepOnly: false, cacheable: false, safetyCritical: false, now);
        var deniedStage = new StubStage("denied", deepOnly: false, cacheable: false, safetyCritical: false, now, throwDenied: true);
        var slowStage = new StubStage("slow", deepOnly: false, cacheable: false, safetyCritical: false, now, delayMs: 2_000);

        var coordinator = new BoundedScanCoordinator(
            [fastStage, deniedStage, slowStage],
            clock: new FixedClock(now),
            options: new BoundedScanOptions { QuickDeadline = TimeSpan.FromMilliseconds(250), PerStageCap = TimeSpan.FromMilliseconds(150) });

        using var store = MeasurementStore.Open(DbPath);
        var partial = await coordinator.RunAsync(ScanMode.Quick, "fp-1", store, "s-partial", TestContext.Current.CancellationToken);
        Assert.False(partial.Canceled);
        Assert.True(partial.IsPartial);
        Assert.Equal(ScanStageStatus.Completed, partial.Stages.Single(s => s.StageId == "fast").Status);
        Assert.Equal(ScanStageStatus.Denied, partial.Stages.Single(s => s.StageId == "denied").Status);
        Assert.Equal(ScanStageStatus.TimedOut, partial.Stages.Single(s => s.StageId == "slow").Status);
        Assert.Single(partial.Evidence); // fast stage data preserved!

        // Cancellation returns promptly and writes zero evidence for the canceled scan.
        using var cts = new CancellationTokenSource(50);
        var canceled = await coordinator.RunAsync(ScanMode.Quick, "fp-1", store, "s-cancel", cts.Token);
        Assert.True(canceled.Canceled);
        Assert.Empty(canceled.Evidence);
    }

    [Fact]
    public async Task Every_stage_that_runs_reports_its_start_and_its_outcome()
    {
        var now = new DateTimeOffset(2026, 12, 9, 9, 0, 0, TimeSpan.Zero);
        var coordinator = new BoundedScanCoordinator(
            [new StubStage("one", false, false, false, now), new StubStage("deep", true, false, false, now), new StubStage("denied", false, false, false, now, throwDenied: true)],
            clock: new FixedClock(now));
        var seen = new List<string>();

        await coordinator.RunAsync(ScanMode.Quick, "fp", cancellationToken: TestContext.Current.CancellationToken, onStage: (id, status) => seen.Add($"{id}:{status}"));

        Assert.Equal(["one:", "one:Completed", "denied:", "denied:Denied"], seen);
    }

    private sealed class FixedClock(DateTimeOffset utc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utc;
    }

    private sealed class StubStage(string id, bool deepOnly, bool cacheable, bool safetyCritical, DateTimeOffset now, bool throwDenied = false, int delayMs = 0) : IScanStage
    {
        public int Calls { get; private set; }
        public string StageId => id;
        public bool IsDeepOnly => deepOnly;
        public bool IsCacheable => cacheable;
        public bool IsSafetyCritical => safetyCritical;
        public TimeSpan CacheTtl => TimeSpan.FromMinutes(10);

        public async Task<ScanStageResult> ExecuteAsync(ScanExecutionContext context, CancellationToken cancellationToken)
        {
            Calls++;
            if (delayMs > 0) await Task.Delay(delayMs, cancellationToken);
            if (throwDenied) throw new UnauthorizedAccessException("denied");
            var ev = new EvidenceRecord(
                $"{context.ScanId}:{id}", EvidenceRecord.CurrentSchema, context.ScanId, now, TimeSpan.FromMilliseconds(1), now.AddMinutes(10),
                "scan-02/1.1.0", $"test.{id}", $"target:{id}", EvidenceScope.Machine, "StubStage", "ok", null, EvidenceQuality.Measured);
            return new ScanStageResult(ScanStageStatus.Completed, [ev]);
        }
    }
}
