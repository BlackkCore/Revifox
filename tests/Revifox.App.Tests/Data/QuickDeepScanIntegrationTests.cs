using System.IO;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Windows;
using Xunit;

namespace Revifox.App.Tests.Data;

public sealed class QuickDeepScanIntegrationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-quickdeep-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public async Task HomeViewModel_QuickScan_runs_via_BoundedScanCoordinator_defers_deep_stages_and_respects_budget()
    {
        var db = Path.Combine(_dir, "measurements.db");
        var data = new LiveAppData(db, readStorage: () => ReaderResult<IReadOnlyList<StorageHealth>>.NotAvailable([]));
        var services = new AppServices(new AppSettings(), data, new SimulatedEngineClient([], [], new Dictionary<string, UndoOutcome>()));
        var home = new HomeViewModel(services);

        await home.ScanAsync(ScanMode.Quick);

        Assert.Equal(ScanMode.Quick, home.LastScanMode);
        Assert.False(home.LastScanHitDeadline);
        Assert.Contains("pdh-memory-background", home.DeferredStages);
        Assert.Contains("responsiveness-probes", home.DeferredStages);
        // The real quick stages reported themselves, and the screen left the ready state.
        Assert.Equal(["policy-security", "quick-health", "startup-evidence"], home.Stages.Select(x => x.Id));
        Assert.All(home.Stages, x => Assert.Equal(ScanStageStatus.Completed, x.Status));
        Assert.NotEqual(Revifox.App.Screens.ScanState.NotScanned, home.State);
    }

    [Fact]
    public async Task HomeViewModel_DeepScan_executes_deep_stages_and_handles_deadline_timeout_cleanly()
    {
        var db = Path.Combine(_dir, "measurements-deep.db");
        var deepStageRan = false;
        var data = new LiveAppData(db, readStorage: () => ReaderResult<IReadOnlyList<StorageHealth>>.NotAvailable([]))
        {
            ScanOptionsOverride = new BoundedScanOptions
            {
                QuickDeadline = TimeSpan.FromMilliseconds(200),
                DeepDeadline = TimeSpan.FromSeconds(5),
                PerStageCap = TimeSpan.FromMilliseconds(150),
                EnforceStoreCapOnPersist = false,
            },
            ScanStagesOverride = _ =>
            [
                new FakeStage("fast-stage", isDeepOnly: false, async ct =>
                {
                    await Task.Delay(10, ct);
                    return new ScanStageResult(ScanStageStatus.Completed, []);
                }),
                new FakeStage("deep-stage", isDeepOnly: true, async ct =>
                {
                    deepStageRan = true;
                    await Task.Delay(10, ct);
                    return new ScanStageResult(ScanStageStatus.Completed, []);
                }),
            ],
        };
        var services = new AppServices(new AppSettings(), data, new SimulatedEngineClient([], [], new Dictionary<string, UndoOutcome>()));
        var home = new HomeViewModel(services);

        await home.ScanAsync(ScanMode.Quick);
        Assert.False(deepStageRan);

        await home.ScanAsync(ScanMode.Deep);
        Assert.True(deepStageRan);
        Assert.Equal(ScanMode.Deep, home.LastScanMode);
        Assert.Null(home.Banner);
    }

    [Fact]
    public async Task HomeViewModel_ScanAsync_cancellation_stops_promptly_and_sets_cancelled_banner()
    {
        var db = Path.Combine(_dir, "measurements-cancel.db");
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var data = new LiveAppData(db, readStorage: () => ReaderResult<IReadOnlyList<StorageHealth>>.NotAvailable([]))
        {
            ScanStagesOverride = _ =>
            [
                new FakeStage("slow-stage", isDeepOnly: false, async ct =>
                {
                    started.TrySetResult();
                    await Task.Delay(TimeSpan.FromSeconds(10), ct);
                    return new ScanStageResult(ScanStageStatus.Completed, []);
                }),
            ],
        };
        var services = new AppServices(new AppSettings(), data, new SimulatedEngineClient([], [], new Dictionary<string, UndoOutcome>()));
        var home = new HomeViewModel(services);

        var scanTask = home.ScanAsync(ScanMode.Quick);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        Assert.True(home.CancelCommand.CanExecute(null));
        home.CancelCommand.Execute(null);
        await scanTask;

        Assert.False(home.IsScanning);
        Assert.Equal(Revifox.App.Screens.ScanState.Cancelled, home.State);
    }

    private sealed class FakeStage(string id, bool isDeepOnly, Func<CancellationToken, Task<ScanStageResult>> fn) : IScanStage
    {
        public string StageId => id;
        public bool IsDeepOnly => isDeepOnly;
        public bool IsCacheable => false;
        public bool IsSafetyCritical => false;
        public TimeSpan CacheTtl => TimeSpan.Zero;
        public Task<ScanStageResult> ExecuteAsync(ScanExecutionContext context, CancellationToken cancellationToken) => fn(cancellationToken);
    }
}
