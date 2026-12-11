using System.IO;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Ipc;

namespace Revifox.App.Tests;

public sealed class EndToEndScreenWiringTests
{
    [Fact]
    public async Task Findings_and_Benchmarks_ViewModels_reach_Phase5_and_Phase7_capabilities_via_IAppData()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), "revifox-e2e-vm-" + Guid.NewGuid().ToString("N") + ".db");
        var live = new LiveAppData(dbPath) { ReadBenchmarkAcPower = () => true, ReadSessionCpu = _ => 0 };
        var engine = new SimulatedEngineClient([], [], new Dictionary<string, UndoOutcome>());
        var services = new AppServices(new AppSettings(), live, engine);

        // 1. FindingsViewModel reaches /Debloat + Driver advisory through IAppData.
        var findingsVm = new FindingsViewModel(services);
        findingsVm.Refresh();
        Assert.NotNull(findingsVm.DebloatAdvisory);
        Assert.All(findingsVm.DebloatAdvisory.Items, item => Assert.False(item.SelectedByDefault));
        Assert.NotNull(findingsVm.DriverAdvisory);
        Assert.True(findingsVm.DriverAdvisory.ReadOnly);

        // 2. BenchmarksViewModel reaches compute benchmark through IAppData and resets busy state.
        var benchmarks = new BenchmarksViewModel(services);
        var bench = await benchmarks.RunComputeBenchmarkAsync(workIterations: 32, sampleCount: 3, ct: TestContext.Current.CancellationToken);
        // This times a tiny real workload, so a loaded machine can make a run honestly inconclusive; measure again, as the screen asks the person to.
        for (var retry = 0; retry < 20 && bench.Status == BenchmarkRunStatus.HighNoiseInconclusive; retry++)
            bench = await benchmarks.RunComputeBenchmarkAsync(workIterations: 32, sampleCount: 3, ct: TestContext.Current.CancellationToken);
        Assert.Equal(BenchmarkRunStatus.Completed, bench.Status);
        Assert.Same(bench, benchmarks.LastResult);
        Assert.False(benchmarks.Busy);
        Assert.Contains("Completed", benchmarks.Status, StringComparison.Ordinal);
        Assert.NotEmpty(benchmarks.Detail);
        var results = new ResultsViewModel(services);
        results.Refresh();
        Assert.True(results.HasBenchmarkHistory);
    }
}
