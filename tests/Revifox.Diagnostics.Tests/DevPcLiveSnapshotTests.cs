using System.Diagnostics;
using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Diagnostics;

/// <summary>Read-only 10 s run of the real live snapshot on the PC the tests run on (no store, no files). <c>dotnet test --filter "Category=DevPc"</c>.</summary>
[Trait("Category", "DevPc")]
public class DevPcLiveSnapshotTests
{
    [Fact]
    public void Real_snapshot_takes_about_ten_seconds_and_explains_itself()
    {
        var snapshot = new LiveSnapshot(new PdhCounterReader(), new HardwareInfoSource(ReaderResult<IReadOnlyList<StorageHealth>>.NotAvailable([])));
        var clock = Stopwatch.StartNew();
        var d = snapshot.Run(ct: TestContext.Current.CancellationToken);
        clock.Stop();

        Assert.InRange(clock.Elapsed.TotalSeconds, 8, 15);
        Assert.NotNull(d.Cpu.CpuDemandPercent);
        Assert.NotNull(d.Memory);
        Assert.NotNull(d.DiskActivePercent);   // the new disk and per-program counter paths must resolve on a real PC
        Assert.NotEmpty(d.TopByCpu);
        var e = LiveDiagnosis.Explain(d);
        Assert.NotEmpty(e.Statements);
        Assert.All(e.Statements, s => Assert.False(s.Basis == EvidenceBasis.Estimated && s.Label == EvidenceLabel.Confirmed));
        Assert.True(d.TopByCpu.Count <= LiveSnapshot.TopCount && d.TopByDisk.Count <= LiveSnapshot.TopCount);

        // Program names stay out of the diagnostic output on purpose; only ids and counts are printed.
        TestContext.Current.TestOutputHelper?.WriteLine(
            $"elapsed={clock.Elapsed.TotalSeconds:0.0}s cpu={d.Cpu.CpuDemandPercent:0}% clock={d.Cpu.ClockPercentOfMax:0}% thermal={d.Cpu.Thermal?.Level.ToString() ?? "n/a"} " +
            $"mem={d.Memory?.Level.ToString() ?? "n/a"} diskActive={d.DiskActivePercent:0}% queue={d.DiskQueueLength:0.0} gpu={d.Gpu.EngineUtilizationPercent:0}% " +
            $"topCpu={d.TopByCpu.Count} topDisk={d.TopByDisk.Count} statements=[{string.Join(",", e.Statements.Select(s => s.Id))}] notMeasured=[{string.Join(",", e.NotMeasured)}]");
    }
}
