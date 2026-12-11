using Revifox.Core;
using Xunit;

namespace Revifox.Windows.Tests;

/// <summary>
/// T- (Win32): CPU topology (hybrid x64, native ARM64, empty fallback) and live read-only
/// FirmwareAndSleepReader sanity check without touching system state.
/// </summary>
public sealed class CpuTopologyAndFirmwareTests
{
    [Fact]
    public void Hybrid_x64_and_native_arm64_topologies_classify_efficiency_classes_and_smt_accurately()
    {
        var hybridCores = Enumerable.Repeat(new RawProcessorCoreRecord(1, 2, true), 6)
            .Concat(Enumerable.Repeat(new RawProcessorCoreRecord(0, 1, false), 8))
            .ToList();
        var x64 = CpuTopologyReader.BuildFromRaw("X64", hybridCores, processorGroups: 1, numaNodes: 1);
        Assert.Equal("X64", x64.Architecture);
        Assert.Equal(14, x64.PhysicalCores);
        Assert.Equal(20, x64.LogicalProcessors);
        Assert.True(x64.HasSmt);
        Assert.True(x64.IsHybrid);
        Assert.Equal(2, x64.EfficiencyClasses.Count);
        Assert.Equal(EvidenceQuality.Measured, x64.Quality);

        var armCores = Enumerable.Repeat(new RawProcessorCoreRecord(1, 1, false), 4)
            .Concat(Enumerable.Repeat(new RawProcessorCoreRecord(0, 1, false), 4))
            .ToList();
        var arm64 = CpuTopologyReader.BuildFromRaw("Arm64", armCores, processorGroups: 1, numaNodes: 1);
        Assert.Equal("Arm64", arm64.Architecture);
        Assert.Equal(8, arm64.PhysicalCores);
        Assert.Equal(8, arm64.LogicalProcessors);
        Assert.False(arm64.HasSmt);
        Assert.True(arm64.IsHybrid);
        Assert.Equal(EvidenceQuality.Measured, arm64.Quality);

        var empty = CpuTopologyReader.BuildFromRaw("X64", [], 1, 1);
        Assert.Equal(EvidenceQuality.Unknown, empty.Quality);
    }

    [Fact]
    public void Live_readonly_cpu_topology_and_firmware_sleep_readers_return_well_formed_data()
    {
        var cpu = CpuTopologyReader.Read();
        Assert.True(cpu.LogicalProcessors > 0);
        Assert.Equal(EvidenceQuality.Measured, cpu.Quality);

        var fw = FirmwareAndSleepReader.Read("TestVendor", "1.0", "BoardCo", "Board-1");
        Assert.Equal("TestVendor", fw.BiosVendor);
        Assert.NotEqual(EvidenceQuality.Unsupported, fw.Quality);
    }
}
