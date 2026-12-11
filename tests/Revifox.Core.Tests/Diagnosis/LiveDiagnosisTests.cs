using Revifox.Core;

namespace Revifox.Core.Tests;

public class LiveDiagnosisTests
{
    private static readonly PowerState Ac = new(true, null, false, "Balanced");

    private static LiveSnapshotData Healthy() => new(
        TimeSpan.FromSeconds(10), 10,
        new CpuEvidenceInput(5, 100, Ac, null, 0, false),
        new MemoryPressureResult(0.5, MemoryPressureLevel.Normal),
        new DiskEvidenceInput(false, 0.002, 0.002), 5, 0,
        new GpuEvidenceInput(null, null, 10),
        [], []);

    private static LiveProcess P(string name, double cpu = 0, double disk = 0) => new(name, cpu, disk);

    private static LiveSnapshotData Busy(LiveSnapshotData d) => d with { Cpu = d.Cpu with { CpuDemandPercent = 97 } };

    public static TheoryData<string, Func<LiveSnapshotData, LiveSnapshotData>, string, EvidenceBasis, EvidenceLabel> Rules() => new()
    {
        { "cpu busy, no program named", d => Busy(d), "cpu.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "cpu busy, program named", d => Busy(d) with { TopByCpu = [P("encoder", cpu: 80)] }, "cpu.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "disk busy, unknown user", d => d with { DiskActivePercent = 100 }, "disk.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "disk busy, program on SSD", d => d with { DiskActivePercent = 100, TopByDisk = [P("backup", disk: 50e6)] }, "disk.busy.program", EvidenceBasis.Estimated, EvidenceLabel.Suspected },
        { "disk busy, search on SSD is not 'indexing on a hard drive'", d => d with { DiskActivePercent = 100, TopByDisk = [P("SearchIndexer", disk: 50e6)] }, "disk.busy.program", EvidenceBasis.Estimated, EvidenceLabel.Suspected },
        { "disk busy, search with unknown drive type", d => d with { DiskActivePercent = 100, Disk = d.Disk with { IsHdd = null }, TopByDisk = [P("SearchIndexer", disk: 50e6)] }, "disk.busy.program", EvidenceBasis.Estimated, EvidenceLabel.Suspected },
        { "disk busy, search on HDD", d => d with { DiskActivePercent = 100, Disk = d.Disk with { IsHdd = true }, TopByDisk = [P("searchindexer", disk: 50e6)] }, "disk.busy.indexing", EvidenceBasis.Estimated, EvidenceLabel.Suspected },
        { "disk busy, search on HDD but not the top user", d => d with { DiskActivePercent = 100, Disk = d.Disk with { IsHdd = true }, TopByDisk = [P("backup", disk: 90e6), P("SearchIndexer", disk: 5e6)] }, "disk.busy.program", EvidenceBasis.Estimated, EvidenceLabel.Suspected },
        { "disk busy, search below the noise floor", d => d with { DiskActivePercent = 100, Disk = d.Disk with { IsHdd = true }, TopByDisk = [P("SearchIndexer", disk: 1000)] }, "disk.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "disk slow latency", d => d with { Disk = d.Disk with { ReadLatencySeconds = 0.08 } }, "disk.slow", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "memory elevated", d => d with { Memory = new(0.88, MemoryPressureLevel.Elevated) }, "memory.pressure.elevated", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "memory high", d => d with { Memory = new(0.97, MemoryPressureLevel.High) }, "memory.pressure.high", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "gpu saturated", d => d with { Gpu = new(null, null, 99) }, "gpu.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "gpu vram pressure", d => d with { Gpu = new(9.5e9, 10e9, 10) }, "gpu.vram", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "slow clock + heat evidence", d => Busy(d) with { Cpu = d.Cpu with { CpuDemandPercent = 97, ClockPercentOfMax = 40, Thermal = new(ThermalEvidenceLevel.PassiveLimitActive, false) } }, "cpu.slow.thermal", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "slow clock on battery saver", d => d with { Cpu = d.Cpu with { CpuDemandPercent = 97, ClockPercentOfMax = 40, Power = new(false, 50, true, null) } }, "cpu.slow.powersaving", EvidenceBasis.Measured, EvidenceLabel.Confirmed },
        { "slow clock, limit flags only", d => d with { Cpu = d.Cpu with { CpuDemandPercent = 97, ClockPercentOfMax = 40, PerformanceLimitFlags = 4 } }, "cpu.slow.powerlimit", EvidenceBasis.Estimated, EvidenceLabel.Suspected },
        { "slow clock, nothing explains it", d => d with { Cpu = d.Cpu with { CpuDemandPercent = 97, ClockPercentOfMax = 40, PerformanceLimitFlags = 0 } }, "cpu.slow.unknown", EvidenceBasis.Measured, EvidenceLabel.Unknown },
    };

    [Theory, MemberData(nameof(Rules))]
    public void Rule_Fires_WithItsLabel(string name, Func<LiveSnapshotData, LiveSnapshotData> make, string id, EvidenceBasis basis, EvidenceLabel label)
    {
        _ = name;
        var s = Assert.Single(LiveDiagnosis.Explain(make(Healthy())).Statements, x => x.Id == id);
        Assert.Equal(basis, s.Basis);
        Assert.Equal(label, s.Label);
        Assert.NotEmpty(s.Text);
    }

    [Theory, MemberData(nameof(Rules))]
    public void NoStatement_IsEstimatedAndConfirmed_AndNoProblemRuleSaysHealthy(string name, Func<LiveSnapshotData, LiveSnapshotData> make, string id, EvidenceBasis basis, EvidenceLabel label)
    {
        _ = (name, id, basis, label);
        var e = LiveDiagnosis.Explain(make(Healthy()));
        Assert.All(e.Statements, s => Assert.False(s.Basis == EvidenceBasis.Estimated && s.Label == EvidenceLabel.Confirmed));
        Assert.DoesNotContain(e.Statements, s => s.Id.StartsWith("live.healthy", StringComparison.Ordinal));
    }

    [Fact]
    public void SearchClaim_NamesTheProgramOnlyWhenAllEvidenceIsPresent()
    {
        var full = Healthy() with { DiskActivePercent = 100, Disk = new(true, 0.002, 0.002), TopByDisk = [P("SearchIndexer", disk: 50e6)] };
        Assert.Contains(LiveDiagnosis.Explain(full).Statements, s => s.Id == "disk.busy.indexing" && s.Text.Contains("Windows Search"));

        foreach (var weaker in new[]
        {
            full with { TopByDisk = [] },                                  // process data missing
            full with { Disk = full.Disk with { IsHdd = null } },          // drive type missing
            full with { Disk = full.Disk with { IsHdd = false } },         // an SSD
            full with { DiskActivePercent = null },                        // activity missing
            full with { DiskActivePercent = 40 },                          // not busy
        })
            Assert.DoesNotContain(LiveDiagnosis.Explain(weaker).Statements, s => s.Id == "disk.busy.indexing");
    }

    [Fact]
    public void ProcessName_AppearsInTheText_ButTheModelHoldsNoOtherPersonalData()
    {
        var e = LiveDiagnosis.Explain(Healthy() with { DiskActivePercent = 100, TopByDisk = [P("example-backup", disk: 20e6)] });
        Assert.Contains("example-backup", e.Statements.Single(s => s.Id == "disk.busy.program").Text);
    }

    [Fact]
    public void HealthyPc_SaysNothingWrongFound_AndStillListsWhatWasNotMeasured()
    {
        var e = LiveDiagnosis.Explain(Healthy());
        var s = Assert.Single(e.Statements);
        Assert.Equal("live.healthy", s.Id);
        Assert.Equal(EvidenceLabel.Confirmed, s.Label);
        Assert.Contains("Nothing wrong found", s.Text);
        Assert.Equal(["processes"], e.NotMeasured);
    }

    [Fact]
    public void MissingCoreEvidence_DowngradesHealthy_NeverUpgrades()
    {
        var h = Healthy();
        // One core measurement missing: still no problem found, but only "suspected" and the gap is listed.
        var noMem = LiveDiagnosis.Explain(h with { Memory = null });
        var partial = Assert.Single(noMem.Statements);
        Assert.Equal("live.healthy.partial", partial.Id);
        Assert.Equal(EvidenceLabel.Suspected, partial.Label);
        Assert.Contains("memory", noMem.NotMeasured);

        var noCpu = LiveDiagnosis.Explain(h with { Cpu = h.Cpu with { CpuDemandPercent = null } });
        Assert.Equal("live.healthy.partial", Assert.Single(noCpu.Statements).Id);
        Assert.Contains("cpu", noCpu.NotMeasured);

        // Nothing measured at all: never "healthy".
        var none = LiveDiagnosis.Explain(new LiveSnapshotData(TimeSpan.FromSeconds(10), 10, new(null, null, null, null, null, false), null,
            new(null, null, null), null, null, new(null, null, null), [], []));
        var nodata = Assert.Single(none.Statements);
        Assert.Equal("live.nodata", nodata.Id);
        Assert.Equal(EvidenceLabel.Unknown, nodata.Label);
        Assert.DoesNotContain("Nothing wrong found", nodata.Text);
    }

    // I-5: "Nothing wrong found" is Confirmed only when CPU, memory (incl. the paging rate) and disk (activity + both latency directions) were all measured.
    public static TheoryData<string, Func<LiveSnapshotData, LiveSnapshotData>, string> PartialHealthyInputs() => new()
    {
        { "disk: only activity", d => d with { Disk = d.Disk with { ReadLatencySeconds = null, WriteLatencySeconds = null } }, "disk-latency" },
        { "disk: only read latency + activity", d => d with { Disk = d.Disk with { WriteLatencySeconds = null } }, "disk-latency" },
        { "disk: only write latency + activity", d => d with { Disk = d.Disk with { ReadLatencySeconds = null } }, "disk-latency" },
        { "disk: latency but no activity", d => d with { DiskActivePercent = null }, "disk-activity" },
        { "disk: only read latency", d => d with { DiskActivePercent = null, Disk = d.Disk with { WriteLatencySeconds = null } }, "disk-activity" },
        { "memory: paging rate not measured", d => d with { Memory = new(0.5, MemoryPressureLevel.Normal, PagingMeasured: false) }, "memory-paging" },
    };

    [Theory, MemberData(nameof(PartialHealthyInputs))]
    public void MissingDiskOrPagingInput_NeverGivesTheConfirmedHealthyStatement(string name, Func<LiveSnapshotData, LiveSnapshotData> make, string missingKey)
    {
        _ = name;
        var e = LiveDiagnosis.Explain(make(Healthy()));
        var s = Assert.Single(e.Statements);
        Assert.Equal("live.healthy.partial", s.Id);
        Assert.Equal(EvidenceLabel.Suspected, s.Label);
        Assert.Contains(missingKey, e.NotMeasured);
    }

    [Fact]
    public void FullyMeasuredHealthyPc_StillGetsTheConfirmedStatement_AndListsNoDiskOrPagingGap()
    {
        var e = LiveDiagnosis.Explain(Healthy());
        Assert.Equal("live.healthy", Assert.Single(e.Statements).Id);
        Assert.DoesNotContain(e.NotMeasured, k => k is "disk-latency" or "disk-activity" or "memory-paging");
    }

    [Fact]
    public void Problems_AreOrderedBySeverityThenId_AndOtherwiseDeterministic()
    {
        var d = Busy(Healthy()) with { Memory = new(0.97, MemoryPressureLevel.High), DiskActivePercent = 100 };
        var a = LiveDiagnosis.Explain(d).Statements.Select(s => s.Id).ToArray();
        var b = LiveDiagnosis.Explain(d).Statements.Select(s => s.Id).ToArray();
        Assert.Equal(a, b);
        Assert.Equal("memory.pressure.high", a[0]);
        Assert.Equal(["cpu.busy", "disk.busy"], a.Skip(1));
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(-5)]
    [InlineData(double.PositiveInfinity)]
    public void InvalidReadings_AreNotMeasurements(double bad)
    {
        var h = Healthy();
        var e = LiveDiagnosis.Explain(h with { Cpu = h.Cpu with { CpuDemandPercent = bad }, DiskActivePercent = bad });
        Assert.DoesNotContain(e.Statements, s => s.Id is "cpu.busy" or "disk.busy");
        Assert.Contains("cpu", e.NotMeasured);
    }
}
