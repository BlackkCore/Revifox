using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.Diagnostics;

internal static class LiveSnapshotTestExtensions
{
    public static LiveSnapshotData Go(this LiveSnapshot s, TimeSpan? duration = null) => s.Run(duration, TestContext.Current.CancellationToken);
}

public class LiveSnapshotTests
{
    private sealed class Recording(params CounterSeries[] series) : ICounterSource
    {
        public int Samples, Interval;
        public ReaderResult<IReadOnlyList<CounterSeries>> Sample(IReadOnlyList<string> counterPaths, int samples, int intervalMs, CancellationToken ct = default)
        {
            (Samples, Interval) = (samples, intervalMs);
            return ReaderResult<IReadOnlyList<CounterSeries>>.Ok(series);
        }
    }

    private static CounterSeries S(string path, params double[] v) => new(path, SourceStatus.Ok, v);
    private static HardwareInfoSource Hw(StorageMediaType media = StorageMediaType.Hdd, StorageBusType bus = StorageBusType.Sata) =>
        new(ReaderResult<IReadOnlyList<StorageHealth>>.Ok([new StorageHealth("disk0", media, bus, 1, null, null, null, SourceStatus.NotAvailable)]));
    private static ReaderResult<PowerState> Ac() => ReaderResult<PowerState>.Ok(new PowerState(true, null, false, "Balanced"));

    private static LiveSnapshot Make(ICounterSource c, StorageMediaType media = StorageMediaType.Hdd) => new(c, Hw(media), Ac, logicalCpus: 4);

    [Fact]
    public void Run_TenSeconds_AsksForTenSamplesOneSecondApart()
    {
        var c = new Recording();
        var d = Make(c).Go(TimeSpan.FromSeconds(10));
        Assert.Equal((10, 1000), (c.Samples, c.Interval));
        Assert.Equal(10, d.SampleCount);
    }

    [Fact]
    public void Run_NothingReadable_LeavesEverythingNull_NeverZero()
    {
        var d = Make(new Recording()).Go();
        Assert.Null(d.Cpu.CpuDemandPercent);
        Assert.Null(d.Cpu.ClockPercentOfMax);
        Assert.Null(d.Cpu.Thermal);
        Assert.Null(d.Cpu.PerformanceLimitFlags);
        Assert.Null(d.Memory);
        Assert.Null(d.DiskActivePercent);
        Assert.Null(d.Disk.ReadLatencySeconds);
        Assert.Null(d.Gpu.EngineUtilizationPercent);
        Assert.Empty(d.TopByCpu);
        Assert.Empty(d.TopByDisk);
        Assert.Equal("live.nodata", Assert.Single(LiveDiagnosis.Explain(d).Statements).Id);
    }

    [Fact]
    public void Run_MissingPagingCounter_StaysMissing_AndTheSnapshotIsNotConfirmedHealthy()
    {
        LiveSnapshotData Snap(bool withPaging)
        {
            var series = new List<CounterSeries>
            {
                S(CounterPaths.ProcessorUtility, 5, 5, 5), S(CounterPaths.MemoryCommittedBytes, 50, 50, 50), S(CounterPaths.MemoryCommitLimit, 100, 100, 100),
                S(@"\PhysicalDisk(0 C:)\% Idle Time", 95, 95, 95), S(@"\PhysicalDisk(0 C:)\Avg. Disk sec/Read", 0.001), S(@"\PhysicalDisk(0 C:)\Avg. Disk sec/Write", 0.001),
            };
            if (withPaging) series.Add(S(CounterPaths.MemoryPagesInputPerSec, 0, 0, 0));
            return Make(new Recording([.. series]), StorageMediaType.Ssd).Go();
        }

        var without = Snap(withPaging: false);
        Assert.False(without.Memory!.PagingMeasured);
        var e = LiveDiagnosis.Explain(without);
        Assert.Equal("live.healthy.partial", Assert.Single(e.Statements).Id);
        Assert.Contains("memory-paging", e.NotMeasured);

        var with = Snap(withPaging: true);
        Assert.True(with.Memory!.PagingMeasured);
        Assert.Equal("live.healthy", Assert.Single(LiveDiagnosis.Explain(with).Statements).Id);
    }

    [Fact]
    public void Run_NonOkCounterSource_IsNotAnEmptyHealthyResult()
    {
        var d = Make(new FailingCounters()).Go();
        Assert.Null(d.Cpu.CpuDemandPercent);
        Assert.Equal("live.nodata", Assert.Single(LiveDiagnosis.Explain(d).Statements).Id);
    }

    private sealed class FailingCounters : ICounterSource
    {
        public ReaderResult<IReadOnlyList<CounterSeries>> Sample(IReadOnlyList<string> counterPaths, int samples, int intervalMs, CancellationToken ct = default) =>
            ReaderResult<IReadOnlyList<CounterSeries>>.NotAvailable([]);
    }

    [Fact]
    public void Run_ReadsCpuMemoryDiskGpuAndClock()
    {
        var d = Make(new Recording(
            S(CounterPaths.ProcessorUtility, 95, 97, 99), S(CounterPaths.ProcessorPerformance, 40, 40, 40), S(CounterPaths.ProcessorPerformanceLimitFlags, 0, 4, 0),
            S(CounterPaths.MemoryCommittedBytes, 90, 90, 90), S(CounterPaths.MemoryCommitLimit, 100, 100, 100), S(CounterPaths.MemoryPagesInputPerSec, 10, 10, 10),
            S(@"\PhysicalDisk(0 C:)\% Idle Time", 0, 0, 0), S(@"\PhysicalDisk(_Total)\% Idle Time", 50, 50, 50),
            S(@"\PhysicalDisk(0 C:)\Avg. Disk Queue Length", 3, 3, 3),
            S(@"\PhysicalDisk(0 C:)\Avg. Disk sec/Read", 0.03, 0.03, 0.03), S(@"\PhysicalDisk(0 C:)\Avg. Disk sec/Write", 0.001),
            S(@"\GPU Engine(pid_10_luid_0x0_0x1_phys_0_eng_0_engtype_3D)\Utilization Percentage", 30, 30),
            S(@"\GPU Engine(pid_20_luid_0x0_0x1_phys_0_eng_0_engtype_3D)\Utilization Percentage", 40, 40),
            S(@"\GPU Engine(pid_20_luid_0x0_0x1_phys_0_eng_1_engtype_Copy)\Utilization Percentage", 5, 5))).Go();

        Assert.Equal(97, d.Cpu.CpuDemandPercent);
        Assert.Equal(40, d.Cpu.ClockPercentOfMax);
        Assert.Equal(4, d.Cpu.PerformanceLimitFlags);
        Assert.Equal(true, d.Cpu.Power?.OnAc);
        Assert.Equal(0.9, d.Memory!.CommitRatio, 6);
        Assert.Equal(MemoryPressureLevel.Elevated, d.Memory.Level);
        Assert.Equal(100, d.DiskActivePercent);      // busiest real disk, not _Total
        Assert.Equal(3, d.DiskQueueLength);
        Assert.Equal(0.03, d.Disk.ReadLatencySeconds);
        Assert.Equal(true, d.Disk.IsHdd);
        Assert.Equal(70, d.Gpu.EngineUtilizationPercent); // same engine summed over programs; the Copy engine is separate
    }

    [Fact]
    public void Run_TopPrograms_AreAggregatedByName_SkipPseudoInstances_AndNormalisedToTheWholeCpu()
    {
        var d = Make(new Recording(
            S(@"\Process(_Total)\% Processor Time", 400), S(@"\Process(Idle)\% Processor Time", 300),
            S(@"\Process(worker)\% Processor Time", 100, 100), S(@"\Process(worker#1)\% Processor Time", 60, 60),
            S(@"\Process(small)\% Processor Time", 4, 4),
            S(@"\Process(worker)\IO Data Bytes/sec", 1_000_000), S(@"\Process(disker#3)\IO Data Bytes/sec", 5_000_000, 5_000_000),
            S(@"\Process(_Total)\IO Data Bytes/sec", 9e9))).Go();

        Assert.Equal(["worker", "small"], d.TopByCpu.Select(p => p.Name));
        Assert.Equal(40, d.TopByCpu[0].CpuPercent);   // (100 + 60) / 4 logical CPUs
        Assert.Equal(["disker", "worker"], d.TopByDisk.Select(p => p.Name));
        Assert.Equal(5_000_000, d.TopByDisk[0].DiskBytesPerSec);
    }

    [Fact]
    public void Run_TopLists_AreCappedAtFive()
    {
        var series = Enumerable.Range(1, 9).Select(i => S($@"\Process(p{i})\% Processor Time", i)).ToArray();
        Assert.Equal(5, Make(new Recording(series)).Go().TopByCpu.Count);
    }

    [Fact]
    public void Run_Thermal_NullWithoutCounters_ElseAssessedPerZone()
    {
        Assert.Null(Make(new Recording()).Go().Cpu.Thermal);

        var d = Make(new Recording(S(@"\Thermal Zone Information(TZ0)\Temperature", 301, 301), S(@"\Thermal Zone Information(TZ0)\% Passive Limit", 100, 70),
            S(@"\Thermal Zone Information(TZ0)\Throttle Reasons", 0, 0))).Go();
        Assert.Equal(ThermalEvidenceLevel.PassiveLimitActive, d.Cpu.Thermal!.Level);
        Assert.False(d.Cpu.Thermal.TemperatureInformative);   // a constant reading is no evidence
    }

    [Theory]
    [InlineData(StorageMediaType.Hdd, true)]
    [InlineData(StorageMediaType.Ssd, false)]
    public void Run_IsHdd_ComesFromTheDriveClass(StorageMediaType media, bool expected)
    {
        Assert.Equal(expected, Make(new Recording(), media).Go().Disk.IsHdd);
    }

    [Fact]
    public void Run_UnknownDriveClass_IsNull_SoNoHardDriveClaimIsPossible()
    {
        var snap = new LiveSnapshot(new Recording(S(@"\PhysicalDisk(0 C:)\% Idle Time", 0, 0), S(@"\Process(SearchIndexer)\IO Data Bytes/sec", 9e6, 9e6)),
            new HardwareInfoSource(ReaderResult<IReadOnlyList<StorageHealth>>.NotAvailable([])), Ac, 4);
        var d = snap.Go();
        Assert.Null(d.Disk.IsHdd);
        Assert.DoesNotContain(LiveDiagnosis.Explain(d).Statements, s => s.Id == "disk.busy.indexing");
    }

    [Fact]
    public void Run_EndToEnd_SearchIndexingOnAnHdd_IsExplained()
    {
        var d = Make(new Recording(S(@"\PhysicalDisk(0 C:)\% Idle Time", 0, 0, 0), S(@"\Process(SearchIndexer)\IO Data Bytes/sec", 20e6, 20e6),
            S(ProcessorOnly, 5, 5))).Go();
        Assert.Contains(LiveDiagnosis.Explain(d).Statements, s => s.Id == "disk.busy.indexing" && s.Basis == EvidenceBasis.Estimated);
    }

    private const string ProcessorOnly = CounterPaths.ProcessorUtility;

    [Fact]
    public void LiveSnapshot_HasNoStoreOrLogDependency_SoProgramNamesCannotBePersisted()
    {
        var ctor = Assert.Single(typeof(LiveSnapshot).GetConstructors());
        Assert.DoesNotContain(ctor.GetParameters(), p => p.ParameterType == typeof(MeasurementStore) || p.ParameterType == typeof(IMeasurementReader));
        Assert.DoesNotContain(typeof(LiveSnapshot).GetFields(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic),
            f => f.FieldType == typeof(MeasurementStore) || f.FieldType == typeof(IMeasurementReader));
    }
}
