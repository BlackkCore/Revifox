using Revifox.Core;

namespace Revifox.Windows.Tests;

public class PdhCounterReaderTests
{
    [Fact]
    public void PlanSamples_KeepsRequestWhenWithinCap()
        => Assert.Equal(3, PdhCounterReader.PlanSamples(3, 100));

    [Fact]
    public void PlanSamples_ClampsToHardCap()
    {
        Assert.Equal(15, PdhCounterReader.PlanSamples(1000, 1000)); // 15 s / 1 s
        Assert.Equal(1, PdhCounterReader.PlanSamples(5, 20_000));   // one sample is always taken
    }

    [Fact]
    public void Interval_IsCappedAtTotalCap()
    {
        Assert.Equal(PdhCounterReader.MaxTotalMs, PdhCounterReader.EffectiveInterval(20_000));
        Assert.Equal(100, PdhCounterReader.EffectiveInterval(100));
    }

    [Fact]
    public void FormatFlags_IncludeNoCap100_SoBoostPercentagesAreNotClampedTo100()
    {
        Assert.Equal(0x8000u, PdhCounterReader.FormatFlags & 0x8000u); // PDH_FMT_NOCAP100
        Assert.Equal(0x200u, PdhCounterReader.FormatFlags & 0x200u);   // PDH_FMT_DOUBLE
    }

    [Theory]
    [InlineData(0, 100)]
    [InlineData(3, 0)]
    [InlineData(-1, 100)]
    public void PlanSamples_RejectsNonPositive(int samples, int interval)
        => Assert.Throws<ArgumentOutOfRangeException>(() => PdhCounterReader.PlanSamples(samples, interval));

    [Fact]
    public void SeriesStatus_NoValidValues_IsNotAvailable_NeverSilentEmptyOk()
    {
        Assert.Equal(SourceStatus.NotAvailable, PdhCounterReader.ToSeries("p", []).Status);
        Assert.Equal(SourceStatus.Ok, PdhCounterReader.ToSeries("p", [1.5]).Status);
    }

    [Fact]
    public void Fake_FlowsIntoThermalEvidence_MissingCounterIsNotAvailable()
    {
        ICounterSource src = new FakeCounterSource()
            .Set(CounterPaths.ThermalZoneTemperature, 27.9, 27.9, 27.9)
            .Set(CounterPaths.ThermalZoneThrottleReasons, 0, 0, 0);
        var r = src.Sample([CounterPaths.ThermalZoneTemperature, CounterPaths.ThermalZonePassiveLimit, CounterPaths.ThermalZoneThrottleReasons], 3, 100, TestContext.Current.CancellationToken);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(SourceStatus.NotAvailable, r.Data[1].Status);
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, ThermalEvidence.Assess(r.Data[0], r.Data[1], r.Data[2]).Level);
    }

    private const uint MoreData = 0x800007D2;

    [Fact]
    public void FetchArray_BufferTooSmallOnFetch_RequeriesSizeOnceAndSucceeds()
    {
        var sizes = new List<uint>();
        var calls = 0;
        var buffer = PdhCounterReader.FetchArray((ref uint size, ref uint count, IntPtr buf) =>
        {
            sizes.Add(size);
            switch (++calls)
            {
                case 1: size = 16; return MoreData;            // size query
                case 2: size = 48; return MoreData;            // instances appeared between the two calls: still too small
                default: count = 2; return 0;
            }
        }, out var items);
        try
        {
            Assert.NotEqual(IntPtr.Zero, buffer);
            Assert.Equal(2u, items);
            Assert.Equal([0u, 16u, 48u], sizes); // third call used the re-queried size
        }
        finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(buffer); }
    }

    [Fact]
    public void FetchArray_KeepsGrowingOnlyOnce_ThenGivesUp()
    {
        var calls = 0;
        var buffer = PdhCounterReader.FetchArray((ref uint size, ref uint count, IntPtr buf) => { calls++; size += 16; return MoreData; }, out _);
        Assert.Equal(IntPtr.Zero, buffer);
        Assert.Equal(3, calls); // size query + fetch + one retry
    }

    [Fact]
    public void FetchArray_NoDataOrOtherError_IsNoBuffer()
    {
        Assert.Equal(IntPtr.Zero, PdhCounterReader.FetchArray((ref uint size, ref uint count, IntPtr buf) => 0x800007D5, out _)); // PDH_NO_DATA
        Assert.Equal(IntPtr.Zero, PdhCounterReader.FetchArray((ref uint size, ref uint count, IntPtr buf) => { size = 0; return MoreData; }, out _));
    }

    // ---- real PC, read-only -------------------------------------------------

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_SamplesThreeCounters_StatusesOk_ValuesFinite()
    {
        string[] paths = [CounterPaths.MemoryCommittedBytes, CounterPaths.MemoryCommitLimit, CounterPaths.ProcessorPerformance];
        var r = new PdhCounterReader().Sample(paths, 3, 100, TestContext.Current.CancellationToken);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(3, r.Data.Count);
        foreach (var s in r.Data)
        {
            Assert.Equal(SourceStatus.Ok, s.Status);
            Assert.Equal(3, s.Values.Count);
            Assert.All(s.Values, v => Assert.True(double.IsFinite(v)));
        }
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_MissingCounter_IsNotAvailable_CallStillOk()
    {
        var r = new PdhCounterReader().Sample([CounterPaths.MemoryCommitLimit, @"\Nonexistent Set(*)\No Such Counter", @"\Memory\No Such Counter"], 2, 50, TestContext.Current.CancellationToken);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(SourceStatus.Ok, r.Data[0].Status);
        Assert.Equal(SourceStatus.NotAvailable, r.Data[1].Status);
        Assert.Equal(SourceStatus.NotAvailable, r.Data[2].Status);
        Assert.Empty(r.Data[2].Values);
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_Wildcard_ExpandsInstances()
    {
        var r = new PdhCounterReader().Sample([CounterPaths.PhysicalDiskLatencyRead], 2, 50, TestContext.Current.CancellationToken);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.NotEmpty(r.Data);
        Assert.All(r.Data, s => Assert.Equal(SourceStatus.Ok, s.Status));
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_ProcessorPerformance_IsReadUncapped()
    {
        // Not flaky: an idle CPU may read <= 100 at this moment (the gate run saw about 177 under boost), so the value itself is not
        // asserted; the NOCAP100 flag is pinned by FormatFlags_IncludeNoCap100. Max is reported to the test output for the record.
        var r = new PdhCounterReader().Sample([CounterPaths.ProcessorPerformance], 5, 200, TestContext.Current.CancellationToken);
        Assert.Equal(SourceStatus.Ok, r.Data[0].Status);
        Assert.All(r.Data[0].Values, v => Assert.True(double.IsFinite(v) && v >= 0));
        TestContext.Current.SendDiagnosticMessage("max % Processor Performance = " + r.Data[0].Values.Max());
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_Cancelled_Throws()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => new PdhCounterReader().Sample([CounterPaths.MemoryCommitLimit], 3, 100, cts.Token));
    }
}
