using Revifox.Core;

namespace Revifox.Windows.Tests;

public class BootHistoryReaderTests
{
    private static readonly DateTimeOffset Day = new(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);
    private static DateTimeOffset At(int h, int m) => Day.AddHours(h).AddMinutes(m);

    private static EventRecordData E27(DateTimeOffset t, string? bootType) =>
        new(27, "Microsoft-Windows-Kernel-Boot", t, [bootType]);

    private static EventRecordData E100(DateTimeOffset t, string? total = "31000", string? main = "12000", string? post = "19000", string? apps = "14") =>
        new(100, "Microsoft-Windows-Diagnostics-Performance", t, [total, main, post, apps]);

    private static EventQueryResult Ok(params EventRecordData[] events) => new(SourceStatus.Ok, events);

    private static BootHistoryResult Read(EventQueryResult system, EventQueryResult perf) =>
        BootHistoryReader.Read(new FakeEventSource(system, perf));

    [Fact]
    public void Read_Event100AfterBootType0Within60Min_IsColdWithDurations()
    {
        var t100 = At(8, 2);
        var r = Read(Ok(E27(At(8, 0), "0")), Ok(E100(t100)));
        Assert.Equal(SourceStatus.Ok, r.PerfLogStatus);
        Assert.Equal(new BootRecord(t100, BootType.Cold, 31000, 12000, 19000, 14), r.Boots.Single());
        Assert.Equal(1, r.BootTypeEventCount);
    }

    [Fact]
    public void Read_Event100WithoutBootTypeEvent_IsUnknown()
    {
        var r = Read(Ok(E27(At(6, 0), "0")), Ok(E100(At(8, 2))));
        Assert.Equal(BootType.Unknown, r.Boots.Single().Type);
    }

    [Fact]
    public void Read_BootTypeEventJustOutsideWindow_IsUnknown_AndExactlyOnWindowPairs()
    {
        var t100 = At(9, 0);
        Assert.Equal(BootType.Unknown, Read(Ok(E27(t100 - BootHistoryReader.PairingWindow - TimeSpan.FromSeconds(1), "0")), Ok(E100(t100))).Boots.Single().Type);
        Assert.Equal(BootType.Cold, Read(Ok(E27(t100 - BootHistoryReader.PairingWindow, "0")), Ok(E100(t100))).Boots.Single().Type);
    }

    [Fact]
    public void Read_PairingWindow_Is60Minutes() => Assert.Equal(TimeSpan.FromMinutes(60), BootHistoryReader.PairingWindow);

    [Fact]
    public void Read_BootType1_IsUnknown()
    {
        var r = Read(Ok(E27(At(8, 0), "1")), Ok(E100(At(8, 2))));
        Assert.Equal(BootType.Unknown, r.Boots.Single().Type);
    }

    [Fact]
    public void Read_PairsWithLatestPrecedingBootTypeEvent()
    {
        var r = Read(Ok(E27(At(7, 0), "1"), E27(At(8, 0), "0")), Ok(E100(At(8, 5))));
        Assert.Equal(BootType.Cold, r.Boots.Single().Type);
    }

    [Fact]
    public void Read_BootTypeEventAfterEvent100_NeverPairs()
    {
        var r = Read(Ok(E27(At(8, 5), "0")), Ok(E100(At(8, 2))));
        Assert.Equal(BootType.Unknown, r.Boots.Single().Type);
    }

    [Fact]
    public void Read_LatestBootTypeEventUnparsable_IsUnknown_NoFallbackToEarlier()
    {
        var r = Read(Ok(E27(At(8, 0), "0"), E27(At(8, 1), "abc")), Ok(E100(At(8, 2))));
        Assert.Equal(BootType.Unknown, r.Boots.Single().Type);
    }

    [Fact]
    public void Read_NullBootTypeValue_IsUnknown()
    {
        var r = Read(Ok(E27(At(8, 0), null)), Ok(E100(At(8, 2))));
        Assert.Equal(BootType.Unknown, r.Boots.Single().Type);
    }

    [Fact]
    public void Read_NonNumericField_IsNull()
    {
        var r = Read(Ok(), Ok(E100(At(8, 2), total: "abc", main: null, post: "", apps: "x")));
        var b = r.Boots.Single();
        Assert.Null(b.TotalMs);
        Assert.Null(b.MainPathMs);
        Assert.Null(b.PostBootMs);
        Assert.Null(b.StartupAppCount);
    }

    [Fact]
    public void Read_ReturnsBootsSortedAscendingByTime()
    {
        var r = Read(Ok(), Ok(E100(At(10, 0)), E100(At(8, 0)), E100(At(9, 0))));
        Assert.Equal([At(8, 0), At(9, 0), At(10, 0)], r.Boots.Select(b => b.BootTimeUtc).ToArray());
    }

    [Fact]
    public void Read_PerfLogAccessDenied_ReturnsStatusAndBootTypeCount()
    {
        var system = Ok(E27(At(1, 0), "0"), E27(At(2, 0), "0"), E27(At(3, 0), "0"));
        var r = Read(system, new EventQueryResult(SourceStatus.AccessDenied, []));
        Assert.Equal(SourceStatus.AccessDenied, r.PerfLogStatus);
        Assert.Empty(r.Boots);
        Assert.Equal(3, r.BootTypeEventCount);
    }

    [Fact]
    public void Read_PerfLogMissing_ReturnsStatus()
    {
        var r = Read(Ok(E27(At(1, 0), "0")), new EventQueryResult(SourceStatus.LogMissing, []));
        Assert.Equal(SourceStatus.LogMissing, r.PerfLogStatus);
        Assert.Empty(r.Boots);
        Assert.Equal(1, r.BootTypeEventCount);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing)]
    [InlineData(SourceStatus.ReadError)]
    public void Read_SystemLogNotOk_TreatsBootTypesAsZero_AllBootsUnknown_AndReportsTheFailure(SourceStatus failure)
    {
        var r = Read(new EventQueryResult(failure, []), Ok(E100(At(8, 2))));
        Assert.Equal(SourceStatus.Ok, r.PerfLogStatus);
        Assert.Equal(failure, r.BootTypeStatus);
        Assert.Equal(0, r.BootTypeEventCount);
        Assert.Equal(BootType.Unknown, r.Boots.Single().Type);
    }

    [Fact]
    public void Read_BootTypeStatus_IsOk_WhenTheSystemQuerySucceeds_EvenWithoutEvents()
    {
        Assert.Equal(SourceStatus.Ok, Read(Ok(), Ok(E100(At(8, 2)))).BootTypeStatus);
        Assert.Equal(SourceStatus.AccessDenied, Read(new EventQueryResult(SourceStatus.AccessDenied, []), new EventQueryResult(SourceStatus.AccessDenied, [])).BootTypeStatus);
    }

    [Fact]
    public void Read_IssuesExactlyTheTwoDocumentedQueries()
    {
        var fake = new FakeEventSource(Ok(), Ok());
        BootHistoryReader.Read(fake, 123);
        Assert.Equal(2, fake.Calls.Count);
        var sys = fake.Calls.Single(c => c.Channel == "System");
        Assert.Equal("*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and EventID=27]]", sys.XPath);
        Assert.Equal(["BootType"], sys.Fields);
        Assert.Equal(123, sys.MaxEvents);
        var perf = fake.Calls.Single(c => c.Channel == "Microsoft-Windows-Diagnostics-Performance/Operational");
        Assert.Equal("*[System[EventID=100]]", perf.XPath);
        Assert.Equal(["BootTime", "MainPathBootTime", "BootPostBootTime", "BootNumStartupApps"], perf.Fields);
        Assert.Equal(123, perf.MaxEvents);
    }

    [Fact]
    public void Read_DefaultMaxEvents_Is2000()
    {
        var fake = new FakeEventSource(Ok(), Ok());
        BootHistoryReader.Read(fake);
        Assert.All(fake.Calls, c => Assert.Equal(2000, c.MaxEvents));
    }
}
