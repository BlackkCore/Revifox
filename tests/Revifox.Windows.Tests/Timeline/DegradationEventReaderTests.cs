using Revifox.Core;
using static Revifox.Windows.Tests.ScriptedEventSource;

namespace Revifox.Windows.Tests;

public class DegradationEventReaderTests
{
    private const string P = "Microsoft-Windows-Diagnostics-Performance";
    private const string Profile = @"C:\Users\someone";

    // Field order: FriendlyName, Name, DegradationTime. Event 100 is answered by its own query (no fields).
    private static ScriptedEventSource Source(EventRecordData[] degradations) => Two(degradations, []);

    private static ScriptedEventSource Two(EventRecordData[] degradations, EventRecordData[] boots, SourceStatus bootStatus = SourceStatus.Ok)
    {
        var n = 0;
        return new(_ => n++ == 0 ? new EventQueryResult(SourceStatus.Ok, degradations) : new EventQueryResult(bootStatus, boots));
    }

    [Fact]
    public void Read_NamesItemAndCost()
    {
        var r = new DegradationEventReader(Source([Ev(101, P, "2026-11-11T00:03:00Z", "Example App", "example.exe", "12000")])).Read();

        Assert.Equal(SourceStatus.Ok, r.Status);
        var d = Assert.Single(r.Data);
        Assert.Equal("Example App", d.ItemName);
        Assert.Equal(12000, d.TimeCostMs);
    }

    [Fact]
    public void Read_FallsBackToName_AndNullsWhenMissingOrNotPositive()
    {
        var r = new DegradationEventReader(Source([
            Ev(102, P, "2026-11-11T00:00:00Z", null, "driver.sys", "1500.5"),
            Ev(103, P, "2026-11-11T01:00:00Z", "  ", null, "0"),
            Ev(104, P, "2026-11-11T02:00:00Z", "X", null, "abc"),
            Ev(105, P, "2026-11-11T03:00:00Z", "Y", null, "-4")])).Read();

        Assert.Equal(["driver.sys", null, "X", "Y"], r.Data.Select(d => d.ItemName));
        Assert.Equal([1500.5, null, null, null], r.Data.Select(d => d.TimeCostMs));
    }

    [Fact]
    public void Read_SnapsBootTimeToEvent100OfTheSameBoot_OnlyWithinWindow()
    {
        var boots = new[] { Ev(100, P, "2026-11-11T00:00:00Z"), Ev(100, P, "2026-11-12T00:00:00Z") };
        var r = new DegradationEventReader(Two([
            Ev(101, P, "2026-11-11T00:02:00Z", "A", null, "1"),     // 2 min after boot 1 -> boot 1
            Ev(101, P, "2026-11-12T00:30:00Z", "B", null, "1"),     // 30 min after boot 2 -> keeps own time
            Ev(101, P, "2026-11-10T00:00:00Z", "C", null, "1")], boots)).Read();   // before every boot -> own time

        Assert.Equal(
            [DateTimeOffset.Parse("2026-11-10T00:00:00Z"), DateTimeOffset.Parse("2026-11-11T00:00:00Z"), DateTimeOffset.Parse("2026-11-12T00:30:00Z")],
            r.Data.Select(d => d.BootTime));
    }

    [Fact]
    public void Read_FailedBootQuery_KeepsOwnTimes()
    {
        var r = new DegradationEventReader(Two([Ev(101, P, "2026-11-11T00:02:00Z", "A", null, "1")], [], SourceStatus.AccessDenied)).Read();
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(DateTimeOffset.Parse("2026-11-11T00:02:00Z"), Assert.Single(r.Data).BootTime);
    }

    [Fact]
    public void Read_ItemName_IsSanitisedAndCapped()
    {
        var r = new DegradationEventReader(Source([
            Ev(101, P, "2026-11-11T00:00:00Z", $@"Tool {Profile}\x C:\Users\otherperson\y S-1-5-21-1-2-3-1001", null, "5"),
            Ev(101, P, "2026-11-11T01:00:00Z", new string('A', 1000), null, "5")]), profileDir: Profile).Read();

        Assert.DoesNotContain("someone", r.Data[0].ItemName, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("otherperson", r.Data[0].ItemName, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21", r.Data[0].ItemName);
        Assert.Equal(new string('A', 256) + "…", r.Data[1].ItemName);
    }

    [Fact]
    public void Read_QueriesPerformanceChannelFor101To110()
    {
        var src = Source([]);
        new DegradationEventReader(src, 7).Read();
        var call = src.Calls[0];
        Assert.Equal("Microsoft-Windows-Diagnostics-Performance/Operational", call.Channel);
        Assert.Contains("101", call.XPath);
        Assert.Contains("110", call.XPath);
        Assert.Equal(7, call.MaxEvents);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied, SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing, SourceStatus.NotAvailable)]
    [InlineData(SourceStatus.ReadError, SourceStatus.ReadError)]
    public void Read_FailedSource_IsExplicitStatus_NeverEmptyOk(SourceStatus from, SourceStatus expected)
    {
        var r = new DegradationEventReader(Status(from)).Read();
        Assert.Equal(expected, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact, Trait("Category", "DevPc")]
    public void Read_RealPc_StandardUserIsAccessDenied_ElevatedIsOk()
    {
        var r = new DegradationEventReader(new WindowsEventSource(), 200).Read();

        // The log is admin-only: a standard user must see AccessDenied (never an empty Ok); an elevated run reads it.
        if (!Environment.IsPrivilegedProcess)
        {
            Assert.Equal(SourceStatus.AccessDenied, r.Status);
            Assert.Empty(r.Data);
            return;
        }
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Data, d =>
        {
            Assert.Equal(TimeSpan.Zero, d.BootTime.Offset);
            Assert.True(d.ItemName is null || d.ItemName.Length <= 257);
            Assert.True(d.TimeCostMs is null or > 0);
        });
    }
}
