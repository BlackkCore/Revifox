using Revifox.Core;
using static Revifox.Windows.Tests.ScriptedEventSource;

namespace Revifox.Windows.Tests;

public class DriverInstallEventReaderTests
{
    private const string P = "Microsoft-Windows-UserPnp";

    // Field order: #0, #1, #2, #8, #9, #5
    [Fact]
    public void Read_Event20001_UsesDescriptionAndVersionDetail()
    {
        var r = DriverInstallEventReader.Read(Ok(Ev(20001, P, "2026-11-11T00:00:00Z", "oem7.inf", "1.2.3", "Acme", "0", "Acme Widget Driver", null)));

        Assert.Equal(SourceStatus.Ok, r.Status);
        var e = Assert.Single(r.Data);
        Assert.Equal(TimelineEventKind.DriverInstalled, e.Kind);
        Assert.Equal("Acme Widget Driver", e.Title);
        Assert.Equal("Version 1.2.3 by Acme", e.Detail);
    }

    [Fact]
    public void Read_Event20001_WithoutDescription_FallsBackToDriverName()
    {
        var r = DriverInstallEventReader.Read(Ok(Ev(20001, P, "2026-11-11T00:00:00Z", "oem7.inf", null, null, null, null, null)));
        var e = Assert.Single(r.Data);
        Assert.Equal("oem7.inf", e.Title);
        Assert.Null(e.Detail);
    }

    [Fact]
    public void Read_Event20003_IsServiceAdded()
    {
        var r = DriverInstallEventReader.Read(Ok(Ev(20003, P, "2026-11-11T00:00:00Z", "SomeSvc", null, null, null, null, "0")));
        var e = Assert.Single(r.Data);
        Assert.Equal(TimelineEventKind.DriverInstalled, e.Kind);
        Assert.Equal("Driver service added: SomeSvc", e.Title);
    }

    [Fact]
    public void Read_NonZeroStatus_IsNotAnInstall()
    {
        var r = DriverInstallEventReader.Read(Ok(
            Ev(20001, P, "2026-11-11T00:00:00Z", "oem7.inf", null, null, "-536870212", "x", null),
            Ev(20003, P, "2026-11-11T00:00:00Z", "Svc", null, null, null, null, "5")));
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact]
    public void Read_AllNull_GivesGenericTitles_AndUnknownIdIsIgnored()
    {
        var r = DriverInstallEventReader.Read(Ok(
            Ev(20001, P, "2026-11-11T00:00:00Z"),
            Ev(20003, P, "2026-11-11T01:00:00Z"),
            Ev(20002, P, "2026-11-11T02:00:00Z", "x")));
        Assert.Equal(["Driver (name unavailable)", "Driver service added: (name unavailable)"], r.Data.Select(e => e.Title));
    }

    [Fact]
    public void Read_QueriesSystemLogWithPositionalFields()
    {
        var src = Ok();
        DriverInstallEventReader.Read(src, 5);
        var call = Assert.Single(src.Calls);
        Assert.Equal("System", call.Channel);
        Assert.Contains("Microsoft-Windows-UserPnp", call.XPath);
        Assert.All(call.Fields, f => Assert.True(WindowsEventSource.TryParsePositional(f, out _)));
        Assert.Equal(5, call.MaxEvents);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied, SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing, SourceStatus.NotAvailable)]
    public void Read_FailedSource_MapsStatus(SourceStatus from, SourceStatus expected)
    {
        var r = DriverInstallEventReader.Read(Status(from));
        Assert.Equal(expected, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact, Trait("Category", "DevPc")]
    public void Read_RealPc_StatusAndInvariants()
    {
        var r = DriverInstallEventReader.Read(new WindowsEventSource());
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Data, e =>
        {
            Assert.Equal(TimeSpan.Zero, e.TimeUtc.Offset);
            Assert.False(string.IsNullOrWhiteSpace(e.Title));
            Assert.Equal(TimelineEventKind.DriverInstalled, e.Kind);
        });
    }
}
