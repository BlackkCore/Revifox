using Revifox.Core;
using static Revifox.Windows.Tests.ScriptedEventSource;

namespace Revifox.Windows.Tests;

public class CrashEventReaderTests
{
    private static ScriptedEventSource Source(EventRecordData[] app, EventRecordData[] system) =>
        new(channel => new EventQueryResult(SourceStatus.Ok, channel == "Application" ? app : system));

    [Fact]
    public void Read_MapsAllThreeKinds_SortedOldestFirst()
    {
        var src = Source(
            [Ev(1000, "Application Error", "2026-11-16T12:00:00Z", "App.exe", "1.4.9.0", "c0020001", "KERNELBASE.dll")],
            [Ev(41, "Microsoft-Windows-Kernel-Power", "2026-11-17T00:00:00Z", "209"),
             Ev(1001, "Microsoft-Windows-WER-SystemErrorReporting", "2026-11-15T00:00:00Z", "0x000000d1 (0x1, 0x2, 0x3, 0x4). A dump was saved")]);

        var r = CrashEventReader.Read(src);

        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Collection(r.Data,
            a => { Assert.Equal(TimelineEventKind.BlueScreen, a.Kind); Assert.Equal("Stop code 0x000000D1", a.Detail); },
            b =>
            {
                Assert.Equal(TimelineEventKind.AppCrash, b.Kind);
                Assert.Equal("App.exe crashed", b.Title);
                Assert.Equal("version 1.4.9.0, exception 0xc0020001, in KERNELBASE.dll", b.Detail);
            },
            c => { Assert.Equal(TimelineEventKind.UnexpectedShutdown, c.Kind); Assert.Equal("Stop code 0x000000D1", c.Detail); });
    }

    [Theory]
    [InlineData(SourceStatus.Ok, SourceStatus.Ok)]
    [InlineData(SourceStatus.AccessDenied, SourceStatus.Ok)]
    [InlineData(SourceStatus.Ok, SourceStatus.LogMissing)]
    [InlineData(SourceStatus.ReadError, SourceStatus.AccessDenied)]
    public void ReadDetailed_ReportsEachLogSeparately_AndTheMergedResultMatchesRead(SourceStatus app, SourceStatus system)
    {
        var src = new ScriptedEventSource(channel => new EventQueryResult(channel == "Application" ? app : system, []));

        var d = CrashEventReader.ReadDetailed(src);

        Assert.Equal(app, d.ApplicationLog);
        Assert.Equal(system, d.SystemLog);
        Assert.Equal(CrashEventReader.Read(src).Status, d.Result.Status);
    }

    [Fact]
    public void Read_QueriesApplicationAndSystem_NeverReadingAppPath()
    {
        var src = Source([], []);
        CrashEventReader.Read(src, 9);
        Assert.Equal(["Application", "System"], src.Calls.Select(c => c.Channel));
        Assert.All(src.Calls, c => Assert.Equal(9, c.MaxEvents));
        Assert.DoesNotContain(src.Calls[0].Fields, f => f.Contains("Path", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void BlueScreenStopCode_IsNormalisedToUpperCaseEightDigits_LikeKernelPower()
    {
        var r = CrashEventReader.Read(Source([],
            [Ev(1001, "Microsoft-Windows-WER-SystemErrorReporting", "2026-11-15T00:00:00Z", "0xd1 (0x1)"),
             Ev(1001, "Microsoft-Windows-WER-SystemErrorReporting", "2026-11-16T00:00:00Z", "0x0000009f"),
             Ev(1001, "Microsoft-Windows-WER-SystemErrorReporting", "2026-11-17T00:00:00Z", "not-a-code (x)")]));

        Assert.Equal(["Stop code 0x000000D1", "Stop code 0x0000009F", null], r.Data.Select(e => e.Detail));
    }

    [Fact]
    public void Read_NullFields_GiveGenericTitlesWithoutDetail()
    {
        var r = CrashEventReader.Read(Source(
            [Ev(1000, "Application Error", "2026-11-16T12:00:00Z")],
            [Ev(41, "Microsoft-Windows-Kernel-Power", "2026-11-17T00:00:00Z"), Ev(1001, "x", "2026-11-18T00:00:00Z", (string?)null)]));

        Assert.Equal(["An app crashed", "Unexpected shutdown", "Blue screen"], r.Data.Select(e => e.Title));
        Assert.All(r.Data, e => Assert.Null(e.Detail));
    }

    [Fact]
    public void Read_Kernel41WithZeroBugcheck_HasNoStopCode()
    {
        var r = CrashEventReader.Read(Source([], [Ev(41, "Microsoft-Windows-Kernel-Power", "2026-11-17T00:00:00Z", "0")]));
        Assert.Null(Assert.Single(r.Data).Detail);
    }

    [Fact]
    public void Read_UnknownIds_AreIgnored()
    {
        var r = CrashEventReader.Read(Source([Ev(1002, "Application Hang", "2026-11-16T12:00:00Z", "a")], [Ev(6008, "EventLog", "2026-11-16T12:00:00Z", "b")]));
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Empty(r.Data);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied, SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing, SourceStatus.NotAvailable)]
    public void Read_AllSourcesFailed_MapsStatus(SourceStatus from, SourceStatus expected)
    {
        var r = CrashEventReader.Read(Status(from));
        Assert.Equal(expected, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact]
    public void Read_OneLogFailsOtherWorks_IsOkWithTheWorkingLogsEvents()
    {
        var src = new ScriptedEventSource(channel => channel == "System"
            ? new EventQueryResult(SourceStatus.AccessDenied, [])
            : new EventQueryResult(SourceStatus.Ok, [Ev(1000, "Application Error", "2026-11-16T12:00:00Z", "A.exe", null, null, null)]));
        var r = CrashEventReader.Read(src);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Single(r.Data);
    }

    [Fact, Trait("Category", "DevPc")]
    public void Read_RealPc_StatusAndInvariants()
    {
        var r = CrashEventReader.Read(new WindowsEventSource());
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Data, e =>
        {
            Assert.Equal(TimeSpan.Zero, e.TimeUtc.Offset);
            Assert.False(string.IsNullOrWhiteSpace(e.Title));
            Assert.Contains(e.Kind, new[] { TimelineEventKind.AppCrash, TimelineEventKind.BlueScreen, TimelineEventKind.UnexpectedShutdown });
            Assert.DoesNotContain("\\", e.Title);
        });
    }
}
