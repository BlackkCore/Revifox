using Revifox.Core;
using static Revifox.Windows.Tests.ScriptedEventSource;

namespace Revifox.Windows.Tests;

public class WindowsUpdateEventReaderTests
{
    private const string P = "Microsoft-Windows-WindowsUpdateClient";

    [Fact]
    public void Read_MapsInstalledAndFailed_SortedOldestFirst()
    {
        var src = Ok(
            Ev(20, P, "2026-11-11T09:49:47Z", "Some Update", "0x80073d02"),
            Ev(19, P, "2026-11-10T08:00:00Z", "Older Update", null));

        var r = WindowsUpdateEventReader.Read(src);

        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Collection(r.Data,
            a => { Assert.Equal(TimelineEventKind.WindowsUpdateInstalled, a.Kind); Assert.Equal("Older Update", a.Title); Assert.Null(a.Detail); },
            b => { Assert.Equal(TimelineEventKind.WindowsUpdateFailed, b.Kind); Assert.Equal("Some Update", b.Title); Assert.Equal("Error 0x80073d02", b.Detail); });
    }

    [Fact]
    public void Read_QueriesSystemLogWithNamedFields()
    {
        var src = Ok();
        WindowsUpdateEventReader.Read(src, 77);
        var call = Assert.Single(src.Calls);
        Assert.Equal("System", call.Channel);
        Assert.Contains("Microsoft-Windows-WindowsUpdateClient", call.XPath);
        Assert.Equal(["updateTitle", "errorCode"], call.Fields);
        Assert.Equal(77, call.MaxEvents);
    }

    [Fact]
    public void Read_NullOrBlankFields_GiveGenericTitleAndNoDetail()
    {
        var r = WindowsUpdateEventReader.Read(Ok(Ev(20, P, "2026-11-11T09:49:47Z", null, "  "), Ev(19, P, "2026-11-12T09:49:47Z")));

        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Data, e => Assert.Equal("Windows update (name unavailable)", e.Title));
        Assert.All(r.Data, e => Assert.Null(e.Detail));
    }

    [Fact]
    public void Read_UnknownEventId_IsIgnored()
    {
        var r = WindowsUpdateEventReader.Read(Ok(Ev(43, P, "2026-11-11T09:49:47Z", "X", null)));
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Empty(r.Data);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied, SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing, SourceStatus.NotAvailable)]
    public void Read_FailedSource_MapsStatus(SourceStatus from, SourceStatus expected)
    {
        var r = WindowsUpdateEventReader.Read(Status(from));
        Assert.Equal(expected, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact]
    public void InstallTimes_OnlyInstalledEvents_Ascending()
    {
        var t1 = DateTimeOffset.Parse("2026-11-10T08:00:00Z");
        var t2 = DateTimeOffset.Parse("2026-11-12T08:00:00Z");
        var events = new[]
        {
            new TimelineEvent(t2, TimelineEventKind.WindowsUpdateInstalled, "b", null),
            new TimelineEvent(t1.AddDays(1), TimelineEventKind.WindowsUpdateFailed, "f", null),
            new TimelineEvent(t1, TimelineEventKind.WindowsUpdateInstalled, "a", null),
            new TimelineEvent(t1, TimelineEventKind.AppCrash, "c", null),
        };
        Assert.Equal([t1, t2], WindowsUpdateEventReader.InstallTimes(events));
    }

    [Theory]
    [InlineData("Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5099999)", true)]
    [InlineData("Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.1.1.0) - Current Channel (Broad)", false)]
    [InlineData("Definition Update for Windows Defender Antivirus - KB2267602 (Definition 1.1.1.0)", false)]
    [InlineData("Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.1.0)", false)]
    [InlineData("9ABCDEFGHJKL-Vendor.SomeStoreApp", false)]
    [InlineData("Microsoft Corporation AudioProcessingObject Driver Update (1.0.4.7057)", true)]
    [InlineData("Windows Malicious Software Removal Tool x64 - v5.130 (KB890830)", true)]
    public void IsServicingRelevant_FiltersDefinitionAndStoreUpdates(string title, bool relevant) =>
        Assert.Equal(relevant, WindowsUpdateEventReader.IsServicingRelevant(new TimelineEvent(DateTimeOffset.UnixEpoch, TimelineEventKind.WindowsUpdateInstalled, title, null)));

    [Fact]
    public void InstallTimes_WithIncludePredicate_DropsExcludedEvents()
    {
        var t = DateTimeOffset.Parse("2026-11-10T08:00:00Z");
        var events = new[]
        {
            new TimelineEvent(t, TimelineEventKind.WindowsUpdateInstalled, "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", null),
            new TimelineEvent(t.AddHours(1), TimelineEventKind.WindowsUpdateInstalled, "Cumulative Update for Windows 11 (KB5099999)", null),
        };
        Assert.Equal(2, WindowsUpdateEventReader.InstallTimes(events).Count);
        Assert.Equal([t.AddHours(1)], WindowsUpdateEventReader.InstallTimes(events, WindowsUpdateEventReader.IsServicingRelevant));
    }

    [Fact]
    public void InstallTimes_Empty_IsEmpty() => Assert.Empty(WindowsUpdateEventReader.InstallTimes([]));

    [Fact, Trait("Category", "DevPc")]
    public void Read_RealPc_StatusAndInvariants()
    {
        var r = WindowsUpdateEventReader.Read(new WindowsEventSource());
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.All(r.Data, e =>
        {
            Assert.Equal(TimeSpan.Zero, e.TimeUtc.Offset);
            Assert.False(string.IsNullOrWhiteSpace(e.Title));
            Assert.Contains(e.Kind, new[] { TimelineEventKind.WindowsUpdateInstalled, TimelineEventKind.WindowsUpdateFailed });
        });
        Assert.True(WindowsUpdateEventReader.InstallTimes(r.Data).Count <= r.Data.Count);
    }
}
