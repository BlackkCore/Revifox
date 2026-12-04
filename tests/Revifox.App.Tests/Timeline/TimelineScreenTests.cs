using System.Globalization;
using Revifox.App.Resources;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Tests.Timeline;

public class TimelineScreenTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);

    private static BootRecord Cold(int day, int totalMs) => new(T0.AddDays(day), BootType.Cold, totalMs, null, null, null);

    private static TimelineScreen Screen(FakeReader reader)
    {
        var vm = new TimelineViewModel(reader);
        vm.Load();
        return new TimelineScreen(vm, DatabaseError: false);
    }

    [Fact]
    public void MessageFor_EveryTimelineState_HasAMessageOrIsExplicitlyReady()
    {
        foreach (var state in Enum.GetValues<TimelineState>())
        {
            var message = TimelineScreen.MessageFor(state);
            if (state == TimelineState.Ready) Assert.Null(message);
            else Assert.False(string.IsNullOrWhiteSpace(message), $"{state} has no message");
        }
    }

    [Fact]
    public void MessageFor_StatesHaveDistinctMessages()
    {
        var messages = Enum.GetValues<TimelineState>().Where(s => s != TimelineState.Ready).Select(TimelineScreen.MessageFor).ToList();
        Assert.Equal(messages.Count, messages.Distinct().Count());
    }

    [Fact]
    public void Banner_DeniedRunWithBoots_ShowsBannerAndChart()
    {
        var screen = Screen(new FakeReader { LastRun = new RunRecord(T0, SourceStatus.AccessDenied, 0, 0), Boots = [Cold(0, 30000), Cold(1, 40000), Cold(2, 50000)] });
        Assert.Equal(Strings.BannerBootLogDenied, screen.LastRunBanner);
        Assert.True(screen.HasBanner);
        Assert.True(screen.ShowChart);
        Assert.Null(screen.Message);
    }

    [Fact]
    public void Banner_UnavailableRunWithBoots_ShowsUnavailableBanner()
    {
        var screen = Screen(new FakeReader { LastRun = new RunRecord(T0, SourceStatus.LogMissing, 0, 0), Boots = [Cold(0, 30000), Cold(1, 40000), Cold(2, 50000)] });
        Assert.Equal(Strings.BannerBootLogUnavailable, screen.LastRunBanner);
        Assert.True(screen.ShowChart);
    }

    [Theory]
    [InlineData(false, SourceStatus.Ok)] // no run
    [InlineData(true, SourceStatus.Ok)]
    public void Banner_NoRunOrOkRun_NoBanner(bool hasRun, SourceStatus status)
    {
        var screen = Screen(new FakeReader { LastRun = hasRun ? new RunRecord(T0, status, 0, 0) : null, Boots = [Cold(0, 30000)] });
        Assert.Null(screen.LastRunBanner);
        Assert.False(screen.HasBanner);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing)]
    public void Banner_IsNotRepeated_WhenTheMessageAlreadySaysTheSame(SourceStatus status)
    {
        var screen = Screen(new FakeReader { LastRun = new RunRecord(T0, status, 0, 0) });
        Assert.NotNull(screen.Message);
        Assert.Null(screen.LastRunBanner);
    }

    [Fact]
    public void Banner_DeniedRunWithOnlyUnknownBoots_ShowsMessageAndBanner()
    {
        var screen = Screen(new FakeReader { LastRun = new RunRecord(T0, SourceStatus.AccessDenied, 0, 0), Boots = [new BootRecord(T0, BootType.Unknown, null, null, null, null)] });
        Assert.Equal(Strings.NotEnoughData, screen.Message);
        Assert.Equal(Strings.BannerBootLogDenied, screen.LastRunBanner);
    }

    [Fact]
    public void BannerFor_EveryLastRunHealth_HasABannerOrIsExplicitlyNone()
    {
        var expected = new Dictionary<LastRunHealth, string?>
        {
            [LastRunHealth.NoRun] = null,
            [LastRunHealth.Ok] = null,
            [LastRunHealth.BootLogDenied] = Strings.BannerBootLogDenied,
            [LastRunHealth.BootLogUnavailable] = Strings.BannerBootLogUnavailable,
            [LastRunHealth.Interrupted] = Strings.BannerInterrupted,
        };
        Assert.Equal(expected.Count, Enum.GetValues<LastRunHealth>().Length); // a new value must get a decision here
        foreach (var (health, banner) in expected)
            Assert.Equal(banner, TimelineScreen.BannerFor(health, messageSaysSo: false));
        Assert.Throws<ArgumentOutOfRangeException>(() => TimelineScreen.BannerFor((LastRunHealth)999, messageSaysSo: false));
        Assert.Throws<ArgumentOutOfRangeException>(() => TimelineScreen.BannerFor((LastRunHealth)999, messageSaysSo: true));
    }

    [Fact]
    public void Banner_Interrupted_IsShownEvenWhenTheMessageAlreadyCoversTheBootLog()
    {
        Assert.Equal(Strings.BannerInterrupted, TimelineScreen.BannerFor(LastRunHealth.Interrupted, messageSaysSo: true));
        Assert.Null(TimelineScreen.BannerFor(LastRunHealth.BootLogDenied, messageSaysSo: true));
        Assert.Null(TimelineScreen.BannerFor(LastRunHealth.BootLogUnavailable, messageSaysSo: true));
    }

    [Fact]
    public void Banner_InterruptedRunWithBoots_ShowsInterruptedBannerAndChart()
    {
        var screen = Screen(new FakeReader { Interrupted = true, LastRun = new RunRecord(T0, SourceStatus.AccessDenied, 0, 0), Boots = [Cold(0, 30000), Cold(1, 40000), Cold(2, 50000)] });
        Assert.Equal(Strings.BannerInterrupted, screen.LastRunBanner);
        Assert.True(screen.ShowChart);
        Assert.Null(screen.Message);
    }

    [Fact]
    public void Banner_InterruptedRun_DeniedNoBoots_KeepsNeedsAdminRunMessage()
    {
        var screen = Screen(new FakeReader { Interrupted = true, LastRun = new RunRecord(T0, SourceStatus.AccessDenied, 0, 0) });
        Assert.Equal(Strings.NeedsAdminRun, screen.Message);
        Assert.Equal(Strings.BannerInterrupted, screen.LastRunBanner);
    }

    [Fact]
    public void Banner_DatabaseError_NoBanner()
    {
        var screen = new TimelineScreen(new TimelineViewModel(new FakeReader()), DatabaseError: true);
        Assert.Null(screen.LastRunBanner);
        Assert.False(screen.HasRows);
    }

    [Fact]
    public void ChartSummary_OneRestart_UsesSingularString()
    {
        var summary = Screen(new FakeReader { LastRun = new RunRecord(T0, SourceStatus.Ok, 1, 1), Boots = [Cold(0, 30000)] }).ChartSummary!;
        Assert.StartsWith("1 restart,", summary);
        Assert.DoesNotContain("restarts", summary);
    }

    [Fact]
    public void ChartSummary_ManyRestarts_UsesPluralString()
    {
        var summary = Screen(new FakeReader { LastRun = new RunRecord(T0, SourceStatus.Ok, 2, 2), Boots = [Cold(0, 30000), Cold(1, 40000)] }).ChartSummary!;
        Assert.StartsWith("2 restarts", summary);
    }

    [Fact]
    public void KindLabel_EveryEventKind_HasADistinctNonEmptyLabel()
    {
        var labels = Enum.GetValues<TimelineEventKind>().Select(Strings.KindLabel).ToList();
        Assert.All(labels, l => Assert.False(string.IsNullOrWhiteSpace(l)));
        Assert.Equal(labels.Count, labels.Distinct().Count());
    }

    [Fact]
    public void Rows_NewestFirst_WithLocalTimeKindTextAndTitle()
    {
        var reader = new FakeReader
        {
            LastRun = new RunRecord(T0, SourceStatus.Ok, 0, 0),
            Events =
            [
                new TimelineEvent(T0, TimelineEventKind.WindowsUpdateInstalled, "Old update", null),
                new TimelineEvent(T0.AddDays(2), TimelineEventKind.AppCrash, "New crash", null),
            ],
        };
        var screen = Screen(reader);

        Assert.True(screen.HasRows);
        Assert.Equal(["New crash", "Old update"], screen.Rows.Select(r => r.Title));
        Assert.Equal(Strings.KindLabel(TimelineEventKind.AppCrash), screen.Rows[0].Kind);
        Assert.Equal(T0.AddDays(2).ToLocalTime().ToString("g", CultureInfo.CurrentCulture), screen.Rows[0].When);
        Assert.Equal(Strings.EventsFootnote, screen.EventsFootnote);
    }

    [Fact]
    public void EventRow_ToString_IsPlainAutomationText()
    {
        Assert.Equal("1/2/2026 3:04 AM, Crash, App x", new TimelineRow("1/2/2026 3:04 AM", "Crash", "App x").ToString());
    }

    [Fact]
    public void Rows_NoEvents_NothingToShow()
    {
        var screen = Screen(new FakeReader { LastRun = new RunRecord(T0, SourceStatus.Ok, 0, 0) });
        Assert.False(screen.HasRows);
        Assert.Empty(screen.Rows);
    }
}
