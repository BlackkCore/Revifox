using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Diagnostics;

public class StabilityInputsTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
    private static TimelineEvent E(TimelineEventKind k, double daysAgo, int minutes = 0) => new(Now.AddDays(-daysAgo).AddMinutes(minutes), k, "t", null);

    [Fact]
    public void A_quiet_log_is_zero_events_over_the_covered_days() =>
        Assert.Equal(new HealthScoreStabilityInput(0, 0, 0, 13), StabilityInputs.From([], Now, 13));

    [Theory]
    [InlineData(400, 30)]
    [InlineData(0, 1)]
    [InlineData(-3, 1)]
    public void Covered_days_are_clamped_to_1_through_30(int covered, int expected) => Assert.Equal(expected, StabilityInputs.From([], Now, covered).DaysObserved);

    [Fact]
    public void Events_older_than_30_days_do_not_count()
    {
        var r = StabilityInputs.From([E(TimelineEventKind.AppCrash, 45), E(TimelineEventKind.AppCrash, 1)], Now, 30);
        Assert.Equal(1, r.AppCrashes);
    }

    [Theory]
    [InlineData(0, 1)] // same instant: one crash
    [InlineData(9, 1)]
    [InlineData(-9, 1)]
    [InlineData(11, 2)] // far enough apart: a separate power loss
    public void An_unexpected_shutdown_next_to_a_blue_screen_is_the_same_crash(int minutesApart, int expectedTotal)
    {
        var r = StabilityInputs.From([E(TimelineEventKind.BlueScreen, 2), E(TimelineEventKind.UnexpectedShutdown, 2, minutesApart)], Now, 30);
        Assert.Equal(1, r.BlueScreens);
        Assert.Equal(expectedTotal, r.BlueScreens + r.UnexpectedShutdowns);
    }

    [Fact]
    public void Other_event_kinds_are_ignored() =>
        Assert.Equal(new HealthScoreStabilityInput(0, 0, 0, 5), StabilityInputs.From([E(TimelineEventKind.WindowsUpdateInstalled, 1)], Now, 5));
}

public class LogCoverageTests
{
    [Theory]
    [InlineData(100, 30)]
    [InlineData(30, 30)]
    [InlineData(29, 21)]
    [InlineData(21, 21)]
    [InlineData(20, 7)]
    [InlineData(7, 7)]
    [InlineData(6, 1)]
    [InlineData(0, 1)]
    public void Coverage_is_the_largest_step_the_log_provably_reaches(int logDays, int expected) =>
        Assert.Equal(expected, LogCoverage.Days(new FakeEvents(new(SourceStatus.Ok, []), new(SourceStatus.Ok, []), logDays, logDays), "Application"));

    [Fact]
    public void The_shorter_of_the_two_logs_decides() =>
        Assert.Equal(7, LogCoverage.Days(new FakeEvents(new(SourceStatus.Ok, []), new(SourceStatus.Ok, []), 90, 8)));

    [Theory]
    [InlineData(SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.LogMissing)]
    public void An_unreadable_log_means_unknown_coverage(SourceStatus status) =>
        Assert.Null(LogCoverage.Days(new FakeEvents(new(SourceStatus.Ok, []), new(status, []))));

    [Fact]
    public void The_probe_asks_for_one_event_per_step()
    {
        var calls = new List<(string Channel, string XPath, int Max)>();
        var source = new RecordingSource((c, x, m) => { calls.Add((c, x, m)); return new EventQueryResult(SourceStatus.Ok, []); });
        Assert.Equal(1, LogCoverage.Days(source, "System"));
        Assert.Equal(3, calls.Count);
        Assert.All(calls, c => Assert.Equal(("System", 1), (c.Channel, c.Max)));
        Assert.Contains("timediff(@SystemTime) >= 2592000000", calls[0].XPath); // 30 days in ms
    }

    private sealed class RecordingSource(Func<string, string, int, EventQueryResult> f) : IEventSource
    {
        public EventQueryResult Query(string channel, string xpath, IReadOnlyList<string> dataFields, int maxEvents) => f(channel, xpath, maxEvents);
    }
}
