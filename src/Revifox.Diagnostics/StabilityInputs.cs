using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Diagnostics;

/// <summary>Crash events of the last 30 days as the health score's stability input.</summary>
public static class StabilityInputs
{
    public const int WindowDays = 30;

    // v0 assumption: calibrate on the test fleet. One blue screen logs both the bug check (1001) and Kernel-Power 41 within moments of each other at the next start:
    // an unexpected-shutdown event within 10 minutes of a blue screen is that same crash and is counted once (HealthScoreModel: count a blue screen once).
    public static readonly TimeSpan BlueScreenDedupWindow = TimeSpan.FromMinutes(10);

    /// <param name="coveredDays">How many days the event logs are KNOWN to reach back (see <see cref="LogCoverage"/>), clamped to 1..30. Never assumed to be 30.</param>
    public static HealthScoreStabilityInput From(IReadOnlyList<TimelineEvent> crashEvents, DateTimeOffset nowUtc, int coveredDays)
    {
        var from = nowUtc - TimeSpan.FromDays(WindowDays);
        var inWindow = crashEvents.Where(e => e.TimeUtc >= from && e.TimeUtc <= nowUtc).ToList();
        var blueScreens = inWindow.Where(e => e.Kind == TimelineEventKind.BlueScreen).Select(e => e.TimeUtc).ToList();
        var shutdowns = inWindow.Count(e => e.Kind == TimelineEventKind.UnexpectedShutdown
            && !blueScreens.Any(b => (e.TimeUtc - b).Duration() <= BlueScreenDedupWindow));
        return new HealthScoreStabilityInput(inWindow.Count(e => e.Kind == TimelineEventKind.AppCrash), blueScreens.Count, shutdowns, Math.Clamp(coveredDays, 1, WindowDays));
    }
}

/// <summary>
/// How far back an event log provably reaches. Event logs roll over by size and can be cleared, and the stored boot history outlives them, so the coverage comes from the
/// log itself: does it hold any event at least N days old? Only the steps that decide the stability confidence are asked (30, 21, 7 days); a log with nothing that old
/// counts as 1 day (a lower bound, never an estimate).
/// </summary>
public static class LogCoverage
{
    public static readonly int[] Steps = [StabilityInputs.WindowDays, HealthScoreModel.StabilityHighMinDays, HealthScoreModel.StabilityMediumMinDays];

    /// <summary>Null when the log could not be read (coverage unknown).</summary>
    public static int? Days(IEventSource source, string channel)
    {
        foreach (var days in Steps)
        {
            var r = source.Query(channel, $"*[System[TimeCreated[timediff(@SystemTime) >= {days * 86_400_000L}]]]", [], 1);
            if (r.Status != SourceStatus.Ok) return null;
            if (r.Events.Count > 0) return days;
        }
        return 1;
    }

    /// <summary>The shorter coverage of the Application and System logs (the crash reader uses both); null when either is unreadable.</summary>
    public static int? Days(IEventSource source) =>
        Days(source, "Application") is { } app && Days(source, "System") is { } system ? Math.Min(app, system) : null;
}
