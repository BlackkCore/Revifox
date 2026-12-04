using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Windows Update client results from the System log: event 19 = installed, 20 = failed (probed layout in docs/gate-test/results.md).</summary>
public static class WindowsUpdateEventReader
{
    private const string XPath = "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20)]]";
    private static readonly string[] Fields = ["updateTitle", "errorCode"];

    public static ReaderResult<IReadOnlyList<TimelineEvent>> Read(IEventSource source, int maxEvents = 2000, string? profileDir = null) =>
        EventTimeline.Run(source, maxEvents, profileDir, new EventTimeline.Query("System", XPath, Fields, Map));

    /// <summary>
    /// Install instants (ascending) for boot selection. Event 19 also covers the daily Defender definition updates and Store app updates, so
    /// pass <see cref="IsServicingRelevant"/> as <paramref name="include"/> for an "update servicing during boot" rule; the default (null) keeps every install.
    /// </summary>
    // shortcut: no filtering by default so existing callers keep their behaviour; callers that detect "servicing during boot" must pass IsServicingRelevant.
    public static IReadOnlyList<DateTimeOffset> InstallTimes(IEnumerable<TimelineEvent> events, Func<TimelineEvent, bool>? include = null) =>
        [.. events.Where(e => e.Kind == TimelineEventKind.WindowsUpdateInstalled && (include?.Invoke(e) ?? true)).Select(e => e.TimeUtc).Order()];

    /// <summary>Delegates to the pure predicate in Core (<see cref="ServicingRelevance.IsRelevant"/>), which the App also uses.</summary>
    public static bool IsServicingRelevant(TimelineEvent e) => ServicingRelevance.IsRelevant(e);

    private static TimelineEvent? Map(EventRecordData e)
    {
        var title = EventTimeline.Value(e, 0) ?? "Windows update (name unavailable)";
        return e.Id switch
        {
            19 => new TimelineEvent(EventTimeline.Utc(e), TimelineEventKind.WindowsUpdateInstalled, title, null),
            20 => new TimelineEvent(EventTimeline.Utc(e), TimelineEventKind.WindowsUpdateFailed, title, EventTimeline.Value(e, 1) is { } code ? $"Error {code}" : null),
            _ => null,
        };
    }
}
