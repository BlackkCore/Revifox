using System.Globalization;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// Driver installs from the System log, UserPnp provider. The payload is UserData, read positionally in manifest order:
/// 20001 = driver install (#0 name, #1 version, #2 provider, #8 status, #9 description), 20003 = driver service added (#0 service, #5 status).
/// A non-zero status is a failed install and is not a "driver installed" event, so it is skipped.
/// </summary>
public static class DriverInstallEventReader
{
    private const string XPath = "*[System[Provider[@Name='Microsoft-Windows-UserPnp'] and (EventID=20001 or EventID=20003)]]";
    private static readonly string[] Fields = ["#0", "#1", "#2", "#8", "#9", "#5"];

    public static ReaderResult<IReadOnlyList<TimelineEvent>> Read(IEventSource source, int maxEvents = 2000, string? profileDir = null) =>
        EventTimeline.Run(source, maxEvents, profileDir, new EventTimeline.Query("System", XPath, Fields, Map));

    private static TimelineEvent? Map(EventRecordData e)
    {
        switch (e.Id)
        {
            case 20001:
                if (Failed(EventTimeline.Value(e, 3))) return null;
                var title = EventTimeline.Value(e, 4) ?? EventTimeline.Value(e, 0) ?? "Driver (name unavailable)";
                var version = EventTimeline.Value(e, 1);
                var provider = EventTimeline.Value(e, 2);
                var detail = (version, provider) switch
                {
                    (not null, not null) => $"Version {version} by {provider}",
                    (not null, null) => $"Version {version}",
                    (null, not null) => $"By {provider}",
                    _ => null,
                };
                return new TimelineEvent(EventTimeline.Utc(e), TimelineEventKind.DriverInstalled, title, detail);
            case 20003:
                if (Failed(EventTimeline.Value(e, 5))) return null;
                return new TimelineEvent(EventTimeline.Utc(e), TimelineEventKind.DriverInstalled,
                    $"Driver service added: {EventTimeline.Value(e, 0) ?? "(name unavailable)"}", null);
            default:
                return null;
        }
    }

    private static bool Failed(string? status) =>
        status is not null && long.TryParse(status, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n != 0;
}
