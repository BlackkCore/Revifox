using System.Globalization;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// Windows' own "this took longer than usual" events (Microsoft-Windows-Diagnostics-Performance/Operational, ids 101-110) as attribution input:
/// the named item (<c>FriendlyName</c>, else <c>Name</c>) and its <c>DegradationTime</c> in ms. The log is admin-only: a standard user gets
/// <see cref="SourceStatus.AccessDenied"/>, never an empty Ok. Item text is sanitised and capped like every timeline text.
/// </summary>
/// <remarks>
/// Field names checked against the provider's own event manifest on the 26H2 dev PC (readable without admin): 101-110 all carry <c>Name</c> and
/// <c>DegradationTime</c> (ms); <c>FriendlyName</c> exists only for 101, 102, 103 and 109 and is null for the others (then <c>Name</c> is used).
/// NOT yet checked against a real elevated read of actual events (the log is admin-only). An event without a name or a positive cost is kept with nulls
/// (it explains nothing and <see cref="Attribution"/> ignores it) rather than dropped silently.
/// <see cref="DegradationInfo.BootTime"/> is snapped to the TimeCreated of the event 100 of the same boot analysis (the basis of
/// <c>BootRecord.BootTimeUtc</c>), because the degradation events can be stamped a little later and the confirmation window has no tolerance.
/// </remarks>
public sealed class DegradationEventReader(IEventSource source, int maxEvents = 2000, string? profileDir = null) : IDegradationSource
{
    private const string Channel = "Microsoft-Windows-Diagnostics-Performance/Operational";
    private const string DegradationXPath = "*[System[EventID>=101 and EventID<=110]]";
    private const string BootXPath = "*[System[EventID=100]]";
    private static readonly string[] Fields = ["FriendlyName", "Name", "DegradationTime"];

    // v0 assumption: a degradation event is logged within 10 minutes after the event 100 of the same boot analysis.
    public static readonly TimeSpan PairingWindow = TimeSpan.FromMinutes(10);

    public ReaderResult<IReadOnlyList<DegradationInfo>> Read()
    {
        var q = source.Query(Channel, DegradationXPath, Fields, maxEvents);
        if (q.Status != SourceStatus.Ok)
        {
            return q.Status switch
            {
                SourceStatus.AccessDenied => ReaderResult<IReadOnlyList<DegradationInfo>>.Denied([]),
                SourceStatus.ReadError => ReaderResult<IReadOnlyList<DegradationInfo>>.ReadError([]),
                _ => ReaderResult<IReadOnlyList<DegradationInfo>>.NotAvailable([]),
            };
        }

        // A failed event-100 query only costs the snapping; the events keep their own time.
        var boot = source.Query(Channel, BootXPath, [], maxEvents);
        var bootTimes = boot.Status == SourceStatus.Ok ? boot.Events.Select(b => b.TimeCreatedUtc).Order().ToArray() : [];

        var list = new List<DegradationInfo>(q.Events.Count);
        foreach (var e in q.Events)
        {
            var name = EventTimeline.Value(e, 0) ?? EventTimeline.Value(e, 1);
            var cost = double.TryParse(EventTimeline.Value(e, 2), NumberStyles.Float, CultureInfo.InvariantCulture, out var c) && double.IsFinite(c) && c > 0 ? c : (double?)null;
            list.Add(new DegradationInfo(SnapToBoot(e.TimeCreatedUtc, bootTimes), name is null ? null : EventTimeline.Cap(PathPrivacy.Sanitize(name, profileDir)), cost, false));
        }

        list.Sort(static (a, b) => a.BootTime.CompareTo(b.BootTime));
        return ReaderResult<IReadOnlyList<DegradationInfo>>.Ok(list);
    }

    private static DateTimeOffset SnapToBoot(DateTimeOffset t, DateTimeOffset[] sortedBootTimes)
    {
        for (var i = sortedBootTimes.Length - 1; i >= 0; i--)
        {
            if (sortedBootTimes[i] <= t) return t - sortedBootTimes[i] <= PairingWindow ? sortedBootTimes[i] : t;
        }
        return t;
    }
}
