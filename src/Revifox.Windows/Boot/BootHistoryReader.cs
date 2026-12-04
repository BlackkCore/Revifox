using System.Globalization;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Builds boot history by pairing each Diagnostics-Performance event 100 with the Kernel-Boot event 27 that preceded it.</summary>
public static class BootHistoryReader
{
    // v0 assumption: the Kernel-Boot event 27 is logged within 60 minutes before the matching event 100 (unverified beyond the dev PC).
    public static readonly TimeSpan PairingWindow = TimeSpan.FromMinutes(60);

    private const string SystemChannel = "System";
    private const string BootTypeXPath = "*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and EventID=27]]";
    private const string PerfChannel = "Microsoft-Windows-Diagnostics-Performance/Operational";
    private const string BootPerfXPath = "*[System[EventID=100]]";

    private static readonly string[] BootTypeFields = ["BootType"];
    private static readonly string[] BootPerfFields = ["BootTime", "MainPathBootTime", "BootPostBootTime", "BootNumStartupApps"];

    /// <summary>Returns boots sorted ascending by <see cref="BootRecord.BootTimeUtc"/>.</summary>
    public static BootHistoryResult Read(IEventSource source, int maxEvents = 2000)
    {
        var bootTypes = source.Query(SystemChannel, BootTypeXPath, BootTypeFields, maxEvents);
        // A failing System-log query only costs us boot types (boots become Unknown); it must not hide the perf log. Its status is reported in the result.
        var typeEvents = bootTypes.Status == SourceStatus.Ok ? bootTypes.Events : [];

        var perf = source.Query(PerfChannel, BootPerfXPath, BootPerfFields, maxEvents);
        if (perf.Status != SourceStatus.Ok)
        {
            return new BootHistoryResult(perf.Status, [], typeEvents.Count, bootTypes.Status);
        }

        var boots = new List<BootRecord>(perf.Events.Count);
        foreach (var e in perf.Events)
        {
            boots.Add(new BootRecord(
                e.TimeCreatedUtc,
                TypeFor(e.TimeCreatedUtc, typeEvents),
                ParseMs(e.Values, 0),
                ParseMs(e.Values, 1),
                ParseMs(e.Values, 2),
                ParseMs(e.Values, 3)));
        }
        boots.Sort(static (a, b) => a.BootTimeUtc.CompareTo(b.BootTimeUtc));
        return new BootHistoryResult(SourceStatus.Ok, boots, typeEvents.Count, bootTypes.Status);
    }

    private static BootType TypeFor(DateTimeOffset t100, IReadOnlyList<EventRecordData> typeEvents)
    {
        EventRecordData? latest = null;
        foreach (var e in typeEvents)
        {
            var age = t100 - e.TimeCreatedUtc;
            if (age < TimeSpan.Zero || age > PairingWindow) continue;
            if (latest is null || e.TimeCreatedUtc > latest.TimeCreatedUtc) latest = e;
        }
        // Found-but-unparsable stays Unknown; never fall back to an earlier event 27.
        return latest is not null && int.TryParse(Value(latest.Values, 0), NumberStyles.Integer, CultureInfo.InvariantCulture, out var raw)
            ? BootTypeMapping.FromKernelBootType(raw)
            : BootType.Unknown;
    }

    private static string? Value(IReadOnlyList<string?> values, int i) => i < values.Count ? values[i] : null;

    private static int? ParseMs(IReadOnlyList<string?> values, int i) =>
        int.TryParse(Value(values, i), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;
}
