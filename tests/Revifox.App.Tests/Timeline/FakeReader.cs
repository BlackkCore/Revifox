using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Tests.Timeline;

internal sealed class FakeReader : IMeasurementReader
{
    public IReadOnlyList<BootRecord> Boots { get; set; } = [];
    public RunRecord? LastRun { get; set; }
    public IReadOnlyList<TimelineEvent> Events { get; set; } = [];

    /// <summary>The last run row exists but was never marked completed (watchdog kill / crash / pre-v3 row).</summary>
    public bool Interrupted { get; set; }

    public IReadOnlyList<BootRecord> GetBoots() => Boots;
    public RunRecord? GetLastRun() => LastRun;

    // Same mapping as MeasurementStore.GetLastRunHealth (covered by the loader tests against the real store).
    public LastRunHealth GetLastRunHealth() => LastRun is not null && Interrupted ? LastRunHealth.Interrupted : LastRun?.BootPerfStatus switch
    {
        null => LastRunHealth.NoRun,
        SourceStatus.Ok => LastRunHealth.Ok,
        SourceStatus.AccessDenied => LastRunHealth.BootLogDenied,
        _ => LastRunHealth.BootLogUnavailable,
    };

    public IReadOnlyList<TimelineEvent> GetTimelineEvents(DateTimeOffset? fromUtc = null, DateTimeOffset? toUtc = null) =>
        Events.Where(e => (fromUtc is null || e.TimeUtc >= fromUtc) && (toUtc is null || e.TimeUtc <= toUtc)).OrderBy(e => e.TimeUtc).ToList();
}
