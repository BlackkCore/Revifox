using Revifox.Core;

namespace Revifox.Storage;

public interface IMeasurementReader
{
    /// <summary>All stored boots, ascending by boot time.</summary>
    IReadOnlyList<BootRecord> GetBoots();

    /// <summary>The run with the latest timestamp, or null when none was recorded.</summary>
    RunRecord? GetLastRun();

    /// <summary>Health of the last run's boot-log read, for the app's banner.</summary>
    LastRunHealth GetLastRunHealth();

    /// <summary>Stored timeline events (optionally bounded, both inclusive), ascending; empty on a v1 database.</summary>
    IReadOnlyList<TimelineEvent> GetTimelineEvents(DateTimeOffset? fromUtc = null, DateTimeOffset? toUtc = null);
}
