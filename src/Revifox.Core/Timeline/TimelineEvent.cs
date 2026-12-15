namespace Revifox.Core;

/// <summary>Stored as int in SQLite (timeline_events.kind): append new values only, never reorder or renumber.</summary>
public enum TimelineEventKind
{
    WindowsUpdateInstalled, WindowsUpdateFailed, SoftwareInstalled, SoftwareRemoved, DriverInstalled,
    AppCrash, BlueScreen, UnexpectedShutdown, StartupItemAdded, StartupItemRemoved, OsBuildChanged, OptimizationChange,
}

/// <summary>One thing that happened on the PC. <see cref="TimeUtc"/> must be UTC (zero offset), also through <c>with</c>.</summary>
public sealed record TimelineEvent(DateTimeOffset TimeUtc, TimelineEventKind Kind, string Title, string? Detail)
{
    /// <summary>
    /// <see cref="Detail"/> of events derived from a snapshot diff (not read from the event log). A stored KEY, never shown as prose and never
    /// localised or reworded: the UI may map it to its own text. Changing the value would orphan existing rows.
    /// </summary>
    public const string DetectedByWatcher = "detected by watcher";

    public DateTimeOffset TimeUtc { get; init => field = RequireUtc(value); } = RequireUtc(TimeUtc);

    private static DateTimeOffset RequireUtc(DateTimeOffset t) =>
        t.Offset == TimeSpan.Zero ? t : throw new ArgumentException("TimelineEvent times are UTC only.", nameof(TimeUtc));
}
