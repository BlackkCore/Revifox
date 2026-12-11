namespace Revifox.App.Timeline;

/// <summary>
/// What the boot-time part of the screen can show. How the last watcher run went is a separate fact
/// (<see cref="TimelineViewModel.LastRunHealth"/>), so a stale chart never hides a denied or failed run.
/// </summary>
public enum TimelineState { NoWatcherRunYet, NeedsAdminRun, LogUnavailable, NotEnoughData, Ready }
