namespace Revifox.Storage;

/// <summary>
/// Outcome of a snapshot: <paramref name="Baselined"/> counts items recorded by the very first snapshot (no events emitted).
/// <paramref name="Skipped"/> = true means the snapshot was refused (incomplete read, or an empty list over a non-empty
/// previous snapshot without allowEmpty): nothing was written and all counts are zero.
/// </summary>
public sealed record SnapshotResult(int Added, int Removed, int Baselined, bool Skipped = false)
{
    internal static readonly SnapshotResult SkippedResult = new(0, 0, 0, true);
}

/// <summary>
/// Health of the last watcher run as the app should show it. Append new values only.
/// <see cref="Interrupted"/>: the last run's row exists but was never marked completed (watchdog kill or crash), or it predates schema v3;
/// the app must not read it as Ok.
/// </summary>
public enum LastRunHealth { NoRun, Ok, BootLogDenied, BootLogUnavailable, Interrupted }
