namespace Revifox.Core;

/// <summary>
/// Outcome of one source in one watcher run (<paramref name="Source"/> is a <see cref="RunSourceKeys"/> value).
/// <paramref name="Detail"/> is optional short text; never put names, paths or other personal data in it.
/// </summary>
public sealed record RunSourceStatus(string Source, SourceStatus Status, string? Detail = null);

/// <summary>
/// How a source did over the last runs that finished: <paramref name="Runs"/> completed runs were looked at (at most the requested N),
/// <paramref name="OkRuns"/> of them read the source Ok (a completed run with no row for the source counts as not Ok).
/// </summary>
public sealed record RunSourceHistory(string Source, int Runs, int OkRuns)
{
    /// <summary>True when at least one completed run was looked at and none read the source Ok.</summary>
    public bool NeverOk => Runs > 0 && OkRuns == 0;
}
