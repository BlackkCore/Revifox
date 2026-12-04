namespace Revifox.Storage;

/// <summary>Stored as int in SQLite (metrics.kind): append new values only, never reorder or renumber.</summary>
public enum MetricKind
{
    /// <summary>One measured value.</summary>
    Single = 0,

    /// <summary>A median of <see cref="MetricSample.Samples"/> readings with <see cref="MetricSample.Spread"/>.</summary>
    Aggregate = 1,
}

/// <summary>
/// One stored measurement. <paramref name="RunAtUtc"/> ties it to a watcher/scan run when there is one.
/// Names are metric names (code constants), never user data.
/// </summary>
public sealed record MetricSample(string Name, double Value, string Unit, DateTimeOffset MeasuredAtUtc, MetricKind Kind = MetricKind.Single,
    int? Samples = null, double? Spread = null, DateTimeOffset? RunAtUtc = null);

/// <summary>A finding the user chose to "Keep as is" (identified by the finding's stable id).</summary>
public sealed record Suppression(string FindingId, DateTimeOffset CreatedUtc);
