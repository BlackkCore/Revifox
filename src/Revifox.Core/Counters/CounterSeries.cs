namespace Revifox.Core;

/// <summary>
/// Samples of one performance counter (one instance). The instance name inside <see cref="Path"/> is raw (GPU "pid_...", disk "0 C:") and must be aggregated before any persistence. <see cref="Values"/> is only meaningful when <see cref="Status"/> is
/// <see cref="SourceStatus.Ok"/>; a counter that does not exist or produced no valid sample is <see cref="SourceStatus.NotAvailable"/>.
/// </summary>
public sealed record CounterSeries(string Path, SourceStatus Status, IReadOnlyList<double> Values);
