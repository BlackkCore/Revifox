using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// Boot history from the perf log. <see cref="PerfLogStatus"/> reflects only the perf log; <see cref="BootTypeStatus"/> is the status of the
/// separate System-log query for boot types (when it is not Ok every boot keeps type Unknown and <see cref="BootTypeEventCount"/> is 0).
/// </summary>
public sealed record BootHistoryResult(SourceStatus PerfLogStatus, IReadOnlyList<BootRecord> Boots, int BootTypeEventCount, SourceStatus BootTypeStatus);
