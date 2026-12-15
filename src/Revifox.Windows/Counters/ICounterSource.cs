using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Source of performance-counter samples; the real one is <see cref="PdhCounterReader"/>, tests use fakes.</summary>
public interface ICounterSource
{
    /// <summary>
    /// Samples every path <paramref name="samples"/> times, <paramref name="intervalMs"/> apart. Returns one series per resolved counter
    /// instance (a wildcard path yields one series per instance); a path that does not resolve yields one <see cref="SourceStatus.NotAvailable"/> series.
    /// </summary>
    ReaderResult<IReadOnlyList<CounterSeries>> Sample(IReadOnlyList<string> counterPaths, int samples, int intervalMs, CancellationToken ct = default);
}
