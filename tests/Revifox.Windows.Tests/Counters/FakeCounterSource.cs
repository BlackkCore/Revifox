using Revifox.Core;

namespace Revifox.Windows.Tests;

internal sealed class FakeCounterSource : ICounterSource
{
    private readonly Dictionary<string, double[]> _data = new(StringComparer.OrdinalIgnoreCase);
    public FakeCounterSource Set(string path, params double[] values) { _data[path] = values; return this; }

    public ReaderResult<IReadOnlyList<CounterSeries>> Sample(IReadOnlyList<string> counterPaths, int samples, int intervalMs, CancellationToken ct = default)
        => ReaderResult<IReadOnlyList<CounterSeries>>.Ok(counterPaths.Select(p => _data.TryGetValue(p, out var v)
            ? new CounterSeries(p, SourceStatus.Ok, v.Take(samples).ToArray())
            : new CounterSeries(p, SourceStatus.NotAvailable, [])).ToList());
}
