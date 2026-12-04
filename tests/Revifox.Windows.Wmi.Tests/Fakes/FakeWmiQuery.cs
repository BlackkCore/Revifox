namespace Revifox.Windows.Wmi.Tests;

using Row = IReadOnlyDictionary<string, object?>;

/// <summary>In-memory <see cref="IWmiQuery"/>: canned rows or a canned failure per (namespace, class).</summary>
internal sealed class FakeWmiQuery : IWmiQuery
{
    private readonly Dictionary<string, object> _results = new(StringComparer.OrdinalIgnoreCase);

    private static string Key(string ns, string cls) => ns + "|" + cls;

    public FakeWmiQuery Rows(string ns, string cls, params Row[] rows)
    {
        _results[Key(ns, cls)] = rows;
        return this;
    }

    public FakeWmiQuery Fail(string ns, string cls, WmiFailure kind)
    {
        _results[Key(ns, cls)] = new WmiQueryException(kind, "fake");
        return this;
    }

    /// <summary>Makes the class throw an arbitrary (non-WMI) exception, like a programming or interop error would.</summary>
    public FakeWmiQuery Throw(string ns, string cls, Exception error)
    {
        _results[Key(ns, cls)] = error;
        return this;
    }

    /// <summary>Every (class, requested properties) pair, in call order.</summary>
    public List<(string Class, string[] Properties)> Requested { get; } = [];

    public IReadOnlyList<Row> Select(string wmiNamespace, string className, IReadOnlyList<string> properties)
    {
        Requested.Add((className, [.. properties]));
        return _results.TryGetValue(Key(wmiNamespace, className), out var r)
            ? r is Exception e ? throw e : (Row[])r
            : throw new WmiQueryException(WmiFailure.NotAvailable, "no such class");
    }

    public static Row Bag(params (string Key, object? Value)[] kv) => kv.ToDictionary(p => p.Key, p => p.Value);
}
