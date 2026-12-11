using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows.Tests;

/// <summary>In-memory <see cref="IRegistryReader"/>. Values are string, int/long (numbers) or byte[]; a key can be marked denied or failing (ReadError).</summary>
public sealed class FakeRegistryReader : IRegistryReader
{
    private readonly Dictionary<string, Dictionary<string, object>> keys = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> denied = new(StringComparer.OrdinalIgnoreCase);

    private readonly HashSet<string> failing = new(StringComparer.OrdinalIgnoreCase);

    private static string Id(RegistryHive hive, RegistryView view, string subKey) => $"{hive}|{view}|{subKey.Trim('\\')}";

    public FakeRegistryReader AddKey(RegistryHive hive, RegistryView view, string subKey)
    {
        keys.TryAdd(Id(hive, view, subKey), new(StringComparer.OrdinalIgnoreCase));
        return this;
    }

    public FakeRegistryReader SetValue(RegistryHive hive, RegistryView view, string subKey, string name, object value)
    {
        AddKey(hive, view, subKey);
        keys[Id(hive, view, subKey)][name] = value;
        return this;
    }

    public FakeRegistryReader Deny(RegistryHive hive, RegistryView view, string subKey)
    {
        denied.Add(Id(hive, view, subKey));
        return this;
    }

    /// <summary>Every read of this exact key (values, value names, sub-key names) fails with <see cref="SourceStatus.ReadError"/>, like an IOException.</summary>
    public FakeRegistryReader Fail(RegistryHive hive, RegistryView view, string subKey)
    {
        failing.Add(Id(hive, view, subKey));
        return this;
    }

    private ReaderResult<T?> Value<T>(RegistryHive hive, RegistryView view, string subKey, string name, Func<object, T?> convert)
    {
        var id = Id(hive, view, subKey);
        if (denied.Contains(id)) return ReaderResult<T?>.Denied();
        if (failing.Contains(id)) return ReaderResult<T?>.ReadError();
        if (!keys.TryGetValue(id, out var values) || !values.TryGetValue(name, out var v)) return ReaderResult<T?>.NotAvailable();
        var c = convert(v);
        return c is null ? ReaderResult<T?>.NotAvailable() : ReaderResult<T?>.Ok(c);
    }

    public ReaderResult<string?> ReadString(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        Value(hive, view, subKey, valueName, v => v as string);

    public ReaderResult<long?> ReadNumber(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        Value<long?>(hive, view, subKey, valueName, v => v switch { int i => unchecked((uint)i), long l => l, _ => null });

    public ReaderResult<byte[]?> ReadBytes(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        Value(hive, view, subKey, valueName, v => v as byte[]);

    public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive hive, RegistryView view, string subKey)
    {
        var id = Id(hive, view, subKey);
        if (denied.Contains(id)) return ReaderResult<IReadOnlyList<string>>.Denied([]);
        if (failing.Contains(id)) return ReaderResult<IReadOnlyList<string>>.ReadError([]);
        if (!keys.ContainsKey(id) && !keys.Keys.Any(k => k.StartsWith(id + "\\", StringComparison.OrdinalIgnoreCase)))
            return ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
        var names = keys.Keys
            .Where(k => k.StartsWith(id + "\\", StringComparison.OrdinalIgnoreCase))
            .Select(k => k[(id.Length + 1)..].Split('\\')[0])
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        return ReaderResult<IReadOnlyList<string>>.Ok(names);
    }

    public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive hive, RegistryView view, string subKey)
    {
        var id = Id(hive, view, subKey);
        if (denied.Contains(id)) return ReaderResult<IReadOnlyList<string>>.Denied([]);
        if (failing.Contains(id)) return ReaderResult<IReadOnlyList<string>>.ReadError([]);
        return keys.TryGetValue(id, out var values)
            ? ReaderResult<IReadOnlyList<string>>.Ok(values.Keys.ToList())
            : ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    }
}
