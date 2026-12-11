using System.Security;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Real <see cref="IRegistryReader"/>: opens keys read-only, always disposes them, never creates or writes anything.</summary>
public sealed class WindowsRegistryReader : IRegistryReader
{
    public ReaderResult<string?> ReadString(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        Read<string?>(hive, view, subKey, valueName, RegistryValueKind.String, RegistryValueKind.ExpandString, static v => v as string);

    public ReaderResult<long?> ReadNumber(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        Read<long?>(hive, view, subKey, valueName, RegistryValueKind.DWord, RegistryValueKind.QWord,
            ToNumber);

    // internal: the unsigned-DWORD conversion is tested directly (high-bit DWORDs are rare in the real registry).
    internal static long? ToNumber(object v) => v switch { int i => unchecked((uint)i), long l => l, _ => null };

    public ReaderResult<byte[]?> ReadBytes(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        Read<byte[]?>(hive, view, subKey, valueName, RegistryValueKind.Binary, RegistryValueKind.Binary, static v => v as byte[]);

    public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive hive, RegistryView view, string subKey) =>
        WithKey<IReadOnlyList<string>>(hive, view, subKey, [], static k => ReaderResult<IReadOnlyList<string>>.Ok(k.GetSubKeyNames()));

    public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive hive, RegistryView view, string subKey) =>
        WithKey<IReadOnlyList<string>>(hive, view, subKey, [], static k => ReaderResult<IReadOnlyList<string>>.Ok(k.GetValueNames()));

    private static ReaderResult<T?> Read<T>(RegistryHive hive, RegistryView view, string subKey, string valueName,
        RegistryValueKind kindA, RegistryValueKind kindB, Func<object, T?> convert) =>
        WithKey<T?>(hive, view, subKey, default, key =>
        {
            var raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (raw is null) return ReaderResult<T?>.NotAvailable();
            var kind = key.GetValueKind(valueName);
            var data = kind == kindA || kind == kindB ? convert(raw) : default;
            return data is null ? ReaderResult<T?>.NotAvailable() : ReaderResult<T?>.Ok(data);
        });

    // internal: the IO-failure mapping is tested through it (a real registry cannot be made to throw on demand).
    internal static ReaderResult<T> WithKey<T>(RegistryHive hive, RegistryView view, string subKey, T empty, Func<RegistryKey, ReaderResult<T>> body)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var key = baseKey.OpenSubKey(subKey, writable: false);
            return key is null ? ReaderResult<T>.NotAvailable(empty) : body(key);
        }
        catch (Exception e) when (e is UnauthorizedAccessException or SecurityException)
        {
            return ReaderResult<T>.Denied(empty);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // Not "absent": the key exists (or existed) but could not be read, so callers must not treat the data as empty.
            return ReaderResult<T>.ReadError(empty);
        }
    }
}
