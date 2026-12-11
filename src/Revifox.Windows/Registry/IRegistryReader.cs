using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// Read-only registry access. Access denied (<see cref="UnauthorizedAccessException"/>/<see cref="System.Security.SecurityException"/>)
/// maps to <see cref="SourceStatus.AccessDenied"/>; a missing key or value, or a value of the wrong type, maps to <see cref="SourceStatus.NotAvailable"/> (= ABSENT);
/// an I/O failure while reading (<see cref="IOException"/>, a disposed key) maps to <see cref="SourceStatus.ReadError"/> (= data unknown, NOT absent). Never throws for those.
/// </summary>
public interface IRegistryReader
{
    /// <summary>REG_SZ / REG_EXPAND_SZ (unexpanded). Other value types are NotAvailable.</summary>
    ReaderResult<string?> ReadString(RegistryHive hive, RegistryView view, string subKey, string valueName);

    /// <summary>REG_DWORD (unsigned) / REG_QWORD. Other value types are NotAvailable.</summary>
    ReaderResult<long?> ReadNumber(RegistryHive hive, RegistryView view, string subKey, string valueName);

    /// <summary>REG_BINARY. Other value types are NotAvailable.</summary>
    ReaderResult<byte[]?> ReadBytes(RegistryHive hive, RegistryView view, string subKey, string valueName);

    ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive hive, RegistryView view, string subKey);

    ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive hive, RegistryView view, string subKey);
}
