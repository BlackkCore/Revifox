using System.Globalization;
using System.Security;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Engine.Windows;

public enum RegistryValueStatus { Ok, Absent, UnexpectedKind, AccessDenied, ReadError }

public readonly record struct RegistryDwordRead(RegistryValueStatus Status, uint? Value = null, string Detail = "");

public readonly record struct PolicyCheckOutcome(bool PolicyControlled, string Fingerprint);

/// <summary>
/// One open registry key handle held across read, precondition check, and write/delete so operations are handle-bound
/// rather than re-resolving paths between detect and write (threat model T7, <see cref="Revifox.Engine.MutationPrecondition"/>).
/// </summary>
public interface IRegistryKeyHandle : IDisposable
{
    RegistryDwordRead ReadDword(string valueName);
    void WriteDword(string valueName, uint value);
    void DeleteValue(string valueName);

    /// <summary>Reads a numeric setting stored either as <c>REG_DWORD</c> or decimal <c>REG_SZ</c>.</summary>
    RegistryDwordRead ReadNumeric(string valueName, RegistryValueRepresentation representation) =>
        representation == RegistryValueRepresentation.Dword
            ? ReadDword(valueName)
            : ReadDword(valueName);

    /// <summary>Writes a numeric setting in its declared Windows representation.</summary>
    void WriteNumeric(string valueName, uint value, RegistryValueRepresentation representation) =>
        WriteDword(valueName, value);
}

public readonly record struct RegistryOpenResult(SourceStatus Status, IRegistryKeyHandle? Handle = null, string Detail = "");

public interface IRegistryHandleStore
{
    RegistryOpenResult OpenRead(RegistryHive hive, RegistryView view, string subKey);
    RegistryOpenResult OpenWrite(RegistryHive hive, RegistryView view, string subKey);
    PolicyCheckOutcome CheckPolicy(IReadOnlyList<RegistryPolicyCheck> checks);
}

/// <summary>Real Windows registry handle store. Opens existing keys only; never creates arbitrary subkeys.</summary>
public sealed class WindowsRegistryHandleStore : IRegistryHandleStore
{
    public RegistryOpenResult OpenRead(RegistryHive hive, RegistryView view, string subKey) =>
        Open(hive, view, subKey, writable: false);

    public RegistryOpenResult OpenWrite(RegistryHive hive, RegistryView view, string subKey) =>
        Open(hive, view, subKey, writable: true);

    public PolicyCheckOutcome CheckPolicy(IReadOnlyList<RegistryPolicyCheck> checks)
    {
        ArgumentNullException.ThrowIfNull(checks);
        foreach (var check in checks)
        {
            var policyPath = $@"SOFTWARE\Policies\{check.PolicySubKey.Trim('\\')}";
            var open = Open(check.Hive, RegistryView.Registry64, policyPath, writable: false);
            if (open.Status == SourceStatus.NotAvailable) continue;
            if (open.Status != SourceStatus.Ok || open.Handle is null)
                return new(true, "policy:unreadable"); // fail closed (spec section 7)

            using (open.Handle)
            {
                var read = open.Handle.ReadDword(check.ValueName);
                // Any present value (regardless of type) under the exact policy key+value name counts as policy-controlled.
                if (read.Status is RegistryValueStatus.Ok or RegistryValueStatus.UnexpectedKind)
                    return new(true, "policy:gpo");
                if (read.Status is RegistryValueStatus.AccessDenied or RegistryValueStatus.ReadError)
                    return new(true, "policy:unreadable");
            }
        }
        return new(false, "policy:none");
    }

    /// <summary>Only the spelling Undo writes back: a REG_SZ original with spaces or leading zeros could not be restored exactly.</summary>
    internal static bool TryParseExactNumeric(string text, out uint value) =>
        uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value.ToString(CultureInfo.InvariantCulture) == text;

    private static RegistryOpenResult Open(RegistryHive hive, RegistryView view, string subKey, bool writable)
    {
        RegistryKey? baseKey = null;
        RegistryKey? key = null;
        try
        {
            baseKey = RegistryKey.OpenBaseKey(hive, view);
            key = baseKey.OpenSubKey(subKey, writable);
            if (key is null)
            {
                baseKey.Dispose();
                return new(SourceStatus.NotAvailable, null, "registry key does not exist");
            }
            return new(SourceStatus.Ok, new WindowsRegistryKeyHandle(baseKey, key));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            key?.Dispose();
            baseKey?.Dispose();
            return new(SourceStatus.AccessDenied, null, ex.Message);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            key?.Dispose();
            baseKey?.Dispose();
            return new(SourceStatus.ReadError, null, ex.Message);
        }
    }

    private sealed class WindowsRegistryKeyHandle(RegistryKey baseKey, RegistryKey key) : IRegistryKeyHandle
    {
        public RegistryDwordRead ReadDword(string valueName) => ReadNumeric(valueName, RegistryValueRepresentation.Dword);

        public RegistryDwordRead ReadNumeric(string valueName, RegistryValueRepresentation representation)
        {
            try
            {
                var raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (raw is null) return new(RegistryValueStatus.Absent);
                var kind = key.GetValueKind(valueName);
                if (representation == RegistryValueRepresentation.Dword)
                {
                    if (kind != RegistryValueKind.DWord || raw is not int i)
                        return new(RegistryValueStatus.UnexpectedKind, null, $"expected REG_DWORD, found {kind}");
                    return new(RegistryValueStatus.Ok, unchecked((uint)i));
                }

                if (kind != RegistryValueKind.String || raw is not string s)
                    return new(RegistryValueStatus.UnexpectedKind, null, $"expected REG_SZ, found {kind}");
                if (!TryParseExactNumeric(s, out var parsed))
                    return new(RegistryValueStatus.UnexpectedKind, null, "REG_SZ value is not a plain unsigned integer, so Undo could not put it back exactly");
                return new(RegistryValueStatus.Ok, parsed);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
            {
                return new(RegistryValueStatus.AccessDenied, null, ex.Message);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                return new(RegistryValueStatus.ReadError, null, ex.Message);
            }
        }

        public void WriteDword(string valueName, uint value) =>
            key.SetValue(valueName, unchecked((int)value), RegistryValueKind.DWord);

        public void WriteNumeric(string valueName, uint value, RegistryValueRepresentation representation)
        {
            if (representation == RegistryValueRepresentation.Dword)
                key.SetValue(valueName, unchecked((int)value), RegistryValueKind.DWord);
            else
                key.SetValue(valueName, value.ToString(CultureInfo.InvariantCulture), RegistryValueKind.String);
        }

        public void DeleteValue(string valueName) =>
            key.DeleteValue(valueName, throwOnMissingValue: false);

        public void Dispose()
        {
            key.Dispose();
            baseKey.Dispose();
        }
    }
}
