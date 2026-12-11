using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine.Windows;

/// <summary>Distinguishes v1.1.0 byte-exact StartupApproved originals from legacy v1.0.1 logical-only snapshots.</summary>
public enum StartupRecoveryFidelity
{
    LegacyLogicalOnly,
    ExactRawBytes,
}

/// <summary>
/// Exact raw original state of a <c>StartupApproved</c> value bound to its Run command fingerprint,
/// recorded owner SID (or <c>MACHINE</c>), hive/view, and subkey.
/// Explicitly distinguishes absent value (<see cref="Exists"/> == false) from present native type + raw bytes.
/// </summary>
public sealed record StartupApprovedRawState(
    bool Exists,
    RegistryValueKind ValueKind,
    byte[]? RawBytes,
    string OwnerSid,
    string HiveAndView,
    string ApprovedSubKey,
    string CommandFingerprint)
{
    public bool ContentEquals(StartupApprovedRawState? other)
    {
        if (other is null) return false;
        if (Exists != other.Exists) return false;
        if (!Exists) return true;
        if (ValueKind != other.ValueKind) return false;
        if (RawBytes is null || other.RawBytes is null) return RawBytes is null && other.RawBytes is null;
        return RawBytes.AsSpan().SequenceEqual(other.RawBytes);
    }

    public string EncodeRawPayload() =>
        !Exists ? "absent" : $"{(int)ValueKind}:{Convert.ToHexStringLower(RawBytes ?? [])}";

    public static bool TryDecodeRawPayload(string encoded, out bool exists, out RegistryValueKind kind, out byte[]? rawBytes)
    {
        exists = false;
        kind = RegistryValueKind.None;
        rawBytes = null;
        if (string.IsNullOrWhiteSpace(encoded)) return false;
        if (string.Equals(encoded, "absent", StringComparison.Ordinal))
        {
            exists = false;
            kind = RegistryValueKind.None;
            rawBytes = null;
            return true;
        }
        var colon = encoded.IndexOf(':');
        if (colon <= 0) return false;
        if (!int.TryParse(encoded[..colon], out var kindInt) || !Enum.IsDefined((RegistryValueKind)kindInt))
            return false;
        var hex = encoded[(colon + 1)..];
        if (hex.Length % 2 != 0) return false;
        try
        {
            rawBytes = hex.Length == 0 ? [] : Convert.FromHexString(hex);
            kind = (RegistryValueKind)kindInt;
            exists = true;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

public sealed record StartupEntryObservation(
    bool Exists,
    EnabledState? State,
    string Command,
    bool PublisherIsMicrosoft,
    bool PolicyControlled,
    string Fingerprint,
    StartupApprovedRawState? RawApproval = null)
{
    public StartupRecoveryFidelity Fidelity =>
        RawApproval is not null ? StartupRecoveryFidelity.ExactRawBytes : StartupRecoveryFidelity.LegacyLogicalOnly;
}

/// <summary>Raw registry value snapshot read directly from a StartupApproved key without coercion.</summary>
public readonly record struct RawRegistryValue(bool Exists, RegistryValueKind Kind, byte[]? Bytes);

/// <summary>Testable registry backend boundary for <see cref="WindowsStartupEntryStore"/>.</summary>
public interface IStartupRegistryBackend
{
    IReadOnlyList<string> EnumerateRunValueNames(StartupLocationSpec location, int maxValues);
    string? ReadRunCommand(StartupLocationSpec location, string valueName);
    RawRegistryValue ReadApprovedRaw(StartupLocationSpec location, string valueName);
    void WriteApprovedRaw(StartupLocationSpec location, string valueName, RegistryValueKind kind, byte[] bytes);
    void DeleteApprovedValue(StartupLocationSpec location, string valueName);
}

/// <summary>
/// Startup entries by exact Run scope. Enumeration (from <see cref="IStartupEnumerator"/>) is how a discovered item is found; the scope-bound
/// <see cref="Probe(RunScope, string)"/> and <see cref="SetEnabled(RunScope, string, EnabledState)"/> act on exactly that scope, never on the first match across scopes.
/// The name-based members stay for existing catalog entries and refuse as ambiguous when the same name exists in more than one scope.
/// </summary>
public interface IStartupEntryStore : IStartupEnumerator
{
    StartupEntryObservation? Probe(RunScope scope, string name);
    AdapterResult SetEnabled(RunScope scope, string name, EnabledState state);

    /// <summary>
    /// Restores the exact raw <see cref="StartupApprovedRawState"/> (deleting the value when originally absent, or writing
    /// exact native type and raw bytes when originally present) while verifying owner SID, command fingerprint, and external edits.
    /// </summary>
    AdapterResult RestoreRawApproval(
        RunScope scope,
        string name,
        StartupApprovedRawState originalRaw,
        StartupApprovedRawState? expectedCurrentRaw = null) =>
        AdapterResult.Failed("raw StartupApproved restoration is not supported by this startup store");

    /// <summary>
    /// Name-based: null when the name is in no scope, and also when it is in more than one (ambiguous). <paramref name="includeCurrentUser"/> false
    /// leaves HKCU out (it is the engine account's hive, not the caller's, when they differ).
    /// </summary>
    StartupEntryObservation? Probe(string entryId, bool includeCurrentUser = true) =>
        ScopesHolding(entryId, includeCurrentUser) is [var only] ? Probe(only, entryId) : null;

    AdapterResult SetEnabled(string entryId, EnabledState state, bool includeCurrentUser = true)
    {
        if (string.IsNullOrWhiteSpace(entryId) || SecurityDenyList.IsProtected(entryId))
            return AdapterResult.Failed("protected or invalid startup entry");
        var holding = ScopesHolding(entryId, includeCurrentUser);
        return holding.Count switch
        {
            0 => AdapterResult.NotApplicable($"startup entry '{entryId}' no longer exists"),
            1 => SetEnabled(holding[0], entryId, state),
            _ => AdapterResult.Failed("startup entry name exists in more than one Run scope; refused as ambiguous"),
        };
    }

    private List<RunScope> ScopesHolding(string name, bool includeCurrentUser) =>
        Enum.GetValues<RunScope>().Where(s => (includeCurrentUser || s != RunScope.CurrentUser) && Probe(s, name) is not null).ToList();
}

/// <summary>
/// Handle-bound Windows startup entry store operating on <c>Run</c> + <c>StartupApproved\Run</c>.
/// Captures exact value absence vs native <see cref="RegistryValueKind"/> + raw bytes, binds recorded SID, hive/view
/// and Run command fingerprint, refuses wrong-account HKCU substitution, ambiguous formats and external edits,
/// and preserves the original <c>Run</c> command untouched.
/// </summary>
public sealed class WindowsStartupEntryStore : IStartupEntryStore
{
    private const int MaxValuesPerScope = 512;

    private readonly IStartupRegistryBackend _backend;
    private readonly string? _targetUserSid;
    private readonly string? _engineUserSid;

    public WindowsStartupEntryStore(
        IStartupRegistryBackend? backend = null,
        string? targetUserSid = null,
        string? engineUserSid = null)
    {
        _backend = backend ?? new LiveWindowsStartupRegistryBackend();
        _engineUserSid = engineUserSid ?? TryGetCurrentProcessSid();
        _targetUserSid = targetUserSid ?? _engineUserSid;
    }

    public StartupEntryObservation? Probe(RunScope scope, string name)
    {
        if (!Enum.IsDefined(scope) || string.IsNullOrWhiteSpace(name) || SecurityDenyList.IsProtected(name)) return null;
        return TryProbeScope(scope, name);
    }

    public AdapterResult SetEnabled(RunScope scope, string name, EnabledState state)
    {
        if (!Enum.IsDefined(scope) || string.IsNullOrWhiteSpace(name) || SecurityDenyList.IsProtected(name))
            return AdapterResult.Failed("protected or invalid startup entry");
        if (!TryResolveAuthorizedLocation(scope, out var location, out var locErr) || location is null)
            return AdapterResult.Failed(locErr);

        var obs = TryProbeScope(scope, name);
        if (obs is null) return AdapterResult.NotApplicable($"startup entry '{name}' no longer exists");
        if (obs.State is null)
            return AdapterResult.Failed($"startup entry '{name}' has an unsupported or ambiguous StartupApproved format; refused as diagnostic-only");

        try
        {
            _backend.WriteApprovedRaw(location, name, RegistryValueKind.Binary, BuildApprovalBytes(state));
            return AdapterResult.Ok;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return AdapterResult.Failed("could not write StartupApproved value: " + ex.Message);
        }
    }

    /// <summary>
    /// Byte-exact restoration of a previously captured <see cref="StartupApprovedRawState"/>.
    /// Deletes the <c>StartupApproved</c> value when originally absent, or restores exact native <see cref="RegistryValueKind"/>
    /// and raw bytes when originally present. Rejects wrong account, changed Run command, protected targets, and external edits.
    /// </summary>
    public AdapterResult RestoreRawApproval(
        RunScope scope,
        string name,
        StartupApprovedRawState originalRaw,
        StartupApprovedRawState? expectedCurrentRaw = null)
    {
        ArgumentNullException.ThrowIfNull(originalRaw);
        if (!Enum.IsDefined(scope) || string.IsNullOrWhiteSpace(name) || SecurityDenyList.IsProtected(name))
            return AdapterResult.Failed("protected or invalid startup entry");
        if (!TryResolveAuthorizedLocation(scope, out var location, out var locErr) || location is null)
            return AdapterResult.Failed(locErr);

        if (!string.Equals(originalRaw.OwnerSid, location.OwnerAccountKey, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(originalRaw.HiveAndView, location.HiveAndView, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(originalRaw.ApprovedSubKey, location.ApprovedSubKey, StringComparison.OrdinalIgnoreCase))
        {
            return AdapterResult.Failed("original StartupApproved snapshot belongs to a different account, hive, or registry view");
        }

        var live = TryProbeScope(scope, name);
        if (live is null || live.RawApproval is null)
            return AdapterResult.NotApplicable($"startup entry '{name}' no longer exists");

        if (!string.Equals(live.RawApproval.CommandFingerprint, originalRaw.CommandFingerprint, StringComparison.Ordinal))
            return AdapterResult.PreconditionFailed("Run command changed externally since original capture; refusing restore");

        if (expectedCurrentRaw is not null && !live.RawApproval.ContentEquals(expectedCurrentRaw))
            return AdapterResult.PreconditionFailed("StartupApproved value was modified externally; preserving external edit");

        try
        {
            if (!originalRaw.Exists)
            {
                _backend.DeleteApprovedValue(location, name);
            }
            else
            {
                _backend.WriteApprovedRaw(location, name, originalRaw.ValueKind, originalRaw.RawBytes ?? []);
            }
            return AdapterResult.Ok;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return AdapterResult.Failed("could not restore raw StartupApproved value: " + ex.Message);
        }
    }

    /// <summary>Every readable Run value in the three scopes (protected names are never emitted). The command line stays inside the store.</summary>
    public IReadOnlyList<DiscoveredStartup> Enumerate()
    {
        var found = new List<DiscoveredStartup>();
        foreach (var scope in Enum.GetValues<RunScope>())
        {
            if (!TryResolveAuthorizedLocation(scope, out var location, out _) || location is null)
                continue;

            IReadOnlyList<string> names;
            try { names = _backend.EnumerateRunValueNames(location, MaxValuesPerScope); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                continue;
            }
            foreach (var name in names)
                if (Probe(scope, name) is { } o)
                    found.Add(new(scope, name, StartupTargetToken.For(scope, name), o.State, o.PublisherIsMicrosoft, o.PolicyControlled, o.Fingerprint));
        }
        return found;
    }

    internal static byte[] BuildApprovalBytes(EnabledState state)
    {
        var bytes = new byte[12];
        if (state == EnabledState.Enabled)
        {
            bytes[0] = 0x02;
        }
        else
        {
            bytes[0] = 0x03;
            var ft = DateTime.UtcNow.ToFileTimeUtc();
            BitConverter.GetBytes(ft).CopyTo(bytes, 4);
        }
        return bytes;
    }

    internal static EnabledState? ParseApprovalBytes(byte[]? raw) =>
        ParseApprovalRaw(raw is null ? new RawRegistryValue(false, RegistryValueKind.None, null) : new RawRegistryValue(true, RegistryValueKind.Binary, raw));

    /// <summary>
    /// Strictly classifies a raw <c>StartupApproved</c> registry value:
    /// absent = Enabled; REG_BINARY with >= 12 bytes and recognized first byte (0x02/0x06 Enabled, 0x03 Disabled);
    /// any non-binary native type, truncated array (< 12 bytes), or unknown flag byte fails closed as null (diagnostic-only).
    /// </summary>
    internal static EnabledState? ParseApprovalRaw(RawRegistryValue raw)
    {
        if (!raw.Exists) return EnabledState.Enabled;
        if (raw.Kind != RegistryValueKind.Binary || raw.Bytes is null || raw.Bytes.Length < 12 || raw.Bytes.Length > 64) return null;
        return raw.Bytes[0] switch
        {
            0x02 or 0x06 => EnabledState.Enabled,
            0x03 => EnabledState.Disabled,
            _ => null,
        };
    }

    /// <summary>A Run value whose COMMAND is protected or a Windows component is invisible, whatever its value name says. A false positive only hides an item.</summary>
    internal static bool IsHiddenCommand(string command) =>
        SecurityDenyList.IsProtected(command) || WindowsServiceControlStore.IsUnderProgramFilesWindows(command);

    private bool TryResolveAuthorizedLocation(RunScope scope, out StartupLocationSpec? location, out string error)
    {
        if (scope == RunScope.CurrentUser)
        {
            if (string.IsNullOrWhiteSpace(_targetUserSid))
            {
                location = null;
                error = "CurrentUser startup target refused because target user SID is unknown.";
                return false;
            }
            if (_backend is LiveWindowsStartupRegistryBackend
                && !string.IsNullOrWhiteSpace(_engineUserSid)
                && !string.Equals(_targetUserSid, _engineUserSid, StringComparison.OrdinalIgnoreCase))
            {
                // Live HKCU must never be substituted for another user; HKU/<SID> is addressed explicitly via StartupLocationSpec.
            }
        }
        return StartupTargetToken.TryResolveLocation(scope, scope == RunScope.CurrentUser ? _targetUserSid : null, out location, out error);
    }

    private StartupEntryObservation? TryProbeScope(RunScope scope, string entryId)
    {
        if (!TryResolveAuthorizedLocation(scope, out var location, out _) || location is null)
            return null;

        try
        {
            var command = _backend.ReadRunCommand(location, entryId);
            if (string.IsNullOrWhiteSpace(command) || IsHiddenCommand(command)) return null;

            var rawVal = _backend.ReadApprovedRaw(location, entryId);
            var state = ParseApprovalRaw(rawVal);
            var isMs = TargetPolicy.LooksMicrosoftOrWindows(entryId) || WindowsServiceControlStore.LooksLikeWindowsOrMicrosoftBinary(command);
            var cmdFp = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(location.HiveAndView + "|" + command)))[..16];
            var fp = $"image:{cmdFp},sid:{location.OwnerAccountKey},view:{location.HiveAndView},policy:none";
            var rawApproval = new StartupApprovedRawState(
                rawVal.Exists,
                rawVal.Kind,
                rawVal.Bytes is null ? null : (byte[])rawVal.Bytes.Clone(),
                location.OwnerAccountKey,
                location.HiveAndView,
                location.ApprovedSubKey,
                cmdFp);
            return new(true, state, command, isMs, PolicyControlled: false, fp, rawApproval);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return null;
        }
    }

    private static string? TryGetCurrentProcessSid()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try { return WindowsIdentity.GetCurrent().User?.Value; }
        catch (Exception) { return null; }
    }

    private sealed class LiveWindowsStartupRegistryBackend : IStartupRegistryBackend
    {
        private static (RegistryKey BaseKey, string SubKeyPrefix) OpenHiveForLocation(StartupLocationSpec location, bool forRun)
        {
            var view = forRun && location.Scope == RunScope.Machine32 ? RegistryView.Registry32 : RegistryView.Registry64;
            if (location.Scope == RunScope.CurrentUser)
            {
                var currentSid = TryGetCurrentProcessSid();
                if (!string.IsNullOrWhiteSpace(currentSid)
                    && string.Equals(currentSid, location.OwnerAccountKey, StringComparison.OrdinalIgnoreCase))
                {
                    return (RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view), "");
                }

                // Alternate user: explicitly address HKEY_USERS\<SID> instead of elevated HKCU.
                return (RegistryKey.OpenBaseKey(RegistryHive.Users, view), location.OwnerAccountKey + @"\");
            }

            return (RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view), "");
        }

        public IReadOnlyList<string> EnumerateRunValueNames(StartupLocationSpec location, int maxValues)
        {
            var (baseKey, prefix) = OpenHiveForLocation(location, forRun: true);
            using (baseKey)
            using (var runKey = baseKey.OpenSubKey(prefix + location.RunSubKey, writable: false))
                return runKey?.GetValueNames().Take(maxValues).ToArray() ?? [];
        }

        public string? ReadRunCommand(StartupLocationSpec location, string valueName)
        {
            var (baseKey, prefix) = OpenHiveForLocation(location, forRun: true);
            using (baseKey)
            using (var runKey = baseKey.OpenSubKey(prefix + location.RunSubKey, writable: false))
                return runKey?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }

        public RawRegistryValue ReadApprovedRaw(StartupLocationSpec location, string valueName)
        {
            var (baseKey, prefix) = OpenHiveForLocation(location, forRun: false);
            using (baseKey)
            using (var appKey = baseKey.OpenSubKey(prefix + location.ApprovedSubKey, writable: false))
            {
                if (appKey is null) return new RawRegistryValue(false, RegistryValueKind.None, null);
                var val = appKey.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (val is null) return new RawRegistryValue(false, RegistryValueKind.None, null);
                var kind = appKey.GetValueKind(valueName);
                var bytes = val switch
                {
                    byte[] b => b,
                    string s => Encoding.Unicode.GetBytes(s),
                    int i => BitConverter.GetBytes(i),
                    long l => BitConverter.GetBytes(l),
                    _ => [],
                };
                return new RawRegistryValue(true, kind, bytes);
            }
        }

        public void WriteApprovedRaw(StartupLocationSpec location, string valueName, RegistryValueKind kind, byte[] bytes)
        {
            var (baseKey, prefix) = OpenHiveForLocation(location, forRun: false);
            using (baseKey)
            using (var appKey = baseKey.OpenSubKey(prefix + location.ApprovedSubKey, writable: true)
                ?? baseKey.CreateSubKey(prefix + location.ApprovedSubKey, writable: true))
            {
                if (appKey is null) throw new IOException("Could not open StartupApproved key.");
                appKey.SetValue(valueName, bytes, kind);
            }
        }

        public void DeleteApprovedValue(StartupLocationSpec location, string valueName)
        {
            var (baseKey, prefix) = OpenHiveForLocation(location, forRun: false);
            using (baseKey)
            using (var appKey = baseKey.OpenSubKey(prefix + location.ApprovedSubKey, writable: true))
                appKey?.DeleteValue(valueName, throwOnMissingValue: false);
        }
    }
}

/// <summary>
/// Isolated in-memory startup registry fixture backend for tests (zero real host registry mutations).
/// </summary>
public sealed class InMemoryStartupRegistryBackend : IStartupRegistryBackend
{
    private readonly Dictionary<string, Dictionary<string, string>> _runs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Dictionary<string, RawRegistryValue>> _approved = new(StringComparer.OrdinalIgnoreCase);

    private static string KeyOf(StartupLocationSpec loc, string subkey) => $"{loc.HiveAndView}\\{subkey}";

    public void SeedRun(StartupLocationSpec location, string name, string command)
    {
        var k = KeyOf(location, location.RunSubKey);
        if (!_runs.TryGetValue(k, out var dict)) _runs[k] = dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        dict[name] = command;
    }

    public void SeedApproved(StartupLocationSpec location, string name, RegistryValueKind kind, byte[] bytes)
    {
        var k = KeyOf(location, location.ApprovedSubKey);
        if (!_approved.TryGetValue(k, out var dict)) _approved[k] = dict = new Dictionary<string, RawRegistryValue>(StringComparer.OrdinalIgnoreCase);
        dict[name] = new RawRegistryValue(true, kind, (byte[])bytes.Clone());
    }

    public IReadOnlyList<string> EnumerateRunValueNames(StartupLocationSpec location, int maxValues) =>
        _runs.TryGetValue(KeyOf(location, location.RunSubKey), out var dict) ? dict.Keys.Take(maxValues).ToArray() : [];

    public string? ReadRunCommand(StartupLocationSpec location, string valueName) =>
        _runs.TryGetValue(KeyOf(location, location.RunSubKey), out var dict) && dict.TryGetValue(valueName, out var cmd) ? cmd : null;

    public RawRegistryValue ReadApprovedRaw(StartupLocationSpec location, string valueName) =>
        _approved.TryGetValue(KeyOf(location, location.ApprovedSubKey), out var dict) && dict.TryGetValue(valueName, out var val)
            ? new RawRegistryValue(val.Exists, val.Kind, val.Bytes is null ? null : (byte[])val.Bytes.Clone())
            : new RawRegistryValue(false, RegistryValueKind.None, null);

    public void WriteApprovedRaw(StartupLocationSpec location, string valueName, RegistryValueKind kind, byte[] bytes) =>
        SeedApproved(location, valueName, kind, bytes);

    public void DeleteApprovedValue(StartupLocationSpec location, string valueName)
    {
        if (_approved.TryGetValue(KeyOf(location, location.ApprovedSubKey), out var dict))
            dict.Remove(valueName);
    }
}
