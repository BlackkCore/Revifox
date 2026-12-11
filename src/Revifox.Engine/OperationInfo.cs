using Revifox.Catalog;

namespace Revifox.Engine;

/// <summary>
/// The engine's ONE closed dispatch over the seven catalog operations. <c>Operation.Kind</c> is internal to the
/// Catalog assembly, so the engine switches on the concrete type; the default arm throws, an unknown operation is never a fallthrough.
/// Everything that needs a kind, a target key, the value an operation sets, or a wire form goes through here.
/// </summary>
public static class OperationInfo
{
    public static OperationKind KindOf(Operation op) => op switch
    {
        SetRegistryValue => OperationKind.SetRegistryValue,
        SetServiceStartType => OperationKind.SetServiceStartType,
        DisableScheduledTask => OperationKind.DisableScheduledTask,
        DisableStartupEntry => OperationKind.DisableStartupEntry,
        RemoveAppPackage => OperationKind.RemoveAppPackage,
        CleanRegenerableLocation => OperationKind.CleanRegenerableLocation,
        SetPowerSetting => OperationKind.SetPowerSetting,
        SetNetworkDns => OperationKind.SetNetworkDns,
        SetWindowsOptionalFeature => OperationKind.SetWindowsOptionalFeature,
        RemoveProvisionedPackage => OperationKind.RemoveProvisionedPackage,
        UninstallMsiProduct => OperationKind.UninstallMsiProduct,
        SetPerAppGpuPreference => OperationKind.SetPerAppGpuPreference,
        _ => throw new ArgumentException("Unknown operation type; the engine only runs the closed catalog set.", nameof(op)),
    };

    /// <summary>The unique target key inside one world (an engine-enumerated id, an engine-defined location, or setting.source).</summary>
    public static string TargetOf(Operation op) => op switch
    {
        SetRegistryValue r => r.Setting.Value,
        SetServiceStartType s => s.Service.Value,
        DisableScheduledTask t => t.Task.Value,
        DisableStartupEntry e => e.Entry.Value,
        RemoveAppPackage p => p.Package.Value,
        CleanRegenerableLocation c => Strict.Name(c.Location),
        SetPowerSetting w => Strict.Name(w.Setting) + "." + Strict.Name(w.Source),
        SetNetworkDns d => d.Interface.Value,
        SetWindowsOptionalFeature f => f.Feature.Value,
        RemoveProvisionedPackage p => p.Package.Value,
        UninstallMsiProduct m => m.Product.Value,
        SetPerAppGpuPreference g => g.App.Value,
        _ => throw new ArgumentException("Unknown operation type; the engine only runs the closed catalog set.", nameof(op)),
    };

    /// <summary>The canonical value the world holds once the operation has been applied (a pure function of the operation).</summary>
    public static string ExpectedValue(Operation op) => op switch
    {
        SetRegistryValue r => Vocabulary.Dword(r.Value),
        SetServiceStartType s => Vocabulary.Start(s.StartType),
        DisableScheduledTask t => Vocabulary.Enabled(t.State),
        DisableStartupEntry e => Vocabulary.Enabled(e.State),
        RemoveAppPackage => Vocabulary.Absent,
        CleanRegenerableLocation => Vocabulary.Bytes(0),
        SetPowerSetting w => Vocabulary.Dword(w.Value),
        SetNetworkDns d => Vocabulary.DnsForPreset(d.Preset),
        SetWindowsOptionalFeature f => Vocabulary.Enabled(f.State),
        RemoveProvisionedPackage => Vocabulary.Absent,
        UninstallMsiProduct => Vocabulary.Absent,
        SetPerAppGpuPreference g => Vocabulary.GpuPreference(g.Preference),
        _ => throw new ArgumentException("Unknown operation type; the engine only runs the closed catalog set.", nameof(op)),
    };

    /// <summary>The snapshot the journal records as "the value the app set".</summary>
    public static StateSnapshot TargetSnapshot(Operation op) => new(KindOf(op), TargetOf(op), ExpectedValue(op));

    /// <summary>
    /// Plan-time re-validation of the RESOLVED target: well-formed id, not a protected security target, value inside the
    /// engine's own range, no relaxing of an attack-surface service. Returns the reason, or null when the operation may be planned.
    /// </summary>
    public static string? Validate(Operation op)
    {
        string? BadId(EngineTargetId id) => !id.IsValid ? "malformed target id" : SecurityDenyList.IsProtected(id.Value) ? "protected security target" : null;

        switch (op)
        {
            case SetRegistryValue r:
                return BadId(r.Setting) ?? (!EngineSettings.TryGetRegistryRange(r.Setting, out var range) ? "setting is not engine-defined"
                    : !range.Contains(r.Value) ? "value outside the engine range" : null);
            case SetServiceStartType s:
                return BadId(s.Service) ?? (s.StartType != ServiceStartType.Disabled && TargetPolicy.IsAttackSurface(s.Service.Value)
                    ? "would relax an attack-surface service" : null);
            case DisableScheduledTask t: return BadId(t.Task);
            case DisableStartupEntry e: return BadId(e.Entry);
            case RemoveAppPackage p: return BadId(p.Package);
            case CleanRegenerableLocation c: return Enum.IsDefined(c.Location) ? null : "unknown location";
            case SetPowerSetting w:
                return !Enum.IsDefined(w.Setting) || !Enum.IsDefined(w.Source) ? "unknown power setting"
                    : !EngineSettings.PowerRange(w.Setting).Contains(w.Value) ? "value outside the engine range" : null;
            case SetNetworkDns d:
                return BadId(d.Interface) ?? (!Guid.TryParseExact(d.Interface.Value, "D", out _) ? "interface target must be a canonical GUID"
                    : !Enum.IsDefined(d.Preset) ? "unknown DNS preset" : null);
            case SetWindowsOptionalFeature f:
                return BadId(f.Feature) ?? (!Enum.IsDefined(f.State) ? "unknown feature state" : null);
            case RemoveProvisionedPackage p:
                return BadId(p.Package);
            case UninstallMsiProduct m:
                return BadId(m.Product) ?? (!Guid.TryParseExact(m.Product.Value, "D", out _) ? "MSI product target must be a canonical GUID"
                    : !Enum.IsDefined(m.Scope) ? "unknown MSI scope" : null);
            case SetPerAppGpuPreference g:
                return BadId(g.App) ?? (!Enum.IsDefined(g.Preference) ? "unknown GPU preference" : null);
            default: return "unknown operation type";
        }
    }
}

/// <summary>Canonical value spellings shared by the adapters and the journal. No field may contain '|' or control characters.</summary>
public static class Vocabulary
{
    public const string Absent = "absent";
    public const string DnsDhcp = "dns:dhcp";
    public static string Dword(uint v) => "dword:" + v.ToString(System.Globalization.CultureInfo.InvariantCulture);
    public static string Start(ServiceStartType t) => "start:" + Strict.Name(t);
    public static string Enabled(EnabledState s) => "enabled:" + Strict.Name(s);
    public static string StartupExact(EnabledState s, string rawPayload) => Enabled(s) + ";raw=" + rawPayload;
    public static string Present(string version) => "present:" + version;
    public static string Bytes(long n) => "bytes:" + n.ToString(System.Globalization.CultureInfo.InvariantCulture);
    public static string DnsStatic(IReadOnlyList<string> ipv4Servers) => "dns:static:" + string.Join(',', ipv4Servers);
    public static IReadOnlyList<string> DnsServersForPreset(NetworkDnsPreset preset) => preset switch
    {
        NetworkDnsPreset.Dhcp => [],
        NetworkDnsPreset.Cloudflare => ["1.1.1.1", "1.0.0.1"],
        NetworkDnsPreset.Quad9 => ["9.9.9.9", "149.112.112.112"],
        NetworkDnsPreset.Google => ["8.8.8.8", "8.8.4.4"],
        _ => throw new ArgumentOutOfRangeException(nameof(preset), "Unknown DNS preset."),
    };
    public static string DnsForPreset(NetworkDnsPreset preset) => preset == NetworkDnsPreset.Dhcp ? DnsDhcp : DnsStatic(DnsServersForPreset(preset));
    public static string GpuPreference(GpuPreferenceMode mode) => "gpu:" + Strict.Name(mode);
    public static string GpuPreferenceExact(GpuPreferenceMode mode, string rawValue) =>
        GpuPreference(mode) + ";raw=" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(rawValue));

    public static bool TryParseDnsValue(string value, out bool isDhcp, out IReadOnlyList<string> servers)
    {
        isDhcp = false;
        servers = [];
        if (string.Equals(value, DnsDhcp, StringComparison.Ordinal)) { isDhcp = true; return true; }
        if (!value.StartsWith("dns:static:", StringComparison.Ordinal)) return false;
        var list = value[11..].Split(',', StringSplitOptions.None);
        if (list.Length is 0 or > 4) return false;
        foreach (var ip in list)
        {
            var octets = ip.Split('.', StringSplitOptions.None);
            if (octets.Length != 4) return false;
            foreach (var octet in octets)
            {
                if (!byte.TryParse(octet, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var b)
                    || b.ToString(System.Globalization.CultureInfo.InvariantCulture) != octet)
                    return false;
            }
        }
        servers = list;
        return true;
    }

    public static bool TryParseGpuPreferenceValue(string value, out GpuPreferenceMode? mode, out string? rawValue)
    {
        mode = null;
        rawValue = null;
        if (string.Equals(value, Absent, StringComparison.Ordinal)) return true;
        if (string.IsNullOrEmpty(value) || !value.StartsWith("gpu:", StringComparison.Ordinal)) return false;
        var sep = value.IndexOf(";raw=", StringComparison.Ordinal);
        var modePart = sep < 0 ? value[4..] : value[4..sep];
        try { mode = Strict.Parse<GpuPreferenceMode>(modePart); }
        catch (FormatException) { return false; }
        if (sep < 0) return true;
        try { rawValue = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(value[(sep + 5)..])); return true; }
        catch (FormatException) { mode = null; return false; }
    }

    /// <summary>
    /// Parses a <see cref="OperationKind.DisableStartupEntry"/> snapshot value: either legacy logical
    /// (<c>enabled:Enabled</c> / <c>enabled:Disabled</c>) or v1.1.0 byte-exact (<c>enabled:Enabled;raw=absent</c> or
    /// <c>enabled:Enabled;raw=&lt;kind&gt;:&lt;lower-hex&gt;</c>).
    /// </summary>
    public static bool TryParseStartupValue(string value, out EnabledState state, out string? rawPayload)
    {
        state = default;
        rawPayload = null;
        if (string.IsNullOrEmpty(value) || !value.StartsWith("enabled:", StringComparison.Ordinal))
            return false;

        var sep = value.IndexOf(";raw=", StringComparison.Ordinal);
        var statePart = sep < 0 ? value[8..] : value[8..sep];
        try { state = Strict.Parse<EnabledState>(statePart); }
        catch (FormatException) { return false; }

        if (sep < 0) return true;

        var payload = value[(sep + 5)..];
        if (string.Equals(payload, "absent", StringComparison.Ordinal))
        {
            rawPayload = payload;
            return true;
        }

        var colon = payload.IndexOf(':');
        if (colon <= 0 || colon == payload.Length - 1) return false;
        var kindPart = payload[..colon];
        var hexPart = payload[(colon + 1)..];
        if (!int.TryParse(kindPart, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var kindVal)
            || kindVal.ToString(System.Globalization.CultureInfo.InvariantCulture) != kindPart)
            return false;
        if (hexPart.Length == 0 || hexPart.Length > 128 || hexPart.Length % 2 != 0)
            return false;
        foreach (var ch in hexPart)
        {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
                return false;
        }
        rawPayload = payload;
        return true;
    }

    /// <summary>
    /// Compares a live snapshot against an expected restore target: exact match is required for byte-exact startup snapshots,
    /// while legacy logical-only v1.0.1 startup snapshots (<c>enabled:Enabled</c> without <c>;raw=</c>) match any raw encoding
    /// of the same logical state.
    /// </summary>
    public static bool MatchesStartupRestore(StateSnapshot actual, StateSnapshot expected)
    {
        if (actual.SameState(expected)) return true;
        if (expected.Kind != OperationKind.DisableStartupEntry || actual.Kind != expected.Kind || actual.Target != expected.Target)
            return false;
        if (TryParseStartupValue(expected.Value, out var expState, out var expRaw)
            && expRaw is null
            && TryParseStartupValue(actual.Value, out var actState, out _))
        {
            return actState == expState;
        }
        return false;
    }

    /// <summary>
    /// Compares a live snapshot against a logical target snapshot (e.g. <c>enabled:Disabled</c> without raw bytes):
    /// exact <see cref="StateSnapshot.SameState"/> for all operations, plus logical-state match for exact-raw startup snapshots
    /// when the target is logical-only.
    /// </summary>
    public static bool MatchesLogicalTarget(StateSnapshot actual, StateSnapshot target)
    {
        if (MatchesStartupRestore(actual, target)) return true;
        if (target.Kind == OperationKind.SetPerAppGpuPreference && actual.Kind == target.Kind && actual.Target == target.Target
            && TryParseGpuPreferenceValue(target.Value, out var targetMode, out var targetRaw) && targetRaw is null && targetMode is not null
            && TryParseGpuPreferenceValue(actual.Value, out var actualMode, out _) && actualMode == targetMode)
            return true;
        return false;
    }
}

/// <summary>Exact-name enum helpers (no integers, no case folding, no undefined values): the journal and the op codec are parsed with these.</summary>
internal static class Strict
{
    public static string Name<T>(T value) where T : struct, Enum => Enum.GetName(value) ?? throw new ArgumentException("Undefined enum value.");

    public static T Parse<T>(string text) where T : struct, Enum
    {
        if (Enum.TryParse<T>(text, ignoreCase: false, out var v) && Enum.IsDefined(v) && Enum.GetName(v) == text) return v;
        throw new FormatException($"'{text}' is not a valid {typeof(T).Name}.");
    }
}

/// <summary>
/// Closed wire form of an operation for the journal, so Recovery can re-run Detect and Verify without a catalog:
/// <c>Kind|field|field...</c>. Decoding is strict (exact enum names, <see cref="EngineTargetId.IsValid"/>, invariant uint) and
/// goes through the same closed switch; anything else is a <see cref="FormatException"/>. Recovery only ever Detects and Verifies a decoded
/// operation; it never Applies one.
/// </summary>
public static class OperationCodec
{
    public static string Encode(Operation op) => op switch
    {
        SetRegistryValue r => $"SetRegistryValue|{r.Setting.Value}|{r.Value}",
        SetServiceStartType s => $"SetServiceStartType|{s.Service.Value}|{Strict.Name(s.StartType)}",
        DisableScheduledTask t => $"DisableScheduledTask|{t.Task.Value}|{Strict.Name(t.State)}",
        DisableStartupEntry e => $"DisableStartupEntry|{e.Entry.Value}|{Strict.Name(e.State)}",
        RemoveAppPackage p => $"RemoveAppPackage|{p.Package.Value}",
        CleanRegenerableLocation c => $"CleanRegenerableLocation|{Strict.Name(c.Location)}",
        SetPowerSetting w => $"SetPowerSetting|{Strict.Name(w.Setting)}|{Strict.Name(w.Source)}|{w.Value}",
        SetNetworkDns d => $"SetNetworkDns|{d.Interface.Value}|{Strict.Name(d.Preset)}",
        SetWindowsOptionalFeature f => $"SetWindowsOptionalFeature|{f.Feature.Value}|{Strict.Name(f.State)}",
        RemoveProvisionedPackage p => $"RemoveProvisionedPackage|{p.Package.Value}",
        UninstallMsiProduct m => $"UninstallMsiProduct|{m.Product.Value}|{Strict.Name(m.Scope)}",
        SetPerAppGpuPreference g => $"SetPerAppGpuPreference|{g.App.Value}|{Strict.Name(g.Preference)}",
        _ => throw new ArgumentException("Unknown operation type; the engine only runs the closed catalog set.", nameof(op)),
    };

    public static Operation Decode(string text)
    {
        var f = text.Split('|');
        Operation Fail() => throw new FormatException("Malformed operation: " + text);
        EngineTargetId Id(int i) => f.Length > i && new EngineTargetId(f[i]).IsValid ? new EngineTargetId(f[i]) : throw new FormatException("Malformed target id in operation.");
        uint U(int i) => f.Length > i && uint.TryParse(f[i], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var v) && v.ToString(System.Globalization.CultureInfo.InvariantCulture) == f[i] ? v : throw new FormatException("Malformed number in operation.");
        if (f.Length == 0) return Fail();
        var kind = Strict.Parse<OperationKind>(f[0]);
        Operation op = kind switch
        {
            OperationKind.SetRegistryValue when f.Length == 3 => new SetRegistryValue { Setting = Id(1), Value = U(2) },
            OperationKind.SetServiceStartType when f.Length == 3 => new SetServiceStartType { Service = Id(1), StartType = Strict.Parse<ServiceStartType>(f[2]) },
            OperationKind.DisableScheduledTask when f.Length == 3 => new DisableScheduledTask { Task = Id(1), State = Strict.Parse<EnabledState>(f[2]) },
            OperationKind.DisableStartupEntry when f.Length == 3 => new DisableStartupEntry { Entry = Id(1), State = Strict.Parse<EnabledState>(f[2]) },
            OperationKind.RemoveAppPackage when f.Length == 2 => new RemoveAppPackage { Package = Id(1) },
            OperationKind.CleanRegenerableLocation when f.Length == 2 => new CleanRegenerableLocation { Location = Strict.Parse<RegenerableLocation>(f[1]) },
            OperationKind.SetPowerSetting when f.Length == 4 => new SetPowerSetting { Setting = Strict.Parse<PowerSettingKey>(f[1]), Source = Strict.Parse<PowerSource>(f[2]), Value = U(3) },
            OperationKind.SetNetworkDns when f.Length == 3 => new SetNetworkDns { Interface = Id(1), Preset = Strict.Parse<NetworkDnsPreset>(f[2]) },
            OperationKind.SetWindowsOptionalFeature when f.Length == 3 => new SetWindowsOptionalFeature { Feature = Id(1), State = Strict.Parse<EnabledState>(f[2]) },
            OperationKind.RemoveProvisionedPackage when f.Length == 2 => new RemoveProvisionedPackage { Package = Id(1) },
            OperationKind.UninstallMsiProduct when f.Length == 3 => new UninstallMsiProduct { Product = Id(1), Scope = Strict.Parse<MsiRemovalScope>(f[2]) },
            OperationKind.SetPerAppGpuPreference when f.Length == 3 => new SetPerAppGpuPreference { App = Id(1), Preference = Strict.Parse<GpuPreferenceMode>(f[2]) },
            _ => Fail(),
        };
        return Encode(op) == text ? op : Fail();
    }
}
