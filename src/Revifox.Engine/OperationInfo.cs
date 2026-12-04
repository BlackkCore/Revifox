using Revifox.Catalog;

namespace Revifox.Engine;

/// <summary>
/// The engine's ONE closed dispatch over the seven catalog operations (ENGINE-MUST 6). <c>Operation.Kind</c> is internal to the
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
        _ => throw new ArgumentException("Unknown operation type; the engine only runs the closed catalog set.", nameof(op)),
    };

    /// <summary>The snapshot the journal records as "the value the app set".</summary>
    public static StateSnapshot TargetSnapshot(Operation op) => new(KindOf(op), TargetOf(op), ExpectedValue(op));

    /// <summary>
    /// Plan-time re-validation of the RESOLVED target (ENGINE-MUST 1/3): well-formed id, not a protected security target, value inside the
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
            default: return "unknown operation type";
        }
    }
}

/// <summary>Canonical value spellings shared by the adapters and the journal. No field may contain '|' or control characters.</summary>
public static class Vocabulary
{
    public const string Absent = "absent";
    public static string Dword(uint v) => "dword:" + v.ToString(System.Globalization.CultureInfo.InvariantCulture);
    public static string Start(ServiceStartType t) => "start:" + Strict.Name(t);
    public static string Enabled(EnabledState s) => "enabled:" + Strict.Name(s);
    public static string Present(string version) => "present:" + version;
    public static string Bytes(long n) => "bytes:" + n.ToString(System.Globalization.CultureInfo.InvariantCulture);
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
            _ => Fail(),
        };
        return Encode(op) == text ? op : Fail();
    }
}
