using System.Text.Json.Serialization;

namespace Revifox.Catalog;

/// <summary>
/// The CLOSED operation set (spec section 18). Closed twice over: <see cref="Kind"/> is an internal abstract member, so no type
/// outside this assembly can implement a concrete subclass (the record copy constructor stays protected, but a subclass cannot
/// compile without implementing <c>Kind</c>), and JSON polymorphism lists exactly these seven discriminators ("op"); an unknown discriminator fails
/// deserialization. There is no string-typed member on any operation: targets are <see cref="EngineTargetId"/>s or enums, values are
/// numbers or enums. There is nowhere to put a script, command line, executable, DLL, URL or path (T8, T17, T18).
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "op", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(SetRegistryValue), nameof(SetRegistryValue))]
[JsonDerivedType(typeof(SetServiceStartType), nameof(SetServiceStartType))]
[JsonDerivedType(typeof(DisableScheduledTask), nameof(DisableScheduledTask))]
[JsonDerivedType(typeof(DisableStartupEntry), nameof(DisableStartupEntry))]
[JsonDerivedType(typeof(RemoveAppPackage), nameof(RemoveAppPackage))]
[JsonDerivedType(typeof(CleanRegenerableLocation), nameof(CleanRegenerableLocation))]
[JsonDerivedType(typeof(SetPowerSetting), nameof(SetPowerSetting))]
public abstract record Operation
{
    /// <summary>Which of the seven closed operations this is. Internal abstract: only this assembly can complete the hierarchy.</summary>
    internal abstract OperationKind Kind { get; }

    private protected Operation() { }
}

/// <summary>
/// Sets a DWORD for an allow-listed, engine-defined setting. <see cref="Setting"/> is an engine setting key (see
/// <see cref="EngineSettings"/>), never a registry path: the engine maps the key to its own hard-coded hive/path/value name and its
/// declared min/max, which lives in code so a catalog author cannot widen it.
/// </summary>
public sealed record SetRegistryValue : Operation
{
    internal override OperationKind Kind => OperationKind.SetRegistryValue;

    public required EngineTargetId Setting { get; init; }
    public required uint Value { get; init; }
}

/// <summary>Targets a service name taken from the engine's own service enumeration.</summary>
public sealed record SetServiceStartType : Operation
{
    internal override OperationKind Kind => OperationKind.SetServiceStartType;

    public required EngineTargetId Service { get; init; }
    public required ServiceStartType StartType { get; init; }
}

/// <summary>Targets a scheduled-task id from the engine's own enumeration. <see cref="State"/> = Enabled is used by undo.</summary>
public sealed record DisableScheduledTask : Operation
{
    internal override OperationKind Kind => OperationKind.DisableScheduledTask;

    public required EngineTargetId Task { get; init; }
    public required EnabledState State { get; init; }
}

/// <summary>Targets a startup-entry id from the engine's own enumeration. <see cref="State"/> = Enabled is used by undo.</summary>
public sealed record DisableStartupEntry : Operation
{
    internal override OperationKind Kind => OperationKind.DisableStartupEntry;

    public required EngineTargetId Entry { get; init; }
    public required EnabledState State { get; init; }
}

/// <summary>Targets a package family id from the engine's own enumeration. Never reversible by the engine.</summary>
public sealed record RemoveAppPackage : Operation
{
    internal override OperationKind Kind => OperationKind.RemoveAppPackage;

    public required EngineTargetId Package { get; init; }
}

/// <summary>Cleans an engine-defined regenerable location (an enum standing for a variable such as %TEMP_SYSTEM%). Never reversible.</summary>
public sealed record CleanRegenerableLocation : Operation
{
    internal override OperationKind Kind => OperationKind.CleanRegenerableLocation;

    public required RegenerableLocation Location { get; init; }
}

/// <summary>Sets a power-plan value; the allowed range per key is declared in code (<see cref="EngineSettings.PowerRange"/>).</summary>
public sealed record SetPowerSetting : Operation
{
    internal override OperationKind Kind => OperationKind.SetPowerSetting;

    public required PowerSettingKey Setting { get; init; }
    public required PowerSource Source { get; init; }
    public required uint Value { get; init; }
}
