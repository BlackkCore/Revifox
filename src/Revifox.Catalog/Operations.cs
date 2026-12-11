using System.Text.Json.Serialization;

namespace Revifox.Catalog;

/// <summary>
/// The CLOSED operation set. Closed twice over: <see cref="Kind"/> is an internal abstract member, so no type
/// outside this assembly can implement a concrete subclass (the record copy constructor stays protected, but a subclass cannot
/// compile without implementing <c>Kind</c>), and JSON polymorphism lists exactly these seven discriminators ("op"); an unknown discriminator fails
/// deserialization. There is no string-typed member on any operation: targets are <see cref="EngineTargetId"/>s or enums, values are
/// numbers or enums. There is nowhere to put a script, command line, executable, DLL, URL or path.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "op", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(SetRegistryValue), nameof(SetRegistryValue))]
[JsonDerivedType(typeof(SetServiceStartType), nameof(SetServiceStartType))]
[JsonDerivedType(typeof(DisableScheduledTask), nameof(DisableScheduledTask))]
[JsonDerivedType(typeof(DisableStartupEntry), nameof(DisableStartupEntry))]
[JsonDerivedType(typeof(RemoveAppPackage), nameof(RemoveAppPackage))]
[JsonDerivedType(typeof(CleanRegenerableLocation), nameof(CleanRegenerableLocation))]
[JsonDerivedType(typeof(SetPowerSetting), nameof(SetPowerSetting))]
[JsonDerivedType(typeof(SetNetworkDns), nameof(SetNetworkDns))]
[JsonDerivedType(typeof(SetWindowsOptionalFeature), nameof(SetWindowsOptionalFeature))]
[JsonDerivedType(typeof(RemoveProvisionedPackage), nameof(RemoveProvisionedPackage))]
[JsonDerivedType(typeof(UninstallMsiProduct), nameof(UninstallMsiProduct))]
[JsonDerivedType(typeof(SetPerAppGpuPreference), nameof(SetPerAppGpuPreference))]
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

/// <summary>Sets IPv4 DNS on an engine-enumerated interface GUID to an allow-listed closed preset.</summary>
public sealed record SetNetworkDns : Operation
{
    internal override OperationKind Kind => OperationKind.SetNetworkDns;

    public required EngineTargetId Interface { get; init; }
    public required NetworkDnsPreset Preset { get; init; }
}

/// <summary>Enables or disables an allow-listed Windows optional feature via trusted DISM.</summary>
public sealed record SetWindowsOptionalFeature : Operation
{
    internal override OperationKind Kind => OperationKind.SetWindowsOptionalFeature;

    public required EngineTargetId Feature { get; init; }
    public required EnabledState State { get; init; }
}

/// <summary>Deprovisions an engine-enumerated machine AppX package for future user accounts. Never reversible.</summary>
public sealed record RemoveProvisionedPackage : Operation
{
    internal override OperationKind Kind => OperationKind.RemoveProvisionedPackage;

    public required EngineTargetId Package { get; init; }
}

/// <summary>Uninstalls a verified Windows Installer product GUID in the declared scope. Never reversible.</summary>
public sealed record UninstallMsiProduct : Operation
{
    internal override OperationKind Kind => OperationKind.UninstallMsiProduct;

    public required EngineTargetId Product { get; init; }
    public required MsiRemovalScope Scope { get; init; }
}

/// <summary>Sets the per-user DirectX GPU preference for an engine-bound application token.</summary>
public sealed record SetPerAppGpuPreference : Operation
{
    internal override OperationKind Kind => OperationKind.SetPerAppGpuPreference;

    public required EngineTargetId App { get; init; }
    public required GpuPreferenceMode Preference { get; init; }
}
