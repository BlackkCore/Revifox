using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revifox.Catalog;

// All catalog enums serialize as their exact PascalCase member name. Integers, other casing and unknown names are rejected
// (see StrictEnumConverter) so the JSON surface is as closed as the C# one.

/// <summary>"Fix all safe issues" only touches Safe entries.</summary>
[JsonConverter(typeof(StrictEnumConverter<Tier>))]
public enum Tier { Safe, NeedsOk }

[JsonConverter(typeof(StrictEnumConverter<Reversibility>))]
public enum Reversibility { Reversible, PartlyReversible, NotReversible }

/// <summary>"OEM awareness": unknown OEM software and hardware-function software are never Safe.</summary>
[JsonConverter(typeof(StrictEnumConverter<OemRole>))]
public enum OemRole { None, Bloat, HardwareFunction, UnknownOem }

/// <summary>validation ladder, per feature version.</summary>
[JsonConverter(typeof(StrictEnumConverter<ValidationStatus>))]
public enum ValidationStatus { Draft, FakeTested, DevPcValidated, BetaValidated, Released }

/// <summary>Who ships the thing an entry targets. Declared by the author and cross-checked by the linter against a built-in list of Windows services.</summary>
[JsonConverter(typeof(StrictEnumConverter<TargetTemplate>))]
public enum TargetTemplate { DiscoveredRunEntry, SelectedGame }

[JsonConverter(typeof(StrictEnumConverter<TargetPublisher>))]
public enum TargetPublisher { ThirdParty, Microsoft }

[JsonConverter(typeof(StrictEnumConverter<WindowsEdition>))]
public enum WindowsEdition { Home, Pro, Enterprise, Education }

[JsonConverter(typeof(StrictEnumConverter<CpuArchitecture>))]
public enum CpuArchitecture { X64, Arm64, X86 }

/// <summary>Typed dependency checks, resolved later by the engine ("Dependency checks per entry").</summary>
[JsonConverter(typeof(StrictEnumConverter<DependencyCheck>))]
public enum DependencyCheck { PrintersInstalled, BluetoothAdapter, SearchDependents, BatteryPresent }

[JsonConverter(typeof(StrictEnumConverter<ServiceStartType>))]
public enum ServiceStartType { Automatic, AutomaticDelayed, Manual, Disabled }

/// <summary>Desired state of an item that can only be switched on or off (startup entries, scheduled tasks). Undo uses <see cref="Enabled"/>.</summary>
[JsonConverter(typeof(StrictEnumConverter<EnabledState>))]
public enum EnabledState { Disabled, Enabled }

/// <summary>
/// Engine-defined location variables ("locations use engine-defined variables only"). The engine resolves each one
/// itself; the catalog can never name a path. See <see cref="EngineSettings.ToVariable"/> for the variable spelling.
/// </summary>
[JsonConverter(typeof(StrictEnumConverter<RegenerableLocation>))]
public enum RegenerableLocation { TempSystem, WuDownloadCache, WindowsErrorReports, ThumbnailCache, DeliveryOptimizationCache }

[JsonConverter(typeof(StrictEnumConverter<PowerSettingKey>))]
public enum PowerSettingKey { ProcessorMinState, ProcessorMaxState, DisplayTimeoutSeconds, SleepTimeoutSeconds, UsbSelectiveSuspend }

[JsonConverter(typeof(StrictEnumConverter<PowerSource>))]
public enum PowerSource { Ac, Dc }

/// <summary>Owner-approved closed DNS presets for <see cref="OperationKind.SetNetworkDns"/> (no arbitrary IP strings in catalog).</summary>
[JsonConverter(typeof(StrictEnumConverter<NetworkDnsPreset>))]
public enum NetworkDnsPreset { Dhcp, Cloudflare, Quad9, Google }

/// <summary>Typed MSI installation scope and registry view for <see cref="OperationKind.UninstallMsiProduct"/>.</summary>
[JsonConverter(typeof(StrictEnumConverter<MsiRemovalScope>))]
public enum MsiRemovalScope { Machine64, Machine32, User64, User32 }

/// <summary>Typed DirectX per-application GPU preference for <see cref="OperationKind.SetPerAppGpuPreference"/>.</summary>
[JsonConverter(typeof(StrictEnumConverter<GpuPreferenceMode>))]
public enum GpuPreferenceMode { SystemDefault, PowerSaving, HighPerformance }

/// <summary>The closed operation set (v1 seven operations + owner-approved v2 five typed Windows store operations).</summary>
public enum OperationKind
{
    SetRegistryValue, SetServiceStartType, DisableScheduledTask, DisableStartupEntry,
    RemoveAppPackage, CleanRegenerableLocation, SetPowerSetting,
    SetNetworkDns, SetWindowsOptionalFeature, RemoveProvisionedPackage, UninstallMsiProduct, SetPerAppGpuPreference,
}

/// <summary>Exact-name enum reader/writer: no integers, no case folding, no flag lists, no undefined values.</summary>
internal sealed class StrictEnumConverter<T> : JsonConverter<T> where T : struct, Enum
{
    public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String) throw new JsonException($"Expected a string for {typeof(T).Name}.");
        var text = reader.GetString();
        if (text is not null && Enum.TryParse<T>(text, ignoreCase: false, out var value)
            && Enum.IsDefined(value) && Enum.GetName(value) == text)
            return value;
        throw new JsonException($"'{text}' is not a valid {typeof(T).Name}.");
    }

    public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
    {
        var name = Enum.GetName(value) ?? throw new JsonException($"Undefined {typeof(T).Name} value cannot be written.");
        writer.WriteStringValue(name);
    }
}
