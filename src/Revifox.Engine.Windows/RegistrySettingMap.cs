using System.Collections.Frozen;
using Microsoft.Win32;
using Revifox.Catalog;

namespace Revifox.Engine.Windows;

/// <summary>How Windows stores an engine-defined numeric setting in the registry.</summary>
public enum RegistryValueRepresentation
{
    /// <summary>Native <c>REG_DWORD</c> (e.g. EnableTransparency, SoftLandingEnabled, AutoGameModeEnabled).</summary>
    Dword,
    /// <summary>Decimal integer stored as <c>REG_SZ</c> (e.g. WindowMetrics\MinAnimate, Desktop\MenuShowDelay).</summary>
    NumericString,
}

/// <summary>One per-setting organizational policy check under <c>SOFTWARE\Policies</c> (spec section 7).</summary>
public sealed record RegistryPolicyCheck(RegistryHive Hive, string PolicySubKey, string ValueName);

/// <summary>
/// Engine-owned hard-coded mapping from an allow-listed <see cref="EngineSettings"/> key to a concrete Windows registry location.
/// The catalog never names a hive, path, or value name (spec section 9, ENGINE-MUST 1).
/// </summary>
public sealed record RegistrySettingDescriptor(
    string SettingKey,
    RegistryHive Hive,
    RegistryView View,
    string SubKey,
    string ValueName,
    bool PublisherIsMicrosoft,
    IReadOnlyList<RegistryPolicyCheck> PolicyChecks,
    RegistryValueRepresentation Representation = RegistryValueRepresentation.Dword);

/// <summary>
/// Hard-coded registry setting mappings covering all allow-listed <see cref="EngineSettings.RegistrySettingKeys"/>.
/// Every mapped key, subkey, and value name is re-checked against <see cref="EngineSettings"/> and <see cref="SecurityDenyList"/> (ENGINE-MUST 1).
/// </summary>
public static class RegistrySettingMap
{
    public const string TransparencyKey = "visual-effects.transparency";
    public const string AnimateWindowsKey = "visual-effects.animate-windows";
    public const string MenuShowDelayKey = "visual-effects.menu-show-delay-ms";
    public const string TipsAndSuggestionsKey = "shell.tips-and-suggestions";
    public const string GameModeAutoKey = "game-mode.auto-mode";
    public const string GameDvrAppCaptureKey = "game-dvr.app-capture";
    public const string GameDvrBackgroundRecordingKey = "game-dvr.background-recording";
    public const string GameDvrCaptureHookKey = "game-dvr.capture-hook";
    public const string GameBarStartupPanelKey = "game-bar.startup-panel";
    public const string HardwareGpuSchedulingKey = "graphics.hardware-gpu-scheduling";

    // Declared before Mappings: static initializers run in textual order.
    private static readonly RegistryPolicyCheck[] GameDvrPolicyChecks =
    [
        new(RegistryHive.LocalMachine, @"Microsoft\Windows\GameDVR", "AllowGameDVR"),
        new(RegistryHive.CurrentUser, @"Microsoft\Windows\GameDVR", "AllowGameDVR"),
    ];

    private static readonly FrozenDictionary<string, RegistrySettingDescriptor> Mappings =
        new Dictionary<string, RegistrySettingDescriptor>(StringComparer.Ordinal)
        {
            [TransparencyKey] = new(
                SettingKey: TransparencyKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                ValueName: "EnableTransparency",
                PublisherIsMicrosoft: true,
                PolicyChecks:
                [
                    new(RegistryHive.LocalMachine, @"Microsoft\Windows\Personalization", "EnableTransparency"),
                    new(RegistryHive.CurrentUser, @"Microsoft\Windows\Personalization", "EnableTransparency"),
                    new(RegistryHive.LocalMachine, @"Microsoft\Windows\Personalization", "NoChangingPersonalization"),
                    new(RegistryHive.CurrentUser, @"Microsoft\Windows\Personalization", "NoChangingPersonalization"),
                ],
                Representation: RegistryValueRepresentation.Dword),

            [AnimateWindowsKey] = new(
                SettingKey: AnimateWindowsKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"Control Panel\Desktop\WindowMetrics",
                ValueName: "MinAnimate",
                PublisherIsMicrosoft: true,
                PolicyChecks:
                [
                    new(RegistryHive.LocalMachine, @"Microsoft\Windows\Control Panel\Desktop", "MinAnimate"),
                    new(RegistryHive.CurrentUser, @"Microsoft\Windows\Control Panel\Desktop", "MinAnimate"),
                ],
                Representation: RegistryValueRepresentation.NumericString),

            [MenuShowDelayKey] = new(
                SettingKey: MenuShowDelayKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"Control Panel\Desktop",
                ValueName: "MenuShowDelay",
                PublisherIsMicrosoft: true,
                PolicyChecks:
                [
                    new(RegistryHive.LocalMachine, @"Microsoft\Windows\Control Panel\Desktop", "MenuShowDelay"),
                    new(RegistryHive.CurrentUser, @"Microsoft\Windows\Control Panel\Desktop", "MenuShowDelay"),
                ],
                Representation: RegistryValueRepresentation.NumericString),

            [TipsAndSuggestionsKey] = new(
                SettingKey: TipsAndSuggestionsKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                ValueName: "SoftLandingEnabled",
                PublisherIsMicrosoft: true,
                PolicyChecks:
                [
                    new(RegistryHive.LocalMachine, @"Microsoft\Windows\CloudContent", "DisableSoftLanding"),
                    new(RegistryHive.CurrentUser, @"Microsoft\Windows\CloudContent", "DisableSoftLanding"),
                    new(RegistryHive.LocalMachine, @"Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures"),
                ],
                Representation: RegistryValueRepresentation.Dword),

            [GameModeAutoKey] = new(
                SettingKey: GameModeAutoKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\GameBar",
                ValueName: "AutoGameModeEnabled",
                PublisherIsMicrosoft: true,
                PolicyChecks:
                [
                    new(RegistryHive.LocalMachine, @"Microsoft\Windows\GameDVR", "AllowGameDVR"),
                    new(RegistryHive.CurrentUser, @"Microsoft\Windows\GameDVR", "AllowGameDVR"),
                ],
                Representation: RegistryValueRepresentation.Dword),

            // The per-user gaming keys use the same hive mapping as GameModeAutoKey (CurrentUser, 64-bit view) and the same GameDVR policy checks.
            [GameDvrAppCaptureKey] = new(
                SettingKey: GameDvrAppCaptureKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR",
                ValueName: "AppCaptureEnabled",
                PublisherIsMicrosoft: true,
                PolicyChecks: GameDvrPolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            [GameDvrBackgroundRecordingKey] = new(
                SettingKey: GameDvrBackgroundRecordingKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR",
                ValueName: "HistoricalCaptureEnabled",
                PublisherIsMicrosoft: true,
                PolicyChecks: GameDvrPolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            [GameDvrCaptureHookKey] = new(
                SettingKey: GameDvrCaptureHookKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"System\GameConfigStore",
                ValueName: "GameDVR_Enabled",
                PublisherIsMicrosoft: true,
                PolicyChecks: GameDvrPolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            [GameBarStartupPanelKey] = new(
                SettingKey: GameBarStartupPanelKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\GameBar",
                ValueName: "ShowStartupPanel",
                PublisherIsMicrosoft: true,
                PolicyChecks: GameDvrPolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            // Machine-wide (HKLM), so no per-user hive question. Needs a restart and GPU/driver support; a write on unsupported hardware has no effect.
            [HardwareGpuSchedulingKey] = new(
                SettingKey: HardwareGpuSchedulingKey,
                Hive: RegistryHive.LocalMachine,
                View: RegistryView.Registry64,
                SubKey: @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
                ValueName: "HwSchMode",
                PublisherIsMicrosoft: true,
                PolicyChecks: [],
                Representation: RegistryValueRepresentation.Dword),
        }.ToFrozenDictionary(StringComparer.Ordinal);

    public static IReadOnlyCollection<string> MappedKeys => Mappings.Keys;

    /// <summary>
    /// Resolves an engine setting key to its hard-coded registry location, re-verifying the key, subkey, and value name
    /// against <see cref="EngineSettings"/> and <see cref="SecurityDenyList"/> (ENGINE-MUST 1).
    /// </summary>
    public static bool TryResolve(EngineTargetId setting, out RegistrySettingDescriptor? descriptor)
    {
        descriptor = null;
        if (!setting.IsValid || !EngineSettings.TryGetRegistryRange(setting, out _)) return false;
        if (!Mappings.TryGetValue(setting.Value, out var candidate)) return false;
        if (!IsSafeDescriptor(candidate)) return false;
        descriptor = candidate;
        return true;
    }

    internal static bool IsSafeDescriptor(RegistrySettingDescriptor d) =>
        EngineSettings.TryGetRegistryRange(new EngineTargetId(d.SettingKey), out _)
        && !SecurityDenyList.IsProtected(d.SettingKey)
        && !SecurityDenyList.IsProtected(d.SubKey)
        && !SecurityDenyList.IsProtected(d.ValueName);
}
