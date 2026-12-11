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

/// <summary>One per-setting organizational policy check under <c>SOFTWARE\Policies</c>.</summary>
public sealed record RegistryPolicyCheck(RegistryHive Hive, string PolicySubKey, string ValueName);

/// <summary>
/// Engine-owned hard-coded mapping from an allow-listed <see cref="EngineSettings"/> key to a concrete Windows registry location.
/// The catalog never names a hive, path, or value name.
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
/// Every mapped key, subkey, and value name is re-checked against <see cref="EngineSettings"/> and <see cref="SecurityDenyList"/>.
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
    public const string ExplorerShowFileExtensionsKey = "shell.explorer.show-file-extensions";
    public const string ExplorerShowHiddenFilesKey = "shell.explorer.show-hidden-files";
    public const string ThemeAppsLightModeKey = "shell.theme.apps-light-mode";
    public const string ThemeSystemLightModeKey = "shell.theme.system-light-mode";
    public const string TaskbarAlignmentKey = "shell.taskbar.alignment";
    public const string MouseEnhancePointerPrecisionKey = "input.mouse.enhance-pointer-precision";
    public const string PrivacyAdvertisingIdKey = "privacy.advertising-id";
    public const string PrivacyTailoredExperiencesKey = "privacy.tailored-experiences";
    public const string PrivacyStartTrackProgsKey = "privacy.start-track-progs";
    public const string AiCopilotTurnOffUserKey = "ai.copilot.turn-off-user";
    public const string AiRecallDisableAnalysisKey = "ai.recall.disable-aidata-analysis";

    private static readonly RegistryPolicyCheck[] AdvertisingIdPolicyChecks =
    [
        new(RegistryHive.LocalMachine, @"Microsoft\Windows\AdvertisingInfo", "DisabledByGroupPolicy"),
        new(RegistryHive.CurrentUser, @"Microsoft\Windows\AdvertisingInfo", "DisabledByGroupPolicy"),
    ];

    private static readonly RegistryPolicyCheck[] TailoredExperiencesPolicyChecks =
    [
        new(RegistryHive.LocalMachine, @"Microsoft\Windows\CloudContent", "DisableTailoredExperiencesWithDiagnosticData"),
        new(RegistryHive.CurrentUser, @"Microsoft\Windows\CloudContent", "DisableTailoredExperiencesWithDiagnosticData"),
    ];

    private static readonly RegistryPolicyCheck[] CopilotMachinePolicyChecks =
    [
        new(RegistryHive.LocalMachine, @"Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot"),
    ];

    private static readonly RegistryPolicyCheck[] RecallMachinePolicyChecks =
    [
        new(RegistryHive.LocalMachine, @"Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis"),
        new(RegistryHive.LocalMachine, @"Microsoft\Windows\WindowsAI", "AllowRecallEnablement"),
    ];

    private static readonly RegistryPolicyCheck[] PersonalizationPolicyChecks =
    [
        new(RegistryHive.LocalMachine, @"Microsoft\Windows\Personalization", "NoChangingPersonalization"),
        new(RegistryHive.CurrentUser, @"Microsoft\Windows\Personalization", "NoChangingPersonalization"),
    ];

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

            // user-scoped cosmetic shell, theme & input settings (never mixed into performance recommendations).
            [ExplorerShowFileExtensionsKey] = new(
                SettingKey: ExplorerShowFileExtensionsKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                ValueName: "HideFileExt",
                PublisherIsMicrosoft: true,
                PolicyChecks: [],
                Representation: RegistryValueRepresentation.Dword),

            [ExplorerShowHiddenFilesKey] = new(
                SettingKey: ExplorerShowHiddenFilesKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                ValueName: "Hidden",
                PublisherIsMicrosoft: true,
                PolicyChecks: [],
                Representation: RegistryValueRepresentation.Dword),

            [ThemeAppsLightModeKey] = new(
                SettingKey: ThemeAppsLightModeKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                ValueName: "AppsUseLightTheme",
                PublisherIsMicrosoft: true,
                PolicyChecks: PersonalizationPolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            [ThemeSystemLightModeKey] = new(
                SettingKey: ThemeSystemLightModeKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                ValueName: "SystemUsesLightTheme",
                PublisherIsMicrosoft: true,
                PolicyChecks: PersonalizationPolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            [TaskbarAlignmentKey] = new(
                SettingKey: TaskbarAlignmentKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                ValueName: "TaskbarAl",
                PublisherIsMicrosoft: true,
                PolicyChecks: [],
                Representation: RegistryValueRepresentation.Dword),

            // MouseSpeed is stored by Windows as decimal REG_SZ ("0" or "1"), not REG_DWORD.
            [MouseEnhancePointerPrecisionKey] = new(
                SettingKey: MouseEnhancePointerPrecisionKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"Control Panel\Mouse",
                ValueName: "MouseSpeed",
                PublisherIsMicrosoft: true,
                PolicyChecks: [],
                Representation: RegistryValueRepresentation.NumericString),

            // user-scoped privacy & AI controls (exact absence/DWORD roundtrip, HKLM managed policy respected).
            [PrivacyAdvertisingIdKey] = new(
                SettingKey: PrivacyAdvertisingIdKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
                ValueName: "Enabled",
                PublisherIsMicrosoft: true,
                PolicyChecks: AdvertisingIdPolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            [PrivacyTailoredExperiencesKey] = new(
                SettingKey: PrivacyTailoredExperiencesKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy",
                ValueName: "TailoredExperiencesWithDiagnosticDataEnabled",
                PublisherIsMicrosoft: true,
                PolicyChecks: TailoredExperiencesPolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            [PrivacyStartTrackProgsKey] = new(
                SettingKey: PrivacyStartTrackProgsKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                ValueName: "Start_TrackProgs",
                PublisherIsMicrosoft: true,
                PolicyChecks: [],
                Representation: RegistryValueRepresentation.Dword),

            [AiCopilotTurnOffUserKey] = new(
                SettingKey: AiCopilotTurnOffUserKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot",
                ValueName: "TurnOffWindowsCopilot",
                PublisherIsMicrosoft: true,
                PolicyChecks: CopilotMachinePolicyChecks,
                Representation: RegistryValueRepresentation.Dword),

            [AiRecallDisableAnalysisKey] = new(
                SettingKey: AiRecallDisableAnalysisKey,
                Hive: RegistryHive.CurrentUser,
                View: RegistryView.Registry64,
                SubKey: @"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
                ValueName: "DisableAIDataAnalysis",
                PublisherIsMicrosoft: true,
                PolicyChecks: RecallMachinePolicyChecks,
                Representation: RegistryValueRepresentation.Dword),
        }.ToFrozenDictionary(StringComparer.Ordinal);

    public static IReadOnlyCollection<string> MappedKeys => Mappings.Keys;

    /// <summary>
    /// Resolves an engine setting key to its hard-coded registry location, re-verifying the key, subkey, and value name
    /// against <see cref="EngineSettings"/> and <see cref="SecurityDenyList"/>.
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
