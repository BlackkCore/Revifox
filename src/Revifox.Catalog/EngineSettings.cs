using System.Collections.Frozen;

namespace Revifox.Catalog;

public readonly record struct ValueRange(uint Min, uint Max)
{
    public bool Contains(uint value) => value >= Min && value <= Max;
}

/// <summary>
/// Settings the ENGINE defines. Registry values are allowed only for keys in this allow-list (the engine maps a key
/// to its own hard-coded hive/path/value name; the catalog cannot name a registry path). Min/max live here, in code, so a catalog
/// author cannot declare a wider range for their own entry. Nothing security-related is, or may ever be, in this list;
/// a test walks every member against <see cref="SecurityDenyList"/>.
/// </summary>
public static class EngineSettings
{
    private static readonly FrozenDictionary<string, ValueRange> Registry = new Dictionary<string, ValueRange>(StringComparer.Ordinal)
    {
        ["visual-effects.animate-windows"] = new(0, 1),
        ["visual-effects.transparency"] = new(0, 1),
        ["visual-effects.menu-show-delay-ms"] = new(0, 4000),
        ["shell.tips-and-suggestions"] = new(0, 1),
        ["game-mode.auto-mode"] = new(0, 1),
        ["game-dvr.app-capture"] = new(0, 1),
        ["game-dvr.background-recording"] = new(0, 1),
        ["game-dvr.capture-hook"] = new(0, 1),
        ["game-bar.startup-panel"] = new(0, 1),
        // HwSchMode: 1 = off, 2 = on; 0 is not a state Windows writes, so it is not allowed.
        ["graphics.hardware-gpu-scheduling"] = new(1, 2),
        // user-scoped cosmetic shell, theme & input settings (strictly separate from performance recommendations).
        ["shell.explorer.show-file-extensions"] = new(0, 1),
        ["shell.explorer.show-hidden-files"] = new(1, 2),
        ["shell.theme.apps-light-mode"] = new(0, 1),
        ["shell.theme.system-light-mode"] = new(0, 1),
        ["shell.taskbar.alignment"] = new(0, 1),
        ["input.mouse.enhance-pointer-precision"] = new(0, 1),
        // user-scoped privacy & AI controls (policy-checked; Recall requires explicit snapshot-loss acknowledgement).
        ["privacy.advertising-id"] = new(0, 1),
        ["privacy.tailored-experiences"] = new(0, 1),
        ["privacy.start-track-progs"] = new(0, 1),
        ["ai.copilot.turn-off-user"] = new(0, 1),
        ["ai.recall.disable-aidata-analysis"] = new(0, 1),
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>Allow-listed registry setting keys (ordinal, case-sensitive).</summary>
    public static IReadOnlyCollection<string> RegistrySettingKeys => Registry.Keys;

    public static bool TryGetRegistryRange(EngineTargetId setting, out ValueRange range)
    {
        range = default;
        return setting.Value is not null && Registry.TryGetValue(setting.Value, out range);
    }

    public static ValueRange PowerRange(PowerSettingKey key) => key switch
    {
        // min state 100 pins the CPU at full speed, max state below 50 cripples it: neither is a Safe-tier tweak
        PowerSettingKey.ProcessorMinState => new(0, 99),
        PowerSettingKey.ProcessorMaxState => new(50, 100),
        PowerSettingKey.DisplayTimeoutSeconds => new(0, 86_400),
        PowerSettingKey.SleepTimeoutSeconds => new(0, 86_400),
        PowerSettingKey.UsbSelectiveSuspend => new(0, 1),
        _ => throw new ArgumentOutOfRangeException(nameof(key)),
    };

    /// <summary>
    /// Tighter ranges for a Safe-tier entry (anything outside needs the user to approve). v0 assumption, conservative: values that stop the
    /// PC sleeping or turning its display off, or that throttle the CPU hard, are a trade the user must approve. Revisit with measurements.
    /// Only the apply value is limited; undo restores whatever the user had.
    /// </summary>
    public static ValueRange SafePowerRange(PowerSettingKey key) => key switch
    {
        PowerSettingKey.ProcessorMinState => new(0, 50),
        PowerSettingKey.ProcessorMaxState => new(80, 100),
        PowerSettingKey.DisplayTimeoutSeconds => new(60, 86_400),
        PowerSettingKey.SleepTimeoutSeconds => new(300, 86_400),
        PowerSettingKey.UsbSelectiveSuspend => new(0, 1),
        _ => throw new ArgumentOutOfRangeException(nameof(key)),
    };

    /// <summary>The engine-defined variable a location stands for, e.g. "%TEMP_SYSTEM%". Informational: the engine resolves it, never the catalog.</summary>
    public static string ToVariable(RegenerableLocation location) => location switch
    {
        RegenerableLocation.TempSystem => "%TEMP_SYSTEM%",
        RegenerableLocation.WuDownloadCache => "%WU_DOWNLOAD_CACHE%",
        RegenerableLocation.WindowsErrorReports => "%WER_REPORTS%",
        RegenerableLocation.ThumbnailCache => "%THUMBNAIL_CACHE%",
        RegenerableLocation.DeliveryOptimizationCache => "%DO_CACHE%",
        _ => throw new ArgumentOutOfRangeException(nameof(location)),
    };
}
