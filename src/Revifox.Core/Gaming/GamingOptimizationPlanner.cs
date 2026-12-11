namespace Revifox.Core;

public enum GameDiscoverySource { UserAdded = 0, Steam = 1, Epic = 2, Xbox = 3, Gog = 4, Other = 5 }

public enum GamingBottleneckKind { UnknownOrInsufficientEvidence = 0, CpuBound = 1, GpuBound = 2, Balanced = 3, MemoryOrThermalConstrained = 4 }

public sealed record GameLibraryEntry(
    string GameId,
    string DisplayName,
    string ExecutableName,
    string ExecutablePathFingerprint,
    GameDiscoverySource Source);

public sealed record GlobalGamingPreferences(
    bool EnableGameMode = true,
    bool DisableBackgroundCaptureWhenNotStreaming = true,
    bool PreferHighPerformanceGpuOnAc = true,
    bool UsesRecordingOrStreaming = false,
    bool PrioritizeBatteryOnDc = true,
    bool PreserveAccessibilitySettings = true);

public sealed record PerGameProfileOverride(
    string GameId,
    bool ExcludedFromOptimization = false,
    bool? OverrideDisableBackgroundCapture = null,
    WindowsGpuPreference? OverrideGpuPreference = null);

public sealed record GamingBottleneckEvidence(
    double? MedianCpuBusyMs = null,
    double? MedianGpuBusyMs = null,
    MemoryPressureLevel MemoryPressure = MemoryPressureLevel.Normal,
    bool ThermalThrottlingObserved = false,
    bool LowStorageSpace = false);

public sealed record ResolvedGameOptimizationPlan(
    string GameId,
    string DisplayName,
    bool Excluded,
    GamingBottleneckKind Bottleneck,
    bool EffectiveDisableBackgroundCapture,
    WindowsGpuPreference? EffectiveGpuPreference,
    IReadOnlyList<string> AppliedRules,
    IReadOnlyList<string> BlockedUnsafeRecipes);

/// <summary>
/// global and per-game optimization resolver.
/// Enforces exact precedence (Safety/Streaming/Battery/Accessibility guards &gt; Per-game exclusion &gt; Per-game override &gt; Global preference),
/// classifies CPU/GPU/memory/thermal bottlenecks honestly, and permanently rejects unsafe gaming tweaks.
/// </summary>
public static class GamingOptimizationPlanner
{
    public static readonly IReadOnlyList<string> AlwaysRejectedUnsafeRecipes =
    [
        "force-realtime-or-high-process-priority",
        "force-global-timer-resolution",
        "disable-cpu-core-parking-globally",
        "disable-defender-or-security-for-gaming",
        "modify-game-files-or-anti-cheat",
        "undocumented-gaming-registry-hacks",
    ];

    public static ResolvedGameOptimizationPlan Resolve(
        GameLibraryEntry game,
        GlobalGamingPreferences globalPrefs,
        PerGameProfileOverride? perGameOverride,
        PowerState power,
        GamingBottleneckEvidence? bottleneck = null)
    {
        ArgumentNullException.ThrowIfNull(game);
        ArgumentNullException.ThrowIfNull(globalPrefs);
        ArgumentNullException.ThrowIfNull(power);

        var rules = new List<string>();
        var classifiedBottleneck = ClassifyBottleneck(bottleneck);

        if (perGameOverride?.ExcludedFromOptimization == true)
        {
            rules.Add("Per-game exclusion active; all automatic gaming optimizations withheld.");
            return new(game.GameId, game.DisplayName, Excluded: true, classifiedBottleneck, false, null, rules, AlwaysRejectedUnsafeRecipes);
        }

        // 1. Background capture precedence: UsesRecordingOrStreaming always wins over disabling capture.
        bool disableCapture;
        if (globalPrefs.UsesRecordingOrStreaming)
        {
            disableCapture = false;
            rules.Add("Recording/streaming preference active; Game DVR/capture stays enabled.");
        }
        else if (perGameOverride?.OverrideDisableBackgroundCapture is { } ovCap)
        {
            disableCapture = ovCap;
            rules.Add($"Per-game override set background capture disable = {ovCap}.");
        }
        else
        {
            disableCapture = globalPrefs.DisableBackgroundCaptureWhenNotStreaming;
            rules.Add($"Global preference set background capture disable = {disableCapture}.");
        }

        // 2. GPU preference precedence: Battery protection on DC overrides HighPerformance dGPU requests.
        WindowsGpuPreference? gpuPref;
        if (power.OnAc == false && globalPrefs.PrioritizeBatteryOnDc)
        {
            gpuPref = WindowsGpuPreference.PowerSaving;
            rules.Add("On battery (DC) with PrioritizeBatteryOnDc; withheld HighPerformance dGPU preference.");
        }
        else if (perGameOverride?.OverrideGpuPreference is { } ovGpu)
        {
            gpuPref = ovGpu;
            rules.Add($"Per-game override set GPU preference = {ovGpu}.");
        }
        else if (globalPrefs.PreferHighPerformanceGpuOnAc && power.OnAc == true)
        {
            gpuPref = WindowsGpuPreference.HighPerformance;
            rules.Add("Global AC preference set GPU preference = HighPerformance.");
        }
        else
        {
            gpuPref = null;
        }

        if (globalPrefs.PreserveAccessibilitySettings)
            rules.Add("Accessibility settings preserved untouched.");
        if (classifiedBottleneck == GamingBottleneckKind.MemoryOrThermalConstrained)
            rules.Add("Memory/thermal constraint detected; prioritize cooling and closing background workloads before tuning.");

        return new(game.GameId, game.DisplayName, Excluded: false, classifiedBottleneck, disableCapture, gpuPref, rules, AlwaysRejectedUnsafeRecipes);
    }

    private static GamingBottleneckKind ClassifyBottleneck(GamingBottleneckEvidence? b)
    {
        if (b is null) return GamingBottleneckKind.UnknownOrInsufficientEvidence;
        if (b.ThermalThrottlingObserved || b.MemoryPressure == MemoryPressureLevel.High)
            return GamingBottleneckKind.MemoryOrThermalConstrained;
        if (b.MedianCpuBusyMs is null || b.MedianGpuBusyMs is null || b.MedianCpuBusyMs <= 0 || b.MedianGpuBusyMs <= 0)
            return GamingBottleneckKind.UnknownOrInsufficientEvidence;

        var ratio = b.MedianCpuBusyMs.Value / b.MedianGpuBusyMs.Value;
        if (ratio >= 1.25) return GamingBottleneckKind.CpuBound;
        if (ratio <= 0.80) return GamingBottleneckKind.GpuBound;
        return GamingBottleneckKind.Balanced;
    }
}
