namespace Revifox.Core;

public enum GpuVendor { Unknown = 0, Intel = 1, Amd = 2, Nvidia = 3, MicrosoftSoftware = 4, Other = 5 }

public enum GpuRole { Unknown = 0, Integrated = 1, Dedicated = 2, SoftwareOrRemote = 3 }

/// <summary>Documented Windows DirectX UserGpuPreferences preference values.</summary>
public enum WindowsGpuPreference
{
    SystemDefault = 0,
    PowerSaving = 1,
    HighPerformance = 2,
}

public sealed record ClassifiedGpuAdapter(
    GpuAdapterInfo Raw,
    GpuVendor Vendor,
    GpuRole Role);

public sealed record PerGameGraphicsEvaluation(
    string GameExecutablePathFingerprint,
    WindowsGpuPreference? RequestedPreference,
    string? EffectiveRenderingAdapterFingerprint,
    bool PreferenceMatchesEffectiveAdapter,
    bool IsHybridSystem,
    bool OnBatteryPower,
    bool EligibleForPerAppGpuPreference,
    bool EligibleForGameSpecificFsoReview,
    bool HagsPhysicallyVerified,
    string PerformanceClaimNotice,
    string Reason);

/// <summary>
/// hardware-aware graphics classifier and per-game evaluator.
/// Identifies Intel/AMD/NVIDIA iGPU vs dGPU hybrid topology, respects laptop AC/DC constraints,
/// strictly distinguishes requested GPU preference from effective rendering adapter, and never
/// claims performance gain without matched measurement.
/// </summary>
public static class HardwareGraphicsAdvisor
{
    public const string UnmeasuredClaimNotice =
        "Changing a Windows GPU preference requests an adapter selection; it does not prove a performance gain without matching frame captures.";

    public static GpuVendor ClassifyVendor(string? vendorId, string? description)
    {
        var v = vendorId?.Trim().ToUpperInvariant() ?? "";
        if (v is "8086" or "VEN_8086") return GpuVendor.Intel;
        if (v is "1002" or "VEN_1002") return GpuVendor.Amd;
        if (v is "10DE" or "VEN_10DE") return GpuVendor.Nvidia;
        if (v is "1414" or "VEN_1414") return GpuVendor.MicrosoftSoftware;

        var d = description ?? "";
        if (d.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase)) return GpuVendor.Nvidia;
        if (d.Contains("AMD", StringComparison.OrdinalIgnoreCase) || d.Contains("Radeon", StringComparison.OrdinalIgnoreCase)) return GpuVendor.Amd;
        if (d.Contains("Intel", StringComparison.OrdinalIgnoreCase)) return GpuVendor.Intel;
        if (d.Contains("Microsoft Basic", StringComparison.OrdinalIgnoreCase)) return GpuVendor.MicrosoftSoftware;
        return GpuVendor.Other;
    }

    public static IReadOnlyList<ClassifiedGpuAdapter> ClassifyAdapters(IReadOnlyList<GpuAdapterInfo> gpus)
    {
        ArgumentNullException.ThrowIfNull(gpus);
        var list = new List<ClassifiedGpuAdapter>(gpus.Count);
        foreach (var gpu in gpus)
        {
            var vendor = ClassifyVendor(gpu.VendorId, gpu.Description);
            GpuRole role;
            if (gpu.IsSoftwareOrRemote || vendor == GpuVendor.MicrosoftSoftware)
                role = GpuRole.SoftwareOrRemote;
            else if (vendor == GpuVendor.Nvidia)
                role = GpuRole.Dedicated;
            else if (vendor == GpuVendor.Intel && !gpu.Description.Contains("Arc", StringComparison.OrdinalIgnoreCase))
                role = GpuRole.Integrated;
            else if (gpu.DedicatedVideoMemoryBytes is >= (2L << 30))
                role = GpuRole.Dedicated;
            else if (gpu.DedicatedVideoMemoryBytes is > 0 and < (2L << 30))
                role = GpuRole.Integrated;
            else
                role = GpuRole.Unknown;

            list.Add(new ClassifiedGpuAdapter(gpu, vendor, role));
        }
        return list;
    }

    public static PerGameGraphicsEvaluation EvaluateForGame(
        string gameExecutablePathFingerprint,
        IReadOnlyList<GpuAdapterInfo> gpus,
        PowerState power,
        int osBuild,
        WindowsGpuPreference? requestedPreference = null,
        string? effectiveRenderingAdapterFingerprint = null,
        bool isLegacyDx9OrDx11Title = false)
    {
        var classified = ClassifyAdapters(gpus);
        var hw = classified.Where(c => c.Role != GpuRole.SoftwareOrRemote).ToList();
        var hasIntegrated = hw.Any(c => c.Role == GpuRole.Integrated);
        var hasDedicated = hw.Any(c => c.Role == GpuRole.Dedicated);
        var isHybrid = hasIntegrated && hasDedicated;
        var onBattery = power.OnAc == false;

        var dedicated = hw.FirstOrDefault(c => c.Role == GpuRole.Dedicated);
        var integrated = hw.FirstOrDefault(c => c.Role == GpuRole.Integrated);

        var matchesEffective = requestedPreference switch
        {
            WindowsGpuPreference.HighPerformance => dedicated is not null && string.Equals(dedicated.Raw.AdapterFingerprint, effectiveRenderingAdapterFingerprint, StringComparison.Ordinal),
            WindowsGpuPreference.PowerSaving => integrated is not null && string.Equals(integrated.Raw.AdapterFingerprint, effectiveRenderingAdapterFingerprint, StringComparison.Ordinal),
            _ => effectiveRenderingAdapterFingerprint is not null,
        };

        var eligiblePerAppPref = isHybrid && !onBattery && osBuild >= 22000;
        var reason = !isHybrid
            ? "Single-GPU or non-hybrid system; per-app hybrid GPU switching preference is not needed."
            : onBattery
                ? "Laptop is running on battery (DC); forcing HighPerformance dGPU on battery is withheld to protect battery life and thermals."
                : matchesEffective
                    ? "Hybrid GPU system on AC; requested GPU preference matches observed rendering adapter."
                    : "Hybrid GPU system on AC; per-app Windows DirectX GPU preference is eligible (requested preference remains distinct from observed effective adapter until verified in capture).";

        return new PerGameGraphicsEvaluation(
            GameExecutablePathFingerprint: gameExecutablePathFingerprint,
            RequestedPreference: requestedPreference,
            EffectiveRenderingAdapterFingerprint: effectiveRenderingAdapterFingerprint,
            PreferenceMatchesEffectiveAdapter: matchesEffective,
            IsHybridSystem: isHybrid,
            OnBatteryPower: onBattery,
            EligibleForPerAppGpuPreference: eligiblePerAppPref,
            EligibleForGameSpecificFsoReview: isLegacyDx9OrDx11Title,
            HagsPhysicallyVerified: false, // Hardware-dependent; stays gated pending physical verification.
            PerformanceClaimNotice: UnmeasuredClaimNotice,
            Reason: reason);
    }
}
