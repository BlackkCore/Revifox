namespace Revifox.Core;

public enum GpuFindingKind
{
    InsufficientData,
    /// <summary>Dedicated VRAM usage at or above the pressure threshold of its capacity.</summary>
    VramPressure,
    /// <summary>Busiest GPU engine at or above the saturation threshold.</summary>
    EngineSaturated,
    /// <summary>Measured, below both thresholds.</summary>
    NoPressure,
}

public sealed record GpuFinding(GpuFindingKind Kind, EvidenceLabel Label, IReadOnlyList<string> Evidence, IReadOnlyList<string> Missing);

/// <summary>
/// GPU temperature is deliberately not an input: it is never required (availability via Windows is unproven, spec section 12).
/// </summary>
/// <param name="DedicatedUsageBytes">GPU Adapter Memory dedicated usage; null when not available.</param>
/// <param name="DedicatedCapacityBytes">Adapter dedicated VRAM capacity; null when not available (a capacity of 0 is treated as not available).</param>
/// <param name="EngineUtilizationPercent">Utilisation of the busiest GPU engine (aggregated, never per process); null when not available.</param>
public sealed record GpuEvidenceInput(double? DedicatedUsageBytes, double? DedicatedCapacityBytes, double? EngineUtilizationPercent);

public static partial class HardwareEvidence
{
    // v0 assumption: 90% of dedicated VRAM in use is pressure; the busiest engine at 95% is saturated.
    public const double VramPressureFraction = 0.90;
    public const double EngineSaturationPercent = 95;

    public static GpuFinding Assess(GpuEvidenceInput input)
    {
        var usage = Valid(input.DedicatedUsageBytes);
        var capacity = Valid(input.DedicatedCapacityBytes);
        if (capacity == 0) capacity = null;
        var engine = Valid(input.EngineUtilizationPercent);

        var evidence = new List<string>();
        var missing = new List<string>();
        double? vramFraction = null;
        if (usage is not null && capacity is not null)
        {
            vramFraction = usage / capacity;
            evidence.Add(EvidenceKeys.GpuVramUsage);
            evidence.Add(EvidenceKeys.GpuVramCapacity);
        }
        else
        {
            if (usage is null) missing.Add(EvidenceKeys.GpuVramUsage);
            if (capacity is null) missing.Add(EvidenceKeys.GpuVramCapacity);
        }
        if (engine is not null) evidence.Add(EvidenceKeys.GpuEngineUtilization); else missing.Add(EvidenceKeys.GpuEngineUtilization);

        // Pressure alone is a measurement and stays confirmed even when the other signal is missing.
        if (vramFraction >= VramPressureFraction) return new(GpuFindingKind.VramPressure, EvidenceLabel.Confirmed, evidence, missing);
        if (engine >= EngineSaturationPercent) return new(GpuFindingKind.EngineSaturated, EvidenceLabel.Confirmed, evidence, missing);
        if (evidence.Count == 0) return new(GpuFindingKind.InsufficientData, EvidenceLabel.Unknown, evidence, missing);
        // "No pressure" is only confirmed when both signals were measured.
        return new(GpuFindingKind.NoPressure, missing.Count == 0 ? EvidenceLabel.Confirmed : EvidenceLabel.Suspected, evidence, missing);
    }
}
