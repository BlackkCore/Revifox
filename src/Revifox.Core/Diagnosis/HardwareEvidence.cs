namespace Revifox.Core;

/// <summary>Spec section 20 labels. Unknown is first so default(EvidenceLabel) is the safe, weakest label; still compare with <see cref="HardwareEvidence.Strength"/>, never with the enum's integer value.</summary>
public enum EvidenceLabel { Unknown, Suspected, Confirmed }

/// <summary>CPU diagnosis, one value per spec section 20 row plus the cases the table does not cover (code, never UI text).</summary>
public enum HardwareFindingKind
{
    /// <summary>Demand or clock not available (or invalid): nothing can be said.</summary>
    InsufficientData,
    /// <summary>Row 1: low demand + low clock.</summary>
    NormalFrequencyScaling,
    /// <summary>Clock is not low: the CPU is not running slower than rated.</summary>
    NoSlowdownObserved,
    /// <summary>Moderate demand + low clock: between the low and high demand thresholds, the table has no row for it.</summary>
    Indeterminate,
    /// <summary>Row 2.</summary>
    BatterySaving,
    /// <summary>Row 3.</summary>
    ThermalThrottling,
    /// <summary>Row 4.</summary>
    PowerLimitThrottling,
    /// <summary>Row 5.</summary>
    FirmwareLimit,
    /// <summary>Row 6: "running slower than rated; cause unknown".</summary>
    RunningSlowerCauseUnknown,
}

/// <summary>Result of a CPU assessment. <see cref="Evidence"/> = keys actually used; <see cref="Missing"/> = keys that would upgrade the label if they became available.</summary>
public sealed record HardwareFinding(HardwareFindingKind Kind, EvidenceLabel Label, IReadOnlyList<string> Evidence, IReadOnlyList<string> Missing);

/// <summary>Plain values with explicit availability: null (or NaN/negative) means "not available", never "zero".</summary>
/// <param name="CpuDemandPercent">Processor utilisation, 0..100.</param>
/// <param name="ClockPercentOfMax">Clock as a percentage of rated maximum (% Processor Performance can exceed 100).</param>
/// <param name="Power">Power state as read from Windows; null when it could not be read.</param>
/// <param name="Thermal">Assessment from <see cref="ThermalEvidence"/>; null when no thermal counters were read.</param>
/// <param name="PerformanceLimitFlags">Raw "Performance Limit Flags" counter value; null when not available.</param>
/// <param name="FirmwareLimitEventSeen">Kernel-Processor-Power event 37 seen. Detection is unproven on real PCs (absent on the dev PC).</param>
public sealed record CpuEvidenceInput(double? CpuDemandPercent, double? ClockPercentOfMax, PowerState? Power, ThermalAssessment? Thermal, int? PerformanceLimitFlags, bool FirmwareLimitEventSeen);

/// <summary>Evidence keys (not UI text); the UI maps them to wording.</summary>
public static class EvidenceKeys
{
    public const string CpuDemand = "cpu.demand";
    public const string CpuClock = "cpu.clockPercentOfMax";
    public const string PowerOnAc = "power.onAc";
    public const string PowerBatterySaver = "power.batterySaver";
    public const string PowerMode = "power.mode";
    public const string Thermal = "cpu.thermal";
    public const string PerformanceLimitFlags = "cpu.performanceLimitFlags";
    /// <summary>Would upgrade a suspected power limit: a documented meaning for the flag bits (none is verified yet).</summary>
    public const string PerformanceLimitFlagsMeaning = "cpu.performanceLimitFlagsMeaning";
    public const string FirmwareLimitEvent = "cpu.firmwareLimitEvent";
    public const string DiskHddKind = "disk.isHdd";
    public const string DiskReadLatency = "disk.readLatency";
    public const string DiskWriteLatency = "disk.writeLatency";
    public const string GpuVramUsage = "gpu.dedicatedUsage";
    public const string GpuVramCapacity = "gpu.dedicatedCapacity";
    public const string GpuEngineUtilization = "gpu.engineUtilization";
}

/// <summary>
/// Spec section 20: hardware findings are confirmed, suspected or unknown, and missing evidence downgrades a label, never upgrades it
/// (property-tested over every subset of the inputs). Pure and deterministic; no Windows calls.
/// </summary>
public static partial class HardwareEvidence
{
    // v0 assumption: demand below 30% is "low", at or above 70% is "high"; in between the table has no row, so the answer is Indeterminate.
    public const double LowDemandBelowPercent = 30;
    public const double HighDemandAtLeastPercent = 70;
    // v0 assumption: a clock below 60% of the rated maximum counts as "low". Calibrate on the test fleet (accuracy per CPU vendor is a gate item).
    public const double LowClockBelowPercent = 60;

    /// <summary>Strength for comparisons: Unknown 0, Suspected 1, Confirmed 2.</summary>
    public static int Strength(EvidenceLabel label) => label switch { EvidenceLabel.Confirmed => 2, EvidenceLabel.Suspected => 1, _ => 0 };

    // v0: the meaning of the "Performance Limit Flags" bits is UNVERIFIED (nothing probed, none invented). The only encoded rule is
    // "non-zero flags + no thermal evidence => suspected power limit". Reaching Confirmed would need a bit documented by Microsoft; until then it is unreachable by design.
    public static HardwareFinding Assess(CpuEvidenceInput input)
    {
        if (input.FirmwareLimitEventSeen) return new(HardwareFindingKind.FirmwareLimit, EvidenceLabel.Confirmed, [EvidenceKeys.FirmwareLimitEvent], []);

        var demand = Valid(input.CpuDemandPercent);
        var clock = Valid(input.ClockPercentOfMax);
        if (demand is null || clock is null)
        {
            var absent = new List<string>();
            if (demand is null) absent.Add(EvidenceKeys.CpuDemand);
            if (clock is null) absent.Add(EvidenceKeys.CpuClock);
            return new(HardwareFindingKind.InsufficientData, EvidenceLabel.Unknown, [], absent);
        }

        string[] core = [EvidenceKeys.CpuDemand, EvidenceKeys.CpuClock];
        if (clock >= LowClockBelowPercent) return new(HardwareFindingKind.NoSlowdownObserved, EvidenceLabel.Confirmed, core, []);
        if (demand < LowDemandBelowPercent) return new(HardwareFindingKind.NormalFrequencyScaling, EvidenceLabel.Confirmed, core, []);
        if (demand < HighDemandAtLeastPercent) return new(HardwareFindingKind.Indeterminate, EvidenceLabel.Unknown, core, []);

        // High demand + low clock from here on.
        if (input.Thermal is { Level: not ThermalEvidenceLevel.NoEvidence })
            return new(HardwareFindingKind.ThermalThrottling, EvidenceLabel.Confirmed, [.. core, EvidenceKeys.Thermal], []);

        var direct = DirectBatteryKeys(input.Power);
        if (direct.Count > 0) return new(HardwareFindingKind.BatterySaving, EvidenceLabel.Confirmed, [.. core, .. direct], []);

        var missing = new List<string>();
        if (input.Thermal is null) missing.Add(EvidenceKeys.Thermal);

        if (input.PerformanceLimitFlags is { } flags and not 0)
        {
            missing.Add(EvidenceKeys.PerformanceLimitFlagsMeaning);
            return new(HardwareFindingKind.PowerLimitThrottling, EvidenceLabel.Suspected, [.. core, EvidenceKeys.PerformanceLimitFlags], missing);
        }

        // Unknown AC state is missing evidence: it may only list power.onAc as missing, never raise the label.
        if (input.Power?.OnAc is null) missing.Add(EvidenceKeys.PowerOnAc);
        if (input.PerformanceLimitFlags is null) missing.Add(EvidenceKeys.PerformanceLimitFlags);
        return new(HardwareFindingKind.RunningSlowerCauseUnknown, EvidenceLabel.Unknown, core, missing);
    }

    private static List<string> DirectBatteryKeys(PowerState? p)
    {
        var keys = new List<string>();
        if (p is null) return keys;
        if (p.OnAc == false) keys.Add(EvidenceKeys.PowerOnAc);
        if (p.BatterySaver == true) keys.Add(EvidenceKeys.PowerBatterySaver);
        if (string.Equals(p.PowerMode, "BestPowerEfficiency", StringComparison.OrdinalIgnoreCase)) keys.Add(EvidenceKeys.PowerMode);
        return keys;
    }

    /// <summary>NaN, infinity and negative values are "not available".</summary>
    internal static double? Valid(double? v) => v is { } x && double.IsFinite(x) && x >= 0 ? x : null;
}
