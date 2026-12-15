namespace Revifox.Core;

public sealed record BatteryHealth(int? DesignCapacityMWh, int? FullChargeCapacityMWh, double? WearPercent, SourceStatus Status)
{
    public static BatteryHealth Create(int? designMWh, int? fullMWh, SourceStatus status) =>
        new(designMWh, fullMWh, ComputeWearPercent(designMWh, fullMWh), status);

    /// <summary>(1 - full/design) * 100 clamped to 0..100; null when either input is null or zero (or design is negative).</summary>
    public static double? ComputeWearPercent(int? designMWh, int? fullMWh) =>
        designMWh is > 0 && fullMWh is { } full && full != 0
            ? Math.Clamp((1.0 - (double)full / designMWh.Value) * 100.0, 0.0, 100.0)
            : null;
}
