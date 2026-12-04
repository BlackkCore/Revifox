namespace Revifox.Core;

/// <summary>The conditions a boot was measured under (spec section 6); <see cref="UptimeSeconds"/> is context only, not compared.</summary>
public sealed record MeasurementConditions(bool? OnAc, string? PowerMode, long UptimeSeconds, bool UpdateServicingDuringBoot, int OsBuild, bool FastStartupEffective)
{
    /// <summary>Human-readable mismatches between two measurements; unknown (null) values are never reported as differences.</summary>
    public static IReadOnlyList<string> Differences(MeasurementConditions before, MeasurementConditions after)
    {
        var d = new List<string>();
        if (before.OnAc is { } b && after.OnAc is { } a && b != a)
            d.Add($"before was on {(b ? "charger" : "battery")}, after on {(a ? "charger" : "battery")}");
        if (before.PowerMode is { } bm && after.PowerMode is { } am && !string.Equals(bm, am, StringComparison.OrdinalIgnoreCase))
            d.Add($"before power mode was {bm}, after {am}");
        if (before.UpdateServicingDuringBoot != after.UpdateServicingDuringBoot)
            d.Add($"before {(before.UpdateServicingDuringBoot ? "included" : "had no")} update servicing during boot, after {(after.UpdateServicingDuringBoot ? "included it" : "had none")}");
        if (before.OsBuild != after.OsBuild)
            d.Add($"before was Windows build {before.OsBuild}, after build {after.OsBuild}");
        if (before.FastStartupEffective != after.FastStartupEffective)
            d.Add($"before fast startup was {(before.FastStartupEffective ? "on" : "off")}, after {(after.FastStartupEffective ? "on" : "off")}");
        return d;
    }
}
