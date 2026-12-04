using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Assembles the measurement conditions of one boot from already-read facts; no I/O.</summary>
public static class ConditionsReader
{
    public static MeasurementConditions Read(OsInfo os, PowerState power, IEnumerable<DateTimeOffset> updateInstallTimesUtc, DateTimeOffset bootTimeUtc) =>
        new(power.OnAc, power.PowerMode, os.UptimeSeconds, ServicingRule.OverlapsBoot(updateInstallTimesUtc, bootTimeUtc), os.Build, os.FastStartupEffective);
}
