namespace Revifox.Core;

/// <summary>Picks the boots that are comparable with each other: full restarts with a measured duration, not right after an update.</summary>
public static class BootSelector
{
    // v0 assumption: a boot within 120 minutes after a Windows update install is dominated by update servicing, so it is not comparable.
    public static readonly TimeSpan UpdateServicingWindow = TimeSpan.FromMinutes(120);

    public static IReadOnlyList<BootRecord> SelectComparable(IEnumerable<BootRecord> boots, IEnumerable<DateTimeOffset> updateInstallTimesUtc)
    {
        var updates = updateInstallTimesUtc.ToArray();
        return boots
            .Where(b => b.Type == BootType.Cold && b.TotalMs is not null)
            .Where(b => !ServicingRule.OverlapsBoot(updates, b.BootTimeUtc))
            .OrderBy(b => b.BootTimeUtc)
            .ToList();
    }
}
