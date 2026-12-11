namespace Revifox.Core;

/// <summary>The one rule for "this boot is dominated by update servicing" (shared by boot selection and measurement conditions).</summary>
public static class ServicingRule
{
    /// <summary>True when any update was installed at or before the boot and no more than <see cref="BootSelector.UpdateServicingWindow"/> earlier. An update after the boot never overlaps.</summary>
    public static bool OverlapsBoot(IEnumerable<DateTimeOffset> updateInstallTimesUtc, DateTimeOffset bootTimeUtc) =>
        updateInstallTimesUtc.Any(u => u <= bootTimeUtc && bootTimeUtc - u <= BootSelector.UpdateServicingWindow);
}
