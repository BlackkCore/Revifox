namespace Revifox.Core;

/// <summary>Which Windows Update "installed" events mean the OS itself was being serviced (used for post-update boot exclusion).</summary>
public static class ServicingRelevance
{
    /// <summary>
    /// False for background updates that do not mean the OS was being serviced: Defender "Security Intelligence Update ..." / "Definition Update for ..." /
    /// "... Microsoft Defender Antivirus ..." / "Update for Windows Security platform - KB..." titles, and Store app updates (title is "&lt;12-char product id&gt;-&lt;Publisher.Package&gt;", no spaces).
    /// Everything else (cumulative updates, drivers, MSRT, ...) is relevant. Title-shape heuristic over probed real titles; a new naming scheme counts as relevant.
    /// </summary>
    public static bool IsRelevant(TimelineEvent e) =>
        !(e.Title.Contains("Security Intelligence Update", StringComparison.OrdinalIgnoreCase)
          || e.Title.Contains("Definition Update for", StringComparison.OrdinalIgnoreCase)
          || e.Title.Contains("Microsoft Defender Antivirus", StringComparison.OrdinalIgnoreCase)
          || e.Title.Contains("Windows Security platform", StringComparison.OrdinalIgnoreCase)
          || IsStoreAppId(e.Title));

    private static bool IsStoreAppId(string title) =>
        title.Length > 13 && title[12] == '-' && !title.Contains(' ')
        && title.AsSpan(0, 12).IndexOfAnyExcept("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") < 0;
}
