namespace Revifox.Core;

/// <summary>
/// "Keep as is": remembered by finding id, never flagged again (spec section 7). The id is the only key, so a finding that gets worse later stays suppressed:
/// a suppression never expires silently, only the user removing the id from the stored set revives it.
/// A suppressed id that no longer exists is ignored. Suppressed findings are still computed (the UI can list them) but never count as actionable.
/// </summary>
public static class FindingsSuppression
{
    /// <summary>Same findings, same order, <c>Suppressed</c> set for every id in <paramref name="suppressedIds"/>. Never clears an existing flag. Input is not mutated.</summary>
    public static IReadOnlyList<Finding> Apply(IReadOnlyList<Finding> findings, IEnumerable<string>? suppressedIds)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var ids = new HashSet<string>(suppressedIds ?? [], StringComparer.Ordinal);
        return findings.Select(f => !f.Suppressed && ids.Contains(f.Id) ? f with { Suppressed = true } : f).ToArray();
    }

    /// <summary>The list the fix flow may show: actionable and not kept as is.</summary>
    public static IReadOnlyList<Finding> ActionableList(IReadOnlyList<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        return findings.Where(f => f.Actionability == FindingActionability.Actionable && !f.Suppressed).ToArray();
    }
}
