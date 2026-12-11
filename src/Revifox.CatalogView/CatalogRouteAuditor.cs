using Revifox.Catalog;

namespace Revifox.CatalogView;

/// <summary>One declared Library / individual control route mapped to a catalog entry ID.</summary>
public sealed record LibraryRouteRecord(string EntryId, string Category, string RouteKey);

/// <summary>
/// Result of auditing admitted catalog entries against declared Library/individual routes (line 21):
/// zero missing routes, zero orphaned controls, and zero duplicate/hidden additions.
/// </summary>
public sealed record RouteCoverageAuditResult(
    bool IsComplete,
    IReadOnlyList<string> MissingEntryIds,
    IReadOnlyList<string> OrphanedRouteEntryIds,
    IReadOnlyList<string> DuplicateRouteEntryIds);

/// <summary>
/// Smoke test: every catalog entry id has one route and every route key leads to one place. It says nothing about operations,
/// targets, scopes or states, and the shipped catalog is not what the engine admits on a given PC.
/// </summary>
public static class CatalogRouteAuditor
{
    public static RouteCoverageAuditResult Audit(
        IReadOnlyList<CatalogEntry> admittedEntries,
        IReadOnlyList<LibraryRouteRecord> routes)
    {
        ArgumentNullException.ThrowIfNull(admittedEntries);
        ArgumentNullException.ThrowIfNull(routes);

        var admittedIds = admittedEntries.Select(e => e.Id).ToHashSet(StringComparer.Ordinal);
        var routeIds = new HashSet<string>(StringComparer.Ordinal);
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var duplicates = new List<string>();
        var orphans = new List<string>();

        foreach (var route in routes)
        {
            if (string.IsNullOrWhiteSpace(route.EntryId) || string.IsNullOrWhiteSpace(route.RouteKey))
            {
                orphans.Add(route.EntryId ?? "(empty)");
                continue;
            }
            if (!routeIds.Add(route.EntryId) | !keys.Add(route.RouteKey))
                duplicates.Add(route.EntryId);
            if (!admittedIds.Contains(route.EntryId))
                orphans.Add(route.EntryId);
        }

        var missing = admittedIds.Where(id => !routeIds.Contains(id)).Order(StringComparer.Ordinal).ToArray();
        orphans.Sort(StringComparer.Ordinal);
        duplicates.Sort(StringComparer.Ordinal);

        return new RouteCoverageAuditResult(
            IsComplete: missing.Length == 0 && orphans.Count == 0 && duplicates.Count == 0,
            MissingEntryIds: missing,
            OrphanedRouteEntryIds: orphans,
            DuplicateRouteEntryIds: duplicates);
    }
}
