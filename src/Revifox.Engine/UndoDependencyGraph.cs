using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

/// <summary>
/// Directed dependency edge between two applied changes: <see cref="DependentChangeId"/> depends on
/// <see cref="PrerequisiteChangeId"/>, so <see cref="PrerequisiteChangeId"/> cannot be undone standalone
/// while <see cref="DependentChangeId"/> remains active.
/// </summary>
public sealed record UndoDependencyEdge(string DependentChangeId, string PrerequisiteChangeId, string Reason = "");

/// <summary>Result of planning a reverse-dependency undo for a requested set of change IDs.</summary>
public sealed record ReverseUndoPlan(
    bool HasCycle,
    bool IsBlockedByDependents,
    IReadOnlyList<string> BlockingDependents,
    IReadOnlyList<string> OrderedExecutionChain,
    IReadOnlyList<string> SuggestedFullReverseChain,
    string Reason);

/// <summary>Outcome of executing a dependency-aware undo request.</summary>
public sealed record DependencyUndoReport(
    bool Blocked,
    IReadOnlyList<string> BlockingChangeIds,
    IReadOnlyList<string> OfferedReverseChain,
    IReadOnlyList<UndoResult> Results,
    string Explanation);

/// <summary>
/// Reverse dependency graph over active journaled changes.
/// Enforces A→B→C reverse-order rollback: blocks standalone undo of A or B when C depends on B,
/// offers the authorized reverse chain C→B→A, detects cycles fail-closed, and adds implicit
/// newer→older edges for multiple active changes touching the same target.
/// </summary>
public sealed class UndoDependencyGraph
{
    private readonly List<UndoDependencyEdge> _edges;

    public UndoDependencyGraph(IEnumerable<UndoDependencyEdge>? edges = null)
    {
        _edges = edges?.ToList() ?? [];
    }

    public IReadOnlyList<UndoDependencyEdge> Edges => _edges;

    /// <summary>
    /// Adds a directed edge stating that <paramref name="dependentChangeId"/> depends on
    /// <paramref name="prerequisiteChangeId"/> (therefore <paramref name="dependentChangeId"/> must be undone first).
    /// </summary>
    public UndoDependencyGraph AddDependency(string dependentChangeId, string prerequisiteChangeId, string reason = "")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dependentChangeId);
        ArgumentException.ThrowIfNullOrWhiteSpace(prerequisiteChangeId);
        _edges.Add(new UndoDependencyEdge(dependentChangeId, prerequisiteChangeId, reason));
        return this;
    }

    /// <summary>
    /// Computes active edges restricted to <paramref name="activeRows"/> (combining explicit edges and implicit
    /// same-target newer→older edges so earlier originals are never restored ahead of newer active changes on the same target).
    /// </summary>
    public IReadOnlyList<UndoDependencyEdge> EffectiveActiveEdges(IReadOnlyList<JournalRow> activeRows)
    {
        var activeIds = activeRows.Select(r => r.ChangeId).ToHashSet(StringComparer.Ordinal);
        var result = new List<UndoDependencyEdge>();
        var seen = new HashSet<(string Dep, string Pre)>();

        foreach (var edge in _edges)
        {
            if (activeIds.Contains(edge.DependentChangeId) && activeIds.Contains(edge.PrerequisiteChangeId))
            {
                if (seen.Add((edge.DependentChangeId, edge.PrerequisiteChangeId)))
                    result.Add(edge);
            }
        }

        // Implicit same-target chain: a newer active change depends on every earlier one that may have written the same Windows value.
        var byTarget = new Dictionary<(OperationKind, string), List<(string ChangeId, string? Account, RunScope? Scope)>>();
        foreach (var row in activeRows)
        {
            (OperationKind, string) key;
            RunScope? scope;
            try { (key, scope) = PhysicalTarget(row.Operation); }
            catch (FormatException) { continue; }

            if (!byTarget.TryGetValue(key, out var earlier)) byTarget[key] = earlier = [];
            foreach (var e in earlier)
            {
                // An unrecorded account or Run scope cannot prove two rows are different values, so they are treated as the same one.
                var sameAccount = e.Account is null || row.Account is null || e.Account == row.Account;
                var sameScope = e.Scope is null || scope is null || e.Scope == scope;
                if (sameAccount && sameScope && e.ChangeId != row.ChangeId && seen.Add((row.ChangeId, e.ChangeId)))
                    result.Add(new UndoDependencyEdge(row.ChangeId, e.ChangeId, "newer change on the same target"));
            }
            earlier.Add((row.ChangeId, row.Account, scope));
        }

        return result;
    }

    // Windows names are case-insensitive. One Run value is reachable by its catalog name or by the host's bound id, which ends in a hash of that name.
    private static ((OperationKind, string), RunScope?) PhysicalTarget(Operation op)
    {
        var kind = OperationInfo.KindOf(op);
        var target = OperationInfo.TargetOf(op);
        if (kind != OperationKind.DisableStartupEntry) return ((kind, target.ToLowerInvariant()), null);
        if (!StartupBinder.IsBoundTargetId(target))
            return ((kind, StartupTargetToken.NameHash(target)), null);
        var scope = target.StartsWith("hkcu-", StringComparison.Ordinal) ? RunScope.CurrentUser
            : target.StartsWith("hklm32-", StringComparison.Ordinal) ? RunScope.Machine32 : RunScope.Machine64;
        return ((kind, target[(target.LastIndexOf('-') + 1)..]), scope);
    }

    /// <summary>
    /// Plans reverse-dependency undo for <paramref name="requestedChangeIds"/> against <paramref name="activeRows"/>.
    /// Fails closed on cycles, blocks standalone undo when active dependents are omitted, and computes the full
    /// authorized reverse topological chain (dependents before prerequisites).
    /// </summary>
    public ReverseUndoPlan PlanReverseUndo(IReadOnlyList<string> requestedChangeIds, IReadOnlyList<JournalRow> activeRows)
    {
        ArgumentNullException.ThrowIfNull(requestedChangeIds);
        ArgumentNullException.ThrowIfNull(activeRows);

        var activeOrder = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < activeRows.Count; i++)
            activeOrder[activeRows[i].ChangeId] = i;

        var edges = EffectiveActiveEdges(activeRows);
        if (TryDetectCycle(activeRows.Select(r => r.ChangeId).ToList(), edges))
        {
            return new ReverseUndoPlan(
                HasCycle: true,
                IsBlockedByDependents: true,
                BlockingDependents: [],
                OrderedExecutionChain: [],
                SuggestedFullReverseChain: [],
                Reason: "Dependency graph contains a cycle; refusing undo fail-closed.");
        }

        var requestedSet = requestedChangeIds.Where(activeOrder.ContainsKey).ToHashSet(StringComparer.Ordinal);
        var dependentsByPrereq = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var e in edges)
        {
            if (!dependentsByPrereq.TryGetValue(e.PrerequisiteChangeId, out var list))
                dependentsByPrereq[e.PrerequisiteChangeId] = list = [];
            list.Add(e.DependentChangeId);
        }

        // Transitive closure of all active dependents required before the requested set can safely be undone.
        var closure = new HashSet<string>(requestedSet, StringComparer.Ordinal);
        var queue = new Queue<string>(requestedSet);
        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            if (!dependentsByPrereq.TryGetValue(current, out var deps)) continue;
            foreach (var dep in deps)
            {
                if (closure.Add(dep))
                    queue.Enqueue(dep);
            }
        }

        var suggestedChain = TopologicalReverseSort(closure, edges, activeOrder);
        var missingDependents = suggestedChain.Where(id => !requestedSet.Contains(id)).ToList();

        if (missingDependents.Count > 0)
        {
            return new ReverseUndoPlan(
                HasCycle: false,
                IsBlockedByDependents: true,
                BlockingDependents: missingDependents,
                OrderedExecutionChain: [],
                SuggestedFullReverseChain: suggestedChain,
                Reason: $"Standalone undo blocked because active dependent change(s) [{string.Join(", ", missingDependents)}] depend on the requested change(s). Authorize reverse chain [{string.Join(" -> ", suggestedChain)}] instead.");
        }

        return new ReverseUndoPlan(
            HasCycle: false,
            IsBlockedByDependents: false,
            BlockingDependents: [],
            OrderedExecutionChain: suggestedChain,
            SuggestedFullReverseChain: suggestedChain,
            Reason: "");
    }

    /// <summary>Orders all active rows in strict reverse dependency order (dependents first, newest-first tie-breaker).</summary>
    public bool TryOrderAllForReverseUndo(IReadOnlyList<JournalRow> activeRows, out IReadOnlyList<string> orderedIds, out string error)
    {
        var activeOrder = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < activeRows.Count; i++)
            activeOrder[activeRows[i].ChangeId] = i;

        var edges = EffectiveActiveEdges(activeRows);
        var allIds = activeRows.Select(r => r.ChangeId).ToList();
        if (TryDetectCycle(allIds, edges))
        {
            orderedIds = [];
            error = "Dependency graph contains a cycle; refusing RevertAll fail-closed.";
            return false;
        }

        orderedIds = TopologicalReverseSort(allIds.ToHashSet(StringComparer.Ordinal), edges, activeOrder);
        error = "";
        return true;
    }

    /// <summary>Returns all active direct/transitive prerequisites of <paramref name="dependentChangeId"/>.</summary>
    public IReadOnlySet<string> GetPrerequisites(string dependentChangeId, IReadOnlyList<JournalRow> activeRows) =>
        GetPrerequisites([dependentChangeId], activeRows);

    /// <summary>Everything that has to stay in place while any of <paramref name="dependentChangeIds"/> is still in effect.</summary>
    public IReadOnlySet<string> GetPrerequisites(IEnumerable<string> dependentChangeIds, IReadOnlyList<JournalRow> activeRows)
    {
        var edges = EffectiveActiveEdges(activeRows);
        var prereqsByDep = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var e in edges)
        {
            if (!prereqsByDep.TryGetValue(e.DependentChangeId, out var list))
                prereqsByDep[e.DependentChangeId] = list = [];
            list.Add(e.PrerequisiteChangeId);
        }

        var result = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<string>(dependentChangeIds);
        while (queue.Count > 0)
        {
            var cur = queue.Dequeue();
            if (!prereqsByDep.TryGetValue(cur, out var prereqs)) continue;
            foreach (var p in prereqs)
            {
                if (result.Add(p))
                    queue.Enqueue(p);
            }
        }
        return result;
    }

    private static List<string> TopologicalReverseSort(
        HashSet<string> subset,
        IReadOnlyList<UndoDependencyEdge> edges,
        Dictionary<string, int> activeOrder)
    {
        // Edge (Dependent -> Prerequisite) means Dependent MUST come BEFORE Prerequisite in undo order.
        var inDegree = subset.ToDictionary(id => id, _ => 0, StringComparer.Ordinal);
        var outgoing = subset.ToDictionary(id => id, _ => new List<string>(), StringComparer.Ordinal);

        foreach (var e in edges)
        {
            if (subset.Contains(e.DependentChangeId) && subset.Contains(e.PrerequisiteChangeId))
            {
                outgoing[e.DependentChangeId].Add(e.PrerequisiteChangeId);
                inDegree[e.PrerequisiteChangeId]++;
            }
        }

        // Priority: newest change first among currently unblocked nodes (higher activeOrder index first).
        var ready = new List<string>(inDegree.Where(kv => kv.Value == 0).Select(kv => kv.Key));
        var ordered = new List<string>(subset.Count);

        while (ready.Count > 0)
        {
            ready.Sort((a, b) => activeOrder.GetValueOrDefault(b, -1).CompareTo(activeOrder.GetValueOrDefault(a, -1)));
            var next = ready[0];
            ready.RemoveAt(0);
            ordered.Add(next);

            foreach (var prereq in outgoing[next])
            {
                inDegree[prereq]--;
                if (inDegree[prereq] == 0)
                    ready.Add(prereq);
            }
        }

        return ordered;
    }

    private static bool TryDetectCycle(IReadOnlyList<string> nodes, IReadOnlyList<UndoDependencyEdge> edges)
    {
        var subset = nodes.ToHashSet(StringComparer.Ordinal);
        var inDegree = subset.ToDictionary(id => id, _ => 0, StringComparer.Ordinal);
        var outgoing = subset.ToDictionary(id => id, _ => new List<string>(), StringComparer.Ordinal);
        foreach (var e in edges)
        {
            if (subset.Contains(e.DependentChangeId) && subset.Contains(e.PrerequisiteChangeId))
            {
                if (string.Equals(e.DependentChangeId, e.PrerequisiteChangeId, StringComparison.Ordinal))
                    return true;
                outgoing[e.DependentChangeId].Add(e.PrerequisiteChangeId);
                inDegree[e.PrerequisiteChangeId]++;
            }
        }

        var queue = new Queue<string>(inDegree.Where(kv => kv.Value == 0).Select(kv => kv.Key));
        var visited = 0;
        while (queue.Count > 0)
        {
            var cur = queue.Dequeue();
            visited++;
            foreach (var next in outgoing[cur])
            {
                inDegree[next]--;
                if (inDegree[next] == 0) queue.Enqueue(next);
            }
        }
        return visited != subset.Count;
    }
}
