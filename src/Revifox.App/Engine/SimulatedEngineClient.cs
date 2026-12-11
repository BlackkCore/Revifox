using Revifox.Core;
using Revifox.Ipc.Contracts;

namespace Revifox.App.Engine;

/// <summary>What the stand-in engine knows about one fix: the change it would make (words only) and, when asked to undo, what would happen.</summary>
public sealed record SimulatedFix(string EntryId, string Description, string? Current, string Target);

/// <summary>
/// A stand-in for the engine that answers from fixture data, for the fixture launch only. It never touches anything, always reports dry-run, and
/// its <see cref="Connection"/> is <see cref="EngineConnection.Simulated"/> so every screen labels its answers as simulated. The real path is
/// <see cref="IpcEngineClient"/>; tests drive that one against the engine's own request handler.
/// </summary>
public sealed class SimulatedEngineClient(IReadOnlyList<SimulatedFix> fixes, IReadOnlyList<ChangeRecord> history, IReadOnlyDictionary<string, UndoOutcome> undo) : IEngineClient, IUndoDemo
{
    public EngineConnection Connection => EngineConnection.Simulated;

    public Task<EngineStatus> GetStatusAsync(CancellationToken ct) => Task.FromResult(new EngineStatus(DryRun: true, history, Truncated: false));

    public Task<PlanResult> PlanAsync(string batchId, IReadOnlyList<string> entryIds, IReadOnlyList<string> approvedEntryIds, CancellationToken ct)
    {
        var entries = entryIds.Select(id => fixes.FirstOrDefault(f => f.EntryId == id) is { } f
            ? new PlanEntry(id, approvedEntryIds.Contains(id) ? WireDisposition.Planned : WireDisposition.Refused,
                approvedEntryIds.Contains(id) ? "Preview only: nothing is changed." : "Needs your approval first.", [new PlanChange(f.Description, f.Current, f.Target, "preview")])
            : new PlanEntry(id, WireDisposition.Refused, "Unknown entry.", [])).ToList();
        return Task.FromResult(new PlanResult(DryRun: true, "Simulated engine (fixture data).", entries, [], false, null));
    }

    public Task<PlanResult> PlanStartupAsync(string batchId, IReadOnlyList<StartupSelection> selection, CancellationToken ct)
    {
        // Same order as the request; one preview line per token. Nothing is touched.
        var entries = selection.Select(s => fixes.FirstOrDefault(f => f.EntryId == s.EntryId) is { } f && StartupTargetToken.ScopeOf(s.Token) is not null
            ? new PlanEntry(s.EntryId, WireDisposition.Planned, "Preview only: nothing is changed.", [new PlanChange(f.Description, f.Current, f.Target, "preview")])
            : new PlanEntry(s.EntryId, WireDisposition.Refused, "Unknown entry.", [])).ToList();
        return Task.FromResult(new PlanResult(DryRun: true, "Simulated engine (fixture data).", entries, [], false, null));
    }

    public Task<SafeFixPlanResult> PlanSafeFixesAsync(string batchId, IReadOnlyList<WireMetricKind> actionableMetrics, CancellationToken ct)
    {
        if (actionableMetrics.Count == 0)
        {
            return Task.FromResult(new SafeFixPlanResult(
                DryRun: true,
                ModeReason: "Simulated engine (fixture data).",
                ManagedPcBanner: false,
                HealthyPcRuleApplied: true,
                Summary: "No safe changes recommended: measured metrics are healthy (healthy-PC rule).",
                Recommended: [],
                Plan: null));
        }

        // Only reversible startup fixture items qualify as simulated Safe-tier candidates when Boot is actionable.
        var matching = actionableMetrics.Contains(WireMetricKind.Boot)
            ? fixes.Where(f => f.EntryId.Contains("startup", StringComparison.OrdinalIgnoreCase)).ToList()
            : [];
        if (matching.Count == 0)
        {
            return Task.FromResult(new SafeFixPlanResult(
                DryRun: true,
                ModeReason: "Simulated engine (fixture data).",
                ManagedPcBanner: false,
                HealthyPcRuleApplied: false,
                Summary: "No safe changes are eligible on this PC.",
                Recommended: [],
                Plan: null));
        }

        var recommended = matching.Select(f => new SafeFixItem(f.EntryId, f.Description, "Simulated Safe-tier preview.")).ToList();
        var planEntries = matching.Select(f => new PlanEntry(
            f.EntryId, WireDisposition.Planned, "Preview only: nothing is changed.", [new PlanChange(f.Description, f.Current, f.Target, "preview")])).ToList();
        return Task.FromResult(new SafeFixPlanResult(
            DryRun: true,
            ModeReason: "Simulated engine (fixture data).",
            ManagedPcBanner: false,
            HealthyPcRuleApplied: false,
            Summary: $"{matching.Count} safe change(s) ready to preview in dry-run.",
            Recommended: recommended,
            Plan: new PlanResult(true, "Simulated engine (fixture data).", planEntries, [], false, null)));
    }

    public Task<UndoOutcome> UndoAsync(string changeId, bool restoreAnyway, CancellationToken ct) =>
        undo.TryGetValue(changeId, out var outcome)
            ? Task.FromResult(restoreAnyway && outcome.Verdict == WireUndoVerdict.Conflict ? outcome with { Verdict = WireUndoVerdict.Restore, State = WireChangeState.Reverted, Explanation = "Restored (simulated)." } : outcome)
            : throw new EngineUnavailableException(ErrorCode.UnknownTarget, "Unknown change.");

    public Task<RevertAllOutcome> PlanRevertAllAsync(string requestId, CancellationToken ct)
    {
        var eligible = history.Where(c => c.State is WireChangeState.Verified or WireChangeState.Conflict).Reverse().ToList();
        var items = eligible.Select(c =>
        {
            var u = undo.TryGetValue(c.ChangeId, out var o) ? o : new UndoOutcome(c.ChangeId, WireUndoVerdict.Restore, true, false, c.State, "Would restore (simulated).", null);
            return new RevertAllEntryOutcome(c.ChangeId, c.EntryId, u.Verdict, false, c.State, u.Explanation, u.Recommendation);
        }).ToList();
        var restored = items.Count(i => i.Verdict == WireUndoVerdict.Restore);
        var skipped = items.Count - restored;
        return Task.FromResult(new RevertAllOutcome(true, skipped == 0, restored, 0, skipped, 0, items));
    }

    public void Dispose() { }
}
