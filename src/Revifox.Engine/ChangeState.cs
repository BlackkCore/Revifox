namespace Revifox.Engine;

/// <summary>
/// Durable per-change states. Happy path: Planned, OriginalRecorded, Applying, Applied, Verified.
/// Side exits: VerifyFailed then RolledBack; Conflict (needs the user); NotApplied (nothing changed).
/// Undo outcomes (written by <c>UndoService</c> from Verified or Conflict): Reverted (the original is back, or it already was),
/// NoLongerApplicable (the service/app is gone or replaced; never recreated), Kept (the user decided to keep the current value after a conflict).
/// There is deliberately no in-flight "undoing" state: undo re-detects the world first, so repeating it after a crash is idempotent.
/// </summary>
public enum ChangeState { Planned, OriginalRecorded, Applying, Applied, Verified, VerifyFailed, RolledBack, Conflict, NotApplied, Reverted, NoLongerApplicable, Kept, Undoing }

public static class ChangeStates
{
    /// <summary>
    /// The complete legal-edge table. Besides the runner's own edges it holds the RECOVERY edges (table): a change found
    /// in OriginalRecorded/Applying/Applied may be resolved straight to NotApplied, Verified, VerifyFailed or Conflict by re-detecting the
    /// world. Planned never moves by itself: only the runner (to OriginalRecorded) or the user declining (NotApplied).
    /// The UNDO edges leave Verified and Conflict: a change that was applied can later be Reverted, found NoLongerApplicable,
    /// or turn out to be in Conflict with what the world holds now; a Conflict can be resolved (Reverted by "restore anyway", NoLongerApplicable,
    /// or Kept). Other terminal states have no edges.
    /// </summary>
    private static readonly Dictionary<ChangeState, ChangeState[]> Edges = new()
    {
        [ChangeState.Planned] = [ChangeState.OriginalRecorded, ChangeState.NotApplied],
        [ChangeState.OriginalRecorded] = [ChangeState.Applying, ChangeState.NotApplied, ChangeState.Verified, ChangeState.VerifyFailed, ChangeState.Conflict],
        [ChangeState.Applying] = [ChangeState.Applied, ChangeState.NotApplied, ChangeState.Verified, ChangeState.VerifyFailed, ChangeState.Conflict],
        [ChangeState.Applied] = [ChangeState.Verified, ChangeState.VerifyFailed, ChangeState.NotApplied, ChangeState.Conflict],
        [ChangeState.VerifyFailed] = [ChangeState.RolledBack, ChangeState.Conflict],
        [ChangeState.Verified] = [ChangeState.Undoing, ChangeState.Reverted, ChangeState.Conflict, ChangeState.NoLongerApplicable],
        [ChangeState.RolledBack] = [],
        [ChangeState.Conflict] = [ChangeState.Undoing, ChangeState.Reverted, ChangeState.NoLongerApplicable, ChangeState.Kept],
        [ChangeState.Undoing] = [ChangeState.Reverted, ChangeState.Conflict, ChangeState.NoLongerApplicable, ChangeState.Verified],
        [ChangeState.NotApplied] = [],
        [ChangeState.Reverted] = [],
        [ChangeState.NoLongerApplicable] = [],
        [ChangeState.Kept] = [],
    };

    public static bool CanTransition(ChangeState from, ChangeState to) => Edges.TryGetValue(from, out var next) && next.Contains(to);

    /// <summary>Done: nothing left for Recovery to decide (Verified can still be undone later, but that is the user's call, not recovery's).</summary>
    public static bool IsTerminal(ChangeState s) =>
        s is ChangeState.Verified or ChangeState.RolledBack or ChangeState.NotApplied or ChangeState.Reverted or ChangeState.NoLongerApplicable or ChangeState.Kept;

    /// <summary>States whose truth must be re-derived from the world after a restart (Planned is reported as interrupted instead; Conflict already waits for the user).</summary>
    public static bool NeedsRecovery(ChangeState s) => s is ChangeState.OriginalRecorded or ChangeState.Applying or ChangeState.Applied or ChangeState.VerifyFailed or ChangeState.Undoing;
}

/// <summary>An attempt at a transition the table does not allow.</summary>
public sealed class IllegalTransitionException(ChangeState from, ChangeState to)
    : InvalidOperationException($"Illegal journal transition {from} -> {to}.");
