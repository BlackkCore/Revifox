using Revifox.Catalog;

namespace Revifox.Engine;

/// <summary>
/// One change to run: the catalog entry it came from, the index of the operation within that entry's apply step,
/// the operation, its reversibility, and an immutable snapshot of the established catalog dependency checks persisted
/// into the journal (<c>null</c> means dependency metadata is unestablished and fails closed on disabling restores).
/// </summary>
public sealed record ChangeSpec
{
    private readonly DependencyPolicy _dependencyPolicy;
    private readonly IReadOnlyList<DependencyCheck>? _dependencyChecks;

    public ChangeSpec(
        string EntryId,
        int OpIndex,
        Operation Operation,
        Reversibility Reversibility,
        IReadOnlyList<DependencyCheck>? DependencyChecks = null,
        string? TransactionId = null,
        int DecoderVersion = 1)
    {
        this.EntryId = EntryId;
        this.OpIndex = OpIndex;
        this.Operation = Operation;
        this.Reversibility = Reversibility;
        this.TransactionId = TransactionId;
        this.DecoderVersion = DecoderVersion;
        _dependencyPolicy = DependencyPolicy.From(DependencyChecks);
        _dependencyChecks = _dependencyPolicy.ToPersistedList();
    }

    public string EntryId { get; init; }
    public int OpIndex { get; init; }
    public Operation Operation { get; init; }
    public Reversibility Reversibility { get; init; }
    public string? TransactionId { get; init; }
    public int DecoderVersion { get; init; } = 1;
    internal IReadOnlyList<string> PrerequisiteEntryIds { get; init; } = [];

    public IReadOnlyList<DependencyCheck>? DependencyChecks
    {
        get => _dependencyChecks;
        init
        {
            _dependencyPolicy = DependencyPolicy.From(value);
            _dependencyChecks = _dependencyPolicy.ToPersistedList();
        }
    }

    internal DependencyPolicy DependencyPolicy => _dependencyPolicy;
}

public sealed record BatchResult(string BatchId, IReadOnlyList<JournalRow> Changes, bool Halted, string? HaltReason);

/// <summary>
/// Change runner enforcing durable journalling and conditional mutation contracts at the adapter boundary.
/// Applies the changes of one batch, each through the journal, in this exact order (every "write" is one durable commit that returns
/// before the next step; see <see cref="ChangeJournal"/>):
/// <code>
/// 1. write Planned for EVERY change of the batch (nothing has touched the world)
/// per change:
/// 2. Detect (read-only: the original state)
/// 3. write OriginalRecorded (original snapshot durable BEFORE anything is touched)
/// original == target? write NotApplied "already in desired state"; next change
/// applyGuard fails? write NotApplied "refused at apply time"; next change
/// 4. write Applying (durable BEFORE the adapter is asked to apply)
/// 5. adapter.Apply(op, precondition) [conditional on expected original state, identity, policy, and applyGuard at mutation boundary]
/// 6. write Applied
/// 7. adapter.Verify(op, original) [verifies target value AND unchanged image/policy]
/// 8. write Verified (verify failed: write VerifyFailed, then conditional conflict-aware rollback)
/// </code>
/// A failed precondition at Apply or RollBack refuses mutation without touching the target and records NotApplied or Conflict.
/// Only <see cref="SimulatedCrash"/> is never absorbed. Batch atomicity is not promised.
/// </summary>
public sealed class ChangeRunner(
    ChangeJournal journal,
    ISystemAdapter adapter,
    IKillPoints? kill = null,
    Func<ChangeSpec, StateSnapshot, string?>? applyGuard = null,
    Func<JournalRow, StateSnapshot, StateSnapshot, string?>? rollbackGuard = null,
    IDependencyProbe? dependencies = null)
{
    private readonly IKillPoints _kill = kill ?? NoKillPoints.Instance;

    public BatchResult Run(string batchId, IReadOnlyList<ChangeSpec> specs)
    {
        ArgumentNullException.ThrowIfNull(specs);
        var plannedSpecs = specs.ToArray();
        var ids = Plan(batchId, plannedSpecs);
        string? halted = null;
        for (var i = 0; i < plannedSpecs.Length && halted is null; i++) halted = RunChange(i, ids[i], plannedSpecs[i]);
        return new BatchResult(batchId, journal.Changes(batchId), halted is not null, halted);
    }

    internal string[] Plan(string batchId, IReadOnlyList<ChangeSpec> plannedSpecs)
    {
        if (plannedSpecs.Count == 0) throw new ArgumentException("A batch needs at least one change.", nameof(plannedSpecs));
        var targets = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in plannedSpecs)
        {
            if (OperationInfo.Validate(s.Operation) is { } bad) throw new ArgumentException("Operation rejected at plan time: " + bad, nameof(plannedSpecs));
            // two changes on one target would make the second "original" the first change's target
            if (!targets.Add(OperationInfo.KindOf(s.Operation) + ":" + OperationInfo.TargetOf(s.Operation)))
                throw new ArgumentException("Two changes in one batch target the same item.", nameof(plannedSpecs));
        }

        var ids = new string[plannedSpecs.Count];
        var plannedByEntry = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var prerequisitesById = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        var existing = journal.Changes().Where(row => row.State is ChangeState.Verified or ChangeState.Conflict)
            .ToLookup(row => (row.Target.Kind, row.Target.Target, row.Account ?? ChangeOwner.Machine), row => row.ChangeId);
        for (var i = 0; i < plannedSpecs.Count; i++)
        {
            var s = plannedSpecs[i];
            var account = ChangeOwner.Of(adapter, s.Operation);
            if (!plannedByEntry.TryGetValue(s.EntryId, out var own))
                plannedByEntry[s.EntryId] = own = [];
            var directPrerequisites = s.PrerequisiteEntryIds.SelectMany(id => plannedByEntry[id]).Concat(own);
            var prerequisites = directPrerequisites.SelectMany(id => prerequisitesById[id].Append(id))
                .Distinct(StringComparer.Ordinal).ToList();
            var targetName = adapter.RecordedTargetName(s.Operation);
            if (targetName is not null) adapter.RecallTargetName(s.Operation, targetName);
            ids[i] = Write(i, Step.Plan, () => journal.Plan(
                batchId, i, s.EntryId, s.OpIndex, s.Operation, s.Reversibility,
                s.DependencyPolicy.ToPersistedList(), account,
                transactionId: s.TransactionId, decoderVersion: s.DecoderVersion, prerequisiteChangeIds: prerequisites, targetName: targetName)).ChangeId;
            own.Add(ids[i]);
            // If this operation is already satisfied, a previous active change may still be its prerequisite.
            prerequisitesById.Add(ids[i], prerequisites.Concat(existing[(OperationInfo.KindOf(s.Operation), OperationInfo.TargetOf(s.Operation), account)]).ToList());
        }

        return ids;
    }

    /// <summary>Returns null to continue with the next change, or the reason the batch halts.</summary>
    private string? RunChange(int i, string changeId, ChangeSpec spec)
    {
        var op = spec.Operation;
        var target = OperationInfo.TargetSnapshot(op);

        if (!TryDetect(i, Step.DetectOriginal, op, out var detected, out var why)) return "could not read the original state: " + why;
        var original = detected!;
        Write(i, Step.RecordOriginal, () => journal.RecordOriginal(changeId, original));
        if (Vocabulary.MatchesLogicalTarget(original, target))
        {
            Write(i, Step.MarkNotApplied, () => journal.Transition(changeId, ChangeState.NotApplied, "already in desired state"));
            return null;
        }

        // Apply-time refusal (policy, dependency, authorization, an earlier operation of the entry failed): original is durable, nothing touched.
        if (applyGuard?.Invoke(spec, original) is { } refusal)
        {
            Write(i, Step.MarkNotApplied, () => journal.Transition(changeId, ChangeState.NotApplied, "refused at apply time: " + refusal));
            return null;
        }

        Write(i, Step.MarkApplying, () => journal.Transition(changeId, ChangeState.Applying));
        var applyPrecondition = MutationPrecondition.Expecting(
            original,
            authorizationCheck: applyGuard is null ? null : live => applyGuard(spec, live));
        var apply = Call(i, Step.Apply, () => adapter.Apply(op, applyPrecondition));
        if (!apply.IsOk) return AfterFailedApply(i, changeId, op, original, apply);

        Write(i, Step.MarkApplied, () => journal.Transition(changeId, ChangeState.Applied));
        var verify = Call(i, Step.Verify, () => adapter.Verify(op, original));
        if (verify.IsOk)
        {
            //: persist the authenticated byte-exact post-apply native state when Verify observed it.
            Write(i, Step.MarkVerified, () => journal.Transition(changeId, ChangeState.Verified, observed: verify.Observed));
            return null;
        }

        Write(i, Step.MarkVerifyFailed, () => journal.Transition(changeId, ChangeState.VerifyFailed, "verification failed: " + verify.Reason));
        RollBack(i, changeId, spec, original, target);
        return null; // independent changes continue
    }

    private string? AfterFailedApply(int i, string changeId, Operation op, StateSnapshot original, AdapterResult apply)
    {
        var reason = $"{apply.Outcome}: {apply.Reason}";
        if (apply.Outcome == AdapterOutcome.PreconditionFailed)
        {
            var observed = apply.Observed;
            if (observed is null && !TryDetect(i, Step.DetectForRollback, op, out observed, out _))
                return "apply precondition failed (" + reason + ") and the state could not be re-read; left as journalled for recovery";

            var fpChanges = Fingerprints.Changed(original.Fingerprint, observed!.Fingerprint);
            var replaced = fpChanges.Any(c => c.Name == Fingerprints.Image);
            var policy = Fingerprints.IsPolicyControlled(observed.Fingerprint);
            if (!replaced && fpChanges.Count == 0 && !policy && observed.SameState(original))
            {
                Write(i, Step.MarkNotApplied, () => journal.Transition(changeId, ChangeState.NotApplied, "refused at mutation boundary: " + apply.Reason, observed));
            }
            else
            {
                Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "refused at mutation boundary: " + apply.Reason, observed));
            }
            return "apply refused at mutation boundary: " + apply.Reason;
        }

        if (!TryDetect(i, Step.DetectForRollback, op, out var now, out _)) return "apply failed (" + reason + ") and the state could not be re-read; left as journalled for recovery";
        var replacedAfter = Fingerprints.Changed(original.Fingerprint, now!.Fingerprint).Any(c => c.Name == Fingerprints.Image);
        if (!replacedAfter && now.SameState(original)) Write(i, Step.MarkNotApplied, () => journal.Transition(changeId, ChangeState.NotApplied, "apply failed: " + reason));
        else Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, replacedAfter ? "apply failed and target was replaced: " + reason : "apply failed part-way: " + reason, now));
        return "apply failed: " + reason;
    }

    /// <summary>
    /// Conflict-aware rollback to the JOURNALLED original (never a catalog value): enforces integrity-checked persisted
    /// policy, target existence, fingerprint identity, policy restrictions, rollback guard, expected current state,
    /// attack-surface caps, restore-direction dependency safety, AND conditional mutation preconditions at the adapter boundary.
    /// Whenever safe rollback cannot be established, preserves the current state and records an explicit <see cref="ChangeState.Conflict"/>.
    /// </summary>
    private void RollBack(int i, string changeId, ChangeSpec spec, StateSnapshot original, StateSnapshot target)
    {
        if (spec.Reversibility == Reversibility.NotReversible) return; // stays VerifyFailed: the user decides
        if (!TryDetect(i, Step.DetectForRollback, spec.Operation, out var now, out _)) return;

        // Load the integrity-checked persisted journal row captured at planning as the un-weakenable policy minimum.
        var integrity = journal.Recheck();
        if (!integrity.Ok) throw new JournalTamperedException(integrity.Reason);
        var persistedRow = journal.Get(changeId) ?? throw new KeyNotFoundException("No such change: " + changeId);

        // 1. Target existence, identity/fingerprint, and policy checks via single authoritative inspector.
        var inspection = EngineAuthorization.InspectTarget(spec.Operation, now!, original.Fingerprint, targets: null);
        if (inspection.Gone)
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback refused: target no longer exists", now));
            return;
        }
        if (inspection.Replaced)
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback refused: target was replaced (fingerprint changed)", now));
            return;
        }
        if (inspection.PolicyControlled)
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback refused: now controlled by organizational policy", now));
            return;
        }
        if (inspection.DependencyDrift is not null)
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict,
                "rollback refused: target fingerprint changed (" + inspection.DependencyDrift + ")", now));
            return;
        }

        // 2. Resolve effective restore target & attack-surface cap via single authoritative resolver.
        var resolved = EngineAuthorization.ResolveRestoreTarget(spec.Operation, original);
        if (resolved.ProblemReason is not null)
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback refused: " + resolved.ProblemReason, now));
            return;
        }
        if (resolved.WithheldReason is not null)
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback refused: remote-access item is never re-enabled automatically", now));
            return;
        }
        var restore = resolved.EffectiveRestore!;

        // 3. Single authoritative rollback authorization evaluated BOTH upfront AND atomically at the mutation boundary.
        string? EvaluateEffectiveRollback(StateSnapshot live)
        {
            var liveCheck = EngineAuthorization.InspectTarget(spec.Operation, live, original.Fingerprint, targets: null);
            if (liveCheck.Gone) return "target no longer exists";
            if (liveCheck.Replaced) return "target was replaced (fingerprint changed)";
            if (liveCheck.PolicyControlled) return "now controlled by organizational policy";
            if (liveCheck.DependencyDrift is not null) return "target fingerprint changed (" + liveCheck.DependencyDrift + ")";

            if (rollbackGuard?.Invoke(persistedRow, live, restore) is { } gRefusal)
                return gRefusal;

            var restoreDep = EngineAuthorization.EvaluatePersistedRestore(persistedRow, restore, spec.DependencyPolicy, dependencies);
            if (restoreDep.Verdict != DependencyVerdict.Ok)
                return restoreDep.Reason;
            return null;
        }

        // 4. Expected current state check (never overwrite an intervening change; refuse policy/guard failures before assuming RolledBack).
        if (now!.SameState(original))
        {
            if (rollbackGuard?.Invoke(persistedRow, now, restore) is { } guardRefusal)
            {
                Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback refused: " + guardRefusal, now));
                return;
            }
            Write(i, Step.MarkRolledBack, () => journal.Transition(changeId, ChangeState.RolledBack, "already at the original value"));
            return;
        }
        if (!now.SameState(target))
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "changed again after verification failed", now));
            return;
        }

        if (EvaluateEffectiveRollback(now) is { } effectiveRefusal)
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback refused: " + effectiveRefusal, now));
            return;
        }

        var rollbackPrecondition = MutationPrecondition.Expecting(
            now,
            authorizationCheck: EvaluateEffectiveRollback);
        var undo = Call(i, Step.Undo, () => adapter.Undo(spec.Operation, restore, rollbackPrecondition));
        if (undo.Outcome == AdapterOutcome.PreconditionFailed)
        {
            Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback refused at mutation boundary: " + undo.Reason, undo.Observed ?? now));
            return;
        }
        if (!undo.IsOk) return; // NotApplicable or failed: stays VerifyFailed
        if (!TryDetect(i, Step.DetectAfterUndo, spec.Operation, out var after, out _)) return;
        if (after!.SameState(restore)) Write(i, Step.MarkRolledBack, () => journal.Transition(changeId, ChangeState.RolledBack, "rolled back after failed verification"));
        else Write(i, Step.MarkConflict, () => journal.Transition(changeId, ChangeState.Conflict, "rollback did not restore the original", after));
    }

    // ------------------------------------------------------------ boundaries

    private JournalRow Write(int i, Step step, Func<JournalRow> write)
    {
        _kill.Reached(new(i, step, Phase.Before));
        journal.BeforeCommit = () => _kill.Reached(new(i, step, Phase.Mid));
        JournalRow row;
        try { row = write(); }
        finally { journal.BeforeCommit = null; }
        _kill.Reached(new(i, step, Phase.After));
        return row;
    }

    private AdapterResult Call(int i, Step step, Func<AdapterResult> call)
    {
        _kill.Reached(new(i, step, Phase.Before));
        AdapterResult result;
        try { result = call(); }
        catch (Exception ex) when (ex is not SimulatedCrash) { result = AdapterResult.Failed("adapter threw: " + ex.Message); }
        _kill.Reached(new(i, step, Phase.After));
        return result;
    }

    private bool TryDetect(int i, Step step, Operation op, out StateSnapshot? snapshot, out string why)
    {
        _kill.Reached(new(i, step, Phase.Before));
        snapshot = null;
        why = "";
        try { snapshot = adapter.Detect(op); }
        catch (Exception ex) when (ex is not SimulatedCrash) { why = ex.Message; }
        _kill.Reached(new(i, step, Phase.After));
        return snapshot is not null;
    }
}
