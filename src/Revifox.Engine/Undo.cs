using Revifox.Catalog;

namespace Revifox.Engine;

/// <summary>
/// What a change depended on, as one opaque string with a documented convention: comma-separated components <c>name:value</c>, for example
/// <c>image:a1,policy:none,deps:printers=0</c> (no '|', see <see cref="StateSnapshot"/>). Components the undo logic understands:
/// <c>image</c> (the service/app binary: a change means it was replaced), <c>policy</c> (<c>none</c> or the name of the controlling policy: anything
/// else means organizational policy owns the setting), and any other component (<c>deps</c> and so on: a dependency changed, undo is recommended).
/// "-" means no fingerprint. A fingerprint is never part of <see cref="StateSnapshot.SameState"/>.
/// </summary>
public static class Fingerprints
{
    public const string Image = "image";
    public const string Policy = "policy";

    public static IReadOnlyDictionary<string, string> Parse(string? fingerprint)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(fingerprint) || fingerprint == StateSnapshot.NoFingerprint) return map;
        foreach (var part in fingerprint.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            var i = part.IndexOf(':');
            if (i < 0) map[part] = "";
            else map[part[..i]] = part[(i + 1)..];
        }
        return map;
    }

    /// <summary>Components whose value differs (a missing component counts as a different value), ordered by name.</summary>
    public static IReadOnlyList<(string Name, string? Was, string? Now)> Changed(string? was, string? now)
    {
        var a = Parse(was);
        var b = Parse(now);
        return a.Keys.Union(b.Keys, StringComparer.Ordinal).Order(StringComparer.Ordinal)
            .Select(k => (k, a.GetValueOrDefault(k), b.GetValueOrDefault(k)))
            .Where(c => c.Item2 != c.Item3).ToList();
    }

    /// <summary>Fails closed: a policy component with any value but "none" (including an empty one) is policy control.</summary>
    public static bool IsPolicyControlled(string? fingerprint) => Parse(fingerprint).TryGetValue(Policy, out var v) && v != "none";
}

/// <summary>verdicts. <see cref="Restore"/> also covers "dependency changed: undo recommended" (see <see cref="UndoResult.Recommendation"/>).</summary>
public enum UndoVerdict { Restore, AlreadyReverted, Conflict, NoLongerApplicable, PolicyControlled, Withheld, NotReversible, NotUndoable, Failed }

/// <summary>
/// <see cref="DryRun"/> is true by default, like the executor: undo changes the system, so by default it only assesses. <see cref="RestoreAnyway"/>
/// is the explicit Advanced-mode override and applies to a conflict ONLY (never to policy control, removed/replaced items, or the attack-surface cap).
/// <see cref="CatalogUndoHint"/> is a declarative hint only: it is compared and reported, never applied.
/// </summary>
public sealed record UndoOptions
{
    public bool DryRun { get; init; } = true;
    public bool RestoreAnyway { get; init; }
    public Operation? CatalogUndoHint { get; init; }

    /// <summary>Optional guard enforced at rollback time and at the mutation boundary (policy, managed PC, enumeration, dependencies).</summary>
    public Func<JournalRow, StateSnapshot, string?>? RollbackGuard { get; init; }

    /// <summary>When true (automatic entry rollback), a changed dependency fingerprint refuses automatic rollback as a conflict.</summary>
    public bool RefuseOnDependencyChange { get; init; }

    /// <summary>When true (automatic entry rollback), a policy refusal is recorded as an explicit Conflict in the journal.</summary>
    public bool RecordRefusalAsConflict { get; init; }

    /// <summary>Optional catalog-declared dependency checks to enforce when the effective restore state is disabling.</summary>
    public IReadOnlyList<DependencyCheck>? DependencyChecks { get; init; }

    /// <summary>Optional dependency probe overriding the service-level probe for restore-direction dependency checks.</summary>
    public IDependencyProbe? Dependencies { get; init; }

    /// <summary>
    /// Optional reverse dependency graph. When provided, standalone Undo of a prerequisite
    /// whose dependent is still active is blocked without modifying the system.
    /// </summary>
    public UndoDependencyGraph? DependencyGraph { get; init; }

    /// <summary>Consumed single-use protected authorization transaction ID persisted on live Undo/Revert mutations.</summary>
    public string? AuthorizationTransactionId { get; init; }

    /// <summary>Decoder version stamped alongside <see cref="AuthorizationTransactionId"/>.</summary>
    public int AuthorizationDecoderVersion { get; init; } = ChangeJournal.CurrentDecoderVersion;

    public static UndoOptions Live { get; } = new() { DryRun = false };
}

public sealed record UndoResult(
    string ChangeId, UndoVerdict Verdict, bool DryRun, bool WorldChanged, ChangeState State,
    string Explanation, string? Recommendation, string? IgnoredCatalogHint);

public sealed record UninstallRevertReport(IReadOnlyList<UndoResult> Results, bool Clean, IReadOnlyList<string> LeftAsIs);

public enum ReApplyOutcome
{
    ReApplied, StillApplied, Conflict, NoLongerApplicable, PolicyControlled, DependencyChanged,
    NotApplicable, Failed, Revoked, ManagedPc, PreflightFailed, Incompatible, Unvalidated,
    UntrustedCatalog, StaleCatalog,
}

public sealed record ReApplyResult(string ChangeId, ReApplyOutcome Outcome, bool DryRun, string Explanation, string? NewChangeId, ChangeState? NewState);

/// <summary>
/// Conflict-aware undo and verified-catalog stay-fixed re-apply.
/// JOURNAL-DRIVEN: the engine restores the JOURNALLED original, decoded from the journal with the same strict codec
/// as Recovery, never a catalog undo value; a catalog hint that differs (or is more permissive) is ignored and reported.
/// All mutations pass an explicit <see cref="MutationPrecondition"/> to <see cref="ISystemAdapter"/> so intervening target identity,
/// state, policy, dependency, or authorization changes are refused at the mutation boundary without touching the target.
/// </summary>
public sealed class UndoService(
    ChangeJournal journal,
    ISystemAdapter adapter,
    IKillPoints? kill = null,
    ITargetEnumerator? targets = null,
    byte[]? pinnedRootPublicKey = null,
    IDependencyProbe? dependencies = null)
{
    private readonly IKillPoints _kill = kill ?? NoKillPoints.Instance;
    private readonly byte[]? _pinnedRootPublicKey = pinnedRootPublicKey is { Length: > 0 } key ? (byte[])key.Clone() : null;

    private void Reach(Step step, Phase phase) => _kill.Reached(new(0, step, phase));

    /// <summary>One durable journal write with the same Before / Mid / After kill boundaries the runner has (Mid = inside the SQLite transaction).</summary>
    private JournalRow Commit(string changeId, ChangeState to, string note = "", StateSnapshot? observed = null, string? authTxId = null, int authDecVersion = ChangeJournal.CurrentDecoderVersion) =>
        CommitStep(Step.UndoWrite, changeId, to, note, observed, authTxId, authDecVersion);

    private JournalRow CommitStep(Step step, string changeId, ChangeState to, string note = "", StateSnapshot? observed = null, string? authTxId = null, int authDecVersion = ChangeJournal.CurrentDecoderVersion)
    {
        Reach(step, Phase.Before);
        journal.BeforeCommit = () => Reach(step, Phase.Mid);
        JournalRow row;
        try { row = journal.Transition(changeId, to, note, observed, authTxId, authDecVersion); }
        finally { journal.BeforeCommit = null; }
        Reach(step, Phase.After);
        return row;
    }

    private sealed record Assessment(UndoVerdict Verdict, string Explanation, StateSnapshot? Restore, string? Recommendation, string? IgnoredHint,
        JournalRow Row, Operation? Op, StateSnapshot? Observed, bool DependencyBlocked = false, StateSnapshot? ExpectedCurrent = null);

    // ---------------------------------------------------------------- single undo

    public UndoResult Undo(string changeId, UndoOptions? options = null)
    {
        options ??= new UndoOptions();
        // Snapshot caller-owned additional dependency checks immediately so mutating a caller list cannot weaken boundary checks.
        DependencyPolicy additionalChecks;
        try { additionalChecks = DependencyPolicy.From(options.DependencyChecks); }
        catch (ArgumentException ex)
        {
            var r = Load(changeId);
            return Result(r, UndoVerdict.NotUndoable, options, false, "invalid dependency check configuration: " + ex.Message, null, null);
        }

        var row = Load(changeId);
        if (!options.DryRun && adapter is RealAdapterUnavailable)
            return Result(row, UndoVerdict.NotUndoable, options, false, "the real adapter is not available in this build; nothing was changed", null, null);
        var a = Assess(row, options, additionalChecks);
        if (a.Verdict != UndoVerdict.Restore || options.DryRun)
        {
            if (!options.DryRun) RecordNonRestore(a, options);
            return Result(row, a.Verdict, options, false, a.Explanation, a.Recommendation, a.IgnoredHint);
        }
        return Restore(a, options, additionalChecks);
    }

    /// <summary>A conflict or "no longer applicable" finding is journalled so the UI keeps showing it; everything else leaves the journal alone.</summary>
    private void RecordNonRestore(Assessment a, UndoOptions options)
    {
        if (a.DependencyBlocked) return; // blocked solely by an active dependent: leave the prerequisite intact as Verified
        var to = a.Verdict switch
        {
            UndoVerdict.Conflict when a.Row.State == ChangeState.Verified => ChangeState.Conflict,
            UndoVerdict.PolicyControlled when options.RecordRefusalAsConflict && a.Row.State == ChangeState.Verified => ChangeState.Conflict,
            UndoVerdict.NoLongerApplicable => ChangeState.NoLongerApplicable,
            UndoVerdict.AlreadyReverted => ChangeState.Reverted,
            _ => (ChangeState?)null,
        };
        if (to is not null) Commit(a.Row.ChangeId, to.Value, Note(a.Explanation), to == ChangeState.Conflict ? a.Observed : null, options.AuthorizationTransactionId, options.AuthorizationDecoderVersion);
    }

    private UndoResult Restore(Assessment a, UndoOptions options, DependencyPolicy additionalChecks)
    {
        var row = a.Row;
        var priorState = row.State;
        var op = a.Op!;
        var restore = a.Restore!;
        var target = row.Target;
        //: compare rollback preconditions against the recorded authenticated post-apply state
        // (unless the user explicitly authorized RestoreAnyway over a conflict).
        var expectedCurrent = a.ExpectedCurrent ?? a.Observed!;
        var recordedPostApply = FindRecordedPostApply(row);

        // persist durable Undoing state and consumed authorization binding BEFORE touching Windows so any mid-undo crash
        // reconciles cleanly without needing an active catalog.
        row = CommitStep(Step.MarkUndoing, row.ChangeId, ChangeState.Undoing, Note("starting undo"), authTxId: options.AuthorizationTransactionId, authDecVersion: options.AuthorizationDecoderVersion);

        string? UndoBoundaryGuard(StateSnapshot live)
        {
            var check = EngineAuthorization.InspectTarget(op, live, row.Fingerprint, targets);
            if (check.Gone) return "the item no longer exists, so there is nothing to undo; it is never recreated";
            if (check.Replaced) return "the item was replaced after the change (its fingerprint changed), so the undo no longer applies";
            if (check.NotEnumerated) return "the target is no longer enumerated by the engine, so the undo no longer applies";
            if (check.PolicyControlled) return "this setting is now controlled by organizational policy; it is never overridden";
            if (options.RollbackGuard?.Invoke(row, live) is { } guardRefusal)
                return "rollback refused: " + guardRefusal;
            if (options.RefuseOnDependencyChange && check.DependencyDrift is not null)
                return "rollback refused because a dependency changed: " + check.DependencyDrift;
            var depProbe = options.Dependencies ?? dependencies;
            var restoreDep = EngineAuthorization.EvaluatePersistedRestore(row, restore, additionalChecks, depProbe);
            if (restoreDep.Verdict != DependencyVerdict.Ok)
                return restoreDep.Reason;
            return null;
        }

        var precondition = MutationPrecondition.Expecting(expectedCurrent, UndoBoundaryGuard);
        AdapterResult undo;
        Reach(Step.UndoRestore, Phase.Before);
        try { undo = adapter.Undo(op, restore, precondition); }
        catch (Exception ex) when (ex is not SimulatedCrash) { undo = AdapterResult.Failed("adapter threw: " + ex.Message); }
        Reach(Step.UndoRestore, Phase.After);
        if (undo.IsOk) Reach(Step.UndoRestoreSucceeded, Phase.After);

        if (undo.Outcome == AdapterOutcome.PreconditionFailed)
        {
            var live = undo.Observed ?? expectedCurrent;
            var check = EngineAuthorization.InspectTarget(op, live, row.Fingerprint, targets);
            if (check.PolicyControlled || undo.Reason.Contains("policy", StringComparison.OrdinalIgnoreCase))
            {
                if (options.RecordRefusalAsConflict && priorState == ChangeState.Verified)
                    Commit(row.ChangeId, ChangeState.Conflict, Note(undo.Reason), live);
                else
                    Commit(row.ChangeId, priorState, Note(undo.Reason));
                return Result(row, UndoVerdict.PolicyControlled, options, false, undo.Reason, null, a.IgnoredHint);
            }
            if (check.Gone || check.Replaced || check.NotEnumerated)
            {
                Commit(row.ChangeId, ChangeState.NoLongerApplicable, Note(undo.Reason));
                return Result(row, UndoVerdict.NoLongerApplicable, options, false, undo.Reason, null, a.IgnoredHint);
            }
            if (row.Original is not null && Vocabulary.MatchesStartupRestore(live, row.Original))
            {
                Commit(row.ChangeId, ChangeState.Reverted, Note("the value already became the original before undo"));
                return Result(row, UndoVerdict.AlreadyReverted, options, false, "the value already became the original before undo", null, a.IgnoredHint);
            }
            Commit(row.ChangeId, ChangeState.Conflict, Note(undo.Reason), live);
            return Result(row, UndoVerdict.Conflict, options, false, undo.Reason, null, a.IgnoredHint);
        }

        StateSnapshot? after;
        Reach(Step.UndoDetectAfter, Phase.Before);
        try { after = adapter.Detect(op); }
        catch (Exception ex) when (ex is not SimulatedCrash) { after = null; }
        Reach(Step.UndoDetectAfter, Phase.After);

        if (after is not null && Vocabulary.MatchesStartupRestore(after, restore))
        {
            Commit(row.ChangeId, ChangeState.Reverted, Note(a.Explanation), authTxId: options.AuthorizationTransactionId, authDecVersion: options.AuthorizationDecoderVersion);
            return Result(row, UndoVerdict.Restore, options, true, a.Explanation, a.Recommendation, a.IgnoredHint);
        }
        if (undo.Outcome == AdapterOutcome.NotApplicable)
        {
            var why = "no longer applicable: " + undo.Reason;
            Commit(row.ChangeId, ChangeState.NoLongerApplicable, Note(why));
            return Result(row, UndoVerdict.NoLongerApplicable, options, false, why, null, a.IgnoredHint);
        }
        if (after is null || (recordedPostApply is not null ? after.SameState(recordedPostApply) : Vocabulary.MatchesLogicalTarget(after, target)))
        {
            // Target did not change; return row from Undoing back to its prior state so it is not stuck in flight.
            Commit(row.ChangeId, priorState, Note("the undo did not take effect (" + undo.Reason + ")"));
            return Result(row, UndoVerdict.Failed, options, false, "the undo did not take effect (" + undo.Reason + "); nothing changed, try again", null, a.IgnoredHint);
        }
        var conflict = $"the undo did not restore the original: the system now holds {after.Value}";
        Commit(row.ChangeId, ChangeState.Conflict, Note(conflict), after);
        return Result(row, UndoVerdict.Conflict, options, true, conflict, null, a.IgnoredHint);
    }

    /// <summary>
    /// The user decided to keep the current value ("default keep current" made explicit): the change stops asking. Accepted for a conflict and for a
    /// change the engine could not resolve (it cannot be read); nothing on the system is touched and the journalled original is kept.
    /// </summary>
    public UndoResult KeepCurrent(string changeId, string? authorizationTransactionId = null, int authorizationDecoderVersion = ChangeJournal.CurrentDecoderVersion)
    {
        var row = Load(changeId);
        if (ChangeOwner.IsAnotherAccounts(row, adapter))
            return Result(row, UndoVerdict.NotUndoable, new UndoOptions(), false, ChangeOwner.OtherAccountReason, null, null);
        if (ChangeStates.NeedsRecovery(row.State))
            row = Commit(changeId, ChangeState.Conflict, "the user chose to keep the current value before the change could be checked", authTxId: authorizationTransactionId, authDecVersion: authorizationDecoderVersion);
        if (row.State != ChangeState.Conflict)
            return Result(row, UndoVerdict.NotUndoable, new UndoOptions(), false, $"only a change in conflict can be kept as it is (this one is {row.State})", null, null);
        Commit(row.ChangeId, ChangeState.Kept, "the user kept the current value", authTxId: authorizationTransactionId, authDecVersion: authorizationDecoderVersion);
        return Result(row, UndoVerdict.Conflict, UndoOptions.Live, false, "kept the current value as you decided; nothing was changed", null, null);
    }

    // ---------------------------------------------------------------- reverse-dependency chain & revert all / uninstall

    /// <summary>
    /// Executes an authorized reverse-dependency undo for <paramref name="requestedChangeIds"/>.
    /// Blocks standalone undo of prerequisites (e.g. A or A+B when C depends on B), offers the full reverse
    /// chain (C→B→A), executes in strict reverse dependency order, preserves external edits, and halts
    /// prerequisites if a dependent could not be cleanly reverted.
    /// </summary>
    public DependencyUndoReport UndoWithDependencies(
        IReadOnlyList<string> requestedChangeIds,
        UndoDependencyGraph dependencyGraph,
        UndoOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(requestedChangeIds);
        ArgumentNullException.ThrowIfNull(dependencyGraph);
        options ??= new UndoOptions();

        journal.Recheck();
        journal.EnsureIntact();

        var activeRows = ActiveRowsForCurrentAccount();
        var plan = dependencyGraph.PlanReverseUndo(requestedChangeIds, activeRows);
        if (plan.HasCycle || plan.IsBlockedByDependents)
        {
            return new DependencyUndoReport(
                Blocked: true,
                BlockingChangeIds: plan.BlockingDependents,
                OfferedReverseChain: plan.SuggestedFullReverseChain,
                Results: [],
                Explanation: plan.Reason);
        }

        var results = new List<UndoResult>(plan.OrderedExecutionChain.Count);
        var blockedPrereqs = new HashSet<string>(StringComparer.Ordinal);
        var stepOptions = options with { DependencyGraph = null }; // order already validated and enforced below

        foreach (var id in plan.OrderedExecutionChain)
        {
            if (blockedPrereqs.Contains(id))
            {
                var row = Load(id);
                results.Add(Result(row, UndoVerdict.Conflict, options, false,
                    "Skipped undo because a dependent change in the reverse chain could not be reverted (preserving external state).", null, null));
                continue;
            }

            var res = Undo(id, stepOptions);
            results.Add(res);
            var settledCleanly = res.Verdict is UndoVerdict.Restore or UndoVerdict.AlreadyReverted or UndoVerdict.NoLongerApplicable;
            if (!settledCleanly)
            {
                foreach (var prereq in dependencyGraph.GetPrerequisites(id, activeRows))
                    blockedPrereqs.Add(prereq);
            }
        }

        var allClean = results.All(r => r.Verdict is UndoVerdict.Restore or UndoVerdict.AlreadyReverted or UndoVerdict.NoLongerApplicable);
        return new DependencyUndoReport(
            Blocked: false,
            BlockingChangeIds: [],
            OfferedReverseChain: plan.OrderedExecutionChain,
            Results: results,
            Explanation: allClean
                ? $"Completed reverse-dependency undo of {results.Count} change(s)."
                : "Reverse-dependency undo stopped on conflict/failure to preserve external changes.");
    }

    private List<JournalRow> ActiveRowsForCurrentAccount() =>
        journal.Changes()
            .Where(r => r.State is ChangeState.Verified or ChangeState.Conflict && !ChangeOwner.IsAnotherAccounts(r, adapter))
            .ToList();

    /// <summary>Undoes every Verified or Conflict change, in reverse dependency order (or NEWEST FIRST when no graph is provided), never with "restore anyway".</summary>
    public IReadOnlyList<UndoResult> RevertAll(bool dryRun = true, UndoDependencyGraph? dependencyGraph = null)
    {
        journal.Recheck();
        journal.EnsureIntact();
        var allActive = journal.Changes().Where(r => r.State is ChangeState.Verified or ChangeState.Conflict).ToList();
        if (dependencyGraph is null)
        {
            var ids = allActive.Select(r => r.ChangeId).Reverse().ToList();
            return ids.Select(id => Undo(id, new UndoOptions { DryRun = dryRun })).ToList();
        }

        var ownActive = allActive.Where(r => !ChangeOwner.IsAnotherAccounts(r, adapter)).ToList();
        var otherActive = allActive.Where(r => ChangeOwner.IsAnotherAccounts(r, adapter)).ToList();

        if (!dependencyGraph.TryOrderAllForReverseUndo(ownActive, out var orderedOwn, out var cycleErr))
        {
            return allActive.Select(r => Result(r, UndoVerdict.Conflict, new UndoOptions { DryRun = dryRun }, false, cycleErr, null, null)).ToList();
        }

        var results = new List<UndoResult>(allActive.Count);
        var blockedPrereqs = new HashSet<string>(StringComparer.Ordinal);
        foreach (var id in orderedOwn)
        {
            if (blockedPrereqs.Contains(id))
            {
                var row = Load(id);
                results.Add(Result(row, UndoVerdict.Conflict, new UndoOptions { DryRun = dryRun }, false,
                    "Skipped undo because a dependent change could not be reverted.", null, null));
                continue;
            }
            var res = Undo(id, new UndoOptions { DryRun = dryRun });
            results.Add(res);
            if (res.Verdict is not (UndoVerdict.Restore or UndoVerdict.AlreadyReverted or UndoVerdict.NoLongerApplicable))
            {
                foreach (var prereq in dependencyGraph.GetPrerequisites(id, ownActive))
                    blockedPrereqs.Add(prereq);
            }
        }

        // Report other accounts' active rows honestly without touching them.
        foreach (var other in otherActive)
            results.Add(Undo(other.ChangeId, new UndoOptions { DryRun = dryRun }));

        return results;
    }

    /// <summary>"Revert all changes first" before the app is uninstalled: the same reverse-dependency loop, plus an honest list of what stays as it is and why.</summary>
    public UninstallRevertReport RevertForUninstall(bool dryRun = true, UndoDependencyGraph? dependencyGraph = null)
    {
        var results = RevertAll(dryRun, dependencyGraph);
        var left = results.Where(r => r.Verdict is not (UndoVerdict.Restore or UndoVerdict.AlreadyReverted or UndoVerdict.NoLongerApplicable))
            .Select(r => $"{r.ChangeId}: {r.Explanation}").ToList();
        return new UninstallRevertReport(results, left.Count == 0, left);
    }

    /// <summary>Applied changes for which undo is recommended (a dependency changed), without touching anything.</summary>
    public IReadOnlyList<UndoResult> Recommendations() => RevertAll(dryRun: true).Where(r => r.Recommendation is not null).ToList();

    // ---------------------------------------------------------------- stay fixed

    /// <summary>
    /// "Stay fixed" re-apply: only when Windows put the original back and nothing else changed (same table as undo).
    /// Requires a live <see cref="VerifiedCatalogProvider"/> backed by the signed <see cref="CatalogStore"/> verification pipeline
    /// (arbitrary caller-supplied <see cref="CatalogEntry"/> instances are never trusted). Enforces verified catalog provenance,
    /// pinned root, cryptographic signatures, freshness, signed revocations, exact entry/operation integrity, compatibility,
    /// validation status, explicit opt-in, current NeedsOk approval, managed-PC, policy, and dependency restrictions —
    /// BOTH upfront AND atomically at the final mutation boundary inside <see cref="ISystemAdapter.Apply"/>.
    /// </summary>
    public ReApplyResult ReApply(string changeId, ReApplyChecks checks, bool dryRun = true)
    {
        ArgumentNullException.ThrowIfNull(checks);
        var row = Load(changeId);
        ReApplyResult R(ReApplyOutcome o, string why, JournalRow? created = null) => new(row.ChangeId, o, dryRun, why, created?.ChangeId, created?.State);

        // Fail closed when required authorization or compatibility context is unavailable.
        if (checks.Preflight is null || checks.Pc is null || checks.Targets is null)
            return R(ReApplyOutcome.NotApplicable, "required re-apply security context is missing; failing closed");
        if (checks.CatalogSource is null)
            return R(ReApplyOutcome.UntrustedCatalog, "no verified catalog source was provided for re-apply; failing closed");
        if (string.IsNullOrWhiteSpace(checks.FeatureVersion))
            return R(ReApplyOutcome.Incompatible, "current feature version is required for re-apply; failing closed");

        if (row.State != ChangeState.Verified || row.OriginalText is null)
            return R(ReApplyOutcome.NotApplicable, $"only a verified change can be re-applied (this one is {row.State})");
        if (ChangeOwner.IsAnotherAccounts(row, adapter))
            return R(ReApplyOutcome.NotApplicable, ChangeOwner.OtherAccountReason);
        var op = row.Operation;
        if (row.Reversibility == Reversibility.NotReversible || op is RemoveAppPackage or CleanRegenerableLocation or RemoveProvisionedPackage or UninstallMsiProduct)
            return R(ReApplyOutcome.NotApplicable, "this kind of change is not kept fixed by re-applying");
        if (OperationInfo.Validate(op) is { } bad)
            return R(ReApplyOutcome.NotApplicable, "the journalled operation fails validation: " + bad);
        if (!dryRun && adapter is RealAdapterUnavailable)
            return R(ReApplyOutcome.NotApplicable, "the real adapter is not available in this build");

        var persistedPolicy = DependencyPolicy.FromJournal(row);
        if (!ResolveVerifiedReApplyEntry(checks, row, op, persistedPolicy, requireLiveAuth: !dryRun, liveTarget: null, out _, out var plannedPolicy, out var initFail, out var initReason))
            return R(initFail, initReason);

        StateSnapshot current;
        Reach(Step.UndoDetect, Phase.Before);
        try { current = adapter.Detect(op); }
        catch (Exception ex) when (ex is not SimulatedCrash) { return R(ReApplyOutcome.Failed, "could not read the current state: " + ex.Message); }
        Reach(Step.UndoDetect, Phase.After);

        var inspection = EngineAuthorization.InspectTarget(op, current, row.Fingerprint, checks.Targets);
        if (inspection.Gone) return R(ReApplyOutcome.NoLongerApplicable, "the item no longer exists; it is never recreated");
        if (inspection.Replaced) return R(ReApplyOutcome.NoLongerApplicable, "the item was replaced; the fix no longer applies");
        if (inspection.PolicyControlled) return R(ReApplyOutcome.PolicyControlled, "now controlled by organizational policy; never overridden");
        var target = row.Target;
        if (current.SameState(target))
            return inspection.DependencyDrift is null ? R(ReApplyOutcome.StillApplied, "the fix is still in place") : R(ReApplyOutcome.DependencyChanged, "the fix is in place, but undo is recommended: " + inspection.DependencyDrift);
        if (!current.SameState(row.Original))
            return R(ReApplyOutcome.Conflict, $"the value is now {current.Value}, neither the original nor the value Revifox set; left as it is");
        if (inspection.DependencyDrift is not null) return R(ReApplyOutcome.DependencyChanged, "not re-applied; the fix is no longer recommended: " + inspection.DependencyDrift);
        if (dryRun) return R(ReApplyOutcome.ReApplied, "dry-run: would re-apply the fix as a new change");

        var pre = checks.Preflight.Check(new PreflightRequest(4096, 0, 0, checks.MarginBytes));
        if (!pre.CanStart) return R(ReApplyOutcome.PreflightFailed, "pre-flight failed: " + string.Join(" ", pre.Issues));

        // Final mutation boundary guard: runs before MarkApplying AND inside adapter.Apply's atomic MutationPrecondition.
        // Uses the immutable dependency policy committed for the new Planned attempt as the un-weakenable minimum,
        // re-verifies the live signed catalog (evaluating live requirements unioned with that minimum), refuses if the
        // live catalog added a requirement not journalled for this attempt, and re-checks state/fingerprint right at mutation.
        var batch = $"reapply-{journal.HeadSeq}";
        var plannedChangeId = $"{batch}:0";
        ReApplyOutcome? refusedOutcome = null;
        string? refusedReason = null;
        string? Refuse(ReApplyOutcome outcome, string reason)
        {
            refusedOutcome = outcome;
            refusedReason = reason;
            return reason;
        }

        string? ApplyBoundaryGuard(ChangeSpec s, StateSnapshot liveNow)
        {
            var integrity = journal.Recheck();
            if (!integrity.Ok) throw new JournalTamperedException(integrity.Reason);
            var plannedRow = journal.Get(plannedChangeId);
            if (plannedRow is null)
                return Refuse(ReApplyOutcome.Failed, "planned re-apply attempt is missing from the journal; failing closed");

            var committedAttemptPolicy = DependencyPolicy.StrengthenWithVerifiedCatalog(
                DependencyPolicy.FromJournal(plannedRow),
                s.DependencyPolicy);

            if (!ResolveVerifiedReApplyEntry(checks, row, op, committedAttemptPolicy, requireLiveAuth: true, liveTarget: liveNow, out _, out var liveEffectivePolicy, out var fOut, out var fWhy))
                return Refuse(fOut, fWhy);

            // If a newer signed catalog added a dependency check after this change was Planned, refuse so retry persists the strengthened policy.
            if (!committedAttemptPolicy.IsSupersetOf(liveEffectivePolicy))
                return Refuse(ReApplyOutcome.DependencyChanged, "verified catalog strengthened dependency requirements after planning; retry re-apply so the updated policy is journalled");

            var liveCheck = EngineAuthorization.InspectTarget(op, liveNow, row.Fingerprint, checks.Targets);
            if (liveCheck.Gone) return Refuse(ReApplyOutcome.NoLongerApplicable, "the item no longer exists at mutation time; it is never recreated");
            if (liveCheck.Replaced) return Refuse(ReApplyOutcome.NoLongerApplicable, "the item was replaced before re-apply (fingerprint changed)");
            if (liveCheck.PolicyControlled) return Refuse(ReApplyOutcome.PolicyControlled, "now controlled by organizational policy; never overridden");
            if (!liveNow.SameState(row.Original))
                return Refuse(ReApplyOutcome.Conflict, $"intervening state change before re-apply: expected {row.Original!.Value}, found {liveNow.Value}");
            if (liveCheck.DependencyDrift is not null)
                return Refuse(ReApplyOutcome.DependencyChanged, "dependency fingerprint changed before re-apply: " + liveCheck.DependencyDrift);
            return null;
        }

        string? RollbackBoundaryGuard(JournalRow persistedNewRow, StateSnapshot liveNow, StateSnapshot effectiveRestore)
        {
            if (_pinnedRootPublicKey is null || _pinnedRootPublicKey.Length == 0)
                return "engine has no configured pinned root public key; automatic rollback refused";

            // Fail closed on any catalog provenance or entry resolution failure before rollback.
            var verified = checks.CatalogSource.LoadVerified();
            if (verified is null || !verified.MatchesPinnedRoot(_pinnedRootPublicKey))
                return "verified catalog provenance could not be confirmed before rollback; failing closed";
            var liveEntry = verified.TryGetEntry(row.EntryId)?.Materialize();
            if (liveEntry is null)
                return "verified catalog entry is unavailable or revoked before rollback; failing closed";

            // If the original row had legacy/unestablished dependency metadata, fail closed on disabling rollbacks.
            var rollbackPolicyRow = row.HasPersistedDependencyChecks ? persistedNewRow : row;
            return EngineAuthorization.AuthorizeAutomaticRollback(
                rollbackPolicyRow,
                liveEntry,
                op,
                liveNow,
                effectiveRestore,
                checks.Pc,
                checks.Targets,
                checks.Dependencies);
        }

        var spec = new ChangeSpec(row.EntryId, row.OpIndex, op, row.Reversibility, plannedPolicy.ToPersistedList());
        var result = new ChangeRunner(
            journal,
            adapter,
            _kill,
            ApplyBoundaryGuard,
            rollbackGuard: RollbackBoundaryGuard,
            dependencies: checks.Dependencies).Run(batch, [spec]);
        var created = result.Changes[0];
        if (refusedOutcome is { } outcome)
            return R(outcome, refusedReason!, created);

        if (created.State == ChangeState.NotApplied && created.Original is { } obs && obs.SameState(target))
            return R(ReApplyOutcome.StillApplied, "the fix was already re-applied before mutation", created);

        if (created.State is ChangeState.Conflict or ChangeState.NotApplied && created.Observed is { } liveObs)
        {
            var obsCheck = EngineAuthorization.InspectTarget(op, liveObs, row.Fingerprint, checks.Targets);
            if (obsCheck.PolicyControlled || created.Note.Contains("policy", StringComparison.OrdinalIgnoreCase))
                return R(ReApplyOutcome.PolicyControlled, created.Note, created);
            if (obsCheck.Gone || obsCheck.Replaced)
                return R(ReApplyOutcome.NoLongerApplicable, created.Note, created);
            if (!liveObs.SameState(row.Original))
                return R(ReApplyOutcome.Conflict, created.Note, created);
            if (obsCheck.DependencyDrift is not null)
                return R(ReApplyOutcome.DependencyChanged, created.Note, created);
        }

        if (created.State != ChangeState.Verified)
            return R(ReApplyOutcome.Failed, $"re-applying ended as {created.State}: {created.Note}", created);
        Commit(row.ChangeId, ChangeState.Reverted, $"Windows or another app reverted this fix; it was re-applied as {created.ChangeId}");
        return R(ReApplyOutcome.ReApplied, "re-applied as a new change", created);
    }

    /// <summary>
    /// Full verified-catalog provenance, revocation, freshness, entry/operation integrity, and single authoritative
    /// <see cref="EngineAuthorization.AuthorizeForward"/> evaluation (with persisted journal policy as un-weakenable minimum).
    /// </summary>
    private bool ResolveVerifiedReApplyEntry(
        ReApplyChecks checks,
        JournalRow row,
        Operation op,
        DependencyPolicy persistedMinimum,
        bool requireLiveAuth,
        StateSnapshot? liveTarget,
        out CatalogEntry? entry,
        out DependencyPolicy effectivePolicy,
        out ReApplyOutcome failOutcome,
        out string failReason)
    {
        entry = null;
        effectivePolicy = DependencyPolicy.Unestablished;
        failOutcome = ReApplyOutcome.Failed;
        failReason = "";

        if (_pinnedRootPublicKey is null || _pinnedRootPublicKey.Length == 0)
        {
            failOutcome = ReApplyOutcome.UntrustedCatalog;
            failReason = "engine has no independently configured pinned root public key; ReApply is disabled (failing closed)";
            return false;
        }

        if (checks.Revocation is not null && IsRevokedFailClosed(checks.Revocation, row.EntryId))
        {
            failOutcome = ReApplyOutcome.Revoked;
            failReason = "the catalog entry was revoked (or its revocation status could not be read); the fix is not re-applied, undo is recommended";
            return false;
        }

        var verified = checks.CatalogSource.LoadVerified();
        if (verified is null)
        {
            failOutcome = ReApplyOutcome.UntrustedCatalog;
            failReason = "no cryptographically verified catalog could be loaded from the trusted store; re-apply refused";
            return false;
        }
        if (!verified.MatchesPinnedRoot(_pinnedRootPublicKey))
        {
            failOutcome = ReApplyOutcome.UntrustedCatalog;
            failReason = "verified catalog provenance does not match the engine's independently pinned root key; re-apply refused";
            return false;
        }
        if (verified.IsRevoked(row.EntryId))
        {
            failOutcome = ReApplyOutcome.Revoked;
            failReason = "the catalog entry is revoked by the signed revocation list; the fix is not re-applied, undo is recommended";
            return false;
        }
        if (!verified.IsFresh || verified.HasExpiredKey)
        {
            failOutcome = ReApplyOutcome.StaleCatalog;
            failReason = "the verified catalog is stale (missing/expired timestamp or expired signing key); re-apply refused until freshness is confirmed";
            return false;
        }

        var verifiedEntry = verified.TryGetEntry(row.EntryId);
        if (verifiedEntry is null)
        {
            failOutcome = ReApplyOutcome.Incompatible;
            failReason = $"entry '{row.EntryId}' is not present in the current verified catalog; re-apply refused";
            return false;
        }

        var materialized = verifiedEntry.Materialize();
        if (ValidateCatalogEntryForOp(materialized, row, op) is { } catalogProblem)
        {
            failOutcome = ReApplyOutcome.Incompatible;
            failReason = catalogProblem;
            return false;
        }

        var auth = EngineAuthorization.AuthorizeForward(new ForwardAuthRequest(
            Entry: materialized,
            SpecificOp: op,
            LiveTarget: liveTarget,
            FeatureVersion: checks.FeatureVersion,
            Pc: checks.Pc,
            Targets: checks.Targets,
            Dependencies: checks.Dependencies,
            RequireLiveGate: requireLiveAuth,
            ExplicitOptIn: checks.ExplicitOptIn,
            ApprovedEntryIds: checks.ApprovedEntryIds,
            PersistedMinimum: persistedMinimum,
            EnforceMinimumValidationInDryRun: true,
            RequireApprovalEvenInDryRun: false));

        if (!auth.Authorized)
        {
            failOutcome = auth.FailureKind switch
            {
                ForwardAuthFailureKind.ManagedPc => ReApplyOutcome.ManagedPc,
                ForwardAuthFailureKind.Unvalidated or ForwardAuthFailureKind.ApprovalRequired => ReApplyOutcome.Unvalidated,
                ForwardAuthFailureKind.NotEnumerated => ReApplyOutcome.NoLongerApplicable,
                ForwardAuthFailureKind.PolicyControlled => ReApplyOutcome.PolicyControlled,
                ForwardAuthFailureKind.DependencyBlocked => ReApplyOutcome.DependencyChanged,
                _ => ReApplyOutcome.Incompatible,
            };
            failReason = auth.FailureKind == ForwardAuthFailureKind.DependencyBlocked
                ? "not re-applied; " + auth.Reason
                : auth.Reason;
            return false;
        }

        entry = materialized;
        effectivePolicy = auth.EffectivePolicy;
        return true;
    }

    private static bool IsRevokedFailClosed(IRevocationCheck revocation, string entryId)
    {
        try { return revocation.IsRevoked(entryId); }
        catch (Exception ex) when (ex is not SimulatedCrash) { return true; }
    }

    private static string? ValidateCatalogEntryForOp(CatalogEntry entry, JournalRow row, Operation op)
    {
        if (!string.Equals(entry.Id, row.EntryId, StringComparison.Ordinal))
            return $"catalog entry '{entry.Id}' does not match journalled entry '{row.EntryId}'";
        if (entry.Reversibility != row.Reversibility)
            return $"catalog entry '{entry.Id}' reversibility ({entry.Reversibility}) does not match journalled reversibility ({row.Reversibility})";
        if (entry.Apply is null || row.OpIndex < 0 || row.OpIndex >= entry.Apply.Count)
            return $"journalled operation index {row.OpIndex} is outside catalog entry '{entry.Id}'";
        var catalogOp = entry.Apply[row.OpIndex];
        try
        {
            // Strict operation integrity: exact canonical operation match (kind, target, and declared parameter/value).
            if (!string.Equals(OperationCodec.Encode(catalogOp), OperationCodec.Encode(op), StringComparison.Ordinal))
                return $"journalled operation does not match verified catalog entry '{entry.Id}' operation {row.OpIndex}";
        }
        catch (ArgumentException ex) { return "catalog entry operation is invalid: " + ex.Message; }

        // Defense in depth: re-lint the verified entry.
        var lint = CatalogLinter.Lint(new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 1,
            Entries = [entry],
        });
        var errors = lint.Where(f => f.Severity == LintSeverity.Error).Select(f => f.Code).Distinct().ToList();
        return errors.Count > 0 ? "catalog entry failed lint at re-apply time: " + string.Join(", ", errors) : null;
    }

    // ---------------------------------------------------------------- assessment

    private JournalRow Load(string changeId)
    {
        var integrity = journal.Recheck(); // never trust the cached flag: the file may have been edited after open
        if (!integrity.Ok) throw new JournalTamperedException(integrity.Reason);
        var row = journal.Get(changeId) ?? throw new KeyNotFoundException("No such change: " + changeId);
        adapter.Recall(row);
        return row;
    }

    /// <summary>The state reported is whatever the journal holds NOW (after any write this call made).</summary>
    private UndoResult Result(JournalRow row, UndoVerdict verdict, UndoOptions options, bool changed, string why, string? recommendation, string? hint) =>
        new(row.ChangeId, verdict, options.DryRun, changed, journal.Get(row.ChangeId)!.State, why, recommendation, hint);

    private Assessment Assess(JournalRow row, UndoOptions options, DependencyPolicy additionalChecks)
    {
        Assessment No(UndoVerdict v, string why, Operation? op = null, StateSnapshot? observed = null) => new(v, why, null, null, null, row, op, observed);

        if (row.State is not (ChangeState.Verified or ChangeState.Conflict))
            return No(UndoVerdict.NotUndoable, $"this change is {row.State}; only a verified change can be undone");
        if (row.OriginalText is null) return No(UndoVerdict.NotUndoable, "no original state was recorded for this change");
        if (ChangeOwner.IsAnotherAccounts(row, adapter)) return No(UndoVerdict.NotUndoable, ChangeOwner.OtherAccountReason);
        if (options.DependencyGraph is { } depGraph)
        {
            var plan = depGraph.PlanReverseUndo([row.ChangeId], ActiveRowsForCurrentAccount());
            if (plan.HasCycle || plan.IsBlockedByDependents)
                return new Assessment(UndoVerdict.Conflict, plan.Reason, null, null, null, row, null, null, DependencyBlocked: true);
        }
        Operation op;
        StateSnapshot original, target;
        try { (op, original, target) = (row.Operation, row.Original!, row.Target); }
        catch (FormatException) { return No(UndoVerdict.NotUndoable, "the journal entry could not be read back"); }

        if (row.Reversibility == Reversibility.NotReversible || op is RemoveAppPackage or CleanRegenerableLocation or RemoveProvisionedPackage or UninstallMsiProduct)
            return No(UndoVerdict.NotReversible, "this change cannot be undone by Revifox", op);
        if (OperationInfo.Validate(op) is { } bad) return No(UndoVerdict.NotUndoable, "the journal entry targets something the engine will not touch: " + bad, op);
        var resolved = EngineAuthorization.ResolveRestoreTarget(op, original);
        if (resolved.ProblemReason is not null) return No(UndoVerdict.NotUndoable, "the recorded original is not a restorable value: " + resolved.ProblemReason, op);

        StateSnapshot current;
        Reach(Step.UndoDetect, Phase.Before);
        try { current = adapter.Detect(op); }
        catch (Exception ex) when (ex is not SimulatedCrash) { return No(UndoVerdict.NotUndoable, "could not read the current state: " + ex.Message, op); }
        Reach(Step.UndoDetect, Phase.After);

        var check = EngineAuthorization.InspectTarget(op, current, row.Fingerprint, targets);
        if (check.Gone) return No(UndoVerdict.NoLongerApplicable, "the item no longer exists, so there is nothing to undo; it is never recreated", op, current);
        if (check.Replaced) return No(UndoVerdict.NoLongerApplicable, "the item was replaced after the change (its fingerprint changed), so the undo no longer applies", op, current);
        if (check.NotEnumerated) return No(UndoVerdict.NoLongerApplicable, "the target is no longer enumerated by the engine, so the undo no longer applies", op, current);
        if (check.PolicyControlled) return No(UndoVerdict.PolicyControlled, "this setting is now controlled by organizational policy; it is never overridden", op, current);
        if (options.RollbackGuard?.Invoke(row, current) is { } guardRefusal)
            return No(UndoVerdict.Conflict, "rollback refused: " + guardRefusal, op, current);
        if (options.RefuseOnDependencyChange && check.DependencyDrift is not null)
            return No(UndoVerdict.Conflict, "rollback refused because a dependency changed: " + check.DependencyDrift, op, current);
        if (Vocabulary.MatchesStartupRestore(current, original)) return No(UndoVerdict.AlreadyReverted, "the value already is the original; marked as already reverted", op, current);

        //: compare against the authenticated post-apply native state when recorded (detecting any
        // external raw-byte/timestamp/type edit to StartupApproved), falling back to logical target only for legacy rows.
        var recordedPostApply = FindRecordedPostApply(row);
        var isConflict = recordedPostApply is not null
            ? !current.SameState(recordedPostApply)
            : !Vocabulary.MatchesLogicalTarget(current, target);
        if (isConflict && !options.RestoreAnyway)
        {
            var expectedLabel = recordedPostApply?.Value ?? target.Value;
            return No(UndoVerdict.Conflict,
                $"Revifox set {expectedLabel} on {row.UpdatedUtc}, and the original was {original.Value}, but the value is now {current.Value}; it was changed since by Windows, you or another app (when is unknown). " +
                "Keeping the current value; Advanced mode can restore anyway.", op, current);
        }

        if (resolved.WithheldReason is not null)
            return No(UndoVerdict.Withheld, resolved.WithheldReason, op, current);
        var restore = resolved.EffectiveRestore!;
        var capNote = resolved.CapNote;

        // Restore-direction dependency safety evaluated against the EFFECTIVE state that undo will write
        // using the integrity-checked persisted journal policy as the un-weakenable minimum.
        var depProbe = options.Dependencies ?? dependencies;
        var restoreDep = EngineAuthorization.EvaluatePersistedRestore(row, restore, additionalChecks, depProbe);
        if (restoreDep.Verdict != DependencyVerdict.Ok)
            return No(UndoVerdict.Conflict, restoreDep.Reason, op, current);

        var hint = HintNote(options.CatalogUndoHint, op, restore);
        var why = (isConflict ? $"{(options.DryRun ? "would restore" : "restored")} anyway at your request (the value was {current.Value}, not the {(recordedPostApply?.Value ?? target.Value)} Revifox set)" : $"{(options.DryRun ? "would restore" : "restored")} the original {restore.Value}") + "." + capNote;
        var recommendation = check.DependencyDrift is null ? null : "Undo recommended: " + check.DependencyDrift + ".";
        if (recommendation is not null) why += " " + recommendation;
        var expectedForMutation = isConflict && options.RestoreAnyway ? current : (recordedPostApply ?? current);
        return new Assessment(UndoVerdict.Restore, why, restore, recommendation, hint, row, op, current, ExpectedCurrent: expectedForMutation);
    }

    private StateSnapshot? FindRecordedPostApply(JournalRow row)
    {
        if (row.State == ChangeState.Verified && row.ObservedText is not null)
            return row.Observed;
        return journal.History(row.ChangeId)
            .LastOrDefault(h => h.State == ChangeState.Verified && h.ObservedText is not null)?.Observed;
    }

    /// <summary>Compares the catalog's undo hint with what will be restored. The hint never changes the restore value.</summary>
    private static string? HintNote(Operation? hint, Operation op, StateSnapshot restore)
    {
        if (hint is null) return null;
        string value;
        try
        {
            if (OperationInfo.KindOf(hint) != OperationInfo.KindOf(op) || OperationInfo.TargetOf(hint) != OperationInfo.TargetOf(op))
                return "the catalog undo hint is for a different target and was ignored";
            value = OperationInfo.ExpectedValue(hint);
        }
        catch (ArgumentException) { return "the catalog undo hint is not a catalog operation and was ignored"; }
        if (value == restore.Value) return null;
        var more = Rank(value) is { } h && Rank(restore.Value) is { } r && h > r;
        return $"the catalog undo hint ({value}) was ignored{(more ? ": it is more permissive than the original" : "")}; the journalled original ({restore.Value}) is restored";
    }

    /// <summary>Permissiveness order of the two ordered vocabularies (higher = more permissive); null for values with no order.</summary>
    private static int? Rank(string value)
    {
        if (Vocabulary.TryParseStartupValue(value, out var enabled, out _))
            return enabled == EnabledState.Disabled ? 0 : 1;
        return value switch
        {
            "start:Disabled" => 0,
            "start:Manual" => 1,
            "start:AutomaticDelayed" => 2,
            "start:Automatic" => 3,
            _ => null,
        };
    }

    /// <summary>The journalled original must be a syntactically valid value of its kind (the journal is untrusted input until proven otherwise). Null = fine.</summary>
    internal static string? RestoreProblem(Operation op, StateSnapshot original)
    {
        var kind = OperationInfo.KindOf(op);
        if (original.Kind != kind || original.Target != OperationInfo.TargetOf(op)) return "it belongs to a different target";
        var v = original.Value;
        static bool Dword(string v) => v.StartsWith("dword:", StringComparison.Ordinal) && uint.TryParse(v.AsSpan(6), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n)
            && Vocabulary.Dword(n) == v;
        static bool Named<T>(string v, string prefix) where T : struct, Enum
        {
            if (!v.StartsWith(prefix, StringComparison.Ordinal)) return false;
            try { Strict.Parse<T>(v[prefix.Length..]); return true; }
            catch (FormatException) { return false; }
        }
        var ok = kind switch
        {
            OperationKind.SetRegistryValue or OperationKind.SetPowerSetting => v == Vocabulary.Absent || Dword(v),
            OperationKind.SetServiceStartType => Named<ServiceStartType>(v, "start:"),
            OperationKind.DisableScheduledTask => Named<EnabledState>(v, "enabled:"),
            OperationKind.DisableStartupEntry => Vocabulary.TryParseStartupValue(v, out _, out _),
            OperationKind.RemoveAppPackage or OperationKind.CleanRegenerableLocation
                or OperationKind.RemoveProvisionedPackage or OperationKind.UninstallMsiProduct => false,
            OperationKind.SetNetworkDns => Vocabulary.TryParseDnsValue(v, out _, out _),
            OperationKind.SetWindowsOptionalFeature => Named<EnabledState>(v, "enabled:"),
            OperationKind.SetPerAppGpuPreference => Vocabulary.TryParseGpuPreferenceValue(v, out _, out _),
            _ => false,
        };
        return ok ? null : $"'{v}' is not valid for {kind}";
    }

    private static string Note(string text)
    {
        var clean = new string(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        return clean.Length <= 480 ? clean : clean[..480];
    }
}
