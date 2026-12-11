using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

/// <summary>
/// Immutable, canonical dependency policy snapshot. Never wraps a caller-owned mutable collection.
/// <see cref="IsEstablished"/> distinguishes an explicitly established policy (including an empty check list)
/// from legacy/missing metadata (<see cref="Unestablished"/>), which fails closed on disabling restores.
/// </summary>
public readonly record struct DependencyPolicy
{
    private static readonly IReadOnlyList<DependencyCheck> EmptyList = Array.AsReadOnly(Array.Empty<DependencyCheck>());

    private readonly DependencyCheck[]? _checks;

    public bool IsEstablished { get; }
    public IReadOnlyList<DependencyCheck> Checks => _checks is { Length: > 0 } ? Array.AsReadOnly(_checks) : EmptyList;
    public bool HasChecks => _checks is { Length: > 0 };

    public static DependencyPolicy Unestablished { get; } = default;
    public static DependencyPolicy EmptyEstablished { get; } = new(true, []);

    private DependencyPolicy(bool isEstablished, DependencyCheck[] checks)
    {
        IsEstablished = isEstablished;
        _checks = checks;
    }

    /// <summary>
    /// Captures an immutable canonical snapshot of <paramref name="checks"/>.
    /// <c>null</c> produces <see cref="Unestablished"/>; any invalid enum value throws <see cref="ArgumentException"/>.
    /// </summary>
    public static DependencyPolicy From(IReadOnlyList<DependencyCheck>? checks, bool isEstablished = true)
    {
        if (!isEstablished || checks is null)
            return Unestablished;
        if (checks.Count == 0)
            return EmptyEstablished;

        var sorted = new SortedDictionary<string, DependencyCheck>(StringComparer.Ordinal);
        foreach (var check in checks)
        {
            if (!Enum.IsDefined(check))
                throw new ArgumentException($"Unknown dependency check: {check}.", nameof(checks));
            sorted[Strict.Name(check)] = check;
        }
        return new DependencyPolicy(true, [.. sorted.Values]);
    }

    /// <summary>Extracts the integrity-checked persisted dependency policy from a <see cref="JournalRow"/>.</summary>
    public static DependencyPolicy FromJournal(JournalRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        return row.HasPersistedDependencyChecks
            ? From(row.DependencyChecks, isEstablished: true)
            : Unestablished;
    }

    /// <summary>
    /// Strengthens <paramref name="minimum"/> with <paramref name="additional"/> checks without ever weakening
    /// <paramref name="minimum"/> or turning an unestablished minimum into an established restore policy.
    /// </summary>
    public static DependencyPolicy Strengthen(DependencyPolicy minimum, DependencyPolicy additional) =>
        Union(minimum, additional, isEstablished: minimum.IsEstablished);

    /// <summary>
    /// Strengthens a persisted journal policy with a cryptographically verified current catalog policy for forward
    /// <c>ReApply</c>: current catalog requirements may add checks but NEVER remove persisted requirements.
    /// </summary>
    public static DependencyPolicy StrengthenWithVerifiedCatalog(DependencyPolicy persisted, DependencyPolicy verifiedCatalog) =>
        Union(persisted, verifiedCatalog, isEstablished: persisted.IsEstablished || verifiedCatalog.IsEstablished);

    /// <summary>True when this policy enforces every dependency check required by <paramref name="other"/>.</summary>
    public bool IsSupersetOf(DependencyPolicy other)
    {
        if (!other.HasChecks) return true;
        if (!HasChecks) return false;
        foreach (var check in other._checks!)
        {
            if (Array.IndexOf(_checks!, check) < 0) return false;
        }
        return true;
    }

    /// <summary>Returns an immutable check list for journal persistence, or <c>null</c> when unestablished.</summary>
    public IReadOnlyList<DependencyCheck>? ToPersistedList() => IsEstablished ? Checks : null;

    private static DependencyPolicy Union(DependencyPolicy a, DependencyPolicy b, bool isEstablished)
    {
        if (!a.HasChecks && !b.HasChecks)
            return isEstablished ? EmptyEstablished : Unestablished;

        var sorted = new SortedDictionary<string, DependencyCheck>(StringComparer.Ordinal);
        if (a._checks is not null)
        {
            foreach (var c in a._checks) sorted[Strict.Name(c)] = c;
        }
        if (b._checks is not null)
        {
            foreach (var c in b._checks) sorted[Strict.Name(c)] = c;
        }
        return new DependencyPolicy(isEstablished, [.. sorted.Values]);
    }
}

internal enum ForwardAuthFailureKind
{
    None,
    Incompatible,
    ManagedPc,
    Unvalidated,
    InvalidTarget,
    NotEnumerated,
    PolicyControlled,
    MicrosoftCannotBeSafe,
    DependencyBlocked,
    ApprovalRequired,
}

internal readonly record struct ForwardAuthDecision(
    bool Authorized,
    ForwardAuthFailureKind FailureKind,
    string Reason,
    bool DiagnosisOnly,
    DependencyPolicy EffectivePolicy)
{
    public static ForwardAuthDecision Allow(DependencyPolicy effectivePolicy) =>
        new(true, ForwardAuthFailureKind.None, "", false, effectivePolicy);

    public static ForwardAuthDecision Deny(
        ForwardAuthFailureKind kind,
        string reason,
        bool diagnosisOnly = false,
        DependencyPolicy effectivePolicy = default) =>
        new(false, kind, reason, diagnosisOnly, effectivePolicy);
}

internal readonly record struct TargetInspection(
    bool Gone,
    bool Replaced,
    bool PolicyControlled,
    bool NotEnumerated,
    string? DependencyDrift,
    EnumeratedTarget? Enumerated);

internal readonly record struct RestoreTargetResolution(
    StateSnapshot? EffectiveRestore,
    string? CapNote,
    string? WithheldReason,
    string? ProblemReason);

internal readonly record struct ForwardAuthRequest(
    CatalogEntry Entry,
    Operation? SpecificOp,
    StateSnapshot? LiveTarget,
    string FeatureVersion,
    PcProfile Pc,
    ITargetEnumerator Targets,
    IDependencyProbe? Dependencies,
    bool RequireLiveGate,
    bool ExplicitOptIn,
    IReadOnlySet<string>? ApprovedEntryIds,
    DependencyPolicy PersistedMinimum,
    bool EnforceMinimumValidationInDryRun,
    bool RequireApprovalEvenInDryRun,
    IReadOnlySet<string>? AcceptedWarningEntryIds = null,
    DateTimeOffset? Now = null,
    bool RequireExactTupleAdmission = false,
    DeviceInventorySnapshot? Devices = null,
    WindowsPolicySecurityInventory? PolicySecurity = null,
    bool RequirePolicySafetyInventory = false);

/// <summary>
/// Single authoritative engine authorization and policy-resolution contract shared across Apply, Executor,
/// ChangeRunner, Undo, RevertAll, RevertForUninstall, ReApply, and IPC mutation paths.
/// </summary>
internal static class EngineAuthorization
{
    /// <summary>
    /// Captures a fully immutable copy of <paramref name="entry"/> so caller-owned mutable lists
    /// (<c>DependencyChecks</c>, <c>Apply</c>, <c>Validation</c>, <c>Compatibility</c>, etc.)
    /// cannot alter authorization or rollback decisions after planning.
    /// </summary>
    public static CatalogEntry SnapshotEntry(CatalogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return entry with
        {
            Compatibility = entry.Compatibility is null
                ? null!
                : entry.Compatibility with
                {
                    FeatureVersions = CopyImmutableOrNull(entry.Compatibility.FeatureVersions)!,
                    Editions = CopyImmutableOrNull(entry.Compatibility.Editions)!,
                    Architectures = CopyImmutableOrNull(entry.Compatibility.Architectures)!,
                },
            DependencyChecks = CopyImmutableOrNull(entry.DependencyChecks)!,
            PrerequisiteEntryIds = CopyImmutableOrNull(entry.PrerequisiteEntryIds),
            TestedOn = CopyImmutableOrNull(entry.TestedOn)!,
            // each record's Editions list too: the edition gate must see the planned list, not one the caller edits later
            Validation = CopyImmutableOrNull(entry.Validation?.Select(v => v is null ? v! : v with { Editions = CopyImmutableOrNull(v.Editions) }).ToArray())!,
            Operations = CopyImmutableOrNull(entry.Operations)!,
            Detect = CopyImmutableOrNull(entry.Detect)!,
            Apply = CopyImmutableOrNull(entry.Apply)!,
            Verify = CopyImmutableOrNull(entry.Verify)!,
            Undo = CopyImmutableOrNull(entry.Undo),
        };
    }

    private static IReadOnlyList<T>? CopyImmutableOrNull<T>(IReadOnlyList<T>? source) =>
        source is null ? null : source.Count == 0 ? Array.AsReadOnly(Array.Empty<T>()) : Array.AsReadOnly(source.ToArray());

    /// <summary>
    /// Single authoritative calculation of the effective state that Undo or Rollback will write,
    /// enforcing target syntax validation and the attack-surface cap.
    /// </summary>
    public static RestoreTargetResolution ResolveRestoreTarget(Operation op, StateSnapshot original)
    {
        if (UndoService.RestoreProblem(op, original) is { } problem)
            return new(null, null, null, problem);

        var restore = original;
        string? capNote = null;
        var attackSurface = TargetPolicy.IsAttackSurface(OperationInfo.TargetOf(op));
        if (op is SetServiceStartType && attackSurface && original.Value is "start:Automatic" or "start:AutomaticDelayed")
        {
            restore = new StateSnapshot(original.Kind, original.Target, Vocabulary.Start(ServiceStartType.Manual), original.Fingerprint);
            capNote = $" It is restored to Manual rather than {original.Value[6..]} because it is a remote-access service that Revifox never turns on automatically.";
        }
        else if (op is DisableScheduledTask or DisableStartupEntry && attackSurface
            && Vocabulary.TryParseStartupValue(original.Value, out var origEnabled, out _) && origEnabled == EnabledState.Enabled)
        {
            return new(null, null, "this is a remote-access item; Revifox never re-enables it. Turn it back on yourself in Windows if you need it.", null);
        }

        return new(restore, capNote, null, null);
    }

    /// <summary>
    /// Single authoritative target inspection for gone/replaced/policy/enumerator/dependency-drift checks.
    /// </summary>
    public static TargetInspection InspectTarget(
        Operation op,
        StateSnapshot live,
        string? baselineFingerprint,
        ITargetEnumerator? targets,
        bool requireEnumerated = false)
    {
        var kind = live.Kind;
        var gone = live.Value == Vocabulary.Absent
            && kind is OperationKind.SetServiceStartType or OperationKind.DisableScheduledTask or OperationKind.DisableStartupEntry;
        var changed = baselineFingerprint is null
            ? Array.Empty<(string Name, string? Was, string? Now)>()
            : (IReadOnlyList<(string Name, string? Was, string? Now)>)Fingerprints.Changed(baselineFingerprint, live.Fingerprint);
        var replaced = changed.Any(c => c.Name == Fingerprints.Image);
        var policy = Fingerprints.IsPolicyControlled(live.Fingerprint);
        var other = changed.Where(c => c.Name != Fingerprints.Image).ToList();
        string? depDrift = other.Count == 0
            ? null
            : string.Join("; ", other.Select(c => $"'{c.Name}' changed from '{c.Was ?? "(none)"}' to '{c.Now ?? "(none)"}' since the fix was applied"));

        EnumeratedTarget? found = null;
        var notEnumerated = false;
        if (targets is not null)
        {
            found = targets.Find(OperationInfo.KindOf(op), OperationInfo.TargetOf(op));
            if (found is null) notEnumerated = true;
            else if (found.PolicyControlled) policy = true;
        }
        else if (requireEnumerated)
        {
            notEnumerated = true;
        }

        return new(gone, replaced, policy, notEnumerated, depDrift, found);
    }

    /// <summary>
    /// Single authoritative forward-mutation authorization shared by <see cref="Executor"/> (plan time, apply time,
    /// and apply mutation boundary) and <see cref="UndoService.ReApply"/> (upfront and apply mutation boundary).
    /// Evaluates persisted minimum requirements unioned with current catalog requirements against the actual state(s) being written.
    /// </summary>
    public static ForwardAuthDecision AuthorizeForward(ForwardAuthRequest req)
    {
        if (req.Entry is null || req.Pc is null || req.Targets is null || string.IsNullOrWhiteSpace(req.FeatureVersion))
            return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Incompatible, "required authorization security context is missing; failing closed");

        var entry = req.Entry;
        // An unbound template is a placeholder, never a target: only StartupBinder turns it into a concrete entry (TargetTemplate cleared).
        if (entry.TargetTemplate is not null)
            return ForwardAuthDecision.Deny(ForwardAuthFailureKind.InvalidTarget, "this entry is an unbound target template; failing closed");
        // When exact-tuple admission is active, route through the single authoritative ExactAdmissionGate!
        if (req.RequireExactTupleAdmission)
        {
            var exact = ExactAdmissionGate.Evaluate(
                entry,
                req.FeatureVersion,
                req.Pc,
                req.Now ?? TimeProvider.System.GetUtcNow(),
                req.Devices,
                req.PolicySecurity,
                requirePolicyInventory: req.RequirePolicySafetyInventory,
                // A re-apply never takes the acceptance path.
                allowAcceptance: !req.EnforceMinimumValidationInDryRun);
            if (!exact.Admitted)
            {
                var failKind = exact.ManualBlockStatus switch
                {
                    ManualAvailabilityStatus.BlockedByPolicy => ForwardAuthFailureKind.ManagedPc,
                    ManualAvailabilityStatus.BlockedByCompatibility or ManualAvailabilityStatus.Unsupported => ForwardAuthFailureKind.Incompatible,
                    _ => ForwardAuthFailureKind.Incompatible,
                };
                return ForwardAuthDecision.Deny(failKind, exact.Reason, diagnosisOnly: true);
            }
        }
        else
        {
            // Real changes only (a run or a background re-apply): a preview still plans it, and Undo does not come through here.
            if ((req.RequireLiveGate || req.EnforceMinimumValidationInDryRun) && ValidationGate.HardwareProblem(entry) is { } hardware)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Incompatible, hardware, diagnosisOnly: true);
            // A re-apply never takes the broad 11-* acceptance path.
            var open = !req.EnforceMinimumValidationInDryRun && req.Pc.OpenByAcceptance(entry, req.FeatureVersion);
            if (!open && req.Pc.CompatibilityProblem(entry, req.FeatureVersion) is { } compat)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Incompatible, compat, diagnosisOnly: true);
            if (req.Pc.ManagedBlock is { } managed)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.ManagedPc, managed, diagnosisOnly: true);

            if (req.EnforceMinimumValidationInDryRun)
            {
                var status = ExecutionGate.StatusFor(entry, req.FeatureVersion, req.Pc.Edition);
                if (!Enum.IsDefined(status) || status < ExecutionGate.MinimumStatus)
                    return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Unvalidated,
                        $"validation status for {req.FeatureVersion} is {status}, below {ExecutionGate.MinimumStatus}: forward admission refused");
                if (ExecutionGate.ServicingProblem(req.FeatureVersion, req.Pc.Edition, req.Now ?? TimeProvider.System.GetUtcNow()) is { } unserviced)
                    return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Incompatible, unserviced, diagnosisOnly: true);
            }
        }
        var openForGate = !req.EnforceMinimumValidationInDryRun && req.Pc.OpenByAcceptance(entry, req.FeatureVersion);

        var opsToCheck = req.SpecificOp is not null ? [req.SpecificOp] : (entry.Apply ?? []);
        if (opsToCheck.Count == 0)
            return ForwardAuthDecision.Deny(ForwardAuthFailureKind.InvalidTarget, "catalog entry declares no apply operations");

        foreach (var op in opsToCheck)
        {
            if (OperationInfo.Validate(op) is { } bad)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.InvalidTarget, "target rejected at plan time: " + bad);
            var kind = OperationInfo.KindOf(op);
            var targetId = OperationInfo.TargetOf(op);
            var found = req.Targets.Find(kind, targetId);
            if (found is null)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.NotEnumerated, $"{kind} target '{targetId}' was not enumerated by the engine");
            if (found.PolicyControlled || (req.LiveTarget is not null && Fingerprints.IsPolicyControlled(req.LiveTarget.Fingerprint)))
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.PolicyControlled,
                    $"diagnosis-only: '{targetId}' is controlled by organizational policy; it is never changed", diagnosisOnly: true);
            if (entry.Tier == Tier.Safe && found.PublisherIsMicrosoft)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.MicrosoftCannotBeSafe,
                    $"'{targetId}' is a Microsoft component by enumeration; it is never Safe tier (needs the user's OK)");
        }

        // Effective policy: persisted journal minimum ∪ current catalog checks (current catalog can strengthen, never weaken).
        DependencyPolicy catalogPolicy;
        try { catalogPolicy = DependencyPolicy.From(entry.DependencyChecks); }
        catch (ArgumentException ex) { return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Incompatible, ex.Message); }
        if (!catalogPolicy.IsEstablished)
            return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Incompatible, "catalog entry is missing dependency policy metadata; failing closed");

        var effectivePolicy = DependencyPolicy.StrengthenWithVerifiedCatalog(req.PersistedMinimum, catalogPolicy);

        // Evaluate effective dependency requirements against the actual state(s) being written.
        // For multi-op entries in Executor, include entry-level disabling ops so earlier ops don't run when a later op is blocked.
        var opsForDeps = req.SpecificOp is not null && (entry.Apply?.Count ?? 0) <= 1
            ? opsToCheck
            : (entry.Apply ?? opsToCheck);
        var dep = Dependencies.EvaluateForOperations(opsForDeps, effectivePolicy, req.Dependencies);
        if (dep.Verdict == DependencyVerdict.Block)
            return ForwardAuthDecision.Deny(ForwardAuthFailureKind.DependencyBlocked, "diagnosis-only: " + dep.Reason, diagnosisOnly: true, effectivePolicy);
        if (dep.Verdict == DependencyVerdict.NeedsOk && entry.Tier == Tier.Safe)
            return ForwardAuthDecision.Deny(ForwardAuthFailureKind.DependencyBlocked,
                "diagnosis-only: a Safe fix needs a confirmed dependency check; " + dep.Reason, diagnosisOnly: true, effectivePolicy);

        if (req.RequireLiveGate && openForGate)
        {
            if (!req.ExplicitOptIn)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Unvalidated, "dry-run is the default; leaving it needs explicit opt-in", effectivePolicy: effectivePolicy);
            var warning = ValidationGate.WarningFor(entry, req.FeatureVersion, req.Pc.Edition, req.Now ?? TimeProvider.System.GetUtcNow());
            if (warning.Needed && req.AcceptedWarningEntryIds?.Contains(entry.Id) != true)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.ApprovalRequired, "needs you to accept the warning: " + warning, effectivePolicy: effectivePolicy);
        }
        else if (req.RequireLiveGate)
        {
            var gate = ExecutionGate.Evaluate(entry, req.FeatureVersion, req.Pc.Edition, req.ExplicitOptIn);
            if (!gate.MayLeaveDryRun)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.Unvalidated, gate.Reason, effectivePolicy: effectivePolicy);
        }

        var isApproved = req.ApprovedEntryIds?.Contains(entry.Id) ?? false;
        if (entry.Tier == Tier.NeedsOk && !isApproved)
        {
            if (req.RequireLiveGate || req.RequireApprovalEvenInDryRun)
            {
                var reason = dep.Verdict == DependencyVerdict.NeedsOk
                    ? "needs your OK: " + dep.Reason
                    : "needs your OK";
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.ApprovalRequired, reason, effectivePolicy: effectivePolicy);
            }
            if (dep.Verdict == DependencyVerdict.NeedsOk)
                return ForwardAuthDecision.Deny(ForwardAuthFailureKind.DependencyBlocked, dep.Reason, diagnosisOnly: true, effectivePolicy);
        }

        return ForwardAuthDecision.Allow(effectivePolicy);
    }

    /// <summary>
    /// Single authoritative restore-direction dependency evaluation against the actual <paramref name="effectiveRestore"/>
    /// state being written, using the integrity-checked journal row as the un-weakenable minimum policy.
    /// </summary>
    public static DependencyDecision EvaluatePersistedRestore(
        JournalRow persistedRow,
        StateSnapshot effectiveRestore,
        DependencyPolicy additionalChecks,
        IDependencyProbe? dependencies)
    {
        var persistedPolicy = DependencyPolicy.FromJournal(persistedRow);
        var effectivePolicy = DependencyPolicy.Strengthen(persistedPolicy, additionalChecks);
        return Dependencies.EvaluateRestore(effectiveRestore, effectivePolicy, dependencies);
    }

    /// <summary>
    /// Single authoritative automatic-rollback authorization shared by <see cref="Executor"/> (verification-failure
    /// rollback and multi-op entry rollback) and <see cref="UndoService.ReApply"/> (verification-failure rollback),
    /// enforced both upfront and atomically at the <c>adapter.Undo</c> mutation boundary.
    /// Uses the integrity-checked persisted journal policy as the minimum (strengthened by any current catalog policy).
    /// </summary>
    public static string? AuthorizeAutomaticRollback(
        JournalRow persistedRow,
        CatalogEntry? currentEntry,
        Operation op,
        StateSnapshot liveCurrent,
        StateSnapshot effectiveRestore,
        PcProfile pc,
        ITargetEnumerator targets,
        IDependencyProbe? dependencies)
    {
        if (pc is null || targets is null)
            return "required rollback security context is missing; failing closed";
        if (pc.ManagedBlock is { } managed)
            return managed;

        var inspection = InspectTarget(op, liveCurrent, persistedRow.Fingerprint, targets, requireEnumerated: true);
        if (inspection.Gone) return "target no longer exists";
        if (inspection.Replaced) return "target was replaced (fingerprint changed)";
        if (inspection.NotEnumerated) return $"'{OperationInfo.TargetOf(op)}' is no longer enumerated by the engine";
        if (inspection.PolicyControlled) return $"'{OperationInfo.TargetOf(op)}' is now controlled by organizational policy; it is never overridden";
        if (currentEntry is not null && currentEntry.Tier == Tier.Safe && inspection.Enumerated!.PublisherIsMicrosoft)
            return $"'{OperationInfo.TargetOf(op)}' is a Microsoft component by enumeration; automatic rollback refused";

        DependencyPolicy currentPolicy;
        try { currentPolicy = currentEntry is null ? DependencyPolicy.Unestablished : DependencyPolicy.From(currentEntry.DependencyChecks); }
        catch (ArgumentException ex) { return ex.Message; }

        // 1. Restore-direction dependency check against the actual effective state being written.
        // Persisted journal policy is the un-weakenable minimum; missing/unestablished metadata fails closed on disabling restores.
        var restoreDep = EvaluatePersistedRestore(persistedRow, effectiveRestore, currentPolicy, dependencies);
        if (restoreDep.Verdict != DependencyVerdict.Ok)
            return restoreDep.Reason;

        // 2. Forward-entry dependency drift check for automatic rollback of disabling operations:
        // unions persisted journal checks with current catalog checks so neither can weaken the other.
        if (currentEntry is not null)
        {
            var persistedPolicy = DependencyPolicy.FromJournal(persistedRow);
            var forwardPolicy = DependencyPolicy.StrengthenWithVerifiedCatalog(persistedPolicy, currentPolicy);
            var forwardDep = Dependencies.EvaluateForOperations(currentEntry.Apply ?? [op], forwardPolicy, dependencies);
            if (forwardDep.Verdict != DependencyVerdict.Ok)
                return forwardDep.Reason;
        }

        return null;
    }
}
