using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

/// <summary>
/// What the engine's own enumeration knows about a target (2: publisher truth comes from here, never from the catalog).
/// <see cref="PolicyControlled"/> is the per-setting policy result (the real enumerator merges <c>PolicyProbe</c> here; a probe that could not
/// read must report true): a policy-controlled target is diagnosis-only and is never overridden, at plan time or at apply time.
/// </summary>
public sealed record EnumeratedTarget(bool PublisherIsMicrosoft, bool PolicyControlled = false);

/// <summary>A game executable the user chose, after the host opened and identified it: the bound target id and the identity the preview and consent pin.</summary>
public sealed record SelectedGame(string TargetId, string Pin);

/// <summary>
/// The engine's own list of things a catalog may point at (services, tasks, startup entries, packages) plus engine-defined settings and
/// locations. Returns null for anything the engine did not enumerate. This assembly has only the fake one.
/// </summary>
public interface ITargetEnumerator
{
    EnumeratedTarget? Find(OperationKind kind, string target);

    /// <summary>A known per-user setting this engine cannot reach because it does not run as the signed-in user.</summary>
    bool IsOtherAccountsSetting(OperationKind kind, string target) => false;

    /// <summary>The operation with its target bound to what this PC really has, for one plan; null when it cannot be verified.</summary>
    Operation? Bind(Operation op) => op;

    /// <summary>
    /// Opens a user-chosen executable path (untrusted text) and, only if it is one plain local file the host may set a GPU preference for, holds it open until
    /// <see cref="ReleaseSelections"/> and returns its bound id and identity pin. Null refuses.
    /// </summary>
    SelectedGame? BindSelectedGame(string path) => null;

    /// <summary>Ends the request: files held open by <see cref="BindSelectedGame"/> are released.</summary>
    void ReleaseSelections() { }
}

/// <summary>Thrown by every member of <see cref="RealAdapterUnavailable"/>: the real Windows adapter does not exist in this build.</summary>
public sealed class RealAdapterUnavailableException() : NotSupportedException("The real Windows adapter is not part of this build (it arrives in a later milestone).");

/// <summary>
/// The "real adapter" slot, as a stub that does nothing but throw. No registry, service, task, file or package API is referenced anywhere in
/// the Engine assembly (a test scans the assembly), so no code path can reach Windows. The executor refuses a real run on this adapter up front.
/// </summary>
public sealed class RealAdapterUnavailable : ISystemAdapter
{
    public static RealAdapterUnavailable Instance { get; } = new();
    private RealAdapterUnavailable() { }
    public StateSnapshot Detect(Operation op) => throw new RealAdapterUnavailableException();
    public AdapterResult Apply(Operation op, MutationPrecondition precondition) => throw new RealAdapterUnavailableException();
    public AdapterResult Verify(Operation op, StateSnapshot? expectedOrigin = null) => throw new RealAdapterUnavailableException();
    public AdapterResult Undo(Operation op, StateSnapshot restore, MutationPrecondition precondition) => throw new RealAdapterUnavailableException();
}

public readonly record struct GateDecision(bool MayLeaveDryRun, string Reason);

/// <summary>Entry-status gate: only an entry validated for THIS feature version and THIS edition at devpc-validated or better, and only after explicit opt-in, may leave dry-run.</summary>
public static class ExecutionGate
{
    public const ValidationStatus MinimumStatus = ValidationGate.MinimumStatus;

    /// <summary>See <see cref="ValidationGate.StatusFor"/> (shared with the app's read-only availability labels).</summary>
    public static ValidationStatus StatusFor(CatalogEntry entry, string featureVersion, WindowsEdition? edition) => ValidationGate.StatusFor(entry, featureVersion, edition);

    /// <summary>See <see cref="ValidationGate.ServicingProblem"/>. Shared by real runs and re-apply.</summary>
    public static string? ServicingProblem(string featureVersion, WindowsEdition? edition, DateTimeOffset now) => ValidationGate.ServicingProblem(featureVersion, edition, now);

    public static GateDecision Evaluate(CatalogEntry entry, string featureVersion, WindowsEdition? edition, bool explicitOptIn)
    {
        var status = StatusFor(entry, featureVersion, edition);
        if (!explicitOptIn) return new(false, "dry-run is the default; leaving it needs explicit opt-in");
        if (!Enum.IsDefined(status) || status < MinimumStatus)
            return new(false, $"validation status for {featureVersion} on edition {edition?.ToString() ?? "unknown"} is {status}, below {MinimumStatus}: dry-run only");
        return new(true, $"{status} for {featureVersion} on {edition} with explicit opt-in");
    }
}

/// <summary>Dry-run is the default (<see cref="DryRun"/> = true). A real run needs BOTH <c>DryRun = false</c> and <see cref="ExplicitOptIn"/>; either one alone stays dry-run.</summary>
public sealed record ExecutionOptions
{
    /// <summary>Feature version of THIS PC, e.g. "11-26H2": compatibility and the status gate are evaluated against it.</summary>
    public required string FeatureVersion { get; init; }

    /// <summary>Edition, architecture and managed-PC facts of THIS PC. Required so no caller can forget them; unknown members fail closed.</summary>
    public required PcProfile Pc { get; init; }

    public bool DryRun { get; init; } = true;
    public bool ExplicitOptIn { get; init; }

    /// <summary>NeedsOk entries run only when the user ticked them; Safe entries never need it.</summary>
    public IReadOnlySet<string> ApprovedEntryIds { get; init; } = new HashSet<string>();

    /// <summary>Entries whose <see cref="ApplyWarning"/> the user accepted. Needed only for a real run of an entry that has a warning.</summary>
    public IReadOnlySet<string>? AcceptedWarningEntryIds { get; init; }

    /// <summary>
    /// "no restore point" per-item approvals: when no restore point is available for a live batch,
    /// <see cref="Reversibility.PartlyReversible"/> entries require explicit individual approval here (with the
    /// "no restore point — this can't be fully undone" warning); <see cref="Reversibility.Reversible"/> entries proceed normally.
    /// </summary>
    public IReadOnlySet<string>? NoRestorePointApprovedEntryIds { get; init; }

    /// <summary>
    /// Discovered startup targets bound at plan time (token -> fingerprint recorded by <see cref="StartupBinder"/>): the item must still hold that
    /// fingerprint at plan and at apply time, and must never be a Microsoft/Windows item. Null = no bound targets.
    /// </summary>
    public IReadOnlyDictionary<string, string>? BoundStartupFingerprints { get; init; }

    /// <summary>IPC snapshots used for the displayed plan, digest comparison, and subsequent mutation guard.</summary>
    internal IReadOnlyDictionary<Operation, StateSnapshot?>? PreviewStates { get; init; }

    /// <summary>Safety margin for the pre-flight free-space check.</summary>
    public long MarginBytes { get; init; } = 50L * 1024 * 1024;

    /// <summary>Consumed single-use authorization transaction ID persisted onto every journalled change.</summary>
    public string? TransactionId { get; init; }

    /// <summary>Journal decoder version stamped onto live journalled mutations.</summary>
    public int DecoderVersion { get; init; } = ChangeJournal.CurrentDecoderVersion;

    /// <summary>When true, immediate execution uses the exact same <see cref="ExactAdmissionGate"/> contract as preview and selection.</summary>
    public bool RequireExactTupleAdmission { get; init; }
    public Func<bool, (Revifox.Core.WindowsPolicySecurityInventory? Policy, Revifox.Core.DeviceInventorySnapshot? Devices)>? ReadForwardSafety { get; init; }
    public DeviceInventorySnapshot? Devices { get; init; }
    public WindowsPolicySecurityInventory? PolicySecurity { get; init; }
    public bool RequirePolicySafetyInventory { get; init; }
    internal Func<DateTimeOffset>? Clock { get; init; }

    public bool LeavesDryRun => !DryRun && ExplicitOptIn;
}

public enum EntryDisposition
{
    /// <summary>Dry-run: planned and journalled, nothing applied.</summary>
    Planned,
    /// <summary>Ran through the journal (see the per-change states).</summary>
    Executed,
    /// <summary>Lint, enumeration, compatibility, gate or pre-flight said no; nothing journalled.</summary>
    Refused,
    /// <summary>Valid but not selected (NeedsOk entry the user did not tick).</summary>
    Skipped,
}

public sealed record ChangeReport(string Description, string? Current, string Target, string? ChangeId, ChangeState? State, string Note);

/// <summary><see cref="DiagnosisOnly"/>: refused because this PC, this setting or this entry's tested range makes it a finding only (managed PC, policy, compatibility, dependency), never an apply.</summary>
public sealed record EntryReport(string EntryId, EntryDisposition Disposition, string Reason, IReadOnlyList<ChangeReport> Changes, bool DiagnosisOnly = false, ApplyWarning Warning = default);

/// <summary><see cref="ManagedPcBanner"/>: show the persistent "This PC is managed by your organization" banner (Managed or PossiblyManaged).</summary>
public sealed record ExecutionReport(
    string BatchId, bool DryRun, string ModeReason, IReadOnlyList<EntryReport> Entries,
    IReadOnlyList<string> PreflightIssues, bool Halted, string? HaltReason, bool ManagedPcBanner = false, ManagedPcState ManagedPcState = ManagedPcState.Unmanaged);

/// <summary>
/// Runs catalog entries, and only catalog operations, through <see cref="ISystemAdapter"/>. At plan time it RE-RUNS <see cref="CatalogLinter"/> on the
/// entry, re-validates each resolved target (<see cref="OperationInfo.Validate"/>), and requires every target to be engine-enumerated
/// (2/3, a Safe entry whose target the enumeration says is Microsoft is refused, whatever the catalog declares). Dispatch is a closed
/// switch over <see cref="OperationKind"/> (6, see <see cref="Describe"/> and <see cref="OperationInfo"/>); unknown = error.
/// DRY-RUN BY DEFAULT: it plans, journals each change as Planned and then NotApplied with a "dry-run" note, and never calls Apply. A real run goes
/// through the existing <see cref="ChangeRunner"/> (individually recoverable changes; the batch is not atomic) after pre-flight.
/// </summary>
public sealed class Executor(
    ChangeJournal journal,
    ISystemAdapter adapter,
    ITargetEnumerator targets,
    IPreflight preflight,
    IKillPoints? kill = null,
    IDependencyProbe? dependencies = null,
    IBatchRestorePointGate? restorePoint = null,
    TimeProvider? clock = null)
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    private const int JournalBytesPerChange = 4096;
    private const string PartlyReversibleNoRestorePointReason = "no restore point — this can't be fully undone";

    internal static IReadOnlyList<CatalogEntry> OrderSelectedEntries(IEnumerable<CatalogEntry> entries)
    {
        var remaining = entries.ToList();
        var ordered = new List<CatalogEntry>(remaining.Count);
        var done = new HashSet<string>(StringComparer.Ordinal);
        while (remaining.FindIndex(e => (e.PrerequisiteEntryIds ?? []).All(done.Contains)) is var next && next >= 0)
        {
            var entry = remaining[next];
            remaining.RemoveAt(next);
            ordered.Add(entry);
            done.Add(entry.Id);
        }
        return ordered;
    }

    public ExecutionReport Execute(string batchId, IReadOnlyList<CatalogEntry> entries, ExecutionOptions options)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(options);
        if (options.Pc is null) throw new ArgumentException("The PC profile is required.", nameof(options));
        if (string.IsNullOrWhiteSpace(options.FeatureVersion)) throw new ArgumentException("A feature version is required.", nameof(options));
        var real = options.LeavesDryRun;
        var modeReason = real ? "real run: explicit opt-in given"
            : options.DryRun ? "dry-run (default): nothing is applied"
            : "dry-run: DryRun was turned off but there is no explicit opt-in";

        // Unless an entry is open by acceptance, a real run on a Windows version Microsoft no longer services (or one this build does not know) is a
        // finding only; dry-run/plan is unaffected.
        var unserviced = real ? ServicingProblem(options) : null;
        var now = options.Clock?.Invoke() ?? _clock.GetUtcNow();
        var warnings = new Dictionary<int, ApplyWarning>();

        var slots = new EntryReport?[entries.Count];
        var accepted = new List<(int Slot, CatalogEntry Entry, List<Operation> Ops)>();
        var claimed = new HashSet<string>(StringComparer.Ordinal);
        var seenIds = new HashSet<string>(StringComparer.Ordinal);

        for (var slot = 0; slot < entries.Count; slot++)
        {
            var rawEntry = entries[slot] ?? throw new ArgumentException("Null entry.", nameof(entries));
            // Capture an immutable policy snapshot at planning so caller-owned mutable collections
            // (DependencyChecks, Apply, Validation, Compatibility, etc.) cannot weaken later checks.
            var entry = EngineAuthorization.SnapshotEntry(rawEntry);
            if (!seenIds.Add(entry.Id ?? "")) { slots[slot] = new(entry.Id ?? "", EntryDisposition.Refused, "entry listed twice in one batch", []); continue; }
            var open = options.Pc.OpenByAcceptance(entry, options.FeatureVersion);
            if (unserviced is not null && !open) { slots[slot] = new(entry.Id ?? "", EntryDisposition.Refused, unserviced, [], DiagnosisOnly: true); continue; }
            if (open) warnings[slot] = ValidationGate.WarningFor(entry, options.FeatureVersion, options.Pc.Edition, now);
            var (disposition, reason, ops, diagnosisOnly) = Assess(entry, options, real, claimed, now);
            if (disposition == EntryDisposition.Planned) accepted.Add((slot, entry, ops));
            else slots[slot] = new(entry.Id ?? "", disposition, reason, [], diagnosisOnly);
        }

        void HoldUnavailableDependencies()
        {
            if (!accepted.Any(a => a.Entry.PrerequisiteEntryIds is { Count: > 0 })) return;
            var ordered = OrderSelectedEntries(accepted.Select(a => a.Entry));
            var byEntry = accepted.ToDictionary(a => a.Entry.Id, StringComparer.Ordinal);
            var orderedIds = ordered.Select(e => e.Id).ToHashSet(StringComparer.Ordinal);
            foreach (var (slot, entry, _) in accepted.Where(a => !orderedIds.Contains(a.Entry.Id)))
                slots[slot] = new(entry.Id, EntryDisposition.Refused, "A required entry is missing, refused or in a dependency cycle.", []);
            accepted = ordered.Select(e => byEntry[e.Id]).ToList();
        }

        HoldUnavailableDependencies();
        var issues = new List<string>();
        var changeCount = accepted.Sum(a => a.Ops.Count);
        if (accepted.Count > 0)
        {
            var pre = preflight.Check(new PreflightRequest(changeCount * (long)JournalBytesPerChange, 0, 0, options.MarginBytes));
            issues.AddRange(pre.Issues);
            string? block = real && adapter is RealAdapterUnavailable ? "the real adapter is not available in this build"
                : real && !pre.CanStart ? "pre-flight failed: " + string.Join(" ", pre.Issues) : null;
            if (block is not null)
            {
                foreach (var (slot, entry, _) in accepted) slots[slot] = new(entry.Id, EntryDisposition.Refused, block, []);
                accepted.Clear();
            }
            else if (restorePoint is not null)
            {
                var rp = restorePoint.PrepareForBatch(batchId, pre, dryRun: !real);
                if (!string.IsNullOrWhiteSpace(rp.Explanation))
                    issues.Add(rp.Explanation);

                if (real && rp.RequiresNoRestorePointFlow)
                {
                    var noRpApprovals = options.NoRestorePointApprovedEntryIds;
                    for (var i = accepted.Count - 1; i >= 0; i--)
                    {
                        var (slot, entry, _) = accepted[i];
                        if (entry.Reversibility == Reversibility.PartlyReversible
                            && (noRpApprovals is null || !noRpApprovals.Contains(entry.Id)))
                        {
                            slots[slot] = new(entry.Id, EntryDisposition.Refused, PartlyReversibleNoRestorePointReason, []);
                            accepted.RemoveAt(i);
                        }
                    }
                    HoldUnavailableDependencies();
                }
            }
        }

        bool halted = false;
        string? haltReason = null;
        if (accepted.Count > 0)
        {
            if (!real) PlanDryRun(batchId, accepted, slots, options);
            else (halted, haltReason) = RunReal(batchId, accepted, slots, options);
        }

        var entryReports = slots.Select((s, i) => s! with { Warning = warnings.GetValueOrDefault(i) }).ToList();
        return new ExecutionReport(batchId, !real, modeReason, entryReports, issues, halted, haltReason, options.Pc.ManagedBanner, options.Pc.ManagedState);
    }

    /// <summary>Null when Microsoft still services this feature version for this PC's edition today; otherwise the plain diagnosis-only reason.</summary>
    private string? ServicingProblem(ExecutionOptions options) => ExecutionGate.ServicingProblem(options.FeatureVersion, options.Pc.Edition,
        options.Clock?.Invoke() ?? _clock.GetUtcNow());

    /// <summary>Returns Planned for "accepted", otherwise Refused/Skipped with the reason (and whether the entry is diagnosis-only on this PC).</summary>
    private (EntryDisposition, string, List<Operation>, bool) Assess(CatalogEntry entry, ExecutionOptions options, bool real, HashSet<string> claimed, DateTimeOffset now)
    {
        (EntryDisposition, string, List<Operation>, bool) No(EntryDisposition d, string why, bool diagnosisOnly = false) => (d, why, [], diagnosisOnly);

        // 1: lint again at plan time, as a one-entry catalog.
        var lint = CatalogLinter.Lint(new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 1, Entries = [entry] },
            engineBoundStartupTargets: options.BoundStartupFingerprints?.Keys.ToHashSet(StringComparer.Ordinal));
        var errors = lint.Where(f => f.Severity == LintSeverity.Error).Select(f => f.Code).Distinct().ToList();
        if (errors.Count > 0) return No(EntryDisposition.Refused, "failed lint at plan time: " + string.Join(", ", errors));

        var ops = entry.Apply.ToList();
        foreach (var op in ops)
        {
            if (OperationInfo.Validate(op) is { } bad) return No(EntryDisposition.Refused, "target rejected at plan time: " + bad);
            var kind = OperationInfo.KindOf(op);
            var target = OperationInfo.TargetOf(op);
            try { _ = Describe(kind, op); } // the closed switch runs BEFORE anything is journalled: an unknown kind is an error here, not later
            catch (ArgumentException) { return No(EntryDisposition.Refused, "unknown operation kind"); }
            if (claimed.Contains(kind + ":" + target)) return No(EntryDisposition.Refused, $"'{target}' is already changed by another entry in this batch");
        }

        // Single authoritative forward authorization (compatibility, managed PC, enumeration, policy, Microsoft+Safe, dependencies, gate, approval).
        var decision = EngineAuthorization.AuthorizeForward(new ForwardAuthRequest(
            Entry: entry,
            SpecificOp: null,
            LiveTarget: null,
            FeatureVersion: options.FeatureVersion,
            Pc: options.Pc,
            Targets: targets,
            Dependencies: dependencies,
            RequireLiveGate: real,
            ExplicitOptIn: options.ExplicitOptIn,
            ApprovedEntryIds: options.ApprovedEntryIds,
            PersistedMinimum: DependencyPolicy.Unestablished,
            EnforceMinimumValidationInDryRun: false,
            RequireApprovalEvenInDryRun: true,
            AcceptedWarningEntryIds: options.AcceptedWarningEntryIds,
            Now: now,
            RequireExactTupleAdmission: options.RequireExactTupleAdmission,
            Devices: options.Devices,
            PolicySecurity: options.PolicySecurity,
            RequirePolicySafetyInventory: options.RequirePolicySafetyInventory));

        if (!decision.Authorized)
        {
            var disp = decision.FailureKind == ForwardAuthFailureKind.ApprovalRequired ? EntryDisposition.Skipped : EntryDisposition.Refused;
            return No(disp, decision.Reason, decision.DiagnosisOnly);
        }

        foreach (var op in ops.Where(o => options.BoundStartupFingerprints?.ContainsKey(OperationInfo.TargetOf(o)) == true))
        {
            StateSnapshot live;
            try { live = adapter.Detect(op); }
            catch (Exception ex) when (ex is not SimulatedCrash) { return No(EntryDisposition.Refused, "the startup item could not be read; nothing is applied"); }
            if (BoundTargetProblem(op, live, options) is { } problem) return No(EntryDisposition.Refused, problem);
        }

        foreach (var op in ops) claimed.Add(OperationInfo.KindOf(op) + ":" + OperationInfo.TargetOf(op));
        return (EntryDisposition.Planned, "", ops, false);
    }

    /// <summary>A bound discovered startup item must still be the one that was bound (fingerprint) and must not be Microsoft/Windows; null when fine or not a bound target.</summary>
    private string? BoundTargetProblem(Operation op, StateSnapshot live, ExecutionOptions options)
    {
        var target = OperationInfo.TargetOf(op);
        if (options.BoundStartupFingerprints is not { } planned || !planned.TryGetValue(target, out var fingerprint)) return null;
        if (!string.Equals(live.Fingerprint, fingerprint, StringComparison.Ordinal)) return "the startup item changed since it was planned (fingerprint differs); nothing is applied";
        return targets.Find(OperationInfo.KindOf(op), target) is { PublisherIsMicrosoft: false } ? null : "a Microsoft or Windows startup item is never changed";
    }

    private void PlanDryRun(string batchId, List<(int Slot, CatalogEntry Entry, List<Operation> Ops)> accepted, EntryReport?[] slots, ExecutionOptions options)
    {
        var ids = new ChangeRunner(journal, adapter).Plan(batchId, ChangeSpecs(accepted, null, 1));
        var index = 0;
        foreach (var (slot, entry, ops) in accepted)
        {
            var changes = new List<ChangeReport>();
            for (var opIndex = 0; opIndex < ops.Count; opIndex++)
            {
                var op = ops[opIndex];
                StateSnapshot? current = null;
                try { current = options.PreviewStates is { } states ? states[op] : adapter.Detect(op); }
                catch (Exception ex) when (ex is not SimulatedCrash) { /* read-only probe failed: report without a current value */ }
                var target = OperationInfo.TargetSnapshot(op);
                var note = "dry-run: " + (current is not null && Vocabulary.MatchesLogicalTarget(current, target)
                    ? "already in the desired state, nothing to do" : "would " + Describe(OperationInfo.KindOf(op), op));
                var done = journal.Transition(ids[index++], ChangeState.NotApplied, note);
                changes.Add(new ChangeReport(Describe(OperationInfo.KindOf(op), op), current?.Value, target.Value, done.ChangeId, done.State, note));
            }
            slots[slot] = new(entry.Id, EntryDisposition.Planned, "dry-run: planned and journalled, nothing applied", changes);
        }
    }

    /// <summary>An operation of an entry is complete when it is Verified, or NotApplied because the world already held the desired value (original = target).</summary>
    internal static bool IsComplete(JournalRow row)
    {
        if (row.State == ChangeState.Verified) return true;
        if (row.State != ChangeState.NotApplied) return false;
        try { return row.Original is { } original && Vocabulary.MatchesLogicalTarget(original, row.Target); }
        catch (FormatException) { return false; }
    }

    private (bool Halted, string? Reason) RunReal(string batchId, List<(int Slot, CatalogEntry Entry, List<Operation> Ops)> accepted, EntryReport?[] slots, ExecutionOptions options)
    {
        var byEntry = accepted.ToDictionary(a => a.Entry.Id, a => a.Entry, StringComparer.Ordinal);

        // Apply-time & mutation-boundary authorization (TOCTOU): re-checked before Applying AND
        // inside adapter.Apply precondition using the immutable planned entry snapshot & single authoritative EngineAuthorization.
        string? Guard(ChangeSpec spec, StateSnapshot original)
        {
            var entry = byEntry[spec.EntryId];
            var safety = options.ReadForwardSafety?.Invoke(ValidationGate.HardwareProblem(entry) is not null)
                ?? (options.PolicySecurity, options.Devices);
            if (options.PreviewStates is { } states && states[spec.Operation] != original)
                return "the target changed after preview; preview it again";
            var batchRows = journal.Changes(batchId);
            if (batchRows.Any(r => r.EntryId == spec.EntryId && r.OpIndex < spec.OpIndex && !IsComplete(r)))
                return "an earlier operation of this entry did not complete, so this one is not applied";
            if (entry.PrerequisiteEntryIds is { Count: > 0 } prerequisites
                && batchRows.Any(r => prerequisites.Contains(r.EntryId, StringComparer.Ordinal) && !IsComplete(r)))
                return "a required entry did not complete, so this entry is not applied";
            if (BoundTargetProblem(spec.Operation, original, options) is { } boundProblem) return boundProblem;
            var decision = EngineAuthorization.AuthorizeForward(new ForwardAuthRequest(
                Entry: entry,
                SpecificOp: spec.Operation,
                LiveTarget: original,
                FeatureVersion: options.FeatureVersion,
                Pc: options.Pc,
                Targets: targets,
                Dependencies: dependencies,
                RequireLiveGate: true,
                ExplicitOptIn: options.ExplicitOptIn,
                ApprovedEntryIds: options.ApprovedEntryIds,
                PersistedMinimum: spec.DependencyPolicy,
                EnforceMinimumValidationInDryRun: false,
                RequireApprovalEvenInDryRun: true,
                AcceptedWarningEntryIds: options.AcceptedWarningEntryIds,
                Now: options.Clock?.Invoke() ?? _clock.GetUtcNow(),
                RequireExactTupleAdmission: options.RequireExactTupleAdmission,
                Devices: safety.Item2,
                PolicySecurity: safety.Item1,
                RequirePolicySafetyInventory: options.RequirePolicySafetyInventory));
            return decision.Authorized ? null : decision.Reason;
        }

        // Rollback-time guard enforced on BOTH verification-failure rollback and multi-op entry rollback via
        // single authoritative EngineAuthorization.AuthorizeAutomaticRollback using integrity-checked journal policy + immutable snapshot.
        string? RollbackGuard(JournalRow persistedRow, StateSnapshot current, StateSnapshot effectiveRestore) =>
            EngineAuthorization.AuthorizeAutomaticRollback(
                persistedRow,
                byEntry[persistedRow.EntryId],
                persistedRow.Operation,
                current,
                effectiveRestore,
                options.Pc,
                targets,
                dependencies);

        var effectiveDecoderVersion = options.TransactionId is not null ? options.DecoderVersion : 1;
        var specs = ChangeSpecs(accepted, options.TransactionId, effectiveDecoderVersion);
        var result = new ChangeRunner(
            journal,
            adapter,
            kill,
            Guard,
            rollbackGuard: RollbackGuard,
            dependencies: dependencies).Run(batchId, specs);

        // An entry is all-or-honest: when one of its operations did not complete, its already-Verified operations are undone, journal-driven,
        // policy-guarded, restore-dependency-guarded, and conflict-aware (UndoService), newest first. Where safe rollback cannot be established, current state is preserved as Conflict.
        var undo = new UndoService(journal, adapter, kill, targets, dependencies: dependencies);
        var rolledBack = new Dictionary<string, (int Undone, int Left)>(StringComparer.Ordinal);
        foreach (var (_, entry, _) in accepted)
        {
            var rows = journal.Changes(batchId).Where(r => r.EntryId == entry.Id).OrderBy(r => r.OpIndex).ToList();
            if (rows.All(IsComplete)) continue;
            var verified = rows.Where(r => r.State == ChangeState.Verified).Reverse().ToList();
            var rollbackOpts = UndoOptions.Live with
            {
                RefuseOnDependencyChange = true,
                RecordRefusalAsConflict = true,
                DependencyChecks = entry.DependencyChecks,
                Dependencies = dependencies,
                RollbackGuard = (row, cur) =>
                {
                    if (row.Original is null) return "no original state was recorded for rollback";
                    var resolved = EngineAuthorization.ResolveRestoreTarget(row.Operation, row.Original);
                    if (resolved.ProblemReason is not null) return resolved.ProblemReason;
                    if (resolved.WithheldReason is not null) return resolved.WithheldReason;
                    return RollbackGuard(row, cur, resolved.EffectiveRestore!);
                },
            };
            foreach (var r in verified) undo.Undo(r.ChangeId, rollbackOpts);
            var after = journal.Changes(batchId).Where(r => verified.Any(v => v.ChangeId == r.ChangeId)).ToList();
            rolledBack[entry.Id] = (after.Count(r => r.State == ChangeState.Reverted), after.Count(r => r.State != ChangeState.Reverted));
        }

        foreach (var (slot, entry, _) in accepted)
        {
            var rows = journal.Changes(batchId).Where(r => r.EntryId == entry.Id).OrderBy(r => r.OpIndex).ToList();
            var changes = rows.Select(r => new ChangeReport(Describe(OperationInfo.KindOf(r.Operation), r.Operation), r.Original?.Value, r.Target.Value, r.ChangeId, r.State, r.Note)).ToList();
            string reason;
            if (rows.All(IsComplete)) reason = "all changes completed";
            else if (!rolledBack.TryGetValue(entry.Id, out var rb) || rb.Undone + rb.Left == 0) reason = "some changes did not complete; see the per-change states";
            else if (rb.Left == 0) reason = $"an operation of this entry did not complete; the {rb.Undone} earlier operation(s) were rolled back, so the entry is not half applied";
            else reason = $"an operation of this entry did not complete; {rb.Undone} earlier operation(s) were rolled back and {rb.Left} could not be (see the per-change states): the entry is partly applied";
            slots[slot] = new(entry.Id, EntryDisposition.Executed, reason, changes);
        }
        return (result.Halted, result.HaltReason);
    }

    private static IReadOnlyList<ChangeSpec> ChangeSpecs(
        List<(int Slot, CatalogEntry Entry, List<Operation> Ops)> accepted, string? transactionId, int decoderVersion) =>
        [.. accepted.SelectMany(a => a.Ops.Select((op, i) => new ChangeSpec(a.Entry.Id, i, op, a.Entry.Reversibility,
            a.Entry.DependencyChecks ?? [], TransactionId: transactionId, DecoderVersion: decoderVersion)
            { PrerequisiteEntryIds = a.Entry.PrerequisiteEntryIds ?? [] }))];

    /// <summary>The closed dispatch on <see cref="OperationKind"/>: a human sentence for one operation. An unknown kind is an error, never a default.</summary>
    internal static string Describe(OperationKind kind, Operation op)
    {
        var target = OperationInfo.TargetOf(op);
        var value = OperationInfo.ExpectedValue(op);
        return kind switch
        {
            OperationKind.SetRegistryValue => $"set setting '{target}' to {value}",
            OperationKind.SetServiceStartType => $"set service '{target}' to {value}",
            OperationKind.DisableScheduledTask => $"set scheduled task '{target}' to {value}",
            OperationKind.DisableStartupEntry => $"set startup entry '{target}' to {value}",
            OperationKind.RemoveAppPackage => $"remove app package '{target}' (the engine cannot undo this)",
            OperationKind.CleanRegenerableLocation => $"clean regenerable location '{target}'",
            OperationKind.SetPowerSetting => $"set power setting '{target}' to {value}",
            OperationKind.SetNetworkDns => $"set IPv4 DNS on interface '{target}' to {value}",
            OperationKind.SetWindowsOptionalFeature => $"set Windows optional feature '{target}' to {value}",
            OperationKind.RemoveProvisionedPackage => $"remove provisioned app package '{target}' for future accounts (the engine cannot undo this)",
            OperationKind.UninstallMsiProduct => $"uninstall MSI product '{target}' (the engine cannot undo this)",
            OperationKind.SetPerAppGpuPreference => $"set per-app GPU preference for '{target}' to {value}",
            _ => throw new ArgumentOutOfRangeException(nameof(kind), "Unknown operation kind; the executor only runs the closed catalog set."),
        };
    }
}
