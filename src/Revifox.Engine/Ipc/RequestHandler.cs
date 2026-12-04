using Revifox.Catalog;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Engine.Ipc;

/// <summary>The engine's own catalog of runnable entries, by id. Anything not in it does not exist as far as IPC is concerned.</summary>
public interface IEngineCatalog
{
    string? SourceDigest => null;
    CatalogEntry? Find(string entryId);
    IReadOnlyList<CatalogEntry> All();
}

/// <summary>
/// An in-memory catalog that RE-LINTS every entry at load (ENGINE-MUST 1): an entry that fails <see cref="CatalogLinter"/>, has an id that
/// is not a protocol-safe slug, or is listed twice is not loaded at all, so it cannot be named over IPC.
/// </summary>
public sealed class InMemoryEngineCatalog : IEngineCatalog
{
    private readonly Dictionary<string, CatalogEntry> _entries = new(StringComparer.Ordinal);

    public string? SourceDigest { get; }

    public InMemoryEngineCatalog(Revifox.Catalog.Catalog verified) : this(verified.Entries) => SourceDigest = PreviewDigest.CatalogHash(verified);

    public InMemoryEngineCatalog(IEnumerable<CatalogEntry> entries)
    {
        var duplicates = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawEntry in entries)
        {
            if (rawEntry is null || !RequestValidator.IsEntryId(rawEntry.Id)) continue;
            var entry = EngineAuthorization.SnapshotEntry(rawEntry);
            var lint = CatalogLinter.Lint(new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 1, Entries = [entry] });
            if (lint.Any(f => f.Severity == LintSeverity.Error)) continue;
            if (!_entries.TryAdd(entry.Id, entry)) duplicates.Add(entry.Id);
        }
        foreach (var d in duplicates) _entries.Remove(d);
    }

    public CatalogEntry? Find(string entryId) => _entries.GetValueOrDefault(entryId);
    public IReadOnlyList<CatalogEntry> All() => _entries.Values.OrderBy(e => e.Id, StringComparer.Ordinal).ToList();
}

/// <summary>
/// Engine-side mode. NOT part of any message: <see cref="DryRun"/> defaults to true, and leaving dry-run needs BOTH <c>DryRun = false</c> and
/// <see cref="ExplicitOptIn"/> here, and then still the per-entry status gate (spec section 25). The IPC contracts have no member that can
/// say "run for real", so no caller, however authenticated, can switch it. The packaged host sets it only from its admin-only opt-in flag
/// plus a verified catalog; even then PlanBatch/PlanSafeFixes stay dry-run and only ApplyBatch can execute.
/// </summary>
public sealed record EngineIpcSettings
{
    public required string FeatureVersion { get; init; }

    /// <summary>Edition, architecture and managed-PC facts (spec section 7); unknown members fail closed to diagnosis-only.</summary>
    public required PcProfile Pc { get; init; }
    public bool DryRun { get; init; } = true;
    public bool ExplicitOptIn { get; init; }
    public bool LeavesDryRun => !DryRun && ExplicitOptIn;

    /// <summary>
    /// Re-read per request (the packaged host wires the admin-only flag file): it can only take live away, never grant it. A session that started live
    /// stops writing the moment this says false (or throws). Null = no re-check (the start-of-session decision stands).
    /// </summary>
    public Func<bool>? OptInStillOn { get; init; }
}

/// <summary>
/// Maps VALIDATED IPC requests onto the existing <see cref="Executor"/> and <see cref="UndoService"/>. Order of defence, all before anything
/// is executed or journalled: shape (RequestValidator, again here so the handler is safe on its own) -> batch id unused -> every entry id
/// is in the engine's catalog (UnknownEntry) -> typed parameter overrides are numeric-op-only and inside the engine's own range
/// (InvalidParameter) -> every target of every apply operation was enumerated by the engine (UnknownTarget). Rejections are a closed
/// <see cref="ErrorCode"/> and nothing from the request is echoed. The executor then re-lints, re-validates, applies the entry-status
/// gate and dry-run default exactly as for any other caller. Undo is by journalled change id only, journal-driven (ENGINE-MUST 5);
/// the catalog undo hint is never supplied over IPC.
/// Discovered startup items: the request may carry a startup TOKEN for the signed template entry; <see cref="StartupBinder"/> binds it per request (single
/// use) to the engine's own enumeration. Without a <see cref="StartupBindingSource"/> every template fails closed; an unbound template never reaches the executor.
/// Cancel: the executor has no cooperative cancellation yet, so a cancel is honoured only before the batch has started executing
/// (<see cref="CancelOutcome.Cancelled"/>), after that it is <see cref="CancelOutcome.TooLate"/> (mid-batch cancel is a later milestone).
/// </summary>
public sealed class RequestHandler(
    ChangeJournal journal, ISystemAdapter adapter, ITargetEnumerator targets, IPreflight preflight, IEngineCatalog catalog,
    EngineIpcSettings settings, IKillPoints? kill = null, IDependencyProbe? dependencies = null, IBatchRestorePointGate? restorePoint = null,
    StartupBindingSource? startup = null, RecoveryReport? startupRecovery = null, Action? onJournalMutated = null) : IRequestHandler
{
    private sealed record Resolved(List<CatalogEntry> Entries, Dictionary<string, string> BoundFingerprints, Dictionary<string, EntryResult> Refused);

    private sealed class Pending(string batchId)
    {
        public string BatchId { get; } = batchId;
        public bool Started;
        public bool CancelRequested;
    }

    private readonly Executor _executor = new(journal, adapter, targets, preflight, kill, dependencies, restorePoint);
    private readonly UndoService _undo = new(journal, adapter, kill, targets, dependencies: dependencies);
    private readonly SemaphoreSlim _one = new(1, 1);
    private readonly object _lock = new();
    private readonly string _catalogHash = catalog.SourceDigest ?? PreviewDigest.CatalogHash(catalog);
    private Pending? _current;

    /// <summary>The one "may this request write" check: the session started live AND the opt-in is still on right now (a failed read counts as off).</summary>
    private bool EffectiveLive()
    {
        if (!settings.LeavesDryRun) return false;
        if (settings.OptInStillOn is not { } stillOn) return true;
        try { return stillOn(); }
        catch (Exception) { return false; }
    }

    private Dictionary<Operation, StateSnapshot?> ReadPreviewStates(IEnumerable<CatalogEntry> entries)
    {
        var states = new Dictionary<Operation, StateSnapshot?>();
        foreach (var op in entries.SelectMany(e => e.Apply).Distinct())
        {
            if (OperationInfo.Validate(op) is not null) continue;
            try { states[op] = adapter.Detect(op); }
            catch (Exception ex) when (ex is not SimulatedCrash) { states[op] = null; }
        }
        return states;
    }

    private Dictionary<string, string?> Digests(IEnumerable<CatalogEntry> entries, IReadOnlyDictionary<string, string>? bound, IReadOnlyDictionary<Operation, StateSnapshot?> states, IReadOnlyList<ParameterValue> parameters) =>
        entries.ToDictionary(e => e.Id, e => PreviewDigest.Compute(e, states, settings.FeatureVersion, settings.Pc.Edition, bound, _catalogHash, parameters,
            // the warning the user saw is part of what they confirmed: a support end date passing between preview and apply asks again
            settings.Pc.OpenByAcceptance(e, settings.FeatureVersion) ? ValidationGate.WarningFor(e, settings.FeatureVersion, settings.Pc.Edition, TimeProvider.System.GetUtcNow()) : default), StringComparer.Ordinal);

    /// <summary>The only request that can execute, and only when this engine's own settings leave dry-run (<see cref="EngineIpcSettings.LeavesDryRun"/>).</summary>
    public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct) => Run(body, preview: false, ct);

    /// <summary>Preview of the same batch: ALWAYS dry-run and no opt-in, whatever the session's mode, so a live session can still show a plan safely.</summary>
    public ApplyBatchReply PlanBatch(ApplyBatchBody body, CancellationToken ct) => Run(body, preview: true, ct);

    private ApplyBatchReply Run(ApplyBatchBody body, bool preview, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (RequestValidator.ValidateApply(body) is { } shape) throw new RequestRejectedException(shape);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);
        var pending = new Pending(body.BatchId);
        try
        {
            lock (_lock) _current = pending;
            using var writer = preview ? null : Writer();
            var resolved = Resolve(body);

            // Digests are computed BEFORE anything executes (afterwards Detect would read the new state), and the live decision is taken once, here.
            var states = ReadPreviewStates(resolved.Entries);
            var digests = Digests(resolved.Entries, resolved.BoundFingerprints, states, body.Parameters);
            var live = !preview && EffectiveLive();
            if (live)
            {
                // H1: block unsafe new live operations when unresolved crash-recovery states or conflicting target rows exist.
                if (HasBlockingRecoveryState(journal.Changes(), body.EntryIds))
                    throw new RequestRejectedException(ErrorCode.UnresolvedRecovery);

                // The user confirmed a set: every entry must match its preview, or nothing in the batch runs (nothing is journalled yet).
                var sent = (body.PreviewDigests ?? []).ToDictionary(d => d.EntryId, d => d.Digest, StringComparer.Ordinal);
                if (body.EntryIds.Any(id => !digests.TryGetValue(id, out var now) || !sent.TryGetValue(id, out var seen) || !string.Equals(now, seen, StringComparison.Ordinal)))
                    throw new RequestRejectedException(ErrorCode.PreviewChanged);
            }

            lock (_lock)
            {
                if (pending.CancelRequested || ct.IsCancellationRequested) throw new RequestRejectedException(ErrorCode.Cancelled);
                pending.Started = true;
            }

            // An opt-in switched off mid-session turns this request into a dry run; the start-of-session settings never widen it.
            var optInGone = !preview && settings.LeavesDryRun && !live;
            var report = _executor.Execute(body.BatchId, resolved.Entries, new ExecutionOptions
            {
                FeatureVersion = settings.FeatureVersion,
                Pc = settings.Pc,
                PreviewStates = states,
                DryRun = preview || settings.DryRun || optInGone,
                ExplicitOptIn = !preview && settings.ExplicitOptIn && !optInGone,
                ApprovedEntryIds = body.ApprovedEntryIds.ToHashSet(StringComparer.Ordinal),
                AcceptedWarningEntryIds = body.AcceptedWarningEntryIds?.ToHashSet(StringComparer.Ordinal),
                BoundStartupFingerprints = resolved.BoundFingerprints,
            });
            if (!report.DryRun) onJournalMutated?.Invoke();
            var reply = Map(report, resolved.Entries, digests);
            reply = resolved.Refused.Count == 0 ? reply : MergeRefused(body.EntryIds, resolved.Refused, reply);
            // Ids the executor did not report still carry the tier/reversibility of the entry the engine resolved.
            return reply with { Entries = reply.Entries.Select(e => e.Tier is null ? WithEntryFacts(e, catalog.Find(e.EntryId)) : e).ToList() };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally
        {
            lock (_lock) _current = null;
            _one.Release();
        }
    }

    /// <summary>Request order; an id the executor did not report fails closed as Refused (no changes) instead of throwing and hiding the other results.</summary>
    internal static ApplyBatchReply MergeRefused(IReadOnlyList<string> entryIds, IReadOnlyDictionary<string, EntryResult> refused, ApplyBatchReply reply) =>
        reply with
        {
            Entries = entryIds.Select(id => refused.TryGetValue(id, out var r) ? r
                : reply.Entries.FirstOrDefault(e => e.EntryId == id)
                    ?? new EntryResult { EntryId = id, Disposition = WireDisposition.Refused, Reason = "not reported by the engine", Changes = [] }).ToList(),
        };

    private Resolved Resolve(ApplyBatchBody body)
    {
        journal.EnsureIntact();
        if (journal.Changes(body.BatchId).Count > 0) throw new RequestRejectedException(ErrorCode.DuplicateBatch);

        var entries = new List<CatalogEntry>(body.EntryIds.Count);
        foreach (var id in body.EntryIds) entries.Add(catalog.Find(id) ?? throw new RequestRejectedException(ErrorCode.UnknownEntry));

        foreach (var p in body.Parameters)
        {
            var at = body.EntryIds.ToList().IndexOf(p.EntryId);
            var entry = entries[at];
            if (p.OpIndex >= entry.Apply.Count) throw new RequestRejectedException(ErrorCode.InvalidParameter);
            var op = entry.Apply[p.OpIndex];
            Operation replaced = op switch
            {
                SetRegistryValue r => r with { Value = p.Value },
                SetPowerSetting w => w with { Value = p.Value },
                _ => throw new RequestRejectedException(ErrorCode.InvalidParameter),   // only numeric operations take a value
            };
            if (OperationInfo.Validate(replaced) is not null) throw new RequestRejectedException(ErrorCode.InvalidParameter);
            IReadOnlyList<Operation> Swap(IReadOnlyList<Operation> step) => step.Select(o => o == op ? replaced : o).ToList();
            entries[at] = entry with { Operations = Swap(entry.Operations), Detect = Swap(entry.Detect), Apply = Swap(entry.Apply), Verify = Swap(entry.Verify) };
        }

        // Template entries: bind the startup token to the engine's own enumeration. A refusal is reported per entry; a template without a token, or with
        // no binding source, rejects the request (an unbound template never reaches the executor). A token for an ordinary entry is rejected.
        var fingerprints = new Dictionary<string, string>(StringComparer.Ordinal);
        var refused = new Dictionary<string, EntryResult>(StringComparer.Ordinal);
        var tokens = (body.StartupTargets ?? []).ToDictionary(t => t.EntryId, t => t.Token, StringComparer.Ordinal);
        for (var i = entries.Count - 1; i >= 0; i--)
        {
            var hasToken = tokens.Remove(entries[i].Id, out var token);
            if (entries[i].TargetTemplate is null)
            {
                if (hasToken) throw new RequestRejectedException(ErrorCode.InvalidParameter);
                continue;
            }
            if (!hasToken || startup is null) throw new RequestRejectedException(ErrorCode.UnknownTarget);
            var bound = StartupBinder.Bind(entries[i], token!, startup);
            if (bound.Bound) { entries[i] = bound.Entry!; fingerprints[bound.TargetId!] = bound.Fingerprint!; }
            else
            {
                refused[entries[i].Id] = WithEntryFacts(new EntryResult { EntryId = entries[i].Id, Disposition = WireDisposition.Refused, Reason = bound.Reason, Changes = [] }, entries[i]);
                entries.RemoveAt(i);
            }
        }

        if (tokens.Count > 0) throw new RequestRejectedException(ErrorCode.Malformed);

        // A per-user fix while elevated as another account is a known, explainable refusal of that fix; the rest of the batch still runs.
        for (var i = entries.Count - 1; i >= 0; i--)
        {
            var ops = entries[i].Apply.Where(op => OperationInfo.Validate(op) is null).Select(op => (Kind: OperationInfo.KindOf(op), Target: OperationInfo.TargetOf(op))).ToList();
            if (ops.Any(o => targets.IsOtherAccountsSetting(o.Kind, o.Target)))
            {
                refused[entries[i].Id] = WithEntryFacts(new EntryResult { EntryId = entries[i].Id, Disposition = WireDisposition.Refused, Reason = RefusalReasons.OtherAccountSetting, Changes = [] }, entries[i]);
                entries.RemoveAt(i);
            }
            else if (ops.Any(o => targets.Find(o.Kind, o.Target) is null))
                throw new RequestRejectedException(ErrorCode.UnknownTarget);
        }
        return new Resolved(entries, fingerprints, refused);
    }

    public UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (!RequestValidator.IsChangeId(body.ChangeId)) throw new RequestRejectedException(ErrorCode.Malformed);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);
        try
        {
            ct.ThrowIfCancellationRequested();
            journal.EnsureIntact();
            SettleInterrupted();
            using var writer = Writer();
            var row = journal.Get(body.ChangeId) ?? throw new RequestRejectedException(ErrorCode.UnknownTarget);
            if (IsOtherUsersStartupRow(row))
                throw new RequestRejectedException(ErrorCode.UnknownTarget);
            var entryChecks = catalog.Find(row.EntryId)?.DependencyChecks;
            var r = _undo.Undo(body.ChangeId, new UndoOptions
            {
                DryRun = !EffectiveLive(),
                RestoreAnyway = body.RestoreAnyway,
                DependencyChecks = entryChecks,
                Dependencies = dependencies,
            });
            if (!r.DryRun) onJournalMutated?.Invoke();
            return new UndoChangeReply
            {
                ChangeId = r.ChangeId, Verdict = Map<WireUndoVerdict>(r.Verdict), DryRun = r.DryRun, WorldChanged = r.WorldChanged,
                State = Map<WireChangeState>(r.State), Explanation = r.Explanation, Recommendation = r.Recommendation,
            };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally { _one.Release(); }
    }

    public RevertAllReply PlanRevertAll(RevertAllBody body, CancellationToken ct) => RunRevertAll(body, preview: true, ct);

    public RevertAllReply RevertAll(RevertAllBody body, CancellationToken ct) => RunRevertAll(body, preview: false, ct);

    private RevertAllReply RunRevertAll(RevertAllBody body, bool preview, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (!RequestValidator.IsBatchId(body.RequestId)) throw new RequestRejectedException(ErrorCode.Malformed);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);
        try
        {
            ct.ThrowIfCancellationRequested();
            journal.EnsureIntact();
            var dryRun = preview || !EffectiveLive();
            SettleInterrupted();
            using var writer = preview ? null : Writer();
            var allRows = journal.Changes();
            var eligible = allRows
                .Where(r => r.State is ChangeState.Verified or ChangeState.Conflict)
                .Reverse()
                .ToList();

            var items = new List<RevertAllItem>(eligible.Count);
            int restored = 0, alreadyClean = 0, skipped = 0, failed = 0;

            foreach (var row in eligible)
            {
                ct.ThrowIfCancellationRequested();
                if (IsOtherUsersStartupRow(row))
                {
                    skipped++;
                    items.Add(new RevertAllItem
                    {
                        ChangeId = row.ChangeId,
                        EntryId = row.EntryId,
                        Verdict = WireUndoVerdict.NotUndoable,
                        WorldChanged = false,
                        State = Map<WireChangeState>(row.State),
                        Explanation = "Per-user startup item belongs to another account and was skipped.",
                    });
                    continue;
                }

                var entryChecks = catalog.Find(row.EntryId)?.DependencyChecks;
                var r = _undo.Undo(row.ChangeId, new UndoOptions
                {
                    DryRun = dryRun,
                    RestoreAnyway = false,
                    DependencyChecks = entryChecks,
                    Dependencies = dependencies,
                });

                switch (r.Verdict)
                {
                    case UndoVerdict.Restore: restored++; break;
                    case UndoVerdict.AlreadyReverted:
                    case UndoVerdict.NoLongerApplicable: alreadyClean++; break;
                    case UndoVerdict.Failed: failed++; break;
                    default: skipped++; break;
                }

                items.Add(new RevertAllItem
                {
                    ChangeId = r.ChangeId,
                    EntryId = row.EntryId,
                    Verdict = Map<WireUndoVerdict>(r.Verdict),
                    WorldChanged = r.WorldChanged,
                    State = Map<WireChangeState>(r.State),
                    Explanation = r.Explanation,
                    Recommendation = r.Recommendation,
                });
            }

            if (!dryRun && eligible.Count > 0) onJournalMutated?.Invoke();
            var unresolvedLeft = journal.Changes().Any(r => ChangeStates.NeedsRecovery(r.State)); // another account's included: not clean
            return new RevertAllReply
            {
                RequestId = body.RequestId,
                DryRun = dryRun,
                AllClean = failed == 0 && skipped == 0 && !unresolvedLeft,
                RestoredCount = restored,
                AlreadyCleanCount = alreadyClean,
                SkippedOrUnchangedCount = skipped,
                FailedCount = failed,
                Items = items,
            };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally { _one.Release(); }
    }

    public UndoChangeReply KeepCurrent(KeepCurrentBody body, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (!RequestValidator.IsChangeId(body.ChangeId)) throw new RequestRejectedException(ErrorCode.Malformed);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);
        try
        {
            ct.ThrowIfCancellationRequested();
            journal.EnsureIntact();
            using var writer = Writer();
            var row = journal.Get(body.ChangeId) ?? throw new RequestRejectedException(ErrorCode.UnknownTarget);
            if (!EffectiveLive())
            {
                var foreign = ChangeOwner.IsAnotherAccounts(row, adapter);
                var ok = !foreign && (row.State == ChangeState.Conflict || ChangeStates.NeedsRecovery(row.State));
                return new UndoChangeReply
                {
                    ChangeId = row.ChangeId,
                    Verdict = ok ? WireUndoVerdict.Conflict : WireUndoVerdict.NotUndoable,
                    DryRun = true,
                    WorldChanged = false,
                    State = Map<WireChangeState>(row.State),
                    Explanation = foreign ? ChangeOwner.OtherAccountReason : ok
                        ? "Dry-run: would mark this conflicted change as kept."
                        : $"Only a change in conflict can be kept as it is (this one is {row.State}).",
                };
            }

            var r = _undo.KeepCurrent(body.ChangeId);
            onJournalMutated?.Invoke();
            return new UndoChangeReply
            {
                ChangeId = r.ChangeId,
                Verdict = Map<WireUndoVerdict>(r.Verdict),
                DryRun = r.DryRun,
                WorldChanged = r.WorldChanged,
                State = Map<WireChangeState>(r.State),
                Explanation = r.Explanation,
                Recommendation = r.Recommendation,
            };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally { _one.Release(); }
    }

    private bool IsAnotherAccounts(JournalRow row) => ChangeOwner.IsAnotherAccounts(row, adapter) || IsOtherUsersStartupRow(row);

    private bool IsOtherUsersStartupRow(JournalRow row) =>
        row.Operation is DisableStartupEntry { Entry.Value: var t } && startup?.SameUser != true
        && (t.StartsWith("hkcu-", StringComparison.Ordinal)
            || (!TemplateTargets.IsBoundTargetId(t) && startup is not null
                && startup.Enumerator.Enumerate().Any(e => e.Scope == Revifox.Core.RunScope.CurrentUser && string.Equals(e.Name, t, StringComparison.OrdinalIgnoreCase))));

    // Another account's changes cannot be resolved here, so they neither pause this account's work nor ask it for a decision.
    private bool HasUnresolvedInFlight(IReadOnlyList<JournalRow> rows) =>
        rows.Any(r => ChangeStates.NeedsRecovery(r.State) && !ChangeOwner.IsAnotherAccounts(r, adapter));

    private IDisposable Writer() => journal.TryAcquireWriter() ?? throw new RequestRejectedException(ErrorCode.Busy);

    /// <summary>
    /// Runs crash recovery again for changes still unresolved (a failed rollback in this session, or a target that could not be read at startup).
    /// Recovery only reads the system and writes the journal. Callers hold <c>_one</c>, so no batch is running here; <see cref="ChangeJournal.TryAcquireWriter"/> covers other sessions.
    /// </summary>
    private void SettleInterrupted()
    {
        if (!HasUnresolvedInFlight(journal.Changes())) return;
        if (Recovery.Run(journal, adapter).Changes.Any(c => c.From != c.To)) onJournalMutated?.Invoke();
    }

    private bool HasBlockingRecoveryState(IReadOnlyList<JournalRow> rows, IReadOnlyList<string> requestedEntryIds)
    {
        if (HasUnresolvedInFlight(rows)) return true;
        return rows.Any(r => r.State == ChangeState.Conflict && requestedEntryIds.Contains(r.EntryId, StringComparer.Ordinal)
            && !ChangeOwner.IsAnotherAccounts(r, adapter));
    }

    public StatusReply GetStatus(GetStatusBody body)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (body.BatchId is not null && !RequestValidator.IsBatchId(body.BatchId)) throw new RequestRejectedException(ErrorCode.Malformed);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);   // one SQLite connection: never read while another request writes
        try
        {
            journal.EnsureIntact();
            SettleInterrupted();   // the user's Retry: reading the status looks at unresolved changes again
            var allRows = journal.Changes();
            var rows = body.BatchId is null ? allRows : journal.Changes(body.BatchId);
            var recovery = startupRecovery is { InterruptedBatches: > 0 } sr
                ? new RecoveryStatus
                {
                    InterruptedBatches = sr.InterruptedBatches,
                    Completed = sr.Completed,
                    NeedsDecision = sr.NeedsDecision,
                    Interrupted = sr.Interrupted,
                    NotApplied = sr.NotApplied,
                    Undetermined = sr.Undetermined,
                    Summary = sr.Summary,
                }
                : null;
            return new StatusReply
            {
                ProtocolVersion = IpcLimits.ProtocolVersion,
                DryRun = !EffectiveLive(),
                Truncated = rows.Count > IpcLimits.MaxStatusChanges,
                Changes = rows.Take(IpcLimits.MaxStatusChanges)
                    .Select(r => new StatusChange { ChangeId = r.ChangeId, EntryId = r.EntryId, State = Map<WireChangeState>(r.State), Note = r.Note, OtherAccount = IsAnotherAccounts(r) }).ToList(),
                Recovery = recovery,
                HasUnresolvedRecovery = HasUnresolvedInFlight(allRows),
                NeedsDecisionCount = allRows.Count(r => r.State is ChangeState.Conflict or ChangeState.VerifyFailed && !IsAnotherAccounts(r)),
            };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally { _one.Release(); }
    }

    public CancelReply Cancel(CancelBody body)
    {
        ArgumentNullException.ThrowIfNull(body);
        lock (_lock)
        {
            if (_current is null || _current.BatchId != body.BatchId) return new CancelReply { Outcome = CancelOutcome.NothingToCancel };
            if (_current.Started) return new CancelReply { Outcome = CancelOutcome.TooLate };
            _current.CancelRequested = true;
            return new CancelReply { Outcome = CancelOutcome.Cancelled };
        }
    }

    public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (RequestValidator.ValidatePlanSafeFixes(body) is { } shape) throw new RequestRejectedException(shape);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);
        var pending = new Pending(body.BatchId);
        try
        {
            lock (_lock) _current = pending;
            journal.EnsureIntact();
            if (journal.Changes(body.BatchId).Count > 0) throw new RequestRejectedException(ErrorCode.DuplicateBatch);

            var metrics = body.ActionableMetrics
                .Select(m => Enum.GetName(m)!)
                .ToHashSet(StringComparer.Ordinal);
            var selection = SafeFixPlanner.SelectSafeFixesByMetrics(
                metrics,
                catalog.All(),
                settings.FeatureVersion,
                settings.Pc,
                targets,
                dependencies);

            var recommended = selection.RecommendedSafeEntries
                .Select(e => new SafeFixCandidate { EntryId = e.Id, Title = e.Title, Explanation = e.Explanation })
                .ToList();

            if (selection.RecommendedSafeEntries.Count == 0)
            {
                return new PlanSafeFixesReply
                {
                    BatchId = body.BatchId,
                    DryRun = true,
                    ModeReason = "preview-only (PlanSafeFixes never mutates)",
                    ManagedPcBanner = selection.ManagedPcBanner,
                    HealthyPcRuleApplied = selection.HealthyPcRuleApplied,
                    Summary = selection.Summary,
                    Recommended = recommended,
                    Plan = null,
                };
            }

            lock (_lock)
            {
                if (pending.CancelRequested || ct.IsCancellationRequested) throw new RequestRejectedException(ErrorCode.Cancelled);
                pending.Started = true;
            }

            // PlanSafeFixes is strictly preview-only regardless of engine live-execution settings:
            // never mutate or consume opt-in from a planning endpoint. Same digest function as PlanBatch, so a Safe-fix confirm can be applied.
            var states = ReadPreviewStates(selection.RecommendedSafeEntries);
            var digests = Digests(selection.RecommendedSafeEntries, null, states, []);
            var report = _executor.Execute(body.BatchId, selection.RecommendedSafeEntries, new ExecutionOptions
            {
                FeatureVersion = settings.FeatureVersion,
                Pc = settings.Pc,
                PreviewStates = states,
                DryRun = true,
                ExplicitOptIn = false,
                ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal),
            });

            return new PlanSafeFixesReply
            {
                BatchId = body.BatchId,
                DryRun = report.DryRun,
                ModeReason = report.ModeReason,
                ManagedPcBanner = selection.ManagedPcBanner,
                HealthyPcRuleApplied = selection.HealthyPcRuleApplied,
                Summary = selection.Summary,
                Recommended = recommended,
                Plan = Map(report, selection.RecommendedSafeEntries, digests),
            };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally
        {
            lock (_lock) _current = null;
            _one.Release();
        }
    }

    private static T Map<T>(Enum value) where T : struct, Enum => Strict.Parse<T>(value.ToString());

    private static EntryResult WithEntryFacts(EntryResult e, CatalogEntry? entry) => entry is null ? e
        : e with { Tier = Map<WireTier>(entry.Tier), Reversibility = Map<WireReversibility>(entry.Reversibility) };

    /// <summary>Tier and reversibility come from the entries the engine itself resolved and ran (by id), never from the request.</summary>
    private static ApplyBatchReply Map(ExecutionReport r, IReadOnlyList<CatalogEntry> ran, IReadOnlyDictionary<string, string?> digests) => new()
    {
        BatchId = r.BatchId, DryRun = r.DryRun, ModeReason = r.ModeReason, Halted = r.Halted, HaltReason = r.HaltReason,
        PreflightIssues = r.PreflightIssues.ToList(),
        Entries = r.Entries.Select(e => WithEntryFacts(new EntryResult
        {
            EntryId = e.EntryId, Disposition = Map<WireDisposition>(e.Disposition), Reason = e.Reason,
            Changes = e.Changes.Select(c => new ChangeResult
            {
                Description = c.Description, Current = c.Current, Target = c.Target, ChangeId = c.ChangeId,
                State = c.State is { } s ? Map<WireChangeState>(s) : null, Note = c.Note,
            }).ToList(),
            Digest = digests.GetValueOrDefault(e.EntryId),
            Untested = e.Warning.Untested,
            OutOfSupport = e.Warning.OutOfSupport,
        }, ran.FirstOrDefault(x => x.Id == e.EntryId))).ToList(),
    };
}
