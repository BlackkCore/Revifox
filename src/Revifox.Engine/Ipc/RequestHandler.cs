using Revifox.Catalog;
using Revifox.Core;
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
/// An in-memory catalog that RE-LINTS every entry at load: an entry that fails <see cref="CatalogLinter"/>, has an id that
/// is not a protocol-safe slug, or is listed twice is not loaded at all, so it cannot be named over IPC.
/// </summary>
public sealed class InMemoryEngineCatalog : IEngineCatalog
{
    private readonly Dictionary<string, CatalogEntry> _entries = new(StringComparer.Ordinal);

    public string? SourceDigest { get; }

    public InMemoryEngineCatalog(Revifox.Catalog.Catalog verified, string? sourceDigest = null) : this(verified.Entries) =>
        SourceDigest = sourceDigest ?? PreviewDigest.CatalogHash(verified);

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
/// <see cref="ExplicitOptIn"/> here, and then still the per-entry status gate. The IPC contracts have no member that can
/// say "run for real", so no caller, however authenticated, can switch it. The packaged host sets it only from its admin-only opt-in flag
/// plus a verified catalog; even then PlanBatch/PlanSafeFixes stay dry-run and only ApplyBatch can execute.
/// </summary>
public sealed record EngineIpcSettings
{
    public required string FeatureVersion { get; init; }

    /// <summary>Edition, architecture and managed-PC facts; unknown members fail closed to diagnosis-only.</summary>
    public required PcProfile Pc { get; init; }
    public bool DryRun { get; init; } = true;
    public bool ExplicitOptIn { get; init; }
    public bool LeavesDryRun => !DryRun && ExplicitOptIn;

    /// <summary>
    /// Separates authorized recovery capability (UndoChange, RevertAll, KeepCurrent) from forward
    /// catalog availability. When true, authorized recovery with protected consent remains available even when
    /// forward Apply is forced to dry-run (e.g. forward catalog failed closed or revoked). Null falls back to <see cref="LeavesDryRun"/>.
    /// </summary>
    public bool? AllowLiveRecovery { get; init; }

    /// <summary>
    /// Re-read per request (the packaged host wires the admin-only flag file): it can only take live away, never grant it. A session that started live
    /// stops writing the moment this says false (or throws). Null = no re-check (the start-of-session decision stands).
    /// </summary>
    public Func<bool>? OptInStillOn { get; init; }
    public Func<bool>? ForwardCatalogStillCurrent { get; init; }

    /// <summary>
    /// When true, every live privileged write (Apply, Undo, RevertAll, KeepCurrent) requires positive approval
    /// from <see cref="ConsentGate"/> over the exact host-formed <see cref="AuthorizedPlanV1"/>, revalidated and durably
    /// consumed as a single-use transaction under the protected writer lock before any OS write.
    /// </summary>
    public bool RequireProtectedConsent { get; init; }

    public IProtectedConsentGate? ConsentGate { get; init; }
    public string ConnectionNonce { get; init; } = "";
    public string RequesterSid { get; init; } = "";
    public string RequesterLogonId { get; init; } = "";
    public int RequesterSessionId { get; init; } = -1;
    public string TargetAccountSid { get; init; } = "";
    public string ElevatedActorSid { get; init; } = "";
    public long ReleaseEpoch { get; init; } = 1;
    public long CatalogEpoch { get; init; } = 1;
    public long PolicyEpoch { get; init; } = 1;
    public Func<DateTimeOffset>? Clock { get; init; }
    /// <summary>Optional test hook to supply a deterministic transaction ID (e.g., to test replay rejection).</summary>
    public Func<string>? NextTransactionId { get; init; }
    /// <summary>Enables the single authoritative ExactAdmissionGate across PlanBatch and ApplyBatch.</summary>
    public bool RequireExactTupleAdmission { get; init; }
    public Revifox.Core.DeviceInventorySnapshot? Devices { get; init; }
    public Revifox.Core.WindowsPolicySecurityInventory? PolicySecurity { get; init; }
    public bool RequirePolicySafetyInventory { get; init; }
    public Func<bool, (Revifox.Core.WindowsPolicySecurityInventory? Policy, Revifox.Core.DeviceInventorySnapshot? Devices)>? ReadForwardSafety { get; init; }
    public Func<IReadOnlyList<CatalogEntry>, IReadOnlyList<CandidateInput>>? ReadStartupCandidates { get; init; }
}

/// <summary>
/// Maps VALIDATED IPC requests onto the existing <see cref="Executor"/> and <see cref="UndoService"/>. Order of defence, all before anything
/// is executed or journalled: shape (RequestValidator, again here so the handler is safe on its own) -> batch id unused -> every entry id
/// is in the engine's catalog (UnknownEntry) -> typed parameter overrides are numeric-op-only and inside the engine's own range
/// (InvalidParameter) -> every target of every apply operation was enumerated by the engine (UnknownTarget). Rejections are a closed
/// <see cref="ErrorCode"/> and nothing from the request is echoed. The executor then re-lints, re-validates, applies the entry-status
/// gate and dry-run default exactly as for any other caller. Undo is by journalled change id only, journal-driven;
/// the catalog undo hint is never supplied over IPC.
/// Discovered startup items: the request may carry a startup TOKEN for the signed template entry; <see cref="StartupBinder"/> binds it per request (single
/// use) to the engine's own enumeration. Without a <see cref="StartupBindingSource"/> every template fails closed; an unbound template never reaches the executor.
/// Cancel: the executor has no cooperative cancellation yet, so a cancel is honoured only before the batch has started executing
/// (<see cref="CancelOutcome.Cancelled"/>), after that it is <see cref="CancelOutcome.TooLate"/> (mid-batch cancel is a later milestone).
/// </summary>
public sealed class RequestHandler(
    ChangeJournal journal, ISystemAdapter adapter, ITargetEnumerator targets, IPreflight preflight, IEngineCatalog catalog,
    EngineIpcSettings settings, IKillPoints? kill = null, IDependencyProbe? dependencies = null, IBatchRestorePointGate? restorePoint = null,
    StartupBindingSource? startup = null, RecoveryReport? startupRecovery = null, Action? onJournalMutated = null) : IRequestHandler, IConnectionSessionBinder
{
    private sealed record Resolved(IReadOnlyList<CatalogEntry> Entries, Dictionary<string, string> BoundFingerprints, Dictionary<string, EntryResult> Refused,
        Dictionary<string, string> Pins);

    private sealed record BoundSessionInfo(
        string ConnectionNonce,
        string RequesterSid,
        string RequesterLogonId,
        int RequesterSessionId,
        string TargetAccountSid,
        string ElevatedActorSid);

    private sealed class Pending(string batchId, CancellationToken outer) : IDisposable
    {
        private readonly CancellationTokenSource _cts = CancellationTokenSource.CreateLinkedTokenSource(outer);
        public string BatchId { get; } = batchId;
        public bool Started;
        public bool CancelRequested;
        /// <summary>Fires on connection loss, host stop or an explicit pre-start Cancel, so a pending protected approval is dismissed.</summary>
        public CancellationToken Token => _cts.Token;
        public void Cancel() => _cts.Cancel();
        public void Dispose() => _cts.Dispose();
    }

    private readonly Executor _executor = new(journal, adapter, targets, preflight, kill, dependencies, restorePoint);
    private readonly UndoService _undo = new(journal, adapter, kill, targets, dependencies: dependencies);
    private readonly SemaphoreSlim _one = new(1, 1);
    private readonly object _lock = new();
    private readonly string _catalogHash = catalog.SourceDigest ?? PreviewDigest.CatalogHash(catalog);
    private Pending? _current;
    private IpcConnectionContext? _activeConnection;

    // The one press of Optimize still being applied on this connection: what it declared and has not applied yet.
    private sealed record OpenRun(string RunId, string Requester, HashSet<(string, string?)> Remaining);
    private OpenRun? _openRun;

    public void BindConnection(IpcConnectionContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        _openRun = null;
        Volatile.Write(ref _activeConnection, context);
    }

    public void ClearConnection()
    {
        _openRun = null;
        Volatile.Write(ref _activeConnection, null);
    }

    /// <summary>Who is asking, from the authenticated pipe or the host's launch facts; never from a request.</summary>
    private string Requester() => Volatile.Read(ref _activeConnection)?.Caller?.UserSid is { Length: > 0 } sid ? sid : settings.RequesterSid;

    private bool IsRequesters(string requester) => requester.Length > 0 && string.Equals(requester, Requester(), StringComparison.OrdinalIgnoreCase);

    // Every live batch ends the open run unless it names it; one naming a run that has ended is refused before anything is written.
    private OpenRun? JoinRun(ApplyBatchBody body)
    {
        var open = _openRun;
        _openRun = null;
        if (body.Run is not { } declared || Requester() is not { Length: > 0 } requester) return null;
        var applied = RequestValidator.ItemsOf(body).ToList();
        var run = declared.Items is { } items
            ? new OpenRun("run-" + Guid.NewGuid().ToString("N"), requester, items.Select(i => (i.EntryId, i.Key)).ToHashSet())
            : open is not null && open.RunId == declared.RunId && IsRequesters(open.Requester) ? open : null;
        if (run is null || !applied.All(run.Remaining.Contains)) throw new RequestRejectedException(ErrorCode.PreviewChanged);
        run.Remaining.ExceptWith(applied);
        return run;
    }

    /// <summary>The one "may this request write" check for forward Apply: the session started live AND the opt-in is still on right now (a failed read counts as off).</summary>
    private bool EffectiveLive()
    {
        if (!settings.LeavesDryRun) return false;
        if (settings.OptInStillOn is not { } stillOn) return true;
        try { return stillOn(); }
        catch (Exception) { return false; }
    }

    /// <summary>: Authorized recovery capability (UndoChange, RevertAll, KeepCurrent) is independent of forward catalog availability.</summary>
    private bool EffectiveLiveRecovery()
    {
        var enabled = settings.AllowLiveRecovery ?? settings.LeavesDryRun;
        if (!enabled) return false;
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

    private Dictionary<string, string?> Digests(IEnumerable<CatalogEntry> entries, IReadOnlyDictionary<string, string>? bound,
        IReadOnlyDictionary<Operation, StateSnapshot?> states, IReadOnlyList<ParameterValue> parameters,
        (WindowsPolicySecurityInventory? Policy, DeviceInventorySnapshot? Devices) safety)
    {
        var now = settings.Clock?.Invoke() ?? DateTimeOffset.UtcNow;
        return entries.ToDictionary(e => e.Id, e =>
        {
            string? stamp = null;
            if (settings.RequireExactTupleAdmission)
            {
                var admission = ExactAdmissionGate.Evaluate(e, settings.FeatureVersion, settings.Pc, now, safety.Devices,
                    safety.Policy, requirePolicyInventory: settings.RequirePolicySafetyInventory);
                if (!admission.Admitted) return null;
                var devices = ValidationGate.HardwareProblem(e) is not null ? safety.Devices : null;
                stamp = $"{safety.Policy?.PolicySecurityFingerprint}|{devices?.DeviceFingerprint}|"
                    + string.Join(",", devices?.Gpus.Select(g => g.HagsStatus) ?? []);
            }
            var warning = settings.Pc.OpenByAcceptance(e, settings.FeatureVersion)
                ? ValidationGate.WarningFor(e, settings.FeatureVersion, settings.Pc.Edition, now) : default;
            return PreviewDigest.Compute(e, states, settings.FeatureVersion, settings.Pc.Edition, bound, _catalogHash, parameters, warning, stamp);
        }, StringComparer.Ordinal);
    }

    /// <summary>The only request that can execute, and only when this engine's own settings leave dry-run (<see cref="EngineIpcSettings.LeavesDryRun"/>).</summary>
    public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct) => Run(body, preview: false, ct);

    /// <summary>Preview of the same batch: ALWAYS dry-run and no opt-in, whatever the session's mode, so a live session can still show a plan safely.</summary>
    public ApplyBatchReply PlanBatch(ApplyBatchBody body, CancellationToken ct) => Run(body, preview: true, ct);

    private ApplyBatchReply Run(ApplyBatchBody body, bool preview, CancellationToken outerCt)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (RequestValidator.ValidateApply(body) is { } shape) throw new RequestRejectedException(shape);
        if (preview && body.Run is not null) throw new RequestRejectedException(ErrorCode.Malformed);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);
        using var pending = new Pending(body.BatchId, outerCt);
        var ct = pending.Token;
        try
        {
            lock (_lock) _current = pending;
            using var writer = preview ? null : Writer();
            EnsureCurrentForwardCatalog();
            var resolved = Resolve(body);
            var safety = ReadForwardSafety(resolved.Entries);
            // The digest also pins the identity of a chosen game, so a file that changed between preview and apply refuses the batch (PreviewChanged).
            var digestFingerprints = resolved.Pins.Count == 0 ? resolved.BoundFingerprints
                : resolved.BoundFingerprints.ToDictionary(p => p.Key, p => resolved.Pins.TryGetValue(p.Key, out var pin) ? p.Value + "|" + pin : p.Value, StringComparer.Ordinal);

            // Digests are computed BEFORE anything executes (afterwards Detect would read the new state), and the live decision is taken once, here.
            var states = ReadPreviewStates(resolved.Entries);
            var digests = Digests(resolved.Entries, digestFingerprints, states, body.Parameters, safety);
            var live = !preview && EffectiveLive();
            var run = live ? JoinRun(body) : null;
            ProtectedConsentReceipt? consumedReceipt = null;
            if (live)
            {
                // Block unsafe new live operations when unresolved crash-recovery states or conflicting target rows exist.
                if (HasBlockingRecoveryState(journal.Changes(), body.EntryIds))
                    throw new RequestRejectedException(ErrorCode.UnresolvedRecovery);

                // The user confirmed a set: every entry must match its preview, or nothing in the batch runs (nothing is journalled yet).
                var sent = (body.PreviewDigests ?? []).ToDictionary(d => d.EntryId, d => d.Digest, StringComparer.Ordinal);
                if (body.EntryIds.Any(id => !digests.TryGetValue(id, out var now) || now is null
                    || !sent.TryGetValue(id, out var seen) || !string.Equals(now, seen, StringComparison.Ordinal)))
                    throw new RequestRejectedException(ErrorCode.PreviewChanged);

                if (!settings.RequireProtectedConsent && resolved.Entries.Any(e => e.Apply.Any(o => o is SetWindowsOptionalFeature or SetPerAppGpuPreference)))
                    throw new RequestRejectedException(ErrorCode.Unauthenticated);

                if (settings.RequireProtectedConsent && resolved.Entries.Count > 0)
                {
                    var session = ResolveAndVerifyAuthenticatedSession(AuthorizedPlanActionKind.ApplyBatch);
                    var items = BuildApplyPlanItems(resolved.Entries, states, session);
                    consumedReceipt = AuthorizeAndConsumeProtectedPlan(
                        AuthorizedPlanActionKind.ApplyBatch,
                        session,
                        items,
                        () =>
                        {
                            var fresh = ReadPreviewStates(resolved.Entries);
                            safety = ReadForwardSafety(resolved.Entries);
                            var latest = Digests(resolved.Entries, digestFingerprints, fresh, body.Parameters, safety);
                            if (sent.Any(pair => latest.GetValueOrDefault(pair.Key) != pair.Value))
                                throw new RequestRejectedException(ErrorCode.PreviewChanged);
                            return BuildApplyPlanItems(resolved.Entries, fresh, session);
                        },
                        ct);
                }
            }

            lock (_lock)
            {
                if (pending.CancelRequested || ct.IsCancellationRequested) throw new RequestRejectedException(ErrorCode.Cancelled);
                pending.Started = true;
            }

            // An opt-in switched off mid-session turns this request into a dry run; the start-of-session settings never widen it.
            var optInGone = !preview && settings.LeavesDryRun && !live;
            // After consent and before the batch's first journal row, so no change of a run can exist without its membership.
            if (run is not null) journal.AddRunMember(body.BatchId, run.RunId, run.Requester);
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
                TransactionId = consumedReceipt?.TransactionId,
                DecoderVersion = ChangeJournal.CurrentDecoderVersion,
                RequireExactTupleAdmission = settings.RequireExactTupleAdmission,
                Devices = safety.Devices,
                PolicySecurity = safety.Policy,
                ReadForwardSafety = settings.ReadForwardSafety,
                RequirePolicySafetyInventory = settings.RequirePolicySafetyInventory,
                Clock = settings.Clock,
            });
            if (!report.DryRun) onJournalMutated?.Invoke();
            if (!preview) _openRun = run;   // a batch that failed above left the run closed; a preview never touches it
            var reply = Map(report, resolved.Entries, digests) with { RunId = run?.RunId };
            reply = resolved.Refused.Count == 0 ? reply : MergeRefused(body.EntryIds, resolved.Refused, reply);
            // Ids the executor did not report still carry the tier/reversibility of the entry the engine resolved.
            return reply with { Entries = reply.Entries.Select(e => e.Tier is null ? WithEntryFacts(e, catalog.Find(e.EntryId)) : e).ToList() };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally
        {
            targets.ReleaseSelections();
            lock (_lock) _current = null;
            _one.Release();
        }
    }

    private (Revifox.Core.WindowsPolicySecurityInventory? Policy, Revifox.Core.DeviceInventorySnapshot? Devices)
        ReadForwardSafety(IReadOnlyList<CatalogEntry> entries) =>
        settings.ReadForwardSafety?.Invoke(entries.Any(e => ValidationGate.HardwareProblem(e) is not null))
        ?? (settings.PolicySecurity, settings.Devices);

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
        if (journal.Changes(body.BatchId).Count > 0 || journal.RunMembers().ContainsKey(body.BatchId)) throw new RequestRejectedException(ErrorCode.DuplicateBatch);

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
        var gameChoices = (body.GpuTargets ?? []).ToDictionary(t => t.EntryId, t => t.Path, StringComparer.Ordinal);
        var pins = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = entries.Count - 1; i >= 0; i--)
        {
            // A selected-game template: the host opens the chosen file itself and binds the placeholder to what it found.
            if (entries[i].TargetTemplate == TargetTemplate.SelectedGame)
            {
                if (tokens.ContainsKey(entries[i].Id) || !gameChoices.Remove(entries[i].Id, out var chosen)) throw new RequestRejectedException(ErrorCode.UnknownTarget);
                var game = targets.BindSelectedGame(chosen);
                var template = entries[i];
                if (game is null || template.Tier != Tier.NeedsOk || template.Reversibility != Reversibility.Reversible)
                {
                    refused[template.Id] = WithEntryFacts(new EntryResult { EntryId = template.Id, Disposition = WireDisposition.Refused,
                        Reason = "this program could not be verified for your account on this PC (it must be one plain, local, non-system .exe file)", Changes = [] }, template);
                    entries.RemoveAt(i);
                    continue;
                }
                var app = new EngineTargetId(game.TargetId);
                IReadOnlyList<Operation> Retarget(IReadOnlyList<Operation> step) =>
                    step.Select(o => o is SetPerAppGpuPreference g && TemplateTargets.IsSelectedGamePlaceholder(g.App.Value) ? g with { App = app } : o).ToList();
                entries[i] = template with
                {
                    TargetTemplate = null, Operations = Retarget(template.Operations), Detect = Retarget(template.Detect), Apply = Retarget(template.Apply),
                    Verify = Retarget(template.Verify), Undo = template.Undo is null ? null : Retarget(template.Undo),
                };
                pins[game.TargetId] = game.Pin;
                continue;
            }
            if (entries[i].TargetTemplate is null && gameChoices.ContainsKey(entries[i].Id)) throw new RequestRejectedException(ErrorCode.InvalidParameter);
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

        if (tokens.Count > 0 || gameChoices.Count > 0) throw new RequestRejectedException(ErrorCode.Malformed);

        // Per-app GPU targets: the engine's own table and Windows registration give the executable; the catalog and the caller never do.
        for (var i = entries.Count - 1; i >= 0; i--)
        {
            var entry = entries[i];
            if (!entry.Apply.Any(o => o is SetPerAppGpuPreference)) continue;
            var unverified = false;
            IReadOnlyList<Operation> Bind(IReadOnlyList<Operation> step) => step.Select(o =>
            {
                var bound = targets.Bind(o);
                unverified |= bound is null;
                return bound ?? o;
            }).ToList();
            var boundEntry = entry with
            {
                Operations = Bind(entry.Operations), Detect = Bind(entry.Detect), Apply = Bind(entry.Apply), Verify = Bind(entry.Verify),
                Undo = entry.Undo is null ? null : Bind(entry.Undo),
            };
            if (unverified)
            {
                refused[entry.Id] = WithEntryFacts(new EntryResult { EntryId = entry.Id, Disposition = WireDisposition.Refused, Reason = "this application could not be verified for your account on this PC", Changes = [] }, entry);
                entries.RemoveAt(i);
                continue;
            }
            entries[i] = boundEntry;
            foreach (var op in boundEntry.Apply.OfType<SetPerAppGpuPreference>().Where(o => TemplateTargets.IsBoundGpuTarget(o.App.Value)))
                fingerprints[op.App.Value] = "policy:none";
        }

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
        var ordered = Executor.OrderSelectedEntries(entries);
        var orderedIds = ordered.Select(e => e.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var entry in entries.Where(e => !orderedIds.Contains(e.Id)))
            refused[entry.Id] = WithEntryFacts(new EntryResult { EntryId = entry.Id, Disposition = WireDisposition.Refused,
                Reason = "A required entry is missing, refused or in a dependency cycle.", Changes = [] }, entry);
        return new Resolved(ordered, fingerprints, refused, pins);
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
            if (IsForeign(row))
                throw new RequestRejectedException(ErrorCode.UnknownTarget);   // another account's change answers exactly like an id that does not exist
            var depGraph = journal.LoadDependencyGraph();
            var active = journal.Changes()
                .Where(r => r.State is ChangeState.Verified or ChangeState.Conflict)
                .ToList();
            var revPlan = depGraph.PlanReverseUndo([row.ChangeId], active);
            if (revPlan.HasCycle || revPlan.IsBlockedByDependents)
            {
                return new UndoChangeReply
                {
                    ChangeId = row.ChangeId,
                    Verdict = WireUndoVerdict.Conflict,
                    DryRun = !EffectiveLiveRecovery(),
                    WorldChanged = false,
                    State = Map<WireChangeState>(row.State),
                    Explanation = active.Any(r => revPlan.BlockingDependents.Contains(r.ChangeId) && IsAnotherAccounts(r))
                        ? "A dependent change belongs to another Windows account." : revPlan.Reason,
                };
            }

            var liveUndo = EffectiveLiveRecovery();
            ProtectedConsentReceipt? consumedReceipt = null;
            if (liveUndo && settings.RequireProtectedConsent)
            {
                var session = ResolveAndVerifyAuthenticatedSession(AuthorizedPlanActionKind.UndoChange);
                var items = BuildUndoPlanItems([row], session);
                consumedReceipt = AuthorizeAndConsumeProtectedPlan(
                    AuthorizedPlanActionKind.UndoChange,
                    session,
                    items,
                    () => BuildUndoPlanItems([journal.Get(body.ChangeId) ?? row], session),
                    ct);
            }
            var entryChecks = catalog.Find(row.EntryId)?.DependencyChecks;
            var r = _undo.Undo(body.ChangeId, new UndoOptions
            {
                DryRun = !liveUndo,
                RestoreAnyway = body.RestoreAnyway,
                DependencyChecks = entryChecks,
                Dependencies = dependencies,
                DependencyGraph = depGraph,
                AuthorizationTransactionId = consumedReceipt?.TransactionId,
                AuthorizationDecoderVersion = ChangeJournal.CurrentDecoderVersion,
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
            var dryRun = preview || !EffectiveLiveRecovery();
            SettleInterrupted();
            using var writer = preview ? null : Writer();
            var allRows = journal.Changes();
            var rawEligible = allRows
                .Where(r => r.State is ChangeState.Verified or ChangeState.Conflict && !IsForeign(r))
                .ToList();
            var depGraph = journal.LoadDependencyGraph();
            var ownEligible = rawEligible.Where(r => !IsAnotherAccounts(r)).ToList();
            var otherEligible = rawEligible.Where(IsAnotherAccounts).Reverse().ToList();

            //: Order own active rows in strict reverse dependency order (dependents before prerequisites, newest-first tie-breaker).
            if (!depGraph.TryOrderAllForReverseUndo(ownEligible, out var orderedOwnIds, out var cycleErr))
            {
                return new RevertAllReply
                {
                    RequestId = body.RequestId,
                    DryRun = dryRun,
                    AllClean = false,
                    RestoredCount = 0,
                    AlreadyCleanCount = 0,
                    SkippedOrUnchangedCount = rawEligible.Count,
                    FailedCount = 0,
                    RemainingCount = Math.Max(0, rawEligible.Count - IpcLimits.MaxStatusChanges),
                    Items = rawEligible.Take(IpcLimits.MaxStatusChanges).Select(r => new RevertAllItem
                    {
                        ChangeId = r.ChangeId,
                        EntryId = r.EntryId,
                        Verdict = WireUndoVerdict.Conflict,
                        WorldChanged = false,
                        State = Map<WireChangeState>(r.State),
                        Explanation = Clip(cycleErr)!,
                    }).ToList(),
                };
            }

            var ownById = ownEligible.ToDictionary(r => r.ChangeId, StringComparer.Ordinal);
            var eligible = orderedOwnIds.Select(id => ownById[id]).Concat(otherEligible).ToList();
            var blockedPrereqs = otherEligible.SelectMany(row => depGraph.GetPrerequisites(row.ChangeId, rawEligible))
                .ToHashSet(StringComparer.Ordinal);
            var consentRows = ownEligible.Where(r => !blockedPrereqs.Contains(r.ChangeId)).ToHashSet();
            // One pass is bounded so its reply always fits the frame limit. What can be undone goes first, dependents before prerequisites.
            var handled = eligible.Where(consentRows.Contains).Concat(eligible.Where(r => !consentRows.Contains(r))).Take(IpcLimits.MaxStatusChanges).ToList();
            var authorizedOrder = handled.Where(consentRows.Contains).ToList();

            ProtectedConsentReceipt? consumedReceipt = null;
            if (!dryRun && settings.RequireProtectedConsent && authorizedOrder.Count > 0)
            {
                var session = ResolveAndVerifyAuthenticatedSession(AuthorizedPlanActionKind.RevertAll);
                var planItems = BuildUndoPlanItems(authorizedOrder, session);
                consumedReceipt = AuthorizeAndConsumeProtectedPlan(
                    AuthorizedPlanActionKind.RevertAll,
                    session,
                    planItems,
                    () => BuildUndoPlanItems(authorizedOrder, session),
                    ct);
            }

            var items = new List<RevertAllItem>(handled.Count);
            int restored = 0, alreadyClean = 0, skipped = eligible.Count - handled.Count, failed = 0;

            foreach (var row in handled)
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

                if (blockedPrereqs.Contains(row.ChangeId))
                {
                    skipped++;
                    items.Add(new RevertAllItem
                    {
                        ChangeId = row.ChangeId,
                        EntryId = row.EntryId,
                        Verdict = WireUndoVerdict.Conflict,
                        WorldChanged = false,
                        State = Map<WireChangeState>(row.State),
                        Explanation = "Skipped undo because a dependent change in the reverse dependency chain could not be reverted.",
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
                    DependencyGraph = dryRun ? null : depGraph,
                    AuthorizationTransactionId = consumedReceipt?.TransactionId,
                    AuthorizationDecoderVersion = ChangeJournal.CurrentDecoderVersion,
                });

                var settledCleanly = r.Verdict is UndoVerdict.Restore or UndoVerdict.AlreadyReverted or UndoVerdict.NoLongerApplicable;
                if (!settledCleanly)
                {
                    foreach (var prereq in depGraph.GetPrerequisites(row.ChangeId, ownEligible))
                        blockedPrereqs.Add(prereq);
                }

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
                    Explanation = Clip(r.Explanation)!,
                    Recommendation = Clip(r.Recommendation),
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
                RemainingCount = eligible.Count - handled.Count,
                Items = items,
            };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally { _one.Release(); }
    }

    public RevertAllReply PlanUndoRun(UndoRunBody body, CancellationToken ct) => RunUndoRun(body, preview: true, ct);

    public RevertAllReply UndoRun(UndoRunBody body, CancellationToken ct) => RunUndoRun(body, preview: false, ct);

    private sealed record RunPlan(
        IReadOnlyList<JournalRow> Scope, IReadOnlyList<JournalRow> Executable, IReadOnlyDictionary<string, (UndoVerdict Verdict, string Why)> Verdicts,
        UndoDependencyGraph Graph, IReadOnlyList<JournalRow> InEffect, string Digest);

    // Preview and execution share this: what one run changed, which of it can be put back now, and why the rest stays.
    private RunPlan PlanRun(string runId)
    {
        var batches = journal.RunMembers().Where(m => m.Value.RunId == runId && IsRequesters(m.Value.Requester)).Select(m => m.Key).ToHashSet(StringComparer.Ordinal);
        if (batches.Count == 0) throw new RequestRejectedException(ErrorCode.UnknownTarget);   // another account's run looks like no run

        var all = journal.Changes();
        var scope = all.Where(r => batches.Contains(r.BatchId)).ToList();
        var graph = journal.LoadDependencyGraph();
        // Everything that may still be in effect, of every run and account: any of it can hold an older original in place.
        var inEffect = all.Where(r => r.State is ChangeState.Verified or ChangeState.Conflict or ChangeState.Kept || ChangeStates.NeedsRecovery(r.State)).ToList();
        if (!graph.TryOrderAllForReverseUndo(inEffect, out var order, out _)) throw new RequestRejectedException(ErrorCode.UnresolvedRecovery);

        var verdicts = scope.ToDictionary(r => r.ChangeId, AssessForRun, StringComparer.Ordinal);
        var candidates = scope.Where(r => r.State is ChangeState.Verified or ChangeState.Conflict && !IsAnotherAccounts(r)
                && verdicts[r.ChangeId].Verdict is UndoVerdict.Restore or UndoVerdict.AlreadyReverted or UndoVerdict.NoLongerApplicable)
            .ToDictionary(r => r.ChangeId, StringComparer.Ordinal);
        var held = graph.GetPrerequisites(inEffect.Where(r => !candidates.ContainsKey(r.ChangeId)).Select(r => r.ChangeId), inEffect);
        foreach (var id in candidates.Keys.Where(held.Contains))
            verdicts[id] = (UndoVerdict.Withheld, "a later change on the same setting is still in place, so this one is held");

        // A prefix of the dependents-first order: a later request never meets a dependent whose prerequisite is already undone.
        var executable = order.Where(id => candidates.ContainsKey(id) && !held.Contains(id)).Take(IpcLimits.MaxStatusChanges).Select(id => candidates[id]).ToList();

        var text = new System.Text.StringBuilder().Append(runId).Append('\0').Append(Requester());
        var chosen = executable.Select(r => r.ChangeId).ToHashSet(StringComparer.Ordinal);
        foreach (var row in executable)
        {
            var now = DetectOrNull(row);
            text.Append('\0').Append(row.ChangeId).Append('\0').Append(row.State).Append('\0').Append(now?.Value).Append('\0').Append(now?.Fingerprint);
        }
        foreach (var row in scope.Where(r => !chosen.Contains(r.ChangeId)))
            text.Append('\0').Append(row.ChangeId).Append('\0').Append(verdicts[row.ChangeId].Verdict).Append('\0').Append(verdicts[row.ChangeId].Why);
        var digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text.ToString()))).ToLowerInvariant();
        return new RunPlan(scope, executable, verdicts, graph, inEffect, digest);
    }

    private (UndoVerdict Verdict, string Why) AssessForRun(JournalRow row)
    {
        switch (row.State)
        {
            case ChangeState.Verified or ChangeState.Conflict:
                if (IsAnotherAccounts(row)) return (UndoVerdict.NotUndoable, ChangeOwner.OtherAccountReason);
                // A dry assessment only: it never writes, and never restores over a value changed elsewhere.
                var a = _undo.Undo(row.ChangeId, new UndoOptions { DryRun = true, DependencyChecks = catalog.Find(row.EntryId)?.DependencyChecks, Dependencies = dependencies });
                return (a.Verdict, a.Explanation);
            case ChangeState.Reverted or ChangeState.RolledBack: return (UndoVerdict.AlreadyReverted, "already put back");
            case ChangeState.NoLongerApplicable: return (UndoVerdict.NoLongerApplicable, row.Note);
            case ChangeState.Kept: return (UndoVerdict.Withheld, "you chose to keep the current value");
            case ChangeState.Planned or ChangeState.NotApplied: return (UndoVerdict.NotUndoable, "this change was never made");
            default: return (UndoVerdict.Withheld, "this change has not finished recovering");
        }
    }

    private StateSnapshot? DetectOrNull(JournalRow row)
    {
        try { return adapter.Detect(row.Operation); }
        catch (Exception ex) when (ex is not SimulatedCrash) { return null; }
    }

    private RevertAllReply RunUndoRun(UndoRunBody body, bool preview, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (RequestValidator.ValidateUndoRun(body, preview) is { } shape) throw new RequestRejectedException(shape);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);
        try
        {
            ct.ThrowIfCancellationRequested();
            journal.EnsureIntact();
            var dryRun = preview || !EffectiveLiveRecovery();
            SettleInterrupted();
            using var writer = preview ? null : Writer();
            var plan = PlanRun(body.RunId);
            if (!preview && !string.Equals(plan.Digest, body.PlanDigest, StringComparison.Ordinal))
                throw new RequestRejectedException(ErrorCode.PreviewChanged);

            ProtectedConsentReceipt? consumedReceipt = null;
            if (!dryRun && settings.RequireProtectedConsent && plan.Executable.Count > 0)
            {
                var session = ResolveAndVerifyAuthenticatedSession(AuthorizedPlanActionKind.UndoRun);
                consumedReceipt = AuthorizeAndConsumeProtectedPlan(
                    AuthorizedPlanActionKind.UndoRun,
                    session,
                    BuildUndoPlanItems(plan.Executable, session),
                    () =>
                    {
                        // Blockers, ownership and values are all decided again after the approval, before anything is written.
                        var fresh = PlanRun(body.RunId);
                        if (fresh.Digest != plan.Digest) throw new RequestRejectedException(ErrorCode.PreviewChanged);
                        return BuildUndoPlanItems(fresh.Executable, session);
                    },
                    ct);
            }

            var chosen = plan.Executable.Select(r => r.ChangeId).ToHashSet(StringComparer.Ordinal);
            var listed = plan.Executable.Concat(plan.Scope.Where(r => !chosen.Contains(r.ChangeId))).Take(IpcLimits.MaxStatusChanges).ToList();
            var unsettled = new HashSet<string>(StringComparer.Ordinal);
            var items = new List<RevertAllItem>(listed.Count);
            int restored = 0, alreadyClean = 0, failed = 0, skipped = plan.Scope.Count - listed.Count;
            foreach (var row in listed)
            {
                var (verdict, why) = plan.Verdicts[row.ChangeId];
                var state = row.State;
                var changed = false;
                string? recommendation = null;
                if (!dryRun && chosen.Contains(row.ChangeId))
                {
                    ct.ThrowIfCancellationRequested();
                    if (unsettled.Contains(row.ChangeId))
                        (verdict, why) = (UndoVerdict.Withheld, "a later change on the same setting could not be undone, so this one is held");
                    else
                    {
                        var r = _undo.Undo(row.ChangeId, new UndoOptions
                        {
                            DryRun = false,
                            DependencyChecks = catalog.Find(row.EntryId)?.DependencyChecks,
                            Dependencies = dependencies,
                            DependencyGraph = plan.Graph,
                            AuthorizationTransactionId = consumedReceipt?.TransactionId,
                            AuthorizationDecoderVersion = ChangeJournal.CurrentDecoderVersion,
                        });
                        (verdict, why, state, changed, recommendation) = (r.Verdict, r.Explanation, r.State, r.WorldChanged, r.Recommendation);
                    }
                    if (verdict is not (UndoVerdict.Restore or UndoVerdict.AlreadyReverted or UndoVerdict.NoLongerApplicable))
                        unsettled.UnionWith(plan.Graph.GetPrerequisites(row.ChangeId, plan.InEffect));
                }

                switch (verdict)
                {
                    case UndoVerdict.Restore: restored++; break;
                    case UndoVerdict.AlreadyReverted or UndoVerdict.NoLongerApplicable: alreadyClean++; break;
                    case UndoVerdict.Failed: failed++; break;
                    default: skipped++; break;
                }
                items.Add(new RevertAllItem
                {
                    ChangeId = row.ChangeId, EntryId = row.EntryId, Verdict = Map<WireUndoVerdict>(verdict), WorldChanged = changed,
                    State = Map<WireChangeState>(state), Explanation = Clip(why)!, Recommendation = Clip(recommendation),
                });
            }

            if (!dryRun && plan.Executable.Count > 0) onJournalMutated?.Invoke();
            return new RevertAllReply
            {
                RequestId = body.RequestId, DryRun = dryRun, AllClean = failed == 0 && skipped == 0,
                RestoredCount = restored, AlreadyCleanCount = alreadyClean, SkippedOrUnchangedCount = skipped, FailedCount = failed,
                Items = items, RemainingCount = plan.Scope.Count - listed.Count, PlanDigest = plan.Digest,
            };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally { _one.Release(); }
    }

    private static string? Clip(string? text) => text is { Length: > 300 } ? text[..300] : text;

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
            if (IsForeign(row)) throw new RequestRejectedException(ErrorCode.UnknownTarget);
            if (!EffectiveLiveRecovery())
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

            ProtectedConsentReceipt? consumedReceipt = null;
            if (settings.RequireProtectedConsent)
            {
                var session = ResolveAndVerifyAuthenticatedSession(AuthorizedPlanActionKind.KeepCurrent);
                var items = BuildUndoPlanItems([row], session);
                consumedReceipt = AuthorizeAndConsumeProtectedPlan(
                    AuthorizedPlanActionKind.KeepCurrent,
                    session,
                    items,
                    () => BuildUndoPlanItems([journal.Get(body.ChangeId) ?? row], session),
                    ct);
            }

            var r = _undo.KeepCurrent(body.ChangeId, consumedReceipt?.TransactionId, ChangeJournal.CurrentDecoderVersion);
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

    /// <summary>
    /// A row recorded for a known, different account (or another user's startup item): its ids, notes, counts and states are never serialized to this
    /// caller. Machine rows stay visible. A row from an earlier release with no recorded account is not provably foreign and stays listed as "left alone".
    /// </summary>
    private bool IsForeign(JournalRow row) =>
        (row.Account is { } account && account != ChangeOwner.Machine && account != adapter.UserAccount) || IsOtherUsersStartupRow(row);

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

    private BoundSessionInfo ResolveAndVerifyAuthenticatedSession(AuthorizedPlanActionKind actionKind)
    {
        var liveConn = Volatile.Read(ref _activeConnection);
        var connNonce = !string.IsNullOrWhiteSpace(liveConn?.ConnectionNonce)
            ? liveConn.ConnectionNonce
            : settings.ConnectionNonce;
        var liveCaller = liveConn?.Caller;

        var requesterSid = !string.IsNullOrWhiteSpace(liveCaller?.UserSid)
            ? liveCaller.UserSid
            : settings.RequesterSid;
        var requesterLogonId = !string.IsNullOrWhiteSpace(liveCaller?.LogonId)
            ? liveCaller.LogonId
            : settings.RequesterLogonId;
        var requesterSessionId = liveCaller is not null
            ? liveCaller.SessionId
            : settings.RequesterSessionId;

        // Cross-check OS-authenticated pipe caller against host launch expectations (fail closed on any mismatch).
        if (liveCaller is not null)
        {
            if (liveCaller.IsRemoteClient)
                throw new RequestRejectedException(ErrorCode.Unauthenticated);
            if (!string.IsNullOrWhiteSpace(settings.RequesterSid)
                && !string.Equals(liveCaller.UserSid, settings.RequesterSid, StringComparison.OrdinalIgnoreCase))
                throw new RequestRejectedException(ErrorCode.Unauthenticated);
            if (settings.RequesterSessionId >= 0 && liveCaller.SessionId != settings.RequesterSessionId)
                throw new RequestRejectedException(ErrorCode.Unauthenticated);
        }

        var targetAcct = !string.IsNullOrWhiteSpace(settings.TargetAccountSid) ? settings.TargetAccountSid : requesterSid;
        var elevatedActor = settings.ElevatedActorSid;
        // Forward Apply requires an active verified catalog (CatalogEpoch > 0); authorized recovery (Undo/RevertAll/KeepCurrent) is catalog-independent.
        var catalogEpochValid = actionKind == AuthorizedPlanActionKind.ApplyBatch
            ? settings.CatalogEpoch > 0
            : settings.CatalogEpoch >= 0;

        // Fail closed when any required authenticated session, account, or epoch binding is missing or invalid.
        if (string.IsNullOrWhiteSpace(connNonce)
            || string.IsNullOrWhiteSpace(requesterSid)
            || string.IsNullOrWhiteSpace(requesterLogonId)
            || requesterSessionId < 0
            || string.IsNullOrWhiteSpace(targetAcct)
            || string.IsNullOrWhiteSpace(elevatedActor)
            || settings.ReleaseEpoch <= 0
            || !catalogEpochValid
            || settings.PolicyEpoch <= 0)
        {
            throw new RequestRejectedException(ErrorCode.Unauthenticated);
        }

        return new BoundSessionInfo(connNonce, requesterSid, requesterLogonId, requesterSessionId, targetAcct, elevatedActor);
    }

    private IReadOnlyList<AuthorizedPlanItem> BuildApplyPlanItems(
        IReadOnlyList<CatalogEntry> entries,
        IReadOnlyDictionary<Operation, StateSnapshot?> states,
        BoundSessionInfo session)
    {
        var items = new List<AuthorizedPlanItem>();
        foreach (var entry in entries)
        {
            for (var opIndex = 0; opIndex < entry.Apply.Count; opIndex++)
            {
                var op = entry.Apply[opIndex];
                var before = states.TryGetValue(op, out var s) ? s : null;
                var target = OperationInfo.TargetSnapshot(op);
                var encodedOp = OperationCodec.Encode(op);
                items.Add(new AuthorizedPlanItem(
                    entry.Id,
                    ConsentTarget(OperationInfo.TargetOf(op), op),
                    adapter.IsPerUser(op) ? session.TargetAccountSid : ChangeOwner.Machine,
                    encodedOp,
                    before?.Value ?? "(unknown)",
                    target.Value,
                    before?.Fingerprint ?? "",
                    entry.Reversibility,
                    RequiresReboot: op is SetWindowsOptionalFeature,
                    OpIndex: opIndex,
                    OperationIdentity: $"{entry.Id}[{opIndex}]:{encodedOp}"));
            }
        }
        return items;
    }

    private string ConsentTarget(string target, Operation op) => adapter.DescribeTarget(op) is { } detail ? $"{target} ({detail})" : target;

    private IReadOnlyList<AuthorizedPlanItem> BuildUndoPlanItems(IReadOnlyList<JournalRow> rows, BoundSessionInfo session)
    {
        var items = new List<AuthorizedPlanItem>(rows.Count);
        foreach (var row in rows)
        {
            adapter.Recall(row);
            StateSnapshot? liveNow = null;
            try { liveNow = adapter.Detect(row.Operation); }
            catch (Exception ex) when (ex is not SimulatedCrash) { liveNow = null; }
            items.Add(new AuthorizedPlanItem(
                row.ChangeId,
                ConsentTarget(row.Target.Target, row.Operation),
                row.Account ?? session.TargetAccountSid,
                row.OperationText,
                liveNow?.Value ?? "(unknown)",
                row.Original?.Value ?? "(none)",
                liveNow?.Fingerprint ?? "",
                row.Reversibility,
                RequiresReboot: row.Operation is SetWindowsOptionalFeature,
                OpIndex: row.OpIndex,
                OperationIdentity: $"{row.ChangeId}[{row.OpIndex}]:{row.OperationText}"));
        }
        return items;
    }

    private AuthorizedPlanV1 BuildPlan(
        AuthorizedPlanActionKind actionKind,
        string transactionId,
        DateTimeOffset nowUtc,
        BoundSessionInfo session,
        IReadOnlyList<AuthorizedPlanItem> items)
    {
        var digest = PlanConsentValidator.ComputeOrderedPlanDigest(
            actionKind,
            session.ConnectionNonce,
            session.RequesterSid,
            session.RequesterLogonId,
            session.RequesterSessionId,
            session.TargetAccountSid,
            session.ElevatedActorSid,
            settings.ReleaseEpoch,
            settings.CatalogEpoch,
            settings.PolicyEpoch,
            _catalogHash,
            items);
        return new AuthorizedPlanV1
        {
            TransactionId = transactionId,
            ConnectionNonce = session.ConnectionNonce,
            ActionKind = actionKind,
            RequesterSid = session.RequesterSid,
            RequesterLogonId = session.RequesterLogonId,
            RequesterSessionId = session.RequesterSessionId,
            TargetAccountSid = session.TargetAccountSid,
            ElevatedActorSid = session.ElevatedActorSid,
            ReleaseEpoch = settings.ReleaseEpoch,
            CatalogEpoch = settings.CatalogEpoch,
            PolicyEpoch = settings.PolicyEpoch,
            CatalogDigest = _catalogHash,
            OrderedPlanDigest = digest,
            CreatedAtUnix = nowUtc.ToUnixTimeSeconds(),
            ExpiresAtUnix = (nowUtc + AuthorizedPlanV1.DefaultLifetime).ToUnixTimeSeconds(),
            Items = items,
        };
    }

    private ProtectedConsentReceipt AuthorizeAndConsumeProtectedPlan(
        AuthorizedPlanActionKind actionKind,
        BoundSessionInfo session,
        IReadOnlyList<AuthorizedPlanItem> initialItems,
        Func<IReadOnlyList<AuthorizedPlanItem>> recomputeItemsUnderLock,
        CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
            throw new RequestRejectedException(ErrorCode.Cancelled);

        var now = settings.Clock?.Invoke() ?? DateTimeOffset.UtcNow;
        var txId = settings.NextTransactionId?.Invoke() ?? ("tx-" + Guid.NewGuid().ToString("N"));
        var plan = BuildPlan(actionKind, txId, now, session, initialItems);
        var gate = settings.ConsentGate ?? FailClosedConsentGate.Instance;

        ProtectedConsentReceipt receipt;
        try
        {
            receipt = gate.RequestProtectedApproval(plan, ct);
        }
        catch (OperationCanceledException)
        {
            throw new RequestRejectedException(ErrorCode.Cancelled);
        }

        if (ct.IsCancellationRequested)
            throw new RequestRejectedException(ErrorCode.Cancelled);
        // Exhaustive on purpose: anything that is not exactly Approved ends here, and each non-approval keeps its own name end to end.
        if (receipt is null || receipt.Outcome != ConsentOutcome.Approved || !receipt.Approved)
            throw new RequestRejectedException(receipt?.Outcome switch
            {
                ConsentOutcome.Unavailable => ErrorCode.ConsentUnavailable,
                ConsentOutcome.Expired => ErrorCode.ConsentExpired,
                _ => ErrorCode.ConsentDenied,
            });

        // Recompute authoritative plan immediately under the already-held writer lock before consuming or touching Windows.
        var freshItems = recomputeItemsUnderLock();
        var freshPlan = BuildPlan(actionKind, txId, now, session, freshItems) with { ExpiresAtUnix = plan.ExpiresAtUnix };
        var admitted = actionKind == AuthorizedPlanActionKind.ApplyBatch ? EffectiveLive() : EffectiveLiveRecovery();
        if (actionKind == AuthorizedPlanActionKind.ApplyBatch) EnsureCurrentForwardCatalog();
        if (!admitted || !PlanConsentValidator.ValidateReceipt(freshPlan, receipt, settings.Clock?.Invoke() ?? DateTimeOffset.UtcNow, out _))
            throw new RequestRejectedException(ErrorCode.PreviewChanged);

        // Last look at the connection before the commit point: a client lost while consent was pending consumes nothing.
        if (ct.IsCancellationRequested) throw new RequestRejectedException(ErrorCode.Cancelled);
        // Single-use durable transaction consumption BEFORE any OS mutation.
        if (!journal.TryConsumeTransaction(receipt.TransactionId, receipt.OrderedPlanDigest))
            throw new RequestRejectedException(ErrorCode.Replay);

        return receipt;
    }

    private void EnsureCurrentForwardCatalog()
    {
        // Empty only when the stored list failed verification: say that, not "unknown entry".
        if (catalog.All().Count == 0) throw new RequestRejectedException(ErrorCode.CatalogRejected);
        if (settings.LeavesDryRun && settings.ForwardCatalogStillCurrent is { } current && !current())
            throw new RequestRejectedException(ErrorCode.PreviewChanged);
    }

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

    /// <summary>Set by the host composition: verifies and keeps refreshed catalog metadata. Without it (portable, tests) a refresh answers Unavailable and nothing is kept.</summary>
    public ICatalogFreshnessRefresher? CatalogRefresher { get; set; }

    public RefreshCatalogReply RefreshCatalog(RefreshCatalogBody body, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (RequestValidator.ValidateRefreshCatalog(body) is not null) throw new RequestRejectedException(ErrorCode.Malformed);
        ct.ThrowIfCancellationRequested();
        if (CatalogRefresher is not { } refresher) return new RefreshCatalogReply { Outcome = CatalogRefreshOutcome.Unavailable };
        RequestValidator.TryDecodeCatalogMetadata(body.Timestamp, out var timestamp);
        RequestValidator.TryDecodeCatalogMetadata(body.Revocations, out var revocations);
        byte[]? keyList = null;
        if (body.KeyList is not null) RequestValidator.TryDecodeCatalogMetadata(body.KeyList, out keyList);
        return refresher.Refresh(timestamp, revocations, keyList);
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
            // Filtered before anything is counted or serialized: ids, notes, totals, batch lookups and recovery summaries never describe another account.
            var allRows = journal.Changes().Where(r => !IsForeign(r)).ToList();
            var rows = body.BatchId is null ? allRows : journal.Changes(body.BatchId).Where(r => !IsForeign(r)).ToList();
            var recovery = body.BatchId is null && startupRecovery is { InterruptedBatches: > 0 } sr
                && !sr.Changes.Any(c => journal.Get(c.ChangeId) is { } recovered && IsForeign(recovered))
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
            var runs = journal.RunMembers();
            return new StatusReply
            {
                ProtocolVersion = IpcLimits.ProtocolVersion,
                TotalCount = rows.Count,
                DryRun = !EffectiveLive(),
                Truncated = rows.Count > IpcLimits.MaxStatusChanges,
                Changes = Listed(rows)
                    .Select(r => new StatusChange { ChangeId = r.ChangeId, EntryId = r.EntryId, State = Map<WireChangeState>(r.State), Note = r.Note, OtherAccount = IsAnotherAccounts(r),
                        RunId = runs.TryGetValue(r.BatchId, out var run) && IsRequesters(run.Requester) ? run.RunId : null }).ToList(),
                Recovery = recovery,
                HasUnresolvedRecovery = HasUnresolvedInFlight(allRows),
                NeedsDecisionCount = rows.Count(r => r.State is ChangeState.Conflict or ChangeState.VerifyFailed && !IsAnotherAccounts(r)),
                OwnResults = ResultRecords.From(journal,
                    allRows.Where(r => r.Account is { } own && own != ChangeOwner.Machine && own == adapter.UserAccount).TakeLast(IpcLimits.MaxStatusChanges), catalog),
            };
        }
        catch (JournalTamperedException) { throw new RequestRejectedException(ErrorCode.EngineUnavailable); }
        finally { _one.Release(); }
    }

    // The list is capped. Order of keeping: this account's decisions and unfinished changes, the latest activity, what this account can
    // still undo, never-started rows, then everything else. The reply stays in journal order.
    private const int LatestKept = 20;

    private IEnumerable<JournalRow> Listed(IReadOnlyList<JournalRow> rows) =>
        rows.Count <= IpcLimits.MaxStatusChanges ? rows : rows.Select((Row, At) => (Row, At))
            .OrderBy(x => (x.Row.State == ChangeState.Conflict || ChangeStates.NeedsRecovery(x.Row.State)) && !IsAnotherAccounts(x.Row) ? 0
                : x.At >= rows.Count - LatestKept ? 1
                : x.Row.State == ChangeState.Verified && x.Row.Reversibility != Reversibility.NotReversible && !IsAnotherAccounts(x.Row) ? 2
                : x.Row.State == ChangeState.Planned ? 3 : 4)
            .ThenByDescending(x => x.At)
            .Take(IpcLimits.MaxStatusChanges)
            .OrderBy(x => x.At)
            .Select(x => x.Row);

    public CancelReply Cancel(CancelBody body)
    {
        ArgumentNullException.ThrowIfNull(body);
        lock (_lock)
        {
            if (_current is null || _current.BatchId != body.BatchId) return new CancelReply { Outcome = CancelOutcome.NothingToCancel };
            if (_current.Started) return new CancelReply { Outcome = CancelOutcome.TooLate };
            _current.CancelRequested = true;
            _current.Cancel();   // dismisses a pending protected approval before any receipt is consumed
            return new CancelReply { Outcome = CancelOutcome.Cancelled };
        }
    }

    public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken outerCt)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (RequestValidator.ValidatePlanSafeFixes(body) is { } shape) throw new RequestRejectedException(shape);
        if (!_one.Wait(0)) throw new RequestRejectedException(ErrorCode.Busy);
        using var pending = new Pending(body.BatchId, outerCt);
        var ct = pending.Token;
        try
        {
            lock (_lock) _current = pending;
            EnsureCurrentForwardCatalog();
            journal.EnsureIntact();
            if (journal.Changes(body.BatchId).Count > 0) throw new RequestRejectedException(ErrorCode.DuplicateBatch);

            var metrics = body.ActionableMetrics
                .Select(m => Enum.GetName(m)!)
                .ToHashSet(StringComparer.Ordinal);
            var selection = settings.RequireExactTupleAdmission
                ? DecideSafeFixes(metrics, body.Intent)
                : SafeFixPlanner.SelectSafeFixesByMetrics(metrics, catalog.All(), settings.FeatureVersion, settings.Pc, targets, dependencies);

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
            var safety = ReadForwardSafety(selection.RecommendedSafeEntries);
            var digests = Digests(selection.RecommendedSafeEntries, null, states, [], safety);
            var report = _executor.Execute(body.BatchId, selection.RecommendedSafeEntries, new ExecutionOptions
            {
                FeatureVersion = settings.FeatureVersion,
                Pc = settings.Pc,
                PreviewStates = states,
                DryRun = true,
                ExplicitOptIn = false,
                ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal),
                RequireExactTupleAdmission = settings.RequireExactTupleAdmission,
                RequirePolicySafetyInventory = settings.RequirePolicySafetyInventory,
                PolicySecurity = safety.Policy,
                Devices = safety.Devices,
                Clock = settings.Clock,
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

    private SafePlanSelection DecideSafeFixes(IReadOnlySet<string> metrics, SafeFixIntent? preferences)
    {
        var entries = catalog.All().Where(e => e.Tier == Tier.Safe && e.TargetTemplate is null).ToList();
        var intent = preferences is null ? UserIntentPreferences.Default : new UserIntentPreferences
        {
            ProfileLevel = (OptimizationProfileLevel)preferences.Level,
            PrioritizeGaming = preferences.PrioritizeGaming,
            PrioritizeResponsiveness = preferences.PrioritizeResponsiveness,
            PrioritizeProductivity = preferences.PrioritizeProductivity,
            PrioritizeBattery = preferences.PrioritizeBattery,
            AllowAppearanceChanges = preferences.AllowAppearanceChanges,
            AllowPrivacyChanges = preferences.AllowPrivacyChanges,
            UsesScreenRecordingOrStreaming = preferences.UsesScreenRecordingOrStreaming,
            ProtectedEntryIds = preferences.ProtectedEntryIds.ToHashSet(StringComparer.OrdinalIgnoreCase),
            ProtectedTargetRefs = preferences.ProtectedStartupTokens.ToHashSet(StringComparer.OrdinalIgnoreCase),
            DismissedRecommendationKeys = preferences.DismissedKeys.ToHashSet(StringComparer.OrdinalIgnoreCase),
        };
        var safety = ReadForwardSafety(entries);
        var snapshots = ReadPreviewStates(entries);
        var startupCandidates = metrics.Contains(nameof(HealthScoreKind.Boot))
            ? settings.ReadStartupCandidates?.Invoke(entries) : null;
        var byEntry = (startupCandidates ?? []).ToDictionary(c => c.Entry.Id, StringComparer.Ordinal);
        var candidates = entries.Select(e =>
        {
            if (byEntry.TryGetValue(e.Id, out var startupCandidate)) return startupCandidate;
            var domain = e.Apply[0] switch
            {
                CleanRegenerableLocation => OptimizationDomain.StorageSpace,
                DisableStartupEntry => OptimizationDomain.BootStartup,
                SetServiceStartType or DisableScheduledTask => OptimizationDomain.MemoryBackground,
                SetPowerSetting => OptimizationDomain.PowerThrottle,
                _ => OptimizationDomain.AppearancePreference,
            };
            return new CandidateInput(e, domain, OperationInfo.TargetOf(e.Apply[0]),
                IsAlreadyDesired: e.Apply.All(op => snapshots.GetValueOrDefault(op) is { } state
                    && Vocabulary.MatchesLogicalTarget(state, OperationInfo.TargetSnapshot(op))));
        }).ToList();
        var result = OptimizationDecisionEngine.Evaluate(candidates, new CandidateEvaluationContext(
            settings.FeatureVersion, settings.Pc, targets, adapter, dependencies, intent,
            settings.Clock?.Invoke() ?? DateTimeOffset.UtcNow, safety.Policy, safety.Devices,
            RequirePolicySafetyInventory: settings.RequirePolicySafetyInventory));
        var recommended = result.RecommendedDecisions.Select(d => d.EntryId).ToHashSet(StringComparer.Ordinal);
        var picked = Executor.OrderSelectedEntries(entries.Where(e => recommended.Contains(e.Id)));
        var summary = result.OutcomeStatus switch
        {
            PlanOutcomeStatus.HasRecommendations => $"{picked.Count} safe changes ready to preview.",
            PlanOutcomeStatus.HealthyNoAction => "The assessed targets already have the desired settings.",
            PlanOutcomeStatus.Blocked => "Forward safety or compatibility checks blocked the available changes.",
            _ => "Insufficient target-specific evidence for a safe recommendation.",
        };
        return new SafePlanSelection(picked, [], settings.Pc.ManagedBanner, settings.Pc.ManagedState, result.HealthyNoAction, summary);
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
