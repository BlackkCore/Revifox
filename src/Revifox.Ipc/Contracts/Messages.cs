namespace Revifox.Ipc.Contracts;

// Client -> engine. There is deliberately NO member anywhere that can carry a path, command line, script, DLL name, URL or free text:
// every string is an id (checked against a fixed shape by RequestValidator) or the handshake nonce, everything else is a number,
// a bool or a closed enum. There is also NO member that selects dry-run or real execution: leaving dry-run is an engine-side setting.

/// <summary>One request frame. Exactly one body matching <see cref="Kind"/> must be present, all others null.</summary>
public sealed record IpcRequest
{
    public required RequestKind Kind { get; init; }

    /// <summary>1 for the Hello, then strictly +1 per frame: a replayed or reordered frame is rejected.</summary>
    public required long Seq { get; init; }

    /// <summary>The server's per-connection challenge nonce, echoed on every frame (base64 of 32 bytes).</summary>
    public required string Nonce { get; init; }

    public HelloBody? Hello { get; init; }
    public ApplyBatchBody? ApplyBatch { get; init; }
    public UndoChangeBody? UndoChange { get; init; }
    public GetStatusBody? GetStatus { get; init; }
    public CancelBody? Cancel { get; init; }
    public PlanSafeFixesBody? PlanSafeFixes { get; init; }

    /// <summary>Same body and validation as <see cref="ApplyBatch"/>, but the engine always plans it in dry-run and never executes it.</summary>
    public ApplyBatchBody? PlanBatch { get; init; }

    /// <summary>Always dry-run preview of reverting every eligible applied change, newest first.</summary>
    public RevertAllBody? PlanRevertAll { get; init; }

    /// <summary>Reverts every eligible applied change, newest first (live only when engine is live).</summary>
    public RevertAllBody? RevertAll { get; init; }

    /// <summary>Resolves a Conflict journal entry by keeping the system's current value.</summary>
    public KeepCurrentBody? KeepCurrent { get; init; }

    /// <summary>Always dry-run preview of undoing what one run changed.</summary>
    public UndoRunBody? PlanUndoRun { get; init; }

    /// <summary>Undoes what one run changed, exactly as previewed.</summary>
    public UndoRunBody? UndoRun { get; init; }

    /// <summary>
    /// Newly signed catalog freshness metadata (timestamp, revocations, optionally a rotated key list) for the engine to verify and keep. It confers no authority by being sent: the engine
    /// accepts it only if the pinned root's signatures and its own stored high-water marks accept it, and it never changes the system.
    /// </summary>
    public RefreshCatalogBody? RefreshCatalog { get; init; }
}

public sealed record HelloBody
{
    public required int ProtocolVersion { get; init; }
}

/// <summary>Run catalog entries by id. The engine looks each id up in ITS catalog and ITS enumeration; nothing else is accepted.</summary>
public sealed record ApplyBatchBody
{
    /// <summary>Client-chosen unique id, 1-64 characters of letters, digits, '.', '_', '-' (a GUID is fine).</summary>
    public required string BatchId { get; init; }
    public required IReadOnlyList<string> EntryIds { get; init; }

    /// <summary>NeedsOk entries the user ticked; must be a subset of <see cref="EntryIds"/>.</summary>
    public required IReadOnlyList<string> ApprovedEntryIds { get; init; }

    /// <summary>Entries whose warning (not tested on this Windows, or Windows out of support) the user explicitly accepted; a subset of <see cref="EntryIds"/>.</summary>
    public IReadOnlyList<string>? AcceptedWarningEntryIds { get; init; }

    /// <summary>Typed value overrides for numeric operations; each must stay inside the engine's own range for that setting.</summary>
    public required IReadOnlyList<ParameterValue> Parameters { get; init; }

    /// <summary>Optional: binds discovered startup items (by token) to the signed startup template entry listed in <see cref="EntryIds"/>.</summary>
    public IReadOnlyList<StartupTarget>? StartupTargets { get; init; }

    /// <summary>
    /// Optional (protocol 3): the game executables the user chose for the selected-game template entries listed in <see cref="EntryIds"/>. Each path is untrusted
    /// text from the unelevated app: the engine host canonicalizes it from an opened handle, identifies the file and decides; nothing here is a target id.
    /// </summary>
    public IReadOnlyList<GpuTarget>? GpuTargets { get; init; }

    /// <summary>
    /// Optional: the engine's digest of each entry as the user saw it in the preview (<see cref="EntryResult.Digest"/>). A LIVE ApplyBatch needs one matching
    /// digest per entry or the whole batch is refused with <see cref="ErrorCode.PreviewChanged"/>; dry-run and PlanBatch ignore them.
    /// </summary>
    public IReadOnlyList<EntryDigest>? PreviewDigests { get; init; }

    /// <summary>Optional, ApplyBatch only: the batches of one press of Optimize, so they can be undone together.</summary>
    public RunDeclaration? Run { get; init; }
}

/// <summary>
/// Exactly one of the two: the first batch of a press lists every item of the press, later batches name the run the engine created.
/// This is what the app says the user asked for; it proves neither membership nor ownership, which the engine records from what it executes.
/// </summary>
public sealed record RunDeclaration
{
    public IReadOnlyList<RunItem>? Items { get; init; }
    public string? RunId { get; init; }
}

/// <summary>One declared item: an entry, or a discovered startup item of the template entry.</summary>
public sealed record RunItem
{
    public required string EntryId { get; init; }
    public string? Token { get; init; }

    /// <summary>A user-chosen game executable (protocol 3), instead of a <see cref="Token"/>.</summary>
    public string? Path { get; init; }

    /// <summary>How a run identifies the item: its startup token, or its game path, or null for a plain entry.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? Key => Token ?? (Path is null ? null : "gpu:" + Path.ToUpperInvariant());
}

public sealed record UndoRunBody
{
    /// <summary>A run id the engine created.</summary>
    public required string RunId { get; init; }

    /// <summary>Client-chosen correlation id (same shape as BatchId).</summary>
    public required string RequestId { get; init; }

    /// <summary>UndoRun only: the digest of the preview the user saw (<see cref="RevertAllReply.PlanDigest"/>).</summary>
    public string? PlanDigest { get; init; }
}

/// <summary>One previewed entry's engine digest: 64 lowercase hex characters, echoed back exactly as the engine produced it.</summary>
public sealed record EntryDigest
{
    public required string EntryId { get; init; }
    public required string Digest { get; init; }
}

/// <summary>
/// One discovered Run-key startup item for the template entry <see cref="EntryId"/>. <see cref="Token"/> is the opaque token the engine's own
/// enumeration produced (<c>StartupTargetToken</c>): never a name, path or command, and never decoded, only compared against the engine's own list.
/// </summary>
public sealed record StartupTarget
{
    public required string EntryId { get; init; }
    public required string Token { get; init; }
}

/// <summary>One user-chosen game executable for the selected-game template entry <see cref="EntryId"/>.</summary>
public sealed record GpuTarget
{
    public required string EntryId { get; init; }
    public required string Path { get; init; }
}

public sealed record ParameterValue
{
    public required string EntryId { get; init; }

    /// <summary>Index into the entry's apply step.</summary>
    public required int OpIndex { get; init; }
    public required uint Value { get; init; }
}

public sealed record UndoChangeBody
{
    /// <summary>A change id the engine journalled ("batch:index").</summary>
    public required string ChangeId { get; init; }

    /// <summary>The Advanced-mode override; applies to a conflict only (never to policy control, removed items or the attack-surface cap).</summary>
    public required bool RestoreAnyway { get; init; }
}

public sealed record GetStatusBody
{
    /// <summary>Limit the status to one batch; null = everything (capped).</summary>
    public string? BatchId { get; init; }
}

public sealed record CancelBody
{
    public required string BatchId { get; init; }
}

/// <summary>Ask the engine to select and plan Safe-tier fixes for actionable measured metrics only.</summary>
public sealed record PlanSafeFixesBody
{
    public required string BatchId { get; init; }
    public required IReadOnlyList<WireMetricKind> ActionableMetrics { get; init; }
    /// <summary>Optional declarative user preferences for advice. Never authorizes an apply.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public SafeFixIntent? Intent { get; init; }
}

public sealed record SafeFixIntent
{
    public WireOptimizationLevel Level { get; init; }
    public bool PrioritizeGaming { get; init; }
    public bool PrioritizeResponsiveness { get; init; } = true;
    public bool PrioritizeProductivity { get; init; }
    public bool PrioritizeBattery { get; init; }
    public bool AllowAppearanceChanges { get; init; }
    public bool AllowPrivacyChanges { get; init; }
    public bool UsesScreenRecordingOrStreaming { get; init; }
    public IReadOnlyList<string> ProtectedEntryIds { get; init; } = [];
    public IReadOnlyList<string> ProtectedStartupTokens { get; init; } = [];
    public IReadOnlyList<string> DismissedKeys { get; init; } = [];
}

/// <summary>Request body for <see cref="RequestKind.PlanRevertAll"/> and <see cref="RequestKind.RevertAll"/>.</summary>
public sealed record RevertAllBody
{
    /// <summary>Client-chosen correlation id (same shape as BatchId).</summary>
    public required string RequestId { get; init; }
}

/// <summary>Signed catalog freshness files as published, base64 of the exact bytes. Each is a few hundred bytes to a few KiB; <see cref="RequestValidator"/> bounds them.</summary>
public sealed record RefreshCatalogBody
{
    public required string Timestamp { get; init; }
    public required string Revocations { get; init; }
    public string? KeyList { get; init; }
}

/// <summary>Resolves one conflicted journal change by explicitly keeping the current system state.</summary>
public sealed record KeepCurrentBody
{
    public required string ChangeId { get; init; }
}

// Engine -> client.

public sealed record IpcReply
{
    public required ReplyKind Kind { get; init; }

    /// <summary>Echo of the request's sequence number (0 for the unsolicited challenge).</summary>
    public required long Seq { get; init; }

    /// <summary>Set exactly when <see cref="Kind"/> is Error.</summary>
    public ErrorCode? Error { get; init; }

    public ChallengeBody? Challenge { get; init; }
    public ApplyBatchReply? ApplyBatch { get; init; }
    public UndoChangeReply? UndoChange { get; init; }
    public StatusReply? Status { get; init; }
    public CancelReply? Cancel { get; init; }
    public PlanSafeFixesReply? PlanSafeFixes { get; init; }
    public ApplyBatchReply? PlanBatch { get; init; }
    public RevertAllReply? PlanRevertAll { get; init; }
    public RevertAllReply? RevertAll { get; init; }
    public UndoChangeReply? KeepCurrent { get; init; }
    public RevertAllReply? PlanUndoRun { get; init; }
    public RevertAllReply? UndoRun { get; init; }
    public RefreshCatalogReply? RefreshCatalog { get; init; }
}

public sealed record RefreshCatalogReply
{
    public required CatalogRefreshOutcome Outcome { get; init; }

    /// <summary>The catalog version now in force when <see cref="Outcome"/> is Refreshed. A new session serves it; a running one keeps the catalog it started with.</summary>
    public long? CatalogVersion { get; init; }
}

public sealed record ChallengeBody
{
    public required int ProtocolVersion { get; init; }
    public required string Nonce { get; init; }
    public required int MaxRequestBytes { get; init; }
}

public sealed record ApplyBatchReply
{
    public required string BatchId { get; init; }
    public required bool DryRun { get; init; }
    public required string ModeReason { get; init; }
    public required IReadOnlyList<EntryResult> Entries { get; init; }
    public required IReadOnlyList<string> PreflightIssues { get; init; }
    public required bool Halted { get; init; }
    public string? HaltReason { get; init; }

    /// <summary>The run this batch was recorded under; null when none was recorded (a dry run, or no run was asked for).</summary>
    public string? RunId { get; init; }
}

/// <summary>Refusal reasons the app recognises and words in the user's language.</summary>
public static class RefusalReasons
{
    public const string OtherAccountSetting = "per-user setting: the administrator account that approved Windows' prompt is not the signed-in account";
}

public sealed record EntryResult
{
    public required string EntryId { get; init; }
    public required WireDisposition Disposition { get; init; }
    public required string Reason { get; init; }
    public required IReadOnlyList<ChangeResult> Changes { get; init; }

    /// <summary>The tier of the catalog entry the ENGINE resolved for this id (not the client's view); null only when the engine could not resolve it.</summary>
    public WireTier? Tier { get; init; }

    /// <summary>The reversibility of the catalog entry the ENGINE resolved for this id; null only when the engine could not resolve it.</summary>
    public WireReversibility? Reversibility { get; init; }

    /// <summary>The engine's preview digest of the entry it resolved (lowercase hex SHA-256); null when it could not resolve it. Send it back in <see cref="ApplyBatchBody.PreviewDigests"/>.</summary>
    public string? Digest { get; init; }

    /// <summary>The engine's warning: this fix was not tested on this Windows version or edition. A real run needs the user's acceptance.</summary>
    public bool Untested { get; init; }

    /// <summary>The engine's warning: Microsoft no longer supports this Windows version. A real run needs the user's acceptance.</summary>
    public bool OutOfSupport { get; init; }
}

public sealed record ChangeResult
{
    public required string Description { get; init; }
    public string? Current { get; init; }
    public required string Target { get; init; }
    public string? ChangeId { get; init; }
    public WireChangeState? State { get; init; }
    public required string Note { get; init; }
}

public sealed record UndoChangeReply
{
    public required string ChangeId { get; init; }
    public required WireUndoVerdict Verdict { get; init; }
    public required bool DryRun { get; init; }
    public required bool WorldChanged { get; init; }
    public required WireChangeState State { get; init; }
    public required string Explanation { get; init; }
    public string? Recommendation { get; init; }
}

public sealed record RecoveryStatus
{
    public required int InterruptedBatches { get; init; }
    public required int Completed { get; init; }
    public required int NeedsDecision { get; init; }
    public required int Interrupted { get; init; }
    public required int NotApplied { get; init; }
    public required int Undetermined { get; init; }
    public required string Summary { get; init; }
}

public sealed record RevertAllItem
{
    public required string ChangeId { get; init; }
    public required string EntryId { get; init; }
    public required WireUndoVerdict Verdict { get; init; }
    public required bool WorldChanged { get; init; }
    public required WireChangeState State { get; init; }
    public required string Explanation { get; init; }
    public string? Recommendation { get; init; }
}

public sealed record RevertAllReply
{
    public required string RequestId { get; init; }
    public required bool DryRun { get; init; }
    public required bool AllClean { get; init; }
    public required int RestoredCount { get; init; }
    public required int AlreadyCleanCount { get; init; }
    public required int SkippedOrUnchangedCount { get; init; }
    public required int FailedCount { get; init; }
    public required IReadOnlyList<RevertAllItem> Items { get; init; }

    /// <summary>Rows this request did not handle; another request covers them.</summary>
    public int RemainingCount { get; init; }

    /// <summary>PlanUndoRun and UndoRun only: identifies the exact plan, to be sent back with UndoRun.</summary>
    public string? PlanDigest { get; init; }
}

public sealed record StatusReply
{
    public required int ProtocolVersion { get; init; }
    public required bool DryRun { get; init; }
    public required IReadOnlyList<StatusChange> Changes { get; init; }
    public required bool Truncated { get; init; }
    public RecoveryStatus? Recovery { get; init; }
    public bool HasUnresolvedRecovery { get; init; }
    public int NeedsDecisionCount { get; init; }

    /// <summary>Rows in the journal, listed or not.</summary>
    public int TotalCount { get; init; }

    /// <summary>The requesting account's own results (newest <see cref="IpcLimits.MaxStatusChanges"/>). They are never in the shared export.</summary>
    public IReadOnlyList<Revifox.Core.AppliedChangeExportRecord> OwnResults { get; init; } = [];
}

public sealed record StatusChange
{
    public required string ChangeId { get; init; }
    public required string EntryId { get; init; }
    public required WireChangeState State { get; init; }
    public required string Note { get; init; }

    /// <summary>The change belongs to another Windows account (or its account was never recorded): it can only be shown.</summary>
    public bool OtherAccount { get; init; }

    /// <summary>The run this change was recorded under, when the requesting account started it.</summary>
    public string? RunId { get; init; }
}

public sealed record CancelReply
{
    public required CancelOutcome Outcome { get; init; }
}

public sealed record SafeFixCandidate
{
    public required string EntryId { get; init; }
    public required string Title { get; init; }
    public required string Explanation { get; init; }
}

public sealed record PlanSafeFixesReply
{
    public required string BatchId { get; init; }
    public required bool DryRun { get; init; }
    public required string ModeReason { get; init; }
    public required bool ManagedPcBanner { get; init; }
    public required bool HealthyPcRuleApplied { get; init; }
    public required string Summary { get; init; }
    public required IReadOnlyList<SafeFixCandidate> Recommended { get; init; }
    public ApplyBatchReply? Plan { get; init; }
}
