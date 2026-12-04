using System.Text.Json.Serialization;

namespace Revifox.Quarantine;

public enum QuarantineState
{
    Pending,
    Quarantined,
    Restoring,
    Restored,
    Purging,
    Purged,
    Conflict,
    Corrupted,
}

public enum QuarantineOutcome
{
    Quarantined,
    RefusedReparsePoint,
    RefusedMissing,
    RefusedNotAFile,
    RefusedInsufficientSpace,
    RefusedInvalidPath,
    RefusedManifestTampered,
    RefusedAlreadyInQuarantine,
    Conflict,
    Failed,
}

public enum RestoreOutcome
{
    Restored,
    RefusedReparsePoint,
    RefusedTargetExists,
    RefusedHashMismatch,
    RefusedNotFound,
    RefusedNotQuarantined,
    RefusedManifestTampered,
    RefusedInvalidPath,
    Conflict,
    Failed,
}

public sealed record QuarantineEntry(
    string Id,
    string OriginalPath,
    string StoredPath,
    long SizeBytes,
    string Sha256Hex,
    DateTimeOffset QuarantinedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    bool CrossVolume,
    QuarantineState State,
    string SourceFileId = "",
    long SourceWriteGeneration = 0,
    string? StoredFileId = null,
    long? StoredWriteGeneration = null,
    string? StagingFileId = null,
    long? StagingWriteGeneration = null,
    string? RestoreTargetFileId = null,
    long? RestoreTargetWriteGeneration = null,
    string? RestoreStagingPath = null,
    string? OverwriteTargetFileId = null,
    long? OverwriteTargetWriteGeneration = null,
    string? OwnerTransactionId = null,
    string? ConflictReason = null);

/// <summary>
/// Canonical payload covered by <see cref="QuarantineManifestEnvelope.IntegrityHash"/>.
/// <see cref="Generation"/> is bound inside the canonical JSON so renaming or swapping generation files fails verification.
/// </summary>
internal sealed record QuarantineManifestPayload(
    int SchemaVersion,
    long Generation,
    long PermanentlyFreedBytes,
    IReadOnlyList<QuarantineEntry> Entries);

/// <summary>
/// On-disk immutable generation manifest envelope with SHA-256 integrity digest (spec §21).
/// <para>
/// <b>Checksum detection scope and honest limit:</b>
/// <see cref="IntegrityHash"/> is an unkeyed SHA-256 digest over the canonical JSON serialization of
/// <see cref="Payload"/> (including <see cref="QuarantineManifestPayload.SchemaVersion"/>,
/// <see cref="QuarantineManifestPayload.Generation"/>, <see cref="QuarantineManifestPayload.PermanentlyFreedBytes"/>,
/// and all <see cref="QuarantineManifestPayload.Entries"/>). It reliably detects accidental corruption,
/// partial or truncated writes, bit flips, generation-number swaps, and naive manual edits. Because it is unkeyed,
/// it does <b>not</b> stop a same-user process with write access to the quarantine directory from forging a replacement
/// manifest and recomputing SHA-256; cryptographic tamper resistance against a same-user adversary requires OS ACL
/// isolation or a keyed MAC protected outside the user's writable storage (deferred beyond M6).
/// </para>
/// </summary>
internal sealed record QuarantineManifestEnvelope(
    QuarantineManifestPayload Payload,
    string IntegrityHash);

/// <summary>"Freed now" vs "after quarantine" byte accounting (spec §7, §17).</summary>
public sealed record QuarantineAccounting(
    long FreedNowBytes,
    long AfterQuarantineBytes,
    int ActiveItemCount,
    int ExpiredItemCount);

public sealed record QuarantineResult(QuarantineOutcome Outcome, QuarantineEntry? Entry, string Reason);

public sealed record RestoreResult(RestoreOutcome Outcome, QuarantineEntry? Entry, string Reason);

public sealed record RecoveryReport(
    bool ManifestTampered,
    int CompletedMoves,
    int RevertedMoves,
    int CompletedRestores,
    int RevertedRestores,
    int Conflicts,
    int CorruptedEntries,
    IReadOnlyList<string> Notes,
    int SkippedActiveTransactions = 0,
    int CompletedPurges = 0);

public sealed record PurgeReport(
    bool ManifestTampered,
    int PurgedCount,
    long BytesFreed,
    IReadOnlyList<string> Notes);

/// <summary>Thrown internally when the quarantine manifest fails parsing, schema, or integrity verification.</summary>
public sealed class ManifestTamperedException(string message) : Exception(message);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    UseStringEnumConverter = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    AllowDuplicateProperties = false,
    MaxDepth = 8)]
[JsonSerializable(typeof(QuarantineManifestPayload))]
[JsonSerializable(typeof(QuarantineManifestEnvelope))]
internal sealed partial class QuarantineJsonContext : JsonSerializerContext;
