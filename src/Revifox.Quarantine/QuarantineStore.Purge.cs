using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Revifox.Quarantine;

/// <summary>
/// Non-elevated user-file quarantine store (spec §7, §17, §21; threat model T14).
/// <para>
/// Security invariants:



public sealed partial class QuarantineStore
{
    public PurgeReport DeletePermanently(string entryId)
    {
        lock (_storeGate)
        {
            QuarantineManifestPayload manifest;
            try
            {
                if (_fs.HasReparsePointInPath(_root))
                    return new(false, 0, 0, ["Quarantine root contains a reparse point."]);
                manifest = LoadVerifiedManifest(out _);
            }
            catch (ManifestTamperedException ex)
            {
                return new(true, 0, 0, [ex.Message]);
            }

            var entry = manifest.Entries.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.Ordinal));
            if (entry is null || entry.State != QuarantineState.Quarantined)
                return new(false, 0, 0, [$"Entry '{entryId}' is not currently quarantined."]);

            if (!_fs.TryAcquireTransactionLease(EntryLockPath(entryId), out var entryLease) || entryLease is null)
                return new(false, 0, 0, [$"Skipped '{entryId}': another active transaction holds the lease."]);
            using var _entLease = entryLease;

            // Re-verify entry state under lease.
            manifest = LoadVerifiedManifest(out _);
            entry = manifest.Entries.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.Ordinal));
            if (entry is null || entry.State != QuarantineState.Quarantined)
                return new(false, 0, 0, [$"Entry '{entryId}' is no longer quarantined."]);

            var (deleted, bytesFreed, note) = ExecutePermanentDeleteUnderLease(entry);
            return deleted
                ? new(false, 1, bytesFreed, [note])
                : new(false, 0, 0, [note]);
        }
    }

    /// <summary>Purges all quarantined entries whose 7-day retention window has expired.</summary>
    public PurgeReport PurgeExpired()
    {
        lock (_storeGate)
        {
            QuarantineManifestPayload manifest;
            try
            {
                if (_fs.HasReparsePointInPath(_root))
                    return new(false, 0, 0, ["Quarantine root contains a reparse point."]);
                manifest = LoadVerifiedManifest(out _);
            }
            catch (ManifestTamperedException ex)
            {
                return new(true, 0, 0, [ex.Message]);
            }

            var now = _clock();
            var notes = new List<string>();
            var purgedCount = 0;
            var freed = 0L;

            foreach (var candidate in manifest.Entries)
            {
                if (candidate.State != QuarantineState.Quarantined || now < candidate.ExpiresAtUtc) continue;

                if (!_fs.TryAcquireTransactionLease(EntryLockPath(candidate.Id), out var entryLease) || entryLease is null)
                {
                    notes.Add($"Skipped '{candidate.Id}': another active transaction holds the lease.");
                    continue;
                }
                using var _entLease = entryLease;

                var liveManifest = LoadVerifiedManifest(out _);
                var e = liveManifest.Entries.FirstOrDefault(x => string.Equals(x.Id, candidate.Id, StringComparison.Ordinal));
                if (e is null || e.State != QuarantineState.Quarantined || now < e.ExpiresAtUtc) continue;

                var (deleted, bytesFreed, note) = ExecutePermanentDeleteUnderLease(e);
                if (deleted)
                {
                    purgedCount++;
                    freed += bytesFreed;
                }
                else
                {
                    notes.Add($"Skipped '{e.Id}': {note}");
                }
            }

            return new(false, purgedCount, freed, notes);
        }
    }

    /// <summary>
    /// Shared crash-consistent permanent deletion protocol for both <see cref="DeletePermanently"/> and <see cref="PurgeExpired"/>:
    /// pre-verifies payload identity &amp; hash -> durably commits <see cref="QuarantineState.Purging"/> intent BEFORE deleting ->
    /// executes identity- and hash-verified single-file delete -> durably finalizes <see cref="QuarantineState.Purged"/> + freed bytes.
    /// Any crash after <c>Purging</c> is safely recovered by <see cref="Recover"/> without losing track of missing payloads or deleting replacement files.
    /// </summary>
    private (bool Deleted, long BytesFreed, string Note) ExecutePermanentDeleteUnderLease(QuarantineEntry entry)
    {
        if (_fs.HasReparsePointInPath(entry.StoredPath))
            return (false, 0, "Refused to delete reparse point.");

        var storedId = GetStoredIdentity(entry);
        if (!storedId.IsValid)
            return (false, 0, "Refused to delete quarantined file: manifest lacks valid stored file identity.");

        var storedSnap = _fs.StatAndHash(entry.StoredPath);
        if (storedSnap.Kind == FsEntryKind.Missing)
        {
            // Payload was already missing: stop counting it as recoverable bytes without falsely crediting freed bytes.
            _ = TryTransitionEntryStrict(
                entry.Id,
                QuarantineState.Quarantined,
                expectedTxId: null,
                entry with
                {
                    State = QuarantineState.Corrupted,
                    OwnerTransactionId = null,
                    ConflictReason = "Quarantined payload was missing before permanent deletion.",
                });
            return (false, 0, "Quarantined payload was already missing; marked Corrupted and excluded from recoverable bytes.");
        }
        if (storedSnap.IsReparsePoint || storedSnap.Kind == FsEntryKind.ReparsePoint)
            return (false, 0, "Refused to delete reparse point.");
        if (storedSnap.Kind != FsEntryKind.File
            || storedSnap.Identity != storedId
            || storedSnap.Length != entry.SizeBytes
            || !FixedTimeHashEquals(storedSnap.Sha256Hex, entry.Sha256Hex))
        {
            return (false, 0, "Refused to delete quarantined file: file identity, size, or integrity did not match manifest.");
        }

        // Phase 1: durable deletion-intent transition BEFORE deleting the payload.
        var txId = Guid.NewGuid().ToString("N");
        var receiptPath = ReceiptPathOf(entry.Id, txId);
        if (_fs.HasReparsePointInPath(receiptPath))
            return (false, 0, "Refused to delete quarantined file: deletion receipt path contains a reparse point.");

        var purging = entry with
        {
            State = QuarantineState.Purging,
            OwnerTransactionId = txId,
            ConflictReason = null,
        };
        if (!TryTransitionEntryStrict(entry.Id, QuarantineState.Quarantined, expectedTxId: null, purging))
            return (false, 0, "Entry state changed before permanent deletion could begin.");

        // Phase 2 & 3: delegate to the single authoritative receipt-driven purge-finalization state machine
        // shared identically by live deletion (DeletePermanently / PurgeExpired) and crash recovery (Recover).
        var result = FinalizePurgingEntryUnderLease(purging, isRecovery: false);
        return (result.Purged, result.BytesFreed, result.Note);
    }

    private readonly record struct PurgeFinalizationResult(bool Purged, long BytesFreed, bool ConflictRecorded, string Note);

    /// <summary>
    /// Single authoritative purge-finalization mechanism shared by live permanent deletion and crash recovery.
    /// Deletion accounting depends strictly on a validated transaction-bound <see cref="DeletionReceipt"/> — never on
    /// current path occupancy at <c>StoredPath</c>.
    /// </summary>
    private PurgeFinalizationResult FinalizePurgingEntryUnderLease(QuarantineEntry entry, bool isRecovery)
    {
        var storedId = GetStoredIdentity(entry);
        if (string.IsNullOrWhiteSpace(entry.OwnerTransactionId) || !storedId.IsValid)
        {
            return RecordPurgeConflict(
                entry,
                "Purging entry lacks a valid transaction ID or stored file identity; preserved as conflict without deletion or crediting bytes.");
        }

        var receiptPath = ReceiptPathOf(entry.Id, entry.OwnerTransactionId);
        if (_fs.HasReparsePointInPath(receiptPath))
        {
            return RecordPurgeConflict(
                entry,
                "Reparse point detected in deletion receipt path; preserved as conflict without deletion or crediting bytes.");
        }

        // Step 1: Validate any existing transaction-bound deletion receipt FIRST — independently of whether
        // StoredPath is missing, occupied by an unrelated replacement file, a directory, or a reparse point.
        if (_fs.TryReadDeletionReceipt(receiptPath, out var existingReceipt)
            && IsMatchingDeletionReceipt(existingReceipt, entry, storedId))
        {
            // Defensive check: reject a receipt that contradicts a surviving file with the exact original FileId+WriteGeneration.
            var originalStillPresent = !_fs.HasReparsePointInPath(entry.StoredPath)
                && _fs.Stat(entry.StoredPath) is { Kind: FsEntryKind.File } liveStat
                && liveStat.Identity == storedId;
            if (originalStillPresent)
            {
                return RecordPurgeConflict(
                    entry,
                    "Deletion receipt conflicts with surviving original file identity at stored path; preserved as conflict without crediting bytes.");
            }

            return CommitPurgedFromValidatedReceipt(entry, receiptPath, existingReceipt!, isRecovery);
        }

        // Step 2: No valid receipt exists yet — never follow reparse points, and attempt identity-, size-, and SHA-256-verified
        // receipted deletion. Unrelated replacement files, modified files, directories, or missing paths fail closed.
        if (_fs.HasReparsePointInPath(entry.StoredPath))
        {
            return RecordPurgeConflict(
                entry,
                "Reparse point detected at stored path during permanent deletion; preserved as conflict without deletion.");
        }

        var delRes = _fs.DeleteFileWithReceiptIfIdentityMatches(
            entry.StoredPath,
            storedId,
            entry.SizeBytes,
            entry.Sha256Hex,
            receiptPath,
            entry.Id,
            entry.OwnerTransactionId);

        if (delRes.Succeeded)
        {
            if (_fs.TryReadDeletionReceipt(receiptPath, out var createdReceipt)
                && IsMatchingDeletionReceipt(createdReceipt, entry, storedId))
            {
                return CommitPurgedFromValidatedReceipt(entry, receiptPath, createdReceipt!, isRecovery);
            }

            return RecordPurgeConflict(
                entry,
                "Permanent deletion did not produce a valid matching deletion receipt; marked Conflict without crediting freed bytes.");
        }

        var afterStat = _fs.Stat(entry.StoredPath);
        var conflictReason = afterStat.Kind == FsEntryKind.Missing
            ? "Stored payload is missing without a matching deletion receipt proving space was freed; marked Conflict without crediting freed bytes."
            : $"File at stored path could not be verified as the original quarantined payload ({delRes.Reason}); preserved as conflict without deletion.";
        return RecordPurgeConflict(entry, conflictReason);
    }

    private PurgeFinalizationResult CommitPurgedFromValidatedReceipt(
        QuarantineEntry entry,
        string receiptPath,
        DeletionReceipt receipt,
        bool isRecovery)
    {
        if (!TryFinalizePurgedStrict(entry.Id, entry.OwnerTransactionId, receipt.VerifiedSizeBytes))
            return new(false, 0, false, $"Entry '{entry.Id}' could not be finalized as Purged in manifest.");

        _ = _fs.TryDeleteDeletionReceipt(receiptPath);
        var note = isRecovery
            ? $"Completed interrupted permanent deletion for '{entry.Id}' via verified deletion receipt ({receipt.VerifiedSizeBytes} bytes freed)."
            : $"Permanently deleted '{entry.Id}' ({receipt.VerifiedSizeBytes} bytes).";
        return new(true, receipt.VerifiedSizeBytes, false, note);
    }

    private PurgeFinalizationResult RecordPurgeConflict(QuarantineEntry entry, string reason)
    {
        var recorded = TryTransitionEntryStrict(
            entry.Id,
            QuarantineState.Purging,
            entry.OwnerTransactionId,
            entry with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason });
        return new(false, 0, recorded, reason);
    }

    /// <summary>
    /// Recovers any genuinely interrupted (unleased) Pending, Restoring, or Purging entries (spec §17).
    /// <para>
    /// Safety &amp; isolation rules:
    /// <list type="bullet">
    /// <item>Acquires each entry's exclusive transaction lease before inspecting or mutating it; entries whose lease is held
    /// by another live <see cref="QuarantineStore"/> transaction are skipped untouched.</item>
    /// <item>Never removes a <c>Pending</c> entry unless the original file is verified intact (identity + write generation + length + SHA-256)
    /// and no uncommitted valid staging copy would be orphaned; otherwise preserves manifest ownership as <see cref="QuarantineState.Conflict"/>.</item>
    /// <item>Never deletes, overwrites, or modifies <c>OriginalPath</c> during <see cref="QuarantineState.Restoring"/> recovery.</item>
    /// <item>Never deletes any staging file unless another verified good copy is proven intact atomically via
    /// <see cref="IFileSystem.DeleteFileIfIdentityAndPeerMatch"/>; if the staging file may be the last good copy, preserves it as Conflict.</item>
    /// <item>Completes interrupted <see cref="QuarantineState.Purging"/> deletions to <see cref="QuarantineState.Purged"/> (only deleting if
    /// identity + SHA-256 still match, never deleting an unrelated replacement file) so missing payloads are never counted as recoverable bytes.</item>
    /// <item>Repeated recovery is idempotent.</item>
    /// </list>
    /// </para>
    /// </summary>
}
