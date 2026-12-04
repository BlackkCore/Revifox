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
    public RecoveryReport Recover()
    {
        lock (_storeGate)
        {
            QuarantineManifestPayload manifest;
            try
            {
                if (_fs.HasReparsePointInPath(_root))
                    return new(false, 0, 0, 0, 0, 0, 0, ["Quarantine root contains a reparse point."]);
                manifest = LoadVerifiedManifest(out _);
            }
            catch (ManifestTamperedException ex)
            {
                return new(true, 0, 0, 0, 0, 0, 0, [ex.Message]);
            }

            var notes = new List<string>();
            int completedMoves = 0, revertedMoves = 0, completedRestores = 0, revertedRestores = 0, conflicts = 0, corrupted = 0, skippedActive = 0, completedPurges = 0;

            foreach (var candidate in manifest.Entries)
            {
                if (candidate.State is not (QuarantineState.Pending or QuarantineState.Restoring or QuarantineState.Purging))
                    continue;

                // Active transaction isolation: if another live store holds this entry's lease, skip it completely.
                if (!_fs.TryAcquireTransactionLease(EntryLockPath(candidate.Id), out var entryLease) || entryLease is null)
                {
                    skippedActive++;
                    notes.Add($"Skipped active transaction '{candidate.Id}': lease is held by another live operation.");
                    continue;
                }
                using var _entLease = entryLease;

                // Re-read entry under the acquired lease so we recover only its true current durable state.
                var liveManifest = LoadVerifiedManifest(out _);
                var e = liveManifest.Entries.FirstOrDefault(x => string.Equals(x.Id, candidate.Id, StringComparison.Ordinal));
                if (e is null || e.State is not (QuarantineState.Pending or QuarantineState.Restoring or QuarantineState.Purging))
                    continue;

                if (e.State == QuarantineState.Pending)
                {
                    RecoverPending(e, notes, ref completedMoves, ref revertedMoves, ref conflicts, ref corrupted);
                }
                else if (e.State == QuarantineState.Restoring)
                {
                    RecoverRestoring(e, notes, ref completedRestores, ref revertedRestores, ref conflicts, ref corrupted);
                }
                else
                {
                    RecoverPurging(e, notes, ref completedPurges, ref conflicts);
                }
            }

            return new(false, completedMoves, revertedMoves, completedRestores, revertedRestores, conflicts, corrupted, notes, skippedActive, completedPurges);
        }
    }

    private void RecoverPurging(
        QuarantineEntry e,
        List<string> notes,
        ref int completedPurges,
        ref int conflicts)
    {
        var result = FinalizePurgingEntryUnderLease(e, isRecovery: true);
        if (result.Purged)
        {
            completedPurges++;
            notes.Add(result.Note);
        }
        else if (result.ConflictRecorded)
        {
            conflicts++;
            notes.Add($"Conflict for '{e.Id}': {result.Note}");
        }
    }

    private bool IsMatchingDeletionReceipt(DeletionReceipt? receipt, QuarantineEntry e, FileIdentity expectedStoredId)
    {
        if (receipt is null || string.IsNullOrWhiteSpace(e.OwnerTransactionId))
            return false;
        if (!string.Equals(receipt.EntryId, e.Id, StringComparison.Ordinal))
            return false;
        if (!string.Equals(receipt.TransactionId, e.OwnerTransactionId, StringComparison.Ordinal))
            return false;
        string normReceiptTarget;
        string normStoredPath;
        try
        {
            normReceiptTarget = _fs.NormalizePath(receipt.TargetPath);
            normStoredPath = _fs.NormalizePath(e.StoredPath);
        }
        catch (ArgumentException)
        {
            return false;
        }
        if (!string.Equals(normReceiptTarget, normStoredPath, StringComparison.OrdinalIgnoreCase))
            return false;
        if (!expectedStoredId.IsValid || receipt.DeletedIdentity != expectedStoredId)
            return false;
        if (receipt.VerifiedSizeBytes != e.SizeBytes || receipt.VerifiedSizeBytes < 0)
            return false;
        if (!FixedTimeHashEquals(receipt.VerifiedSha256Hex, e.Sha256Hex))
            return false;
        return true;
    }

    private void RecoverPending(
        QuarantineEntry e,
        List<string> notes,
        ref int completedMoves,
        ref int revertedMoves,
        ref int conflicts,
        ref int corrupted)
    {
        var stagingPath = StagingPathOf(e.Id);
        var stagingId = GetStagingIdentity(e);

        if (_fs.HasReparsePointInPath(e.OriginalPath)
            || _fs.HasReparsePointInPath(e.StoredPath)
            || _fs.HasReparsePointInPath(stagingPath))
        {
            var reason = "Reparse point detected during pending quarantine recovery; all files preserved.";
            if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
            {
                conflicts++;
                notes.Add($"Conflict for '{e.Id}': {reason}");
            }
            return;
        }

        var origStat = _fs.Stat(e.OriginalPath);
        var storedStat = _fs.Stat(e.StoredPath);
        var stagingStat = _fs.Stat(stagingPath);
        var origExists = origStat.Kind == FsEntryKind.File;
        var storedExists = storedStat.Kind == FsEntryKind.File;
        var stagingExists = stagingStat.Kind == FsEntryKind.File;

        if (!origExists && !storedExists)
        {
            // INVARIANT: if stagingPath exists when neither source nor stored exists, stagingPath may be the LAST GOOD COPY!
            // NEVER delete stagingPath; preserve it and record Conflict!
            if (stagingExists)
            {
                var reason = "Neither source nor stored copy exists, but a staging copy is present; preserved as conflict to avoid losing the last good copy.";
                if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                {
                    conflicts++;
                    notes.Add($"Conflict for '{e.Id}': {reason}");
                }
                return;
            }
            if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Corrupted, OwnerTransactionId = null, ConflictReason = "Neither source nor quarantined copy exists." }))
            {
                corrupted++;
                notes.Add($"Neither source nor quarantined copy exists for '{e.Id}'.");
            }
            return;
        }

        if (origExists && !storedExists)
        {
            // INVARIANT: Never remove a Pending entry merely because OriginalPath exists!
            // Verify OriginalPath's exact FileId, WriteGeneration, Length, and SHA-256 AND check whether an uncommitted
            // valid staging copy exists before deciding whether reverting Pending is safe.
            var origSnap = _fs.StatAndHash(e.OriginalPath);
            var sourceId = GetSourceIdentity(e);
            var origIntact = sourceId.IsValid
                && origSnap.Kind == FsEntryKind.File
                && !origSnap.IsReparsePoint
                && origSnap.Identity == sourceId
                && origSnap.Length == e.SizeBytes
                && FixedTimeHashEquals(origSnap.Sha256Hex, e.Sha256Hex);

            if (!origIntact)
            {
                var reason = stagingExists
                    ? "Original file was modified, replaced, or its identity could not be verified while a staging copy exists; preserving manifest ownership and all copies as conflict."
                    : "Original file was modified, replaced, or its identity could not be verified before quarantine move completed; preserved as conflict.";
                if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                {
                    conflicts++;
                    notes.Add($"Conflict for '{e.Id}': {reason}");
                }
                return;
            }

            if (stagingExists)
            {
                if (stagingId.IsValid)
                {
                    var cleaned = TryDeleteStagingWithVerifiedPeer(
                        stagingPath, stagingId, expectedStagingSha256: null,
                        e.OriginalPath, sourceId, e.Sha256Hex);
                    if (!cleaned)
                    {
                        var reason = "Original file or staging copy changed during peer-verified staging cleanup; preserving manifest ownership and both copies as conflict.";
                        if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                        {
                            conflicts++;
                            notes.Add($"Conflict for '{e.Id}': {reason}");
                        }
                        return;
                    }
                }
                else
                {
                    // Staging exists, but its FileId was not yet committed to the manifest (crash right after staging creation).
                    // If staging holds a verified payload copy (or cannot be proven partial/corrupt), preserve manifest ownership as Conflict
                    // so recoverable staging data is NEVER orphaned! Only if staging is demonstrably partial/corrupt while OriginalPath is
                    // proven 100% exact-identity+hash intact may we revert Pending (still never deleting unowned staging by path).
                    var stagingSnap = _fs.StatAndHash(stagingPath);
                    var stagingHoldsValidPayload = stagingSnap.Kind == FsEntryKind.File
                        && !stagingSnap.IsReparsePoint
                        && FixedTimeHashEquals(stagingSnap.Sha256Hex, e.Sha256Hex);
                    if (stagingHoldsValidPayload)
                    {
                        var reason = "A verified staging copy exists whose identity was not yet committed to the manifest; preserving manifest ownership and both copies as conflict.";
                        if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                        {
                            conflicts++;
                            notes.Add($"Conflict for '{e.Id}': {reason}");
                        }
                        return;
                    }
                }
            }

            if (TryRemovePendingStrict(e.Id, e.OwnerTransactionId))
            {
                revertedMoves++;
                notes.Add($"Reverted unstarted or incomplete quarantine move for '{e.Id}'; verified original file left untouched.");
            }
            return;
        }

        if (!origExists && storedExists)
        {
            var storedSnap = _fs.StatAndHash(e.StoredPath);
            var expectedId = e.CrossVolume ? GetStoredIdentity(e) : GetSourceIdentity(e);
            var hashOk = storedSnap.Kind == FsEntryKind.File
                && !storedSnap.IsReparsePoint
                && FixedTimeHashEquals(storedSnap.Sha256Hex, e.Sha256Hex);
            var idOk = expectedId.IsValid && storedSnap.Identity == expectedId;

            if (hashOk && idOk)
            {
                if (stagingExists && stagingId.IsValid)
                {
                    _ = TryDeleteStagingWithVerifiedPeer(
                        stagingPath, stagingId, expectedStagingSha256: null,
                        e.StoredPath, storedSnap.Identity, e.Sha256Hex);
                }

                if (CommitRecoveryReplacement(e, e with
                {
                    State = QuarantineState.Quarantined,
                    StoredFileId = storedSnap.Identity.FileId,
                    StoredWriteGeneration = storedSnap.Identity.WriteGeneration,
                    StagingFileId = null,
                    StagingWriteGeneration = null,
                    OwnerTransactionId = null,
                }))
                {
                    completedMoves++;
                    notes.Add($"Completed interrupted quarantine move for '{e.Id}'.");
                }
            }
            else
            {
                // StoredPath failed verification: NEVER delete stagingPath (it may be the last good copy).
                var reason = hashOk
                    ? "Quarantined copy file identity could not be verified as transaction-owned; preserved as conflict."
                    : "Quarantined copy failed SHA-256 verification during recovery; preserved as conflict.";
                if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                {
                    conflicts++;
                    notes.Add($"Conflict for '{e.Id}': {reason}");
                }
            }
            return;
        }

        // BOTH OriginalPath and StoredPath exist!
        // Same-volume AtomicMove can never leave both files existing: a new/unrelated file must exist at OriginalPath.
        if (!e.CrossVolume)
        {
            var reason = "Both original and quarantined files exist after same-volume move; original file may be newly created. Both copies preserved.";
            if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
            {
                conflicts++;
                notes.Add($"Conflict for '{e.Id}': {reason}");
            }
            return;
        }

        // Cross-volume: delete OriginalPath ONLY via atomic dual-check proving BOTH OriginalPath (source identity+hash)
        // AND StoredPath (stored identity+hash) match. Only after StoredPath is proven valid may staging be peer-cleaned.
        var srcId = GetSourceIdentity(e);
        var storedId = GetStoredIdentity(e);
        if (srcId.IsValid && storedId.IsValid)
        {
            var delRes = _fs.DeleteFileIfIdentityAndPeerMatch(
                e.OriginalPath, srcId, e.Sha256Hex,
                e.StoredPath, storedId, e.Sha256Hex);
            if (delRes.Succeeded)
            {
                if (stagingExists && stagingId.IsValid)
                {
                    _ = TryDeleteStagingWithVerifiedPeer(
                        stagingPath, stagingId, expectedStagingSha256: null,
                        e.StoredPath, storedId, e.Sha256Hex);
                }

                if (CommitRecoveryReplacement(e, e with
                {
                    State = QuarantineState.Quarantined,
                    StoredFileId = storedId.FileId,
                    StoredWriteGeneration = storedId.WriteGeneration,
                    StagingFileId = null,
                    StagingWriteGeneration = null,
                    OwnerTransactionId = null,
                }))
                {
                    completedMoves++;
                    notes.Add($"Completed interrupted cross-volume move for '{e.Id}' after verifying both copies' identity and integrity.");
                }
                return;
            }
        }

        var conflictReason = !storedId.IsValid
            ? "Quarantined copy ownership could not be verified; all copies preserved."
            : "Original or quarantined file was modified, replaced, or its identity could not be verified before delete; all copies preserved.";
        if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = conflictReason }))
        {
            conflicts++;
            notes.Add($"Conflict for '{e.Id}': {conflictReason}");
        }
    }

    private void RecoverRestoring(
        QuarantineEntry e,
        List<string> notes,
        ref int completedRestores,
        ref int revertedRestores,
        ref int conflicts,
        ref int corrupted)
    {
        if (_fs.HasReparsePointInPath(e.OriginalPath)
            || _fs.HasReparsePointInPath(e.StoredPath)
            || (e.RestoreStagingPath is not null && _fs.HasReparsePointInPath(e.RestoreStagingPath)))
        {
            var reason = "Reparse point detected during restore recovery; all files preserved.";
            if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
            {
                conflicts++;
                notes.Add($"Conflict for '{e.Id}': {reason}");
            }
            return;
        }

        var origStat = _fs.Stat(e.OriginalPath);
        var storedStat = _fs.Stat(e.StoredPath);
        var origExists = origStat.Kind == FsEntryKind.File;
        var storedExists = storedStat.Kind == FsEntryKind.File;
        var storedId = GetStoredIdentity(e);
        var stageId = GetStagingIdentity(e);
        var stageExists = e.RestoreStagingPath is not null && _fs.Stat(e.RestoreStagingPath).Kind == FsEntryKind.File;

        // INVARIANT: NEVER delete RestoreStagingPath before proving a surviving verified good peer copy exists!
        if (!origExists && !storedExists)
        {
            if (stageExists)
            {
                var reason = "Neither original nor quarantined copy exists, but a restore staging copy is present; preserved as conflict to avoid losing the last good copy.";
                if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                {
                    conflicts++;
                    notes.Add($"Conflict for '{e.Id}': {reason}");
                }
                return;
            }
            if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Corrupted, OwnerTransactionId = null, ConflictReason = "Neither original nor quarantined copy exists." }))
            {
                corrupted++;
                notes.Add($"Neither original nor quarantined copy exists for restoring entry '{e.Id}'.");
            }
            return;
        }

        if (!origExists && storedExists)
        {
            var storedSnap = _fs.StatAndHash(e.StoredPath);
            var storedValid = storedId.IsValid
                && storedSnap.Kind == FsEntryKind.File
                && !storedSnap.IsReparsePoint
                && storedSnap.Identity == storedId
                && FixedTimeHashEquals(storedSnap.Sha256Hex, e.Sha256Hex);
            if (storedValid)
            {
                if (stageExists && e.RestoreStagingPath is not null && stageId.IsValid)
                {
                    if (!TryDeleteStagingWithVerifiedPeer(
                        e.RestoreStagingPath, stageId, expectedStagingSha256: null,
                        e.StoredPath, storedId, e.Sha256Hex))
                    {
                        var reason = "Quarantined peer changed before restore staging cleanup; all copies preserved as conflict.";
                        if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                        {
                            conflicts++;
                            notes.Add($"Conflict for '{e.Id}': {reason}");
                        }
                        return;
                    }
                }
                if (CommitRecoveryReplacement(e, ClearRestoreFields(e) with { State = QuarantineState.Quarantined, OwnerTransactionId = null }))
                {
                    revertedRestores++;
                    notes.Add($"Reverted unstarted restore for '{e.Id}'; remains quarantined.");
                }
            }
            else
            {
                // StoredPath failed verification: preserve RestoreStagingPath (may be last verified good copy)!
                var reason = "Quarantined copy failed integrity or identity verification during restore recovery; all copies preserved as conflict.";
                if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                {
                    conflicts++;
                    notes.Add($"Conflict for '{e.Id}': {reason}");
                }
            }
            return;
        }

        if (origExists && !storedExists)
        {
            var sameVol = string.Equals(_fs.GetVolumeId(e.StoredPath), _fs.GetVolumeId(e.OriginalPath), StringComparison.OrdinalIgnoreCase);
            var origSnap = _fs.StatAndHash(e.OriginalPath);
            var expectedId = sameVol ? storedId : GetRestoreTargetIdentity(e);
            var hashOk = origSnap.Kind == FsEntryKind.File
                && !origSnap.IsReparsePoint
                && FixedTimeHashEquals(origSnap.Sha256Hex, e.Sha256Hex);
            var identityOk = expectedId.IsValid && origSnap.Identity == expectedId;

            if (hashOk && identityOk)
            {
                if (stageExists && e.RestoreStagingPath is not null && stageId.IsValid)
                {
                    _ = TryDeleteStagingWithVerifiedPeer(
                        e.RestoreStagingPath, stageId, expectedStagingSha256: null,
                        e.OriginalPath, expectedId, e.Sha256Hex);
                }
                if (CommitRecoveryReplacement(e, ClearRestoreFields(e) with { State = QuarantineState.Restored, OwnerTransactionId = null }))
                {
                    completedRestores++;
                    notes.Add($"Completed interrupted restore for '{e.Id}'.");
                }
            }
            else
            {
                // StoredPath is missing AND OriginalPath is NOT our verified restored copy:
                // RestoreStagingPath may be the LAST VERIFIED GOOD COPY — NEVER delete it!
                var reason = "File at original path could not be verified as the restored file (changed, replaced, or unverified identity); all surviving copies preserved as conflict.";
                if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                {
                    conflicts++;
                    notes.Add($"Conflict for '{e.Id}': {reason}");
                }
            }
            return;
        }

        // BOTH OriginalPath and StoredPath exist during Restoring!
        // Recovery NEVER deletes or modifies OriginalPath.
        // Case 1: Interrupted overwrite BEFORE the atomic swap occurred — OriginalPath still matches OverwriteTargetIdentity
        // and StoredPath still matches StoredIdentity + hash -> clean staging ONLY via peer-verified StoredPath, then revert to Quarantined!
        var overwriteTargetId = GetOverwriteTargetIdentity(e);
        if (overwriteTargetId.IsValid && origStat.Identity == overwriteTargetId && storedId.IsValid)
        {
            var storedSnap = _fs.StatAndHash(e.StoredPath);
            if (storedSnap.Kind == FsEntryKind.File
                && !storedSnap.IsReparsePoint
                && storedSnap.Identity == storedId
                && FixedTimeHashEquals(storedSnap.Sha256Hex, e.Sha256Hex))
            {
                if (stageExists && e.RestoreStagingPath is not null && stageId.IsValid)
                {
                    if (!TryDeleteStagingWithVerifiedPeer(
                        e.RestoreStagingPath, stageId, expectedStagingSha256: null,
                        e.StoredPath, storedId, e.Sha256Hex))
                    {
                        var reason = "Quarantined copy changed before overwrite staging cleanup; all copies preserved as conflict.";
                        if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = reason }))
                        {
                            conflicts++;
                            notes.Add($"Conflict for '{e.Id}': {reason}");
                        }
                        return;
                    }
                }
                if (CommitRecoveryReplacement(e, ClearRestoreFields(e) with { State = QuarantineState.Quarantined, OwnerTransactionId = null }))
                {
                    revertedRestores++;
                    notes.Add($"Reverted interrupted overwrite restore for '{e.Id}'; existing target file and quarantined copy preserved.");
                }
                return;
            }
        }

        // Case 2: Interrupted cross-volume restore AFTER verified copy/swap recorded RestoreTargetIdentity, BEFORE deleting StoredPath.
        // Delete StoredPath ONLY via atomic dual-check proving BOTH StoredPath AND restored OriginalPath match expected identities+hashes.
        var restoreTargetId = GetRestoreTargetIdentity(e);
        if (restoreTargetId.IsValid && storedId.IsValid)
        {
            var delRes = _fs.DeleteFileIfIdentityAndPeerMatch(
                e.StoredPath, storedId, e.Sha256Hex,
                e.OriginalPath, restoreTargetId, e.Sha256Hex);
            if (delRes.Succeeded)
            {
                if (stageExists && e.RestoreStagingPath is not null && stageId.IsValid)
                {
                    _ = TryDeleteStagingWithVerifiedPeer(
                        e.RestoreStagingPath, stageId, expectedStagingSha256: null,
                        e.OriginalPath, restoreTargetId, e.Sha256Hex);
                }
                if (CommitRecoveryReplacement(e, ClearRestoreFields(e) with { State = QuarantineState.Restored, OwnerTransactionId = null }))
                {
                    completedRestores++;
                    notes.Add($"Completed interrupted cross-volume restore for '{e.Id}' after verifying both copies' identity and integrity.");
                }
                return;
            }
        }

        // Ambiguous ownership: preserve ALL copies (OriginalPath, StoredPath, and any RestoreStagingPath) untouched as Conflict.
        var conflictReason = "Both original and quarantined files exist after interrupted restore and ownership cannot be proven; all copies preserved.";
        if (CommitRecoveryReplacement(e, e with { State = QuarantineState.Conflict, OwnerTransactionId = null, ConflictReason = conflictReason }))
        {
            conflicts++;
            notes.Add($"Conflict for '{e.Id}': {conflictReason}");
        }
    }

    /// <summary>Returns all verified manifest entries. Throws <see cref="ManifestTamperedException"/> if tampered.</summary>
}
