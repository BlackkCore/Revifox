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
    public RestoreResult Restore(string entryId, bool overwriteExisting = false)
    {
        lock (_storeGate)
        {
            if (string.IsNullOrWhiteSpace(entryId))
                return new(RestoreOutcome.RefusedNotFound, null, "Entry ID is required.");

            QuarantineManifestPayload manifest;
            try
            {
                if (_fs.HasReparsePointInPath(_root))
                    return new(RestoreOutcome.RefusedReparsePoint, null, "Quarantine root contains a reparse point.");
                manifest = LoadVerifiedManifest(out _);
            }
            catch (ManifestTamperedException ex)
            {
                return new(RestoreOutcome.RefusedManifestTampered, null, ex.Message);
            }
            catch (Exception ex) when (ex is not SimulatedFsCrash)
            {
                return new(RestoreOutcome.Failed, null, ex.Message);
            }

            var entry = manifest.Entries.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.Ordinal));
            if (entry is null)
                return new(RestoreOutcome.RefusedNotFound, null, $"Quarantine entry '{entryId}' not found.");

            if (!_fs.TryAcquireTransactionLease(EntryLockPath(entryId), out var entryLease) || entryLease is null)
                return new(RestoreOutcome.Conflict, entry, $"Another active transaction is currently operating on entry '{entryId}'.");
            using var _entLease = entryLease;

            // Re-read entry after acquiring lease to ensure state hasn't changed while waiting.
            manifest = LoadVerifiedManifest(out _);
            entry = manifest.Entries.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.Ordinal));
            if (entry is null)
                return new(RestoreOutcome.RefusedNotFound, null, $"Quarantine entry '{entryId}' not found.");
            if (entry.State != QuarantineState.Quarantined)
                return new(RestoreOutcome.RefusedNotQuarantined, entry, $"Entry is in state '{entry.State}', not Quarantined.");

            string normOriginal;
            try { normOriginal = _fs.NormalizePath(entry.OriginalPath); }
            catch (ArgumentException ex) { return new(RestoreOutcome.RefusedInvalidPath, entry, ex.Message); }

            if (_fs.HasReparsePointInPath(entry.StoredPath))
                return new(RestoreOutcome.RefusedReparsePoint, entry, "Stored quarantine file path contains a reparse point.");

            var recordedStoredId = GetStoredIdentity(entry);
            if (!recordedStoredId.IsValid)
                return new(RestoreOutcome.RefusedHashMismatch, entry, "Manifest lacks valid stored file identity; restore refused.");

            FileSnapshot storedSnap;
            try { storedSnap = _fs.StatAndHash(entry.StoredPath); }
            catch (Exception ex) when (ex is not SimulatedFsCrash) { return new(RestoreOutcome.Failed, entry, ex.Message); }

            if (storedSnap.Kind == FsEntryKind.ReparsePoint || storedSnap.IsReparsePoint)
                return new(RestoreOutcome.RefusedReparsePoint, entry, "Quarantined payload path contains a reparse point.");
            if (storedSnap.Kind != FsEntryKind.File)
                return new(RestoreOutcome.Failed, entry, "Quarantined payload file is missing or not a regular file.");
            if (storedSnap.Identity != recordedStoredId)
                return new(RestoreOutcome.RefusedHashMismatch, entry, "Quarantined payload file identity or write generation does not match the manifest.");
            if (!FixedTimeHashEquals(storedSnap.Sha256Hex, entry.Sha256Hex))
                return new(RestoreOutcome.RefusedHashMismatch, entry, "Quarantined file failed SHA-256 integrity verification.");

            // T14 & spec §21: refuse if the restore target or ANY ancestor became a junction/symlink/reparse point.
            if (_fs.HasReparsePointInPath(normOriginal))
                return new(RestoreOutcome.RefusedReparsePoint, entry, "Restore target or an ancestor directory is a reparse point; restore refused.");

            var targetStat = _fs.Stat(normOriginal);
            if (targetStat.IsReparsePoint || targetStat.Kind == FsEntryKind.ReparsePoint)
                return new(RestoreOutcome.RefusedReparsePoint, entry, "Restore target is a reparse point; restore refused.");
            if (targetStat.Kind == FsEntryKind.Directory)
                return new(RestoreOutcome.Failed, entry, "Restore target is a directory.");
            if (targetStat.Kind == FsEntryKind.File && !overwriteExisting)
                return new(RestoreOutcome.RefusedTargetExists, entry, "A file already exists at the restore path; explicit overwrite confirmation is required.");

            var overwriting = targetStat.Kind == FsEntryKind.File && overwriteExisting;
            var overwriteTargetId = overwriting ? targetStat.Identity : default;
            if (overwriting && !overwriteTargetId.IsValid)
                return new(RestoreOutcome.Conflict, entry,
                    "Filesystem does not expose reliable target file identity; safe overwrite refused to protect existing data.");

            var txId = Guid.NewGuid().ToString("N");
            var restoring = entry with
            {
                State = QuarantineState.Restoring,
                RestoreTargetFileId = null,
                RestoreTargetWriteGeneration = null,
                RestoreStagingPath = null,
                StagingFileId = null,
                StagingWriteGeneration = null,
                OverwriteTargetFileId = overwriting ? overwriteTargetId.FileId : null,
                OverwriteTargetWriteGeneration = overwriting ? overwriteTargetId.WriteGeneration : null,
                OwnerTransactionId = txId,
                ConflictReason = null,
            };
            if (!TryTransitionEntryStrict(entryId, QuarantineState.Quarantined, expectedTxId: null, restoring))
                return new(RestoreOutcome.Conflict, entry, "Quarantine entry changed before restore could begin.");

            string? restoreStagePath = null;
            FileIdentity restoreStageId = default;
            try
            {
                var parent = ParentOf(normOriginal);
                if (parent is not null) _fs.EnsureDirectory(parent);

                if (_fs.HasReparsePointInPath(normOriginal))
                {
                    RevertRestoringEntryIfSafe(entry, txId);
                    return new(RestoreOutcome.RefusedReparsePoint, entry, "Restore target became a reparse point before write.");
                }

                var sameVol = string.Equals(_fs.GetVolumeId(entry.StoredPath), _fs.GetVolumeId(normOriginal), StringComparison.OrdinalIgnoreCase);
                if (sameVol)
                {
                    if (!overwriting)
                    {
                        var moveRes = _fs.AtomicMoveIfIdentityMatches(entry.StoredPath, normOriginal, recordedStoredId, entry.Sha256Hex);
                        if (!moveRes.Succeeded)
                        {
                            RevertRestoringEntryIfSafe(entry, txId);
                            if (_fs.HasReparsePointInPath(normOriginal))
                                return new(RestoreOutcome.RefusedReparsePoint, entry, "Restore target became a reparse point before move; restore aborted.");
                            if (_fs.Stat(normOriginal).Kind != FsEntryKind.Missing)
                                return new(RestoreOutcome.RefusedTargetExists, entry, "A file appeared at the restore path before move; restore aborted.");
                            return new(RestoreOutcome.Conflict, entry, $"Quarantined payload changed before restore move: {moveRes.Reason}");
                        }
                    }
                    else
                    {
                        // Safe overwrite: atomic swap conditional on BOTH stored and destination identities.
                        // Existing data at normOriginal is NEVER deleted before replacement is committed.
                        var replaceRes = _fs.AtomicReplaceIfIdentitiesMatch(
                            entry.StoredPath, recordedStoredId,
                            normOriginal, overwriteTargetId,
                            entry.Sha256Hex);
                        if (!replaceRes.Succeeded)
                        {
                            RevertRestoringEntryIfSafe(entry, txId);
                            if (_fs.HasReparsePointInPath(normOriginal))
                                return new(RestoreOutcome.RefusedReparsePoint, entry, "Restore target became a reparse point before overwrite; existing data preserved.");
                            return new(RestoreOutcome.Conflict, entry,
                                $"Existing file at restore path or quarantined payload changed before atomic overwrite; existing data preserved ({replaceRes.Reason}).");
                        }
                    }
                }
                else
                {
                    if (!overwriting)
                    {
                        // Cross-volume restore to missing path: copy returns CreatedIdentity directly (no post-copy Stat for ownership).
                        var copyRes = _fs.CopyFileIfSourceIdentityMatches(entry.StoredPath, recordedStoredId, entry.Sha256Hex, normOriginal);
                        if (!copyRes.Succeeded || !copyRes.CreatedIdentity.IsValid)
                        {
                            RevertRestoringEntryIfSafe(entry, txId);
                            if (_fs.HasReparsePointInPath(normOriginal))
                                return new(RestoreOutcome.RefusedReparsePoint, entry, "Restore target became a reparse point before copy.");
                            if (_fs.Stat(normOriginal).Kind != FsEntryKind.Missing)
                                return new(RestoreOutcome.RefusedTargetExists, entry, "A file appeared at the restore path before cross-volume copy.");
                            return new(RestoreOutcome.Conflict, entry, $"Cross-volume restore copy refused: {copyRes.Reason}");
                        }
                        var createdId = copyRes.CreatedIdentity;

                        // Verify the exact created copy was not corrupted or replaced after copy.
                        var verifySnap = _fs.StatAndHash(normOriginal);
                        if (verifySnap.Kind != FsEntryKind.File
                            || verifySnap.IsReparsePoint
                            || verifySnap.Identity != createdId
                            || !FixedTimeHashEquals(verifySnap.Sha256Hex, entry.Sha256Hex))
                        {
                            if (verifySnap.Identity == createdId
                                && TryDeleteStagingWithVerifiedPeer(
                                    normOriginal, createdId, expectedStagingSha256: null,
                                    entry.StoredPath, recordedStoredId, entry.Sha256Hex))
                            {
                                RevertRestoringEntryIfSafe(entry, txId);
                                return new(RestoreOutcome.RefusedHashMismatch, entry,
                                    "Cross-volume restore failed hash verification; quarantined copy preserved.");
                            }
                            var conflict = restoring with
                            {
                                State = QuarantineState.Conflict,
                                OwnerTransactionId = null,
                                ConflictReason = "Destination file or quarantined peer changed after cross-volume copy; all copies preserved.",
                            };
                            _ = TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, conflict);
                            return new(RestoreOutcome.Conflict, conflict, conflict.ConflictReason);
                        }

                        // Phase 1 durable record: record the exact FileId + WriteGeneration we created BEFORE deleting StoredPath.
                        restoring = restoring with
                        {
                            RestoreTargetFileId = createdId.FileId,
                            RestoreTargetWriteGeneration = createdId.WriteGeneration,
                        };
                        if (!TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, restoring))
                        {
                            return new(RestoreOutcome.Conflict, restoring,
                                "Manifest transaction ownership was lost before recording restored target identity; quarantined copy preserved.");
                        }

                        // Phase 2 peer-protected delete: deletes StoredPath ONLY IF BOTH StoredPath AND restored normOriginal still match.
                        var delRes = _fs.DeleteFileIfIdentityAndPeerMatch(
                            entry.StoredPath, recordedStoredId, entry.Sha256Hex,
                            normOriginal, createdId, entry.Sha256Hex);
                        if (!delRes.Succeeded)
                        {
                            var conflict = restoring with
                            {
                                State = QuarantineState.Conflict,
                                OwnerTransactionId = null,
                                ConflictReason = "Restored destination or quarantined copy changed before final cleanup; preserved as conflict without deleting last verified copy.",
                            };
                            _ = TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, conflict);
                            return new(RestoreOutcome.Conflict, conflict, conflict.ConflictReason);
                        }
                    }
                    else
                    {
                        // Cross-volume safe overwrite: stage verified copy on target volume FIRST, record staging/target identity,
                        // atomically replace existing destination conditional on BOTH identities, then peer-protected delete of StoredPath.
                        restoreStagePath = BuildRestoreStagingPath(normOriginal, entry.Id);
                        var copyRes = _fs.CopyFileIfSourceIdentityMatches(entry.StoredPath, recordedStoredId, entry.Sha256Hex, restoreStagePath);
                        if (!copyRes.Succeeded || !copyRes.CreatedIdentity.IsValid)
                        {
                            RevertRestoringEntryIfSafe(entry, txId);
                            return new(RestoreOutcome.Conflict, entry,
                                $"Cross-volume overwrite staging copy failed; existing file preserved ({copyRes.Reason}).");
                        }
                        restoreStageId = copyRes.CreatedIdentity;

                        var stageSnap = _fs.StatAndHash(restoreStagePath);
                        if (stageSnap.Kind != FsEntryKind.File
                            || stageSnap.IsReparsePoint
                            || stageSnap.Identity != restoreStageId
                            || !FixedTimeHashEquals(stageSnap.Sha256Hex, entry.Sha256Hex))
                        {
                            var cleaned = TryDeleteStagingWithVerifiedPeer(
                                restoreStagePath, restoreStageId, expectedStagingSha256: null,
                                entry.StoredPath, recordedStoredId, entry.Sha256Hex);
                            if (cleaned)
                            {
                                restoreStageId = default;
                                RevertRestoringEntryIfSafe(entry, txId);
                                return new(RestoreOutcome.RefusedHashMismatch, entry,
                                    "Cross-volume overwrite staging copy failed verification; existing destination file preserved.");
                            }

                            var conflict = restoring with
                            {
                                State = QuarantineState.Conflict,
                                RestoreStagingPath = restoreStagePath,
                                StagingFileId = restoreStageId.FileId,
                                StagingWriteGeneration = restoreStageId.WriteGeneration,
                                OwnerTransactionId = null,
                                ConflictReason = "Cross-volume overwrite staging copy failed verification and quarantined peer could not be verified intact; all copies preserved.",
                            };
                            _ = TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, conflict);
                            return new(RestoreOutcome.Conflict, conflict, conflict.ConflictReason);
                        }

                        // Durably record staging identity AND expected post-replace target identity (same-volume replace preserves FileId+Gen).
                        restoring = restoring with
                        {
                            RestoreStagingPath = restoreStagePath,
                            StagingFileId = restoreStageId.FileId,
                            StagingWriteGeneration = restoreStageId.WriteGeneration,
                            RestoreTargetFileId = restoreStageId.FileId,
                            RestoreTargetWriteGeneration = restoreStageId.WriteGeneration,
                        };
                        if (!TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, restoring))
                        {
                            return new(RestoreOutcome.Conflict, restoring,
                                "Manifest transaction ownership was lost before atomic overwrite; existing destination and staging preserved.");
                        }

                        var replaceRes = _fs.AtomicReplaceIfIdentitiesMatch(
                            restoreStagePath, restoreStageId,
                            normOriginal, overwriteTargetId,
                            entry.Sha256Hex);
                        if (!replaceRes.Succeeded)
                        {
                            // Peer-protected staging cleanup ONLY: never delete restoreStagePath unless StoredPath is verified intact!
                            var cleaned = TryDeleteStagingWithVerifiedPeer(
                                restoreStagePath, restoreStageId, entry.Sha256Hex,
                                entry.StoredPath, recordedStoredId, entry.Sha256Hex);
                            if (cleaned)
                            {
                                restoreStageId = default;
                                RevertRestoringEntryIfSafe(entry, txId);
                                if (_fs.HasReparsePointInPath(normOriginal))
                                    return new(RestoreOutcome.RefusedReparsePoint, entry, "Restore target became a reparse point before atomic overwrite; existing data preserved.");
                                return new(RestoreOutcome.Conflict, entry,
                                    $"Existing file at restore path or staging copy changed before atomic overwrite; existing data preserved ({replaceRes.Reason}).");
                            }

                            var conflict = restoring with
                            {
                                State = QuarantineState.Conflict,
                                OwnerTransactionId = null,
                                ConflictReason = $"Atomic overwrite refused and quarantined peer was unavailable; verified staging copy preserved as conflict ({replaceRes.Reason}).",
                            };
                            _ = TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, conflict);
                            return new(RestoreOutcome.Conflict, conflict, conflict.ConflictReason);
                        }
                        var committedTargetId = replaceRes.ResultingIdentity;
                        restoreStageId = default; // Staging file atomically became normOriginal.

                        var delRes = _fs.DeleteFileIfIdentityAndPeerMatch(
                            entry.StoredPath, recordedStoredId, entry.Sha256Hex,
                            normOriginal, committedTargetId, entry.Sha256Hex);
                        if (!delRes.Succeeded)
                        {
                            var conflict = restoring with
                            {
                                State = QuarantineState.Conflict,
                                RestoreStagingPath = null,
                                StagingFileId = null,
                                StagingWriteGeneration = null,
                                OwnerTransactionId = null,
                                ConflictReason = "Restored destination or quarantined copy changed before final cleanup; preserved as conflict.",
                            };
                            _ = TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, conflict);
                            return new(RestoreOutcome.Conflict, conflict, conflict.ConflictReason);
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is not SimulatedFsCrash)
            {
                var cleaned = false;
                if (restoreStagePath is not null && restoreStageId.IsValid)
                {
                    cleaned = TryDeleteStagingWithVerifiedPeer(
                        restoreStagePath, restoreStageId, expectedStagingSha256: null,
                        entry.StoredPath, recordedStoredId, entry.Sha256Hex);
                }

                if (restoreStagePath is not null && restoreStageId.IsValid && !cleaned)
                {
                    var conflict = restoring with
                    {
                        State = QuarantineState.Conflict,
                        RestoreStagingPath = restoreStagePath,
                        StagingFileId = restoreStageId.FileId,
                        StagingWriteGeneration = restoreStageId.WriteGeneration,
                        OwnerTransactionId = null,
                        ConflictReason = $"Restore failed and quarantined peer could not be verified intact; staging copy preserved ({ex.Message}).",
                    };
                    try { _ = TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, conflict); }
                    catch (Exception cleanupEx) when (cleanupEx is not SimulatedFsCrash) { }
                }
                else
                {
                    RevertRestoringEntryIfSafe(entry, txId);
                }
                return new(RestoreOutcome.Failed, entry, ex.Message);
            }

            var restored = ClearRestoreFields(restoring) with
            {
                State = QuarantineState.Restored,
                OwnerTransactionId = null,
            };
            if (!TryTransitionEntryStrict(entryId, QuarantineState.Restoring, txId, restored))
            {
                return new(RestoreOutcome.Conflict, null,
                    "Restore final manifest commit failed because the restoring entry was missing or altered; refusing to report success.");
            }
            return new(RestoreOutcome.Restored, restored, "File restored to its original location.");
        }
    }

    /// <summary>Permanently deletes a single quarantined item ("Delete permanently now" after explicit user confirmation).</summary>
}
