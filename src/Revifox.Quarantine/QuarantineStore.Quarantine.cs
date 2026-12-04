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
    public QuarantineResult Quarantine(string sourcePath)
    {
        lock (_storeGate)
        {
            string normSource;
            try { normSource = _fs.NormalizePath(sourcePath); }
            catch (ArgumentException ex) { return new(QuarantineOutcome.RefusedInvalidPath, null, ex.Message); }

            if (IsInsideRoot(normSource))
                return new(QuarantineOutcome.RefusedAlreadyInQuarantine, null, "Source path is already inside the quarantine directory.");

            try
            {
                if (_fs.HasReparsePointInPath(_root))
                    return new(QuarantineOutcome.RefusedReparsePoint, null, "Quarantine root contains a reparse point.");
                _ = LoadVerifiedManifest(out _);
            }
            catch (ManifestTamperedException ex)
            {
                return new(QuarantineOutcome.RefusedManifestTampered, null, ex.Message);
            }
            catch (Exception ex) when (ex is not SimulatedFsCrash)
            {
                return new(QuarantineOutcome.Failed, null, ex.Message);
            }

            if (_fs.HasReparsePointInPath(normSource))
                return new(QuarantineOutcome.RefusedReparsePoint, null, "Refused to quarantine a reparse point or a file under a reparse point.");

            FileSnapshot snap;
            try { snap = _fs.StatAndHash(normSource); }
            catch (Exception ex) when (ex is not SimulatedFsCrash) { return new(QuarantineOutcome.Failed, null, ex.Message); }

            if (snap.Kind == FsEntryKind.Missing)
                return new(QuarantineOutcome.RefusedMissing, null, "Source file does not exist.");
            if (snap.IsReparsePoint || snap.Kind == FsEntryKind.ReparsePoint)
                return new(QuarantineOutcome.RefusedReparsePoint, null, "Refused to quarantine a symlink or junction.");
            if (snap.Kind != FsEntryKind.File)
                return new(QuarantineOutcome.RefusedNotAFile, null, $"Expected a regular file, found {snap.Kind}.");
            if (!snap.Identity.IsValid)
                return new(QuarantineOutcome.Conflict, null,
                    "Filesystem does not expose reliable file identity; quarantine refused to prevent unsafe recovery or deletion.");

            var crossVolume = !string.Equals(snap.VolumeId, _fs.GetVolumeId(_root), StringComparison.OrdinalIgnoreCase);
            var requiredBytes = (crossVolume ? snap.Length : 0L) + _safetyMarginBytes;
            var availableBytes = _fs.GetAvailableFreeBytes(_root);
            if (availableBytes < requiredBytes)
                return new(QuarantineOutcome.RefusedInsufficientSpace, null,
                    $"Insufficient free space on quarantine volume: need {requiredBytes} bytes, available {availableBytes} bytes.");

            var id = _idGenerator();
            if (!_fs.TryAcquireTransactionLease(SourcePathLockPath(normSource), out var sourceLease) || sourceLease is null)
                return new(QuarantineOutcome.Conflict, null, "Another active quarantine transaction is already operating on this source path.");
            using var _srcLease = sourceLease;

            if (!_fs.TryAcquireTransactionLease(EntryLockPath(id), out var entryLease) || entryLease is null)
                return new(QuarantineOutcome.Conflict, null, $"Another active transaction already holds the lease for entry '{id}'.");
            using var _entLease = entryLease;

            var txId = Guid.NewGuid().ToString("N");
            var storedPath = _itemsDir + @"\" + id + ".bin";
            var stagingPath = StagingPathOf(id);
            var now = _clock();
            var pending = new QuarantineEntry(
                Id: id,
                OriginalPath: normSource,
                StoredPath: storedPath,
                SizeBytes: snap.Length,
                Sha256Hex: snap.Sha256Hex,
                QuarantinedAtUtc: now,
                ExpiresAtUtc: now + _retention,
                CrossVolume: crossVolume,
                State: QuarantineState.Pending,
                SourceFileId: snap.Identity.FileId,
                SourceWriteGeneration: snap.Identity.WriteGeneration,
                OwnerTransactionId: txId);

            // Spec §17: manifest entry written FIRST (via create-new generation), before touching the source file.
            _fs.EnsureDirectory(_itemsDir);
            try
            {
                if (!TryAddEntryStrict(pending))
                    return new(QuarantineOutcome.Conflict, null, $"Quarantine entry '{id}' already exists in manifest.");
            }
            catch (ManifestTamperedException ex)
            {
                return new(QuarantineOutcome.RefusedManifestTampered, null, ex.Message);
            }

            FileIdentity stagingIdentity = default;
            FileIdentity storedIdentity = default;
            try
            {
                if (!crossVolume)
                {
                    var moveRes = _fs.AtomicMoveIfIdentityMatches(normSource, storedPath, snap.Identity, snap.Sha256Hex);
                    if (!moveRes.Succeeded || !moveRes.ResultingIdentity.IsValid)
                    {
                        if (_fs.Stat(storedPath).Kind == FsEntryKind.Missing)
                        {
                            _ = TryRemovePendingStrict(id, txId);
                            return new(QuarantineOutcome.Conflict, null,
                                "Source file changed, was replaced, or became a reparse point before move; left untouched.");
                        }

                        var conflict = pending with
                        {
                            State = QuarantineState.Conflict,
                            OwnerTransactionId = null,
                            ConflictReason = "Same-volume move did not return verified stored identity while a file exists at stored path; preserved as conflict.",
                        };
                        _ = TryTransitionEntryStrict(id, QuarantineState.Pending, txId, conflict);
                        return new(QuarantineOutcome.Conflict, conflict, conflict.ConflictReason);
                    }
                    storedIdentity = moveRes.ResultingIdentity;
                }
                else
                {
                    // Cross-volume: identity-bound copy to quarantine-owned staging path (returns CreatedIdentity directly),
                    // verify staging and source identity+hash, promote atomically with identity check, durably record
                    // StoredFileId + StoredWriteGeneration, then delete source ONLY IF BOTH source and stored peer still match.
                    _fs.EnsureDirectory(_stagingDir);
                    var copyRes = _fs.CopyFileIfSourceIdentityMatches(normSource, snap.Identity, snap.Sha256Hex, stagingPath);
                    if (!copyRes.Succeeded || !copyRes.CreatedIdentity.IsValid)
                    {
                        if (_fs.Stat(stagingPath).Kind == FsEntryKind.Missing && _fs.Stat(storedPath).Kind == FsEntryKind.Missing)
                        {
                            _ = TryRemovePendingStrict(id, txId);
                            return new(QuarantineOutcome.Conflict, null,
                                $"Cross-volume copy refused: {copyRes.Reason}");
                        }

                        var conflict = pending with
                        {
                            State = QuarantineState.Conflict,
                            OwnerTransactionId = null,
                            ConflictReason = $"Cross-volume copy failed or lacked verified identity while staging/stored data exists; preserved as conflict ({copyRes.Reason}).",
                        };
                        _ = TryTransitionEntryStrict(id, QuarantineState.Pending, txId, conflict);
                        return new(QuarantineOutcome.Conflict, conflict, conflict.ConflictReason);
                    }
                    stagingIdentity = copyRes.CreatedIdentity;

                    // Verify the staged copy we created was not corrupted or replaced after copy.
                    var stagingSnap = _fs.StatAndHash(stagingPath);
                    if (stagingSnap.Kind != FsEntryKind.File
                        || stagingSnap.IsReparsePoint
                        || stagingSnap.Identity != stagingIdentity
                        || !FixedTimeHashEquals(stagingSnap.Sha256Hex, snap.Sha256Hex))
                    {
                        // Only delete staging if normSource STILL holds the verified original copy (peer-protected).
                        var cleaned = TryDeleteStagingWithVerifiedPeer(
                            stagingPath, stagingIdentity, expectedStagingSha256: null,
                            normSource, snap.Identity, snap.Sha256Hex);
                        if (cleaned || stagingSnap.Identity != stagingIdentity)
                        {
                            // Remove Pending ONLY if our staging copy is gone (or no longer ours) AND normSource is still the EXACT verified original file instance!
                            var srcStillGood = _fs.StatAndHash(normSource);
                            if (srcStillGood.Kind == FsEntryKind.File && !srcStillGood.IsReparsePoint
                                && srcStillGood.Identity == snap.Identity
                                && srcStillGood.Length == snap.Length
                                && FixedTimeHashEquals(srcStillGood.Sha256Hex, snap.Sha256Hex))
                            {
                                _ = TryRemovePendingStrict(id, txId);
                                return new(QuarantineOutcome.Failed, null,
                                    "Cross-volume copy verification failed; source file left untouched.");
                            }
                        }

                        var conflict = pending with
                        {
                            State = QuarantineState.Conflict,
                            StagingFileId = stagingIdentity.FileId,
                            StagingWriteGeneration = stagingIdentity.WriteGeneration,
                            OwnerTransactionId = null,
                            ConflictReason = "Cross-volume copy verification failed and source identity/availability could not be guaranteed; staging preserved as conflict.",
                        };
                        _ = TryTransitionEntryStrict(id, QuarantineState.Pending, txId, conflict);
                        return new(QuarantineOutcome.Conflict, conflict, conflict.ConflictReason);
                    }

                    // Re-verify source identity and hash before promoting.
                    var srcRecheck = _fs.StatAndHash(normSource);
                    if (srcRecheck.Kind != FsEntryKind.File
                        || srcRecheck.IsReparsePoint
                        || srcRecheck.Identity != snap.Identity
                        || srcRecheck.Length != snap.Length
                        || !FixedTimeHashEquals(srcRecheck.Sha256Hex, snap.Sha256Hex))
                    {
                        // INVARIANT: NEVER delete stagingPath unless another verified copy of snap.Sha256Hex still exists atomically!
                        // If source disappeared, became a reparse point, or was modified to different content, stagingPath is the
                        // LAST VERIFIED GOOD COPY of snap.Sha256Hex and MUST be preserved as Conflict.
                        var peerStillHasVerifiedPayload = srcRecheck.Kind == FsEntryKind.File
                            && !srcRecheck.IsReparsePoint
                            && srcRecheck.Identity.IsValid
                            && FixedTimeHashEquals(srcRecheck.Sha256Hex, snap.Sha256Hex);

                        if (peerStillHasVerifiedPayload
                            && TryDeleteStagingWithVerifiedPeer(
                                stagingPath, stagingIdentity, snap.Sha256Hex,
                                normSource, srcRecheck.Identity, snap.Sha256Hex))
                        {
                            stagingIdentity = default;
                            _ = TryRemovePendingStrict(id, txId);
                            return new(QuarantineOutcome.Conflict, null,
                                "Source file was replaced with an identical-content file during cross-volume copy; original path preserved.");
                        }

                        var conflict = pending with
                        {
                            State = QuarantineState.Conflict,
                            StagingFileId = stagingIdentity.FileId,
                            StagingWriteGeneration = stagingIdentity.WriteGeneration,
                            OwnerTransactionId = null,
                            ConflictReason = "Source disappeared, was modified, or became inaccessible after staging copy; verified staging copy preserved as conflict.",
                        };
                        _ = TryTransitionEntryStrict(id, QuarantineState.Pending, txId, conflict);
                        return new(QuarantineOutcome.Conflict, conflict, conflict.ConflictReason);
                    }

                    var promoteRes = _fs.AtomicMoveIfIdentityMatches(stagingPath, storedPath, stagingIdentity, snap.Sha256Hex);
                    if (!promoteRes.Succeeded || !promoteRes.ResultingIdentity.IsValid)
                    {
                        // Only delete staging if normSource STILL matches our verified original copy atomically.
                        if (_fs.Stat(storedPath).Kind == FsEntryKind.Missing
                            && TryDeleteStagingWithVerifiedPeer(
                                stagingPath, stagingIdentity, snap.Sha256Hex,
                                normSource, snap.Identity, snap.Sha256Hex))
                        {
                            stagingIdentity = default;
                            _ = TryRemovePendingStrict(id, txId);
                            return new(QuarantineOutcome.Conflict, null,
                                $"Failed to promote verified staging copy (source preserved): {promoteRes.Reason}");
                        }

                        var conflict = pending with
                        {
                            State = QuarantineState.Conflict,
                            StagingFileId = stagingIdentity.FileId,
                            StagingWriteGeneration = stagingIdentity.WriteGeneration,
                            OwnerTransactionId = null,
                            ConflictReason = $"Failed to promote staging copy and source could not be verified intact; staging copy preserved as conflict ({promoteRes.Reason}).",
                        };
                        _ = TryTransitionEntryStrict(id, QuarantineState.Pending, txId, conflict);
                        return new(QuarantineOutcome.Conflict, conflict, conflict.ConflictReason);
                    }
                    storedIdentity = promoteRes.ResultingIdentity;
                    stagingIdentity = default; // Staging file is now at storedPath.

                    // Durably record StoredFileId + StoredWriteGeneration on Pending BEFORE deleting the source file.
                    pending = pending with
                    {
                        StoredFileId = storedIdentity.FileId,
                        StoredWriteGeneration = storedIdentity.WriteGeneration,
                    };
                    if (!TryTransitionEntryStrict(id, QuarantineState.Pending, txId, pending))
                    {
                        return new(QuarantineOutcome.Conflict, pending,
                            "Manifest transaction ownership was lost before recording stored file identity; source file preserved untouched.");
                    }

                    // Atomic dual-verification delete: deletes source ONLY IF BOTH source AND stored copy still match identity+hash.
                    var delRes = _fs.DeleteFileIfIdentityAndPeerMatch(
                        normSource, snap.Identity, snap.Sha256Hex,
                        storedPath, storedIdentity, snap.Sha256Hex);
                    if (!delRes.Succeeded)
                    {
                        var conflict = pending with
                        {
                            State = QuarantineState.Conflict,
                            OwnerTransactionId = null,
                            ConflictReason = "Source or quarantined copy changed, disappeared, or became a reparse point before delete; both copies preserved.",
                        };
                        _ = TryTransitionEntryStrict(id, QuarantineState.Pending, txId, conflict);
                        return new(QuarantineOutcome.Conflict, conflict, conflict.ConflictReason);
                    }
                }
            }
            catch (Exception ex) when (ex is not SimulatedFsCrash)
            {
                var stagingCleaned = false;
                if (stagingIdentity.IsValid)
                {
                    // Peer-protected cleanup ONLY: never delete staging unless stored or source is atomically verified intact.
                    stagingCleaned = (storedIdentity.IsValid
                        && TryDeleteStagingWithVerifiedPeer(stagingPath, stagingIdentity, null, storedPath, storedIdentity, snap.Sha256Hex))
                        || TryDeleteStagingWithVerifiedPeer(stagingPath, stagingIdentity, null, normSource, snap.Identity, snap.Sha256Hex);
                }

                if (!storedIdentity.IsValid
                    && (!stagingIdentity.IsValid || stagingCleaned)
                    && _fs.Stat(storedPath).Kind == FsEntryKind.Missing
                    && _fs.Stat(stagingPath).Kind == FsEntryKind.Missing)
                {
                    try { _ = TryRemovePendingStrict(id, txId); }
                    catch (Exception cleanupEx) when (cleanupEx is not SimulatedFsCrash) { }
                }
                else
                {
                    var conflict = pending with
                    {
                        State = QuarantineState.Conflict,
                        StoredFileId = storedIdentity.IsValid ? storedIdentity.FileId : pending.StoredFileId,
                        StoredWriteGeneration = storedIdentity.IsValid ? storedIdentity.WriteGeneration : pending.StoredWriteGeneration,
                        StagingFileId = stagingIdentity.IsValid && !stagingCleaned ? stagingIdentity.FileId : pending.StagingFileId,
                        StagingWriteGeneration = stagingIdentity.IsValid && !stagingCleaned ? stagingIdentity.WriteGeneration : pending.StagingWriteGeneration,
                        OwnerTransactionId = null,
                        ConflictReason = $"Quarantine interrupted after file transfer: {ex.Message}",
                    };
                    try { _ = TryTransitionEntryStrict(id, QuarantineState.Pending, txId, conflict); }
                    catch (Exception cleanupEx) when (cleanupEx is not SimulatedFsCrash) { }
                }
                return new(QuarantineOutcome.Failed, null, ex.Message);
            }

            var finalized = pending with
            {
                State = QuarantineState.Quarantined,
                StoredFileId = storedIdentity.FileId,
                StoredWriteGeneration = storedIdentity.WriteGeneration,
                OwnerTransactionId = null,
            };
            try
            {
                if (!TryTransitionEntryStrict(id, QuarantineState.Pending, txId, finalized))
                {
                    return new(QuarantineOutcome.Conflict, null,
                        "Quarantine final manifest commit failed because the pending entry was missing or altered; refusing to report success.");
                }
            }
            catch (ManifestTamperedException ex)
            {
                return new(QuarantineOutcome.RefusedManifestTampered, null, ex.Message);
            }
            return new(QuarantineOutcome.Quarantined, finalized, "File moved to quarantine.");
        }
    }

    /// <summary>
    /// Restores a quarantined file back to its original path.
    /// Refuses reparse points in target/ancestors (T14, spec §21), refuses overwrite by default,
    /// preserves existing data until replacement is secured when overwrite is confirmed,
    /// verifies stored identity + SHA-256, and never deletes the last verified good copy.
    /// </summary>
}
