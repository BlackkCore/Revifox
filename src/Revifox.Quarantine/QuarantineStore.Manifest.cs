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
    private bool TryAddEntryStrict(QuarantineEntry entry) =>
        TryMutateManifest(m =>
            m.Entries.Any(e =>
                string.Equals(e.Id, entry.Id, StringComparison.Ordinal)
                || (string.Equals(e.StoredPath, entry.StoredPath, StringComparison.OrdinalIgnoreCase)
                    && e.State is QuarantineState.Pending or QuarantineState.Quarantined or QuarantineState.Restoring or QuarantineState.Purging))
                ? null
                : WithAdded(m, entry));

    private bool TryRemovePendingStrict(string entryId, string? expectedTxId) =>
        TryMutateManifest(m =>
        {
            var existing = m.Entries.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.Ordinal));
            if (existing is null || existing.State != QuarantineState.Pending) return null;
            if (expectedTxId is not null && !string.Equals(existing.OwnerTransactionId, expectedTxId, StringComparison.Ordinal))
                return null;
            return WithRemoved(m, entryId);
        });

    private bool TryTransitionEntryStrict(string entryId, QuarantineState expectedState, string? expectedTxId, QuarantineEntry replacement) =>
        TryMutateManifest(m =>
        {
            var idx = -1;
            for (var i = 0; i < m.Entries.Count; i++)
            {
                if (string.Equals(m.Entries[i].Id, entryId, StringComparison.Ordinal))
                {
                    idx = i;
                    break;
                }
            }
            if (idx < 0) return null;
            var current = m.Entries[idx];
            if (current.State != expectedState) return null;
            if (expectedTxId is not null && !string.Equals(current.OwnerTransactionId, expectedTxId, StringComparison.Ordinal))
                return null;

            var list = new List<QuarantineEntry>(m.Entries);
            list[idx] = replacement;
            return m with { Entries = list };
        });

    private bool TryFinalizePurgedStrict(string entryId, string? expectedTxId, long sizeBytes) =>
        TryMutateManifest(m =>
        {
            var idx = -1;
            for (var i = 0; i < m.Entries.Count; i++)
            {
                if (string.Equals(m.Entries[i].Id, entryId, StringComparison.Ordinal))
                {
                    idx = i;
                    break;
                }
            }
            if (idx < 0 || m.Entries[idx].State != QuarantineState.Purging) return null;
            if (expectedTxId is not null && !string.Equals(m.Entries[idx].OwnerTransactionId, expectedTxId, StringComparison.Ordinal))
                return null;

            var list = new List<QuarantineEntry>(m.Entries);
            list[idx] = m.Entries[idx] with { State = QuarantineState.Purged, OwnerTransactionId = null };
            return m with
            {
                PermanentlyFreedBytes = m.PermanentlyFreedBytes + sizeBytes,
                Entries = list,
            };
        });

    private bool CommitRecoveryReplacement(QuarantineEntry prior, QuarantineEntry replacement) =>
        TryTransitionEntryStrict(prior.Id, prior.State, prior.OwnerTransactionId, replacement);

    private bool TryMutateManifest(Func<QuarantineManifestPayload, QuarantineManifestPayload?> transform)
    {
        _fs.EnsureDirectory(_root);
        for (var attempt = 0; attempt < MaxManifestCasRetries; attempt++)
        {
            var current = LoadVerifiedManifest(out var currentGeneration);
            var next = transform(current);
            if (next is null) return false;

            var nextGeneration = checked(currentGeneration + 1);
            var nextPath = ManifestPathForGeneration(nextGeneration);
            var committed = next with
            {
                SchemaVersion = CurrentSchemaVersion,
                Generation = nextGeneration,
            };
            var hash = ComputePayloadHash(committed);
            var envelope = new QuarantineManifestEnvelope(committed, hash);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(envelope, QuarantineJsonContext.Default.QuarantineManifestEnvelope);

            // Create-new ONLY (expectedIdentity: null): never overwrites an existing generation file.
            // If another writer already created nextGeneration, WriteAllBytesAtomicConditional returns false
            // and the next loop iteration reloads the latest committed manifest and re-evaluates transform(current).
            if (_fs.WriteAllBytesAtomicConditional(nextPath, bytes, expectedIdentity: null, out _))
            {
                _lastObservedGeneration = nextGeneration;
                return true;
            }
        }
        throw new IOException("Manifest update failed due to concurrent modification conflict.");
    }

    private QuarantineManifestPayload LoadVerifiedManifest(out long currentGeneration)
    {
        if (_fs.HasReparsePointInPath(_root))
            throw new ManifestTamperedException("Quarantine root path contains a reparse point.");

        IReadOnlyList<string> entryNames;
        try
        {
            entryNames = _fs.ListEntryNames(_root);
        }
        catch (Exception ex) when (ex is not SimulatedFsCrash)
        {
            throw new ManifestTamperedException($"Failed to enumerate quarantine manifest history: {ex.Message}");
        }

        var generations = new List<(long Generation, string Path)>();
        var seenGenerations = new HashSet<long>();
        foreach (var name in entryNames)
        {
            if (!name.StartsWith("manifest", StringComparison.OrdinalIgnoreCase))
                continue;

            if (string.Equals(name, LegacyManifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                throw new ManifestTamperedException(
                    "Legacy single-file manifest.json detected and preserved untouched; verified migration is required before modifying this quarantine store.");
            }

            if (!IsGenerationManifestFileName(name, out var gen))
            {
                throw new ManifestTamperedException(
                    $"Invalid quarantine manifest file name '{name}': expected canonical 'manifest.<20-digit-gen>.json' with generation >= 1.");
            }

            if (!seenGenerations.Add(gen))
                throw new ManifestTamperedException($"Duplicate manifest generation {gen} detected.");

            generations.Add((gen, _root + @"\" + name));
        }

        generations.Sort(static (a, b) => a.Generation.CompareTo(b.Generation));
        currentGeneration = generations.Count == 0 ? 0 : generations[^1].Generation;
        if (currentGeneration < _lastObservedGeneration)
        {
            throw new ManifestTamperedException(
                $"Manifest history regressed from observed generation {_lastObservedGeneration} to {currentGeneration}.");
        }

        if (currentGeneration == 0)
            return new QuarantineManifestPayload(CurrentSchemaVersion, 0, 0, []);

        // No automatic pruning in v1: generations must form a strict contiguous sequence 1..G_max.
        for (var i = 0; i < generations.Count; i++)
        {
            var expectedGen = (long)i + 1;
            if (generations[i].Generation != expectedGen)
            {
                throw new ManifestTamperedException(
                    $"Unexplained gap in manifest history: expected generation {expectedGen}, found {generations[i].Generation}.");
            }
        }

        QuarantineManifestPayload? latestPayload = null;
        long previousFreedBytes = 0;
        foreach (var (gen, path) in generations)
        {
            var payload = ReadAndVerifyGenerationManifest(path, gen, previousFreedBytes);
            previousFreedBytes = payload.PermanentlyFreedBytes;
            latestPayload = payload;
        }

        _lastObservedGeneration = currentGeneration;
        return latestPayload!;
    }

    private QuarantineManifestPayload ReadAndVerifyGenerationManifest(string path, long expectedGeneration, long minFreedBytes)
    {
        if (_fs.HasReparsePointInPath(path))
            throw new ManifestTamperedException($"Quarantine manifest generation {expectedGeneration} path contains a reparse point.");

        byte[] raw;
        bool exists;
        try
        {
            exists = _fs.TryReadAllBytesWithIdentity(path, out raw, out _);
        }
        catch (Exception ex) when (ex is not SimulatedFsCrash)
        {
            throw new ManifestTamperedException($"Failed to read manifest generation {expectedGeneration}: {ex.Message}");
        }

        if (!exists)
            throw new ManifestTamperedException($"Manifest generation {expectedGeneration} vanished during verification.");

        QuarantineManifestEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize(raw, QuarantineJsonContext.Default.QuarantineManifestEnvelope);
        }
        catch (JsonException ex)
        {
            throw new ManifestTamperedException($"Manifest generation {expectedGeneration} JSON is invalid or tampered: {ex.Message}");
        }

        if (envelope?.Payload is null || string.IsNullOrWhiteSpace(envelope.IntegrityHash))
            throw new ManifestTamperedException($"Manifest generation {expectedGeneration} envelope is missing payload or integrity hash.");

        if (envelope.Payload.SchemaVersion != CurrentSchemaVersion)
            throw new ManifestTamperedException($"Unsupported manifest schema version {envelope.Payload.SchemaVersion} in generation {expectedGeneration}.");

        if (envelope.Payload.Generation != expectedGeneration)
        {
            throw new ManifestTamperedException(
                $"Manifest generation mismatch: file is generation {expectedGeneration} but payload declares generation {envelope.Payload.Generation}.");
        }

        if (envelope.Payload.PermanentlyFreedBytes < 0 || envelope.Payload.PermanentlyFreedBytes < minFreedBytes || envelope.Payload.Entries is null)
            throw new ManifestTamperedException($"Manifest generation {expectedGeneration} contains invalid or regressed accounting or null entries.");

        var expectedHash = ComputePayloadHash(envelope.Payload);
        if (!FixedTimeHashEquals(envelope.IntegrityHash, expectedHash))
            throw new ManifestTamperedException($"Manifest generation {expectedGeneration} integrity hash mismatch: manifest was corrupted or tampered with.");

        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var e in envelope.Payload.Entries)
        {
            if (string.IsNullOrWhiteSpace(e.Id) || !seenIds.Add(e.Id))
                throw new ManifestTamperedException($"Manifest generation {expectedGeneration} contains empty or duplicate entry ID.");
            if (e.SizeBytes < 0 || !IsValidSha256Hex(e.Sha256Hex))
                throw new ManifestTamperedException($"Manifest generation {expectedGeneration} entry '{e.Id}' has invalid size or SHA-256 digest.");
            try
            {
                _ = _fs.NormalizePath(e.OriginalPath);
                var normStored = _fs.NormalizePath(e.StoredPath);
                if (!IsInsideRoot(normStored))
                    throw new ManifestTamperedException($"Manifest generation {expectedGeneration} entry '{e.Id}' points outside quarantine root.");
                if (e.RestoreStagingPath is not null)
                    _ = _fs.NormalizePath(e.RestoreStagingPath);
            }
            catch (ArgumentException ex)
            {
                throw new ManifestTamperedException($"Manifest generation {expectedGeneration} entry '{e.Id}' has invalid path: {ex.Message}");
            }
        }

        return envelope.Payload;
    }

    private void RevertRestoringEntryIfSafe(QuarantineEntry originalQuarantinedEntry, string txId)
    {
        try
        {
            var storedId = GetStoredIdentity(originalQuarantinedEntry);
            var storedSnap = _fs.StatAndHash(originalQuarantinedEntry.StoredPath);
            if (storedId.IsValid
                && storedSnap.Kind == FsEntryKind.File
                && !storedSnap.IsReparsePoint
                && storedSnap.Identity == storedId
                && FixedTimeHashEquals(storedSnap.Sha256Hex, originalQuarantinedEntry.Sha256Hex))
            {
                _ = TryTransitionEntryStrict(
                    originalQuarantinedEntry.Id,
                    QuarantineState.Restoring,
                    txId,
                    ClearRestoreFields(originalQuarantinedEntry) with { State = QuarantineState.Quarantined, OwnerTransactionId = null });
            }
            else
            {
                _ = TryTransitionEntryStrict(
                    originalQuarantinedEntry.Id,
                    QuarantineState.Restoring,
                    txId,
                    originalQuarantinedEntry with
                    {
                        State = QuarantineState.Conflict,
                        OwnerTransactionId = null,
                        ConflictReason = "Restore aborted and quarantined payload state could not be verified; preserved as conflict.",
                    });
            }
        }
        catch (Exception ex) when (ex is not SimulatedFsCrash) { }
    }

    /// <summary>
    /// Peer-protected staging cleanup ONLY: deletes <paramref name="stagingPath"/> ONLY IF BOTH its own <paramref name="stagingId"/>
    /// AND a surviving verified peer copy (<paramref name="peerPath"/> matching <paramref name="peerId"/> + <paramref name="expectedPeerSha256"/>)
    /// are verified atomically. Never deletes the last verified good copy.
    /// </summary>
    private bool TryDeleteStagingWithVerifiedPeer(
        string stagingPath,
        FileIdentity stagingId,
        string? expectedStagingSha256,
        string peerPath,
        FileIdentity peerId,
        string expectedPeerSha256)
    {
        if (!stagingId.IsValid || !peerId.IsValid || string.IsNullOrEmpty(expectedPeerSha256))
            return false;
        try
        {
            return _fs.DeleteFileIfIdentityAndPeerMatch(
                stagingPath, stagingId, expectedStagingSha256,
                peerPath, peerId, expectedPeerSha256).Succeeded;
        }
        catch (Exception ex) when (ex is not SimulatedFsCrash)
        {
            return false;
        }
    }

    private static FileIdentity GetSourceIdentity(QuarantineEntry e) =>
        new(e.SourceFileId, e.SourceWriteGeneration);

    private static FileIdentity GetStoredIdentity(QuarantineEntry e) =>
        e.StoredFileId is not null && e.StoredWriteGeneration is { } gen
            ? new(e.StoredFileId, gen)
            : default;

    private static FileIdentity GetStagingIdentity(QuarantineEntry e) =>
        e.StagingFileId is not null && e.StagingWriteGeneration is { } gen
            ? new(e.StagingFileId, gen)
            : default;

    private static FileIdentity GetRestoreTargetIdentity(QuarantineEntry e) =>
        e.RestoreTargetFileId is not null && e.RestoreTargetWriteGeneration is { } gen
            ? new(e.RestoreTargetFileId, gen)
            : default;

    private static FileIdentity GetOverwriteTargetIdentity(QuarantineEntry e) =>
        e.OverwriteTargetFileId is not null && e.OverwriteTargetWriteGeneration is { } gen
            ? new(e.OverwriteTargetFileId, gen)
            : default;

    private static QuarantineEntry ClearRestoreFields(QuarantineEntry e) => e with
    {
        RestoreTargetFileId = null,
        RestoreTargetWriteGeneration = null,
        RestoreStagingPath = null,
        StagingFileId = null,
        StagingWriteGeneration = null,
        OverwriteTargetFileId = null,
        OverwriteTargetWriteGeneration = null,
        ConflictReason = null,
    };

    private static string ComputePayloadHash(QuarantineManifestPayload payload)
    {
        var canonical = JsonSerializer.SerializeToUtf8Bytes(payload, QuarantineJsonContext.Default.QuarantineManifestPayload);
        return Convert.ToHexStringLower(SHA256.HashData(canonical));
    }

    private static bool FixedTimeHashEquals(string a, string b)
    {
        if (a.Length != b.Length) return false;
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(a), Encoding.ASCII.GetBytes(b));
    }

    private static bool IsValidSha256Hex(string? hex) =>
        hex is { Length: 64 } && hex.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));

    private bool IsInsideRoot(string normPath) =>
        normPath.Equals(_root, StringComparison.OrdinalIgnoreCase)
        || normPath.StartsWith(_root + @"\", StringComparison.OrdinalIgnoreCase);

    private static QuarantineManifestPayload WithAdded(QuarantineManifestPayload m, QuarantineEntry entry)
    {
        var list = new List<QuarantineEntry>(m.Entries.Count + 1);
        list.AddRange(m.Entries);
        list.Add(entry);
        return m with { Entries = list };
    }

    private static QuarantineManifestPayload WithRemoved(QuarantineManifestPayload m, string entryId) =>
        m with { Entries = m.Entries.Where(e => !string.Equals(e.Id, entryId, StringComparison.Ordinal)).ToList() };

    private static string? ParentOf(string norm)
    {
        if (norm.Length <= 3) return null;
        var idx = norm.LastIndexOf('\\');
        return idx <= 2 ? norm[..3] : norm[..idx];
    }
}
