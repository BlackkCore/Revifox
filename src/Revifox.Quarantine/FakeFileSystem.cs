using System.Security.Cryptography;
using System.Text;

namespace Revifox.Quarantine;

/// <summary>Thrown by <see cref="FakeFileSystem"/> when a test injects a crash or I/O fault.</summary>
public sealed class SimulatedFsCrash(string message) : Exception(message);

/// <summary>
/// In-memory multi-volume filesystem for M4 quarantine testing (spec §17, §21).
/// Never touches the host filesystem. Models regular files with NTFS-like volume-scoped FileIds and write generations,
/// directories, reparse points (symlinks/junctions/mount points), per-volume free space, concurrency-safe conditional
/// mutations, and fault/crash/race injection.
/// </summary>
public sealed class FakeFileSystem : IFileSystem
{
    private sealed record FileRecord(byte[] Content, string FileId, long WriteGeneration);

    private readonly object _gate = new();
    private readonly Dictionary<string, FileRecord> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _dirs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _reparsePoints = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _freeBytes = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _activeLeases = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DeletionReceipt> _deletionReceipts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<(FsOp Op, string Reason, bool AsCrash)> _faults = new();
    private long _nextFileId;

    /// <summary>When false, file identity is unavailable (simulates a filesystem that cannot establish stable file identity).</summary>
    public bool SupportFileIdentity { get; set; } = true;

    /// <summary>Optional hook invoked before each mutating or read operation (useful for deterministic crash/TOCTOU injection).</summary>
    public Action<FsOp, string>? OnBeforeOp { get; set; }

    /// <summary>Optional hook invoked after each mutating operation.</summary>
    public Action<FsOp, string>? OnAfterOp { get; set; }

    public FakeFileSystem(long defaultFreeBytesPerVolume = 10L * 1024 * 1024 * 1024)
    {
        _freeBytes["C:"] = defaultFreeBytesPerVolume;
        _freeBytes["D:"] = defaultFreeBytesPerVolume;
        _dirs.Add(@"C:\");
        _dirs.Add(@"D:\");
    }

    // ---- Test setup & inspection helpers ----

    public FakeFileSystem SetFreeBytes(string volumeId, long bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        var vol = NormalizeVolume(volumeId);
        lock (_gate)
        {
            _freeBytes[vol] = bytes;
            _dirs.Add(vol + @"\");
        }
        return this;
    }

    /// <summary>Creates or replaces a file at <paramref name="path"/> with a brand-new FileId.</summary>
    public FakeFileSystem AddFile(string path, byte[] content)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            EnsureParentDirsUnchecked(norm);
            _reparsePoints.Remove(norm);
            _dirs.Remove(norm);
            _files[norm] = new FileRecord((byte[])content.Clone(), NextId(norm[..2]), 1);
        }
        return this;
    }

    /// <summary>Modifies an existing file in place (same FileId, incremented WriteGeneration).</summary>
    public FakeFileSystem ModifyFileInPlace(string path, byte[] newContent)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            if (!_files.TryGetValue(norm, out var existing))
                throw new FileNotFoundException($"File not found for in-place modification: '{norm}'.", norm);
            _files[norm] = existing with { Content = (byte[])newContent.Clone(), WriteGeneration = existing.WriteGeneration + 1 };
        }
        return this;
    }

    /// <summary>Removes a file directly (simulates out-of-band external deletion).</summary>
    public FakeFileSystem RemoveFileRaw(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            if (_files.Remove(norm, out var existing))
                CreditSpace(norm[..2], existing.Content.Length);
        }
        return this;
    }

    /// <summary>
    /// Renames/moves a file directly on the same volume (simulates out-of-band rename/move where the bytes
    /// remain allocated on the same volume without being deleted or freed).
    /// </summary>
    public FakeFileSystem RenameFileRaw(string sourcePath, string destPath)
    {
        var src = NormalizePath(sourcePath);
        var dst = NormalizePath(destPath);
        if (!string.Equals(src[..2], dst[..2], StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("RenameFileRaw requires source and destination on the same volume.");
        lock (_gate)
        {
            if (!_files.Remove(src, out var rec))
                throw new FileNotFoundException($"File not found for raw rename: '{src}'.", src);
            EnsureParentDirsUnchecked(dst);
            _files[dst] = rec;
        }
        return this;
    }

    /// <summary>Plants a raw deletion receipt (for testing mismatched/forged/duplicate receipt rejection).</summary>
    public FakeFileSystem PlantReceiptRaw(string receiptPath, DeletionReceipt receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        var norm = NormalizePath(receiptPath);
        lock (_gate) _deletionReceipts[norm] = receipt;
        return this;
    }

    /// <summary>Removes a raw deletion receipt (for testing missing receipt behavior).</summary>
    public FakeFileSystem RemoveReceiptRaw(string receiptPath)
    {
        var norm = NormalizePath(receiptPath);
        lock (_gate) _deletionReceipts.Remove(norm);
        return this;
    }

    /// <summary>True when a deletion receipt currently exists at <paramref name="receiptPath"/>.</summary>
    public bool HasReceiptRaw(string receiptPath)
    {
        var norm = NormalizePath(receiptPath);
        lock (_gate) return _deletionReceipts.ContainsKey(norm);
    }

    public FakeFileSystem AddDirectory(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            EnsureParentDirsUnchecked(norm);
            _reparsePoints.Remove(norm);
            _files.Remove(norm);
            _dirs.Add(norm);
        }
        return this;
    }

    /// <summary>Creates a reparse point (junction, symlink, or mount point) at <paramref name="path"/>.</summary>
    public FakeFileSystem AddReparsePoint(string path, string targetDescription = @"C:\Windows\System32")
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            EnsureParentDirsUnchecked(norm);
            _files.Remove(norm);
            _dirs.Remove(norm);
            _reparsePoints[norm] = targetDescription;
        }
        return this;
    }

    /// <summary>Overwrites raw bytes of a file directly (simulates out-of-band manifest or payload tampering).</summary>
    public FakeFileSystem TamperRawFile(string path, byte[] content)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            EnsureParentDirsUnchecked(norm);
            if (_files.TryGetValue(norm, out var existing))
                _files[norm] = existing with { Content = (byte[])content.Clone(), WriteGeneration = existing.WriteGeneration + 1 };
            else
                _files[norm] = new FileRecord((byte[])content.Clone(), NextId(norm[..2]), 1);
        }
        return this;
    }

    public FakeFileSystem InjectCrashOnNext(FsOp op, string reason = "simulated crash")
    {
        lock (_gate) _faults.Enqueue((op, reason, true));
        return this;
    }

    public FakeFileSystem InjectIoErrorOnNext(FsOp op, string reason = "simulated I/O error")
    {
        lock (_gate) _faults.Enqueue((op, reason, false));
        return this;
    }

    public bool FileExistsRaw(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate) return _files.ContainsKey(norm);
    }

    public byte[]? ReadRawOrNull(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate) return _files.TryGetValue(norm, out var f) ? (byte[])f.Content.Clone() : null;
    }

    public FileIdentity? ReadIdentityRawOrNull(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate) return _files.TryGetValue(norm, out var f) ? new FileIdentity(f.FileId, f.WriteGeneration) : null;
    }

    // ---- IFileSystem implementation ----

    public string NormalizePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("Path must not be empty.", nameof(path));
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
            throw new ArgumentException("UNC and device paths are not allowed.", nameof(path));

        var cleaned = path.Replace('/', '\\').Trim();
        if (cleaned.Length < 3 || !char.IsAsciiLetter(cleaned[0]) || cleaned[1] != ':' || cleaned[2] != '\\')
            throw new ArgumentException("Path must be an absolute drive-rooted Windows path.", nameof(path));

        var drive = char.ToUpperInvariant(cleaned[0]) + ":";
        var rest = cleaned[3..];
        if (rest.Length == 0) return drive + @"\";

        var segments = rest.Split('\\', StringSplitOptions.None);
        var kept = new List<string>(segments.Length);
        for (var i = 0; i < segments.Length; i++)
        {
            var seg = segments[i];
            if (seg.Length == 0)
            {
                if (i == segments.Length - 1) continue; // allow single trailing slash on dirs
                throw new ArgumentException("Path contains empty segment.", nameof(path));
            }
            if (seg == "." || seg == "..")
                throw new ArgumentException("Relative path segments ('.' or '..') are not allowed.", nameof(path));
            if (seg.Contains(':') || seg.IndexOfAny(['<', '>', '"', '|', '?', '*']) >= 0)
                throw new ArgumentException("Path contains invalid characters.", nameof(path));
            kept.Add(seg);
        }

        return kept.Count == 0 ? drive + @"\" : drive + @"\" + string.Join('\\', kept);
    }

    public string GetVolumeId(string path)
    {
        var norm = NormalizePath(path);
        return norm[..2];
    }

    public FsEntryInfo Stat(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            FireBefore(FsOp.Stat, norm);
            return StatUnlocked(norm);
        }
    }

    public bool HasReparsePointInPath(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate) return HasReparseUnlocked(norm);
    }

    public long GetAvailableFreeBytes(string path)
    {
        var vol = GetVolumeId(path);
        lock (_gate) return _freeBytes.TryGetValue(vol, out var bytes) ? bytes : 0;
    }

    public void EnsureDirectory(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            FireBefore(FsOp.EnsureDirectory, norm);
            if (HasReparseUnlocked(norm))
                throw new IOException($"Refused to traverse reparse point in path '{norm}'.");

            foreach (var prefix in AncestorsAndSelf(norm))
            {
                if (_files.ContainsKey(prefix))
                    throw new IOException($"Cannot create directory because '{prefix}' is a file.");
                _dirs.Add(prefix);
            }
            OnAfterOp?.Invoke(FsOp.EnsureDirectory, norm);
        }
    }

    public IReadOnlyList<string> ListEntryNames(string directoryPath)
    {
        var norm = NormalizePath(directoryPath);
        lock (_gate)
        {
            FireBefore(FsOp.ListDirectory, norm);
            RejectReparseUnlocked(norm);
            if (_files.ContainsKey(norm))
                throw new IOException($"Path is a file, not a directory: '{norm}'.");
            if (!_dirs.Contains(norm))
                return [];

            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            CollectDirectChildren(_files.Keys, norm, names);
            CollectDirectChildren(_dirs, norm, names);
            CollectDirectChildren(_reparsePoints.Keys, norm, names);

            var list = names.ToList();
            list.Sort(StringComparer.Ordinal);
            return list;
        }
    }

    private static void CollectDirectChildren(IEnumerable<string> paths, string dirNorm, HashSet<string> names)
    {
        foreach (var candidate in paths)
        {
            var parent = ParentOf(candidate);
            if (parent is not null && string.Equals(parent, dirNorm, StringComparison.OrdinalIgnoreCase))
            {
                var lastSlash = candidate.LastIndexOf('\\');
                if (lastSlash >= 0 && lastSlash + 1 < candidate.Length)
                    names.Add(candidate[(lastSlash + 1)..]);
            }
        }
    }

    public FileSnapshot StatAndHash(string path)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            FireBefore(FsOp.Stat, norm);
            var vol = norm[..2];
            if (HasReparseUnlocked(norm))
                return new FileSnapshot(FsEntryKind.ReparsePoint, 0, vol, IsReparsePoint: true, default, "");

            var st = StatUnlocked(norm);
            if (st.Kind != FsEntryKind.File)
                return new FileSnapshot(st.Kind, st.Length, st.VolumeId, st.IsReparsePoint, st.Identity, "");

            FireBefore(FsOp.ComputeSha256, norm);
            // Re-read after FireBefore so any test hook mutation on ComputeSha256 is observed atomically with identity.
            if (HasReparseUnlocked(norm))
                return new FileSnapshot(FsEntryKind.ReparsePoint, 0, vol, IsReparsePoint: true, default, "");
            if (!_files.TryGetValue(norm, out var rec))
                return new FileSnapshot(FsEntryKind.Missing, 0, vol, IsReparsePoint: false, default, "");

            var id = SupportFileIdentity ? new FileIdentity(rec.FileId, rec.WriteGeneration) : default;
            var hash = ComputeHash(rec.Content);
            return new FileSnapshot(FsEntryKind.File, rec.Content.Length, vol, IsReparsePoint: false, id, hash);
        }
    }

    public bool TryReadAllBytesWithIdentity(string path, out byte[] data, out FileIdentity identity)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            FireBefore(FsOp.ReadAllBytes, norm);
            RejectReparseUnlocked(norm);
            if (_dirs.Contains(norm))
                throw new IOException($"Path is a directory, not a regular file: '{norm}'.");
            if (!_files.TryGetValue(norm, out var rec))
            {
                data = [];
                identity = default;
                return false;
            }
            data = (byte[])rec.Content.Clone();
            identity = new FileIdentity(rec.FileId, rec.WriteGeneration);
            return true;
        }
    }

    public bool WriteAllBytesAtomicConditional(string path, byte[] data, FileIdentity? expectedIdentity, out FileIdentity newIdentity)
    {
        ArgumentNullException.ThrowIfNull(data);
        var norm = NormalizePath(path);
        lock (_gate)
        {
            FireBefore(FsOp.WriteAllBytesAtomic, norm);
            RejectReparseUnlocked(norm);
            if (_dirs.Contains(norm))
                throw new IOException($"Cannot write file over directory '{norm}'.");
            var parent = ParentOf(norm);
            if (parent is not null && !_dirs.Contains(parent))
                throw new DirectoryNotFoundException($"Parent directory does not exist: '{parent}'.");

            var exists = _files.TryGetValue(norm, out var existing);
            if (expectedIdentity is null)
            {
                if (exists)
                {
                    newIdentity = default;
                    return false;
                }
            }
            else
            {
                var exp = expectedIdentity.Value;
                if (!exp.IsValid || !exists || !MatchesRecord(existing!, exp))
                {
                    newIdentity = default;
                    return false;
                }
            }

            var vol = norm[..2];
            var oldLen = exists ? existing!.Content.Length : 0;
            var delta = data.Length - oldLen;
            if (delta > 0) ChargeSpace(vol, delta);

            var next = new FileRecord((byte[])data.Clone(), NextId(vol), 1);
            _files[norm] = next;
            if (delta < 0) CreditSpace(vol, -delta);
            newIdentity = new FileIdentity(next.FileId, next.WriteGeneration);
            OnAfterOp?.Invoke(FsOp.WriteAllBytesAtomic, norm);
            return true;
        }
    }

    public ConditionalFsResult AtomicMoveIfIdentityMatches(
        string sourcePath,
        string destPath,
        FileIdentity expectedSource,
        string? expectedSha256Hex = null)
    {
        var src = NormalizePath(sourcePath);
        var dst = NormalizePath(destPath);
        lock (_gate)
        {
            FireBefore(FsOp.AtomicMove, $"{src}->{dst}");
            if (HasReparseUnlocked(src) || HasReparseUnlocked(dst))
                return new(false, default, "Reparse point detected in source or destination path.");
            if (!SupportFileIdentity || !expectedSource.IsValid)
                return new(false, default, "Valid source file identity is required.");
            if (!string.Equals(GetVolumeId(src), GetVolumeId(dst), StringComparison.OrdinalIgnoreCase))
                return new(false, default, "AtomicMove requires source and destination on the same volume.");
            if (!_files.TryGetValue(src, out var rec))
                return new(false, default, "Source file no longer exists.");
            if (!MatchesRecord(rec, expectedSource))
                return new(false, default, "Source file identity or write generation changed.");
            if (expectedSha256Hex is not null && !FixedTimeHashEquals(ComputeHash(rec.Content), expectedSha256Hex))
                return new(false, default, "Source file content hash mismatch.");
            if (_files.ContainsKey(dst) || _dirs.Contains(dst))
                return new(false, default, "Destination already exists.");
            var parent = ParentOf(dst);
            if (parent is not null && !_dirs.Contains(parent))
                return new(false, default, "Destination parent directory does not exist.");

            _files.Remove(src);
            _files[dst] = rec; // Same-volume rename preserves FileId & WriteGeneration.
            var resulting = new FileIdentity(rec.FileId, rec.WriteGeneration);
            OnAfterOp?.Invoke(FsOp.AtomicMove, $"{src}->{dst}");
            return new(true, resulting);
        }
    }

    public ConditionalFsResult AtomicReplaceIfIdentitiesMatch(
        string sourcePath,
        FileIdentity expectedSource,
        string destPath,
        FileIdentity expectedDest,
        string? expectedSourceSha256Hex = null)
    {
        var src = NormalizePath(sourcePath);
        var dst = NormalizePath(destPath);
        lock (_gate)
        {
            FireBefore(FsOp.AtomicReplace, $"{src}->{dst}");
            if (HasReparseUnlocked(src) || HasReparseUnlocked(dst))
                return new(false, default, "Reparse point detected in source or destination path.");
            if (!SupportFileIdentity || !expectedSource.IsValid || !expectedDest.IsValid)
                return new(false, default, "Valid source and destination file identities are required for atomic replace.");
            if (!string.Equals(GetVolumeId(src), GetVolumeId(dst), StringComparison.OrdinalIgnoreCase))
                return new(false, default, "AtomicReplace requires source and destination on the same volume.");
            if (!_files.TryGetValue(src, out var srcRec))
                return new(false, default, "Source file no longer exists.");
            if (!MatchesRecord(srcRec, expectedSource))
                return new(false, default, "Source file identity or write generation changed.");
            if (expectedSourceSha256Hex is not null && !FixedTimeHashEquals(ComputeHash(srcRec.Content), expectedSourceSha256Hex))
                return new(false, default, "Source file content hash mismatch.");
            if (!_files.TryGetValue(dst, out var dstRec))
                return new(false, default, "Destination file no longer exists.");
            if (!MatchesRecord(dstRec, expectedDest))
                return new(false, default, "Destination file identity or write generation changed.");

            // Atomic swap: existing destination is displaced only as replacement takes its place.
            _files.Remove(src);
            _files[dst] = srcRec;
            CreditSpace(GetVolumeId(dst), dstRec.Content.Length);
            var resulting = new FileIdentity(srcRec.FileId, srcRec.WriteGeneration);
            OnAfterOp?.Invoke(FsOp.AtomicReplace, $"{src}->{dst}");
            return new(true, resulting);
        }
    }

    public CopyFileResult CopyFileIfSourceIdentityMatches(
        string sourcePath,
        FileIdentity expectedSource,
        string expectedSha256Hex,
        string destPath)
    {
        var src = NormalizePath(sourcePath);
        var dst = NormalizePath(destPath);
        lock (_gate)
        {
            FireBefore(FsOp.CopyFile, $"{src}->{dst}");
            if (HasReparseUnlocked(src) || HasReparseUnlocked(dst))
                return new(false, default, 0, "", "Reparse point detected in source or destination path.");
            if (!SupportFileIdentity || !expectedSource.IsValid)
                return new(false, default, 0, "", "Valid source file identity is required for copy.");
            if (!_files.TryGetValue(src, out var rec))
                return new(false, default, 0, "", "Source file no longer exists.");
            if (!MatchesRecord(rec, expectedSource))
                return new(false, default, 0, "", "Source file identity or write generation changed before copy.");
            var srcHash = ComputeHash(rec.Content);
            if (!FixedTimeHashEquals(srcHash, expectedSha256Hex))
                return new(false, default, 0, "", "Source file hash changed before copy.");
            if (_files.ContainsKey(dst) || _dirs.Contains(dst))
                return new(false, default, 0, "", "Destination already exists.");
            var parent = ParentOf(dst);
            if (parent is not null && !_dirs.Contains(parent))
                return new(false, default, 0, "", "Destination parent directory does not exist.");

            var dstVol = GetVolumeId(dst);
            ChargeSpace(dstVol, rec.Content.Length);
            var copiedBytes = (byte[])rec.Content.Clone();
            var created = new FileRecord(copiedBytes, NextId(dstVol), 1);
            _files[dst] = created;
            var createdIdentity = new FileIdentity(created.FileId, created.WriteGeneration);
            var createdHash = ComputeHash(copiedBytes);
            OnAfterOp?.Invoke(FsOp.CopyFile, $"{src}->{dst}");
            return new(true, createdIdentity, copiedBytes.Length, createdHash);
        }
    }

    public ConditionalFsResult DeleteFileIfIdentityMatches(
        string path,
        FileIdentity expectedIdentity,
        string? expectedSha256Hex = null)
    {
        var norm = NormalizePath(path);
        lock (_gate)
        {
            FireBefore(FsOp.DeleteFile, norm);
            if (HasReparseUnlocked(norm))
                return new(false, default, "Reparse point detected in path.");
            if (!SupportFileIdentity || !expectedIdentity.IsValid)
                return new(false, default, "Valid file identity is required for deletion.");
            if (!_files.TryGetValue(norm, out var rec))
                return new(false, default, "File no longer exists.");
            if (!MatchesRecord(rec, expectedIdentity))
                return new(false, default, "File identity or write generation changed.");
            if (expectedSha256Hex is not null && !FixedTimeHashEquals(ComputeHash(rec.Content), expectedSha256Hex))
                return new(false, default, "File content hash mismatch.");

            _files.Remove(norm);
            CreditSpace(GetVolumeId(norm), rec.Content.Length);
            OnAfterOp?.Invoke(FsOp.DeleteFile, norm);
            return new(true, expectedIdentity);
        }
    }

    public ConditionalFsResult DeleteFileWithReceiptIfIdentityMatches(
        string path,
        FileIdentity expectedIdentity,
        long expectedSizeBytes,
        string expectedSha256Hex,
        string receiptPath,
        string entryId,
        string transactionId)
    {
        var norm = NormalizePath(path);
        var recPath = NormalizePath(receiptPath);
        lock (_gate)
        {
            FireBefore(FsOp.DeleteFile, norm);
            if (HasReparseUnlocked(norm) || HasReparseUnlocked(recPath))
                return new(false, default, "Reparse point detected in target or receipt path.");
            if (!SupportFileIdentity || !expectedIdentity.IsValid)
                return new(false, default, "Valid file identity is required for receipted deletion.");
            if (expectedSizeBytes < 0 || string.IsNullOrWhiteSpace(expectedSha256Hex)
                || string.IsNullOrWhiteSpace(entryId) || string.IsNullOrWhiteSpace(transactionId))
                return new(false, default, "Valid entry ID, transaction ID, size, and SHA-256 are required for receipted deletion.");
            if (!_files.TryGetValue(norm, out var rec))
                return new(false, default, "File no longer exists.");
            if (!MatchesRecord(rec, expectedIdentity))
                return new(false, default, "File identity or write generation changed.");
            if (rec.Content.Length != expectedSizeBytes)
                return new(false, default, "File size mismatch.");
            if (!FixedTimeHashEquals(ComputeHash(rec.Content), expectedSha256Hex))
                return new(false, default, "File content hash mismatch.");

            // Atomically unlink the file, credit volume space, AND establish the durable deletion receipt
            // inside the same lock BEFORE firing OnAfterOp so any simulated crash immediately after deletion
            // preserves reliable proof of deletion for crash recovery.
            _files.Remove(norm);
            CreditSpace(GetVolumeId(norm), rec.Content.Length);
            _deletionReceipts[recPath] = new DeletionReceipt(
                EntryId: entryId,
                TransactionId: transactionId,
                TargetPath: norm,
                DeletedIdentity: expectedIdentity,
                VerifiedSizeBytes: rec.Content.Length,
                VerifiedSha256Hex: expectedSha256Hex);

            OnAfterOp?.Invoke(FsOp.DeleteFile, norm);
            return new(true, expectedIdentity);
        }
    }

    public bool TryReadDeletionReceipt(string receiptPath, out DeletionReceipt? receipt)
    {
        receipt = null;
        var norm = NormalizePath(receiptPath);
        lock (_gate)
        {
            if (HasReparseUnlocked(norm))
                return false;
            return _deletionReceipts.TryGetValue(norm, out receipt);
        }
    }

    public bool TryDeleteDeletionReceipt(string receiptPath)
    {
        var norm = NormalizePath(receiptPath);
        lock (_gate)
        {
            if (HasReparseUnlocked(norm))
                return false;
            return _deletionReceipts.Remove(norm);
        }
    }

    public bool TryAcquireTransactionLease(string lockPath, out IDisposable? lease)
    {
        lease = null;
        var norm = NormalizePath(lockPath);
        lock (_gate)
        {
            FireBefore(FsOp.AcquireLease, norm);
            if (HasReparseUnlocked(norm))
                return false;
            if (!_activeLeases.Add(norm))
                return false;

            LeaseHandle? handle = null;
            try
            {
                handle = new LeaseHandle(this, norm);
                OnAfterOp?.Invoke(FsOp.AcquireLease, norm);
                lease = handle;
                return true;
            }
            catch
            {
                if (handle is not null) handle.Dispose();
                else _activeLeases.Remove(norm);
                lease = null;
                throw;
            }
        }
    }

    /// <summary>Number of currently held active transaction leases (for test observability).</summary>
    public int ActiveLeaseCount
    {
        get { lock (_gate) return _activeLeases.Count; }
    }

    private sealed class LeaseHandle(FakeFileSystem owner, string normPath) : IDisposable
    {
        private int _disposed;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            lock (owner._gate) owner._activeLeases.Remove(normPath);
        }
    }

    public ConditionalFsResult DeleteFileIfIdentityAndPeerMatch(
        string deletePath,
        FileIdentity expectedDeleteIdentity,
        string? expectedDeleteSha256Hex,
        string peerPath,
        FileIdentity expectedPeerIdentity,
        string expectedPeerSha256Hex)
    {
        var del = NormalizePath(deletePath);
        var peer = NormalizePath(peerPath);
        lock (_gate)
        {
            FireBefore(FsOp.DeleteFile, del);
            if (string.Equals(del, peer, StringComparison.OrdinalIgnoreCase))
                return new(false, default, "Delete path and peer path cannot be the same.");
            if (HasReparseUnlocked(del) || HasReparseUnlocked(peer))
                return new(false, default, "Reparse point detected in delete or peer path.");
            if (!SupportFileIdentity || !expectedDeleteIdentity.IsValid || !expectedPeerIdentity.IsValid)
                return new(false, default, "Valid identities for both target and verified peer copy are required.");
            if (string.IsNullOrEmpty(expectedPeerSha256Hex))
                return new(false, default, "Expected SHA-256 of verified peer copy is required.");
            if (!_files.TryGetValue(del, out var delRec) || !MatchesRecord(delRec, expectedDeleteIdentity))
                return new(false, default, "Target file to delete is missing or its identity changed.");
            if (expectedDeleteSha256Hex is not null && !FixedTimeHashEquals(ComputeHash(delRec.Content), expectedDeleteSha256Hex))
                return new(false, default, "Target file content hash mismatch.");
            if (!_files.TryGetValue(peer, out var peerRec) || !MatchesRecord(peerRec, expectedPeerIdentity))
                return new(false, default, "Verified peer copy is missing or its identity changed; refusing to delete last good copy.");
            if (!FixedTimeHashEquals(ComputeHash(peerRec.Content), expectedPeerSha256Hex))
                return new(false, default, "Verified peer copy hash mismatch; refusing to delete last good copy.");

            _files.Remove(del);
            CreditSpace(GetVolumeId(del), delRec.Content.Length);
            OnAfterOp?.Invoke(FsOp.DeleteFile, del);
            return new(true, expectedDeleteIdentity);
        }
    }

    // ---- Internal helpers ----

    private FsEntryInfo StatUnlocked(string norm)
    {
        var vol = norm[..2];
        if (_reparsePoints.ContainsKey(norm))
            return new FsEntryInfo(FsEntryKind.ReparsePoint, 0, vol, IsReparsePoint: true);
        if (_files.TryGetValue(norm, out var rec))
            return new FsEntryInfo(FsEntryKind.File, rec.Content.Length, vol, IsReparsePoint: false,
                FileId: SupportFileIdentity ? rec.FileId : "",
                WriteGeneration: SupportFileIdentity ? rec.WriteGeneration : 0);
        if (_dirs.Contains(norm))
            return new FsEntryInfo(FsEntryKind.Directory, 0, vol, IsReparsePoint: false);
        return new FsEntryInfo(FsEntryKind.Missing, 0, vol, IsReparsePoint: false);
    }

    private bool HasReparseUnlocked(string norm)
    {
        foreach (var prefix in AncestorsAndSelf(norm))
        {
            if (_reparsePoints.ContainsKey(prefix)) return true;
        }
        return false;
    }

    private static bool MatchesRecord(FileRecord rec, FileIdentity expected) =>
        string.Equals(rec.FileId, expected.FileId, StringComparison.Ordinal)
        && rec.WriteGeneration == expected.WriteGeneration;

    private static string ComputeHash(byte[] content) => Convert.ToHexStringLower(SHA256.HashData(content));

    private static bool FixedTimeHashEquals(string a, string b)
    {
        if (a.Length != b.Length) return false;
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(a), Encoding.ASCII.GetBytes(b));
    }

    private string NextId(string vol) => $"{vol}{++_nextFileId}";

    private void FireBefore(FsOp op, string detail)
    {
        OnBeforeOp?.Invoke(op, detail);
        if (_faults.Count > 0 && _faults.Peek().Op == op)
        {
            var (_, reason, asCrash) = _faults.Dequeue();
            if (asCrash) throw new SimulatedFsCrash(reason);
            throw new IOException(reason);
        }
    }

    private void RejectReparseUnlocked(string norm)
    {
        if (HasReparseUnlocked(norm))
            throw new IOException($"Refused operation on reparse point path '{norm}'.");
    }

    private void ChargeSpace(string vol, long bytes)
    {
        var avail = _freeBytes.TryGetValue(vol, out var cur) ? cur : 0;
        if (bytes > avail)
            throw new IOException($"Insufficient disk space on {vol}: need {bytes}, available {avail}.");
        _freeBytes[vol] = avail - bytes;
    }

    private void CreditSpace(string vol, long bytes)
    {
        var cur = _freeBytes.TryGetValue(vol, out var avail) ? avail : 0;
        _freeBytes[vol] = cur + bytes;
    }

    private static string NormalizeVolume(string volumeId)
    {
        if (string.IsNullOrWhiteSpace(volumeId) || volumeId.Length < 2 || !char.IsAsciiLetter(volumeId[0]) || volumeId[1] != ':')
            throw new ArgumentException("Volume ID must look like 'C:'.", nameof(volumeId));
        return char.ToUpperInvariant(volumeId[0]) + ":";
    }

    private void EnsureParentDirsUnchecked(string norm)
    {
        var parent = ParentOf(norm);
        while (parent is not null)
        {
            _dirs.Add(parent);
            parent = ParentOf(parent);
        }
    }

    private static string? ParentOf(string norm)
    {
        if (norm.Length <= 3) return null; // "C:\"
        var idx = norm.LastIndexOf('\\');
        return idx <= 2 ? norm[..3] : norm[..idx];
    }

    private static IEnumerable<string> AncestorsAndSelf(string norm)
    {
        yield return norm[..3]; // "C:\"
        if (norm.Length <= 3) yield break;
        var pos = 3;
        while (true)
        {
            var next = norm.IndexOf('\\', pos);
            if (next < 0)
            {
                yield return norm;
                yield break;
            }
            yield return norm[..next];
            pos = next + 1;
        }
    }
}
