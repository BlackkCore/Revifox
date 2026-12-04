namespace Revifox.Quarantine;

/// <summary>Filesystem entry kind as observed without following reparse points (lstat semantics).</summary>
public enum FsEntryKind
{
    Missing,
    File,
    Directory,
    ReparsePoint,
}

/// <summary>
/// Opaque volume-scoped identity and write generation of a specific file instance.
/// <para>
/// <b>Guarantee boundary:</b>
/// <list type="bullet">
/// <item><b>FakeFileSystem (M4):</b> assigns a unique volume-scoped <see cref="FileId"/> on every file creation and monotonically increments
/// <see cref="WriteGeneration"/> on every in-place write; conditional mutations verify identity and content atomically under a lock.</item>
/// <item><b>Future real WindowsFileSystem (M6):</b> must derive <see cref="FileId"/> from <c>GetFileInformationByHandle</c>
/// (volume serial + file index) and <see cref="WriteGeneration"/> from NTFS USN / change sequence on an open no-reparse handle,
/// and fail closed (<see cref="IsValid"/> == false) on filesystems (e.g., FAT32/exFAT/network) that lack stable file IDs.</item>
/// </list>
/// </para>
/// </summary>
public readonly record struct FileIdentity(string FileId, long WriteGeneration)
{
    public bool IsValid => !string.IsNullOrEmpty(FileId) && WriteGeneration > 0;
}

/// <summary>
/// Metadata for a single path without following reparse points.
/// Empty <see cref="FileId"/> or non-positive <see cref="WriteGeneration"/> means the filesystem cannot establish file identity
/// (all mutating quarantine operations fail closed).
/// </summary>
public sealed record FsEntryInfo(
    FsEntryKind Kind,
    long Length,
    string VolumeId,
    bool IsReparsePoint,
    string FileId = "",
    long WriteGeneration = 0)
{
    public FileIdentity Identity => new(FileId, WriteGeneration);
}

/// <summary>
/// Atomic snapshot of a regular file's metadata, identity, and SHA-256 digest captured from the same file instance
/// without following reparse points.
/// </summary>
public sealed record FileSnapshot(
    FsEntryKind Kind,
    long Length,
    string VolumeId,
    bool IsReparsePoint,
    FileIdentity Identity,
    string Sha256Hex);

/// <summary>
/// Result of an identity-bound copy/creation operation.
/// <see cref="CreatedIdentity"/> and <see cref="CreatedSha256Hex"/> come directly from the created file handle/record,
/// eliminating post-copy path lookups as proof of ownership.
/// </summary>
public sealed record CopyFileResult(
    bool Succeeded,
    FileIdentity CreatedIdentity,
    long Length,
    string CreatedSha256Hex,
    string Reason = "");

/// <summary>Result of an atomic conditional filesystem mutation.</summary>
public sealed record ConditionalFsResult(
    bool Succeeded,
    FileIdentity ResultingIdentity,
    string Reason = "");

/// <summary>
/// Durable proof that a specific conditional permanent deletion actually unlinked the verified file instance
/// and freed its bytes, bound to the purge transaction ID, file identity, write generation, verified size, and SHA-256.
/// <para>
/// <b>Guarantee boundary:</b>
/// <list type="bullet">
/// <item><b>FakeFileSystem (M4):</b> atomically removes the target file, credits free space, and persists the receipt
/// inside the same lock acquisition before invoking post-delete hooks, so any simulated crash immediately after deletion
/// preserves the receipt for crash recovery.</item>
/// <item><b>Future real WindowsFileSystem (M6):</b> NTFS cannot atomically unlink a file and write a separate receipt
/// file in one kernel operation without deprecated TxF; M6 must unlink via handle-bound <c>SetFileInformationByHandle</c>,
/// immediately flush the receipt, and treat any missing path without a verified receipt as unconfirmed (<see cref="QuarantineState.Conflict"/>)
/// without crediting freed bytes.</item>
/// </list>
/// </para>
/// </summary>
public sealed record DeletionReceipt(
    string EntryId,
    string TransactionId,
    string TargetPath,
    FileIdentity DeletedIdentity,
    long VerifiedSizeBytes,
    string VerifiedSha256Hex);

/// <summary>Filesystem operation categories for fault/crash/race injection in tests.</summary>
public enum FsOp
{
    Stat,
    EnsureDirectory,
    ReadAllBytes,
    WriteAllBytesAtomic,
    AtomicMove,
    AtomicReplace,
    CopyFile,
    DeleteFile,
    ComputeSha256,
    AcquireLease,
    ListDirectory,
}

/// <summary>
/// Pure, identity-bound filesystem abstraction for the non-elevated user-file quarantine (spec §17, threat model T14).
/// <para>
/// In M4 only <see cref="FakeFileSystem"/> exists: no real file on the host PC is ever moved or deleted.
/// By design, NO unguarded path-only delete, move, copy, or overwrite methods exist on this contract: every destructive or
/// mutating operation requires explicit file identity (and, where applicable, peer-copy verification or CAS manifest identity)
/// and refuses to follow reparse points (symlinks, junctions, mount points).
/// </para>
/// </summary>
public interface IFileSystem
{
    /// <summary>
    /// Normalizes a drive-rooted Windows path (e.g. <c>C:\Users\demo\file.tmp</c>).
    /// Throws <see cref="ArgumentException"/> for empty, relative, traversal (<c>..</c>), UNC (<c>\\server\share</c>), or device paths.
    /// </summary>
    string NormalizePath(string path);

    /// <summary>Returns the canonical volume identifier (e.g. <c>C:</c>) for a normalized path.</summary>
    string GetVolumeId(string path);

    /// <summary>Inspects the path itself without following reparse points.</summary>
    FsEntryInfo Stat(string path);

    /// <summary>Returns true if <paramref name="path"/> or ANY ancestor directory is a reparse point (junction, symlink, mount point).</summary>
    bool HasReparsePointInPath(string path);

    /// <summary>Available free space in bytes on the volume containing <paramref name="path"/>.</summary>
    long GetAvailableFreeBytes(string path);

    /// <summary>Creates the directory and any missing parents, refusing to traverse through any reparse point.</summary>
    void EnsureDirectory(string path);

    /// <summary>
    /// Lists direct child entry names (single-segment basenames, excluding <c>.</c> and <c>..</c>) inside
    /// <paramref name="directoryPath"/> without following reparse points (including files, subdirectories, and reparse points).
    /// Returns an empty list if <paramref name="directoryPath"/> does not exist; throws <see cref="IOException"/> if
    /// <paramref name="directoryPath"/> (or any ancestor) is a reparse point or is a regular file.
    /// </summary>
    IReadOnlyList<string> ListEntryNames(string directoryPath);

    /// <summary>
    /// Atomically inspects a path without following reparse points and, when it is a regular file, computes its SHA-256 digest
    /// from the same file instance so identity and digest cannot skew across a concurrent modification.
    /// </summary>
    FileSnapshot StatAndHash(string path);

    /// <summary>
    /// Atomically reads all bytes of a regular file together with its <see cref="FileIdentity"/>, refusing reparse points.
    /// Returns false when the path does not exist; throws on reparse point or non-file.
    /// </summary>
    bool TryReadAllBytesWithIdentity(string path, out byte[] data, out FileIdentity identity);

    /// <summary>
    /// Compare-and-swap (CAS) atomic write for concurrency-safe manifest transactions.
    /// When <paramref name="expectedIdentity"/> is null, succeeds ONLY if <paramref name="path"/> currently does not exist.
    /// When non-null, succeeds ONLY if <paramref name="path"/> is a non-reparse regular file matching <paramref name="expectedIdentity"/>.
    /// Returns false without modifying <paramref name="path"/> on mismatch.
    /// </summary>
    bool WriteAllBytesAtomicConditional(string path, byte[] data, FileIdentity? expectedIdentity, out FileIdentity newIdentity);

    /// <summary>
    /// Atomically verifies <paramref name="sourcePath"/> is a non-reparse regular file matching <paramref name="expectedSource"/>
    /// (and optional <paramref name="expectedSha256Hex"/>), same volume as <paramref name="destPath"/>, and <paramref name="destPath"/> is missing;
    /// then renames it preserving <see cref="FileIdentity"/>. Never mutates if any precondition fails.
    /// </summary>
    ConditionalFsResult AtomicMoveIfIdentityMatches(
        string sourcePath,
        string destPath,
        FileIdentity expectedSource,
        string? expectedSha256Hex = null);

    /// <summary>
    /// Atomically replaces an existing non-reparse regular file at <paramref name="destPath"/> (matching <paramref name="expectedDest"/>)
    /// with <paramref name="sourcePath"/> (matching <paramref name="expectedSource"/> and optional <paramref name="expectedSourceSha256Hex"/>)
    /// on the same volume. Existing data at <paramref name="destPath"/> is preserved completely if any precondition fails or the call aborts.
    /// <para>
    /// <b>Real Windows note (M6):</b> Windows lacks a kernel primitive that conditionally checks destination FileId+USN atomically with POSIX rename;
    /// a real M6 adapter must either use backup-preserving <c>ReplaceFileW</c> with open-handle verification or explicitly refuse concurrent overwrites.
    /// </para>
    /// </summary>
    ConditionalFsResult AtomicReplaceIfIdentitiesMatch(
        string sourcePath,
        FileIdentity expectedSource,
        string destPath,
        FileIdentity expectedDest,
        string? expectedSourceSha256Hex = null);

    /// <summary>
    /// Atomically verifies <paramref name="sourcePath"/> is a non-reparse regular file matching <paramref name="expectedSource"/>
    /// and <paramref name="expectedSha256Hex"/>, verifies <paramref name="destPath"/> is missing and free of reparse points,
    /// copies the bytes into a brand-new file (<c>CREATE_NEW</c>), and returns the created file's <see cref="FileIdentity"/> and SHA-256 directly
    /// (eliminating post-copy path lookup as proof of ownership).
    /// </summary>
    CopyFileResult CopyFileIfSourceIdentityMatches(
        string sourcePath,
        FileIdentity expectedSource,
        string expectedSha256Hex,
        string destPath);

    /// <summary>
    /// Atomically verifies <paramref name="path"/> is a non-reparse regular file matching <paramref name="expectedIdentity"/>
    /// (and optional <paramref name="expectedSha256Hex"/>), then deletes it. Never falls back to path-only deletion.
    /// </summary>
    ConditionalFsResult DeleteFileIfIdentityMatches(
        string path,
        FileIdentity expectedIdentity,
        string? expectedSha256Hex = null);

    /// <summary>
    /// Atomically verifies <paramref name="path"/> is a non-reparse regular file matching <paramref name="expectedIdentity"/>,
    /// <paramref name="expectedSizeBytes"/>, and <paramref name="expectedSha256Hex"/>, deletes it, and atomically records
    /// a durable <see cref="DeletionReceipt"/> at <paramref name="receiptPath"/> bound to <paramref name="entryId"/> and
    /// <paramref name="transactionId"/>. If deletion does not occur, no receipt is recorded.
    /// </summary>
    ConditionalFsResult DeleteFileWithReceiptIfIdentityMatches(
        string path,
        FileIdentity expectedIdentity,
        long expectedSizeBytes,
        string expectedSha256Hex,
        string receiptPath,
        string entryId,
        string transactionId);

    /// <summary>
    /// Reads a durable <see cref="DeletionReceipt"/> from <paramref name="receiptPath"/> without following reparse points.
    /// Returns false if missing or unreadable.
    /// </summary>
    bool TryReadDeletionReceipt(string receiptPath, out DeletionReceipt? receipt);

    /// <summary>
    /// Removes an already-consumed deletion receipt at <paramref name="receiptPath"/> without following reparse points.
    /// Used only after <see cref="QuarantineState.Purged"/> is durably committed in the manifest.
    /// </summary>
    bool TryDeleteDeletionReceipt(string receiptPath);

    /// <summary>
    /// Acquires an exclusive transaction lease at <paramref name="lockPath"/>, shared across all <see cref="QuarantineStore"/>
    /// instances operating on the same storage root; refuses reparse points in the path or ancestors.
    /// Returns false without blocking when another live transaction holds the lease.
    /// <para>
    /// <b>Guarantee boundary:</b> In M4, <see cref="FakeFileSystem"/> enforces exclusive lease ownership per normalized lock path
    /// and releases the lease on <see cref="IDisposable.Dispose"/> (including on simulated crash unwind).
    /// In M6, a real <c>WindowsFileSystem</c> must back this with an OS-enforced non-shared file handle
    /// (<c>CreateFileW</c> with <c>dwShareMode = 0</c> and <c>FILE_FLAG_OPEN_REPARSE_POINT</c>) so the kernel automatically
    /// releases the lease when an owning process terminates or crashes.
    /// </para>
    /// </summary>
    bool TryAcquireTransactionLease(string lockPath, out IDisposable? lease);

    /// <summary>
    /// Atomically verifies BOTH:
    /// (1) <paramref name="deletePath"/> is a non-reparse regular file matching <paramref name="expectedDeleteIdentity"/>
    /// (and optional <paramref name="expectedDeleteSha256Hex"/>), AND
    /// (2) <paramref name="peerPath"/> is a non-reparse regular file matching <paramref name="expectedPeerIdentity"/>
    /// and <paramref name="expectedPeerSha256Hex"/>;
    /// then deletes ONLY <paramref name="deletePath"/>.
    /// Guarantees the last verified good copy is never deleted if its peer copy was modified, replaced, removed, or redirected.
    /// <para>
    /// <b>Real Windows note (M6):</b> NTFS cannot execute a single atomic kernel transaction across two volumes; a real M6 adapter must hold
    /// non-modifying handles (<c>FILE_SHARE_READ</c>, no write/delete sharing) on both source and destination, verify identity and hash via both handles,
    /// delete the source handle via <c>SetFileInformationByHandle(FileDispositionInfoEx)</c>, and fail closed into <c>Conflict</c> whenever exclusive
    /// sharing cannot be acquired.
    /// </para>
    /// </summary>
    ConditionalFsResult DeleteFileIfIdentityAndPeerMatch(
        string deletePath,
        FileIdentity expectedDeleteIdentity,
        string? expectedDeleteSha256Hex,
        string peerPath,
        FileIdentity expectedPeerIdentity,
        string expectedPeerSha256Hex);
}
