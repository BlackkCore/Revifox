using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;
using Revifox.Quarantine;

namespace Revifox.Quarantine.Windows;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    AllowDuplicateProperties = false)]
[JsonSerializable(typeof(DeletionReceiptDto))]
internal sealed partial class ReceiptJsonContext : JsonSerializerContext;

internal sealed record DeletionReceiptDto(
    string EntryId,
    string TransactionId,
    string TargetPath,
    string FileId,
    long WriteGeneration,
    long VerifiedSizeBytes,
    string VerifiedSha256Hex);

/// <summary>
/// Real non-elevated Windows NTFS/ReFS <see cref="IFileSystem"/> implementation for -3.
/// <para>
/// <b>Guarantee boundary:</b>
/// <list type="bullet">
/// <item>Refuses reparse points (symlinks, junctions, mount points) in paths and ancestors via <c>FILE_FLAG_OPEN_REPARSE_POINT</c>, segment walk, and <c>GetFinalPathNameByHandleW</c> canonical path checks.</item>
/// <item>Derives <see cref="FileIdentity"/> from <c>GetFileInformationByHandle</c> (volume serial + file index) and real NTFS USN (<c>FSCTL_READ_FILE_USN_DATA</c>) or <c>FILE_BASIC_INFO.ChangeTime</c> on NTFS/ReFS; fails closed (<c>IsValid == false</c>) on filesystems lacking stable file IDs (FAT32/exFAT/network).</item>
/// <item>Backs <see cref="TryAcquireTransactionLease"/> with a non-shared kernel file handle (<c>dwShareMode = 0</c>, <c>FILE_FLAG_DELETE_ON_CLOSE</c>) so leases release automatically on crash.</item>
/// <item>Binds moves (<see cref="AtomicMoveIfIdentityMatches"/>), staging creation and promotion (<see cref="CopyFileIfSourceIdentityMatches"/>), and create-new writes (<see cref="WriteAllBytesAtomicConditional"/> with <c>expectedIdentity == null</c>) to open verified parent directory handles pinned without <c>FILE_SHARE_DELETE</c> via <c>ntdll!NtCreateFile(RootDirectory = parentHandle)</c> and <c>ntdll!NtSetInformationFile(FileRenameInformationEx, Flags = 0, RootDirectory = parentHandle)</c> using single-segment basenames — zero overwrites and zero destination-parent path re-resolution.</item>
/// <item>Explicitly refuses BOTH <see cref="AtomicReplaceIfIdentitiesMatch"/> AND conditional overwrites (<see cref="WriteAllBytesAtomicConditional"/> with <c>expectedIdentity != null</c>) fail-closed: Windows NTFS lacks a non-deprecated kernel primitive to atomically replace an existing file conditional on its <see cref="FileIdentity"/> without a check-then-overwrite race window. Real user-file quarantine remains disconnected from product assemblies pending review.</item>
/// </list>
/// </para>
/// </summary>
public sealed class WindowsFileSystem : IFileSystem
{
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint DeleteAccess = 0x00010000;
    private const uint Synchronize = 0x00100000;
    private const uint FileListDirectory = 0x0001;
    private const uint FileAddFile = 0x0002;
    private const uint FileTraverse = 0x0020;
    private const uint FileReadAttributes = 0x0080;

    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint FileShareDelete = 0x00000004;

    private const uint OpenExisting = 3;
    private const uint OpenAlways = 4;

    private const uint FileAttributeNormal = 0x00000080;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FileAttributeReparsePoint = 0x00000400;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagDeleteOnClose = 0x04000000;

    // NT native constants for NtCreateFile / NtSetInformationFile
    private const uint ObjCaseInsensitive = 0x00000040;
    private const uint NtFileOpen = 1;
    private const uint NtFileCreate = 2;
    private const uint NtFileWriteThrough = 0x00000002;
    private const uint NtFileSynchronousIoNonAlert = 0x00000020;
    private const uint NtFileNonDirectoryFile = 0x00000040;
    private const uint NtFileOpenReparsePoint = 0x00200000;

    private const int NtFileRenameInformation = 10;
    private const int NtFileRenameInformationEx = 65;
    private const int StatusSuccess = 0;
    private const int StatusObjectNameCollision = unchecked((int)0xC0000035);
    private const int StatusInvalidInfoClass = unchecked((int)0xC0000003);
    private const int StatusNotSupported = unchecked((int)0xC00000BB);

    private const int FileBasicInfoClass = 0;
    private const int FileDispositionInfoClass = 4;
    private const int FileDispositionInfoExClass = 21;

    private const uint FileDispositionDelete = 0x1;
    private const uint FileDispositionPosixSemantics = 0x2;
    private const uint FsctlReadFileUsnData = 0x000900EB;

    /// <summary>
    /// Internal test seam invoked between initial verification and the mutation syscall (for deterministic race regressions).
    /// Tags: <c>move-before-rename</c>, <c>copy-before-stage</c>, <c>copy-before-link</c>, <c>cas-create-before-link</c>.
    /// </summary>
    internal Action<string>? BeforeMutation { get; set; }

    /// <summary>Allows tests to inject a failed native flush.</summary>
    internal Func<SafeFileHandle, bool> FlushFile { get; init; } = FlushFileBuffers;

    public string NormalizePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("Path must not be empty.", nameof(path));
        if (path.Contains('\0'))
            throw new ArgumentException("Path contains NUL.", nameof(path));
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
            throw new ArgumentException("UNC and device paths are refused.", nameof(path));
        if (path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || (path[2] != '\\' && path[2] != '/'))
            throw new ArgumentException("Path must be drive-rooted (e.g. C:\\Folder\\File).", nameof(path));

        var replaced = path.Replace('/', '\\');
        var segments = replaced[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        foreach (var seg in segments)
        {
            if (seg is "." or "..")
                throw new ArgumentException("Relative path traversal segments are refused.", nameof(path));
        }

        var drive = char.ToUpperInvariant(replaced[0]) + @":\";
        return segments.Length == 0 ? drive : drive + string.Join('\\', segments);
    }

    public string GetVolumeId(string path)
    {
        var norm = NormalizePath(path);
        return norm[..2];
    }

    public bool HasReparsePointInPath(string path)
    {
        var norm = NormalizePath(path);
        return HasReparsePointInPathStatic(norm);
    }

    public FsEntryInfo Stat(string path)
    {
        var norm = NormalizePath(path);
        var vol = GetVolumeId(norm);
        var attrs = GetFileAttributesW(norm);
        if (attrs == 0xFFFFFFFF)
            return new FsEntryInfo(FsEntryKind.Missing, 0, vol, false);
        if ((attrs & FileAttributeReparsePoint) != 0)
            return new FsEntryInfo(FsEntryKind.ReparsePoint, 0, vol, true);
        if ((attrs & FileAttributeDirectory) != 0)
            return new FsEntryInfo(FsEntryKind.Directory, 0, vol, false);

        using var handle = OpenNoFollow(norm, FileReadAttributes, FileShareRead | FileShareDelete, OpenExisting, 0);
        if (handle.IsInvalid)
            return new FsEntryInfo(FsEntryKind.File, 0, vol, false);
        if (!TryReadHandleMetadata(handle, out var length, out var identity, out var isReparse, out var isDir))
            return new FsEntryInfo(FsEntryKind.File, 0, vol, false);
        if (isReparse) return new FsEntryInfo(FsEntryKind.ReparsePoint, 0, vol, true);
        if (isDir) return new FsEntryInfo(FsEntryKind.Directory, 0, vol, false);
        return new FsEntryInfo(FsEntryKind.File, length, vol, false, identity.FileId, identity.WriteGeneration);
    }

    public long GetAvailableFreeBytes(string path)
    {
        var vol = GetVolumeId(path);
        try { return new DriveInfo(vol).AvailableFreeSpace; }
        catch { return 0; }
    }

    public void EnsureDirectory(string path)
    {
        var norm = NormalizePath(path);
        if (HasReparsePointInPath(norm))
            throw new IOException("Refused to create or traverse directory through a reparse point.");
        if (norm.Length <= 3) return;

        var parts = norm[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var current = norm[..3];
        foreach (var part in parts)
        {
            current = current.EndsWith('\\') ? current + part : current + "\\" + part;
            var attrs = GetFileAttributesW(current);
            if (attrs == 0xFFFFFFFF)
            {
                Directory.CreateDirectory(current);
            }
            else if ((attrs & FileAttributeReparsePoint) != 0)
            {
                throw new IOException("Encountered reparse point while ensuring directory.");
            }
            else if ((attrs & FileAttributeDirectory) == 0)
            {
                throw new IOException("Path segment is an existing file, not a directory.");
            }
        }
    }

    public IReadOnlyList<string> ListEntryNames(string directoryPath)
    {
        var norm = NormalizePath(directoryPath);
        if (HasReparsePointInPath(norm))
            throw new IOException("Refused to enumerate directory through a reparse point.");

        var attrs = GetFileAttributesW(norm);
        if (attrs == 0xFFFFFFFF)
            return [];
        if ((attrs & FileAttributeReparsePoint) != 0)
            throw new IOException("Refused to enumerate a reparse point.");
        if ((attrs & FileAttributeDirectory) == 0)
            throw new IOException("Path is not a directory.");

        if (!TryOpenVerifiedDirectory(norm, out var dirHandle, out var canonical))
        {
            if (GetFileAttributesW(norm) == 0xFFFFFFFF)
                return [];
            throw new IOException("Directory could not be verified without reparse points.");
        }

        using (dirHandle)
        {
            var opts = new EnumerationOptions
            {
                IgnoreInaccessible = false,
                RecurseSubdirectories = false,
                AttributesToSkip = 0,
                ReturnSpecialDirectories = false,
            };

            var names = new List<string>();
            foreach (var fullEntry in Directory.EnumerateFileSystemEntries(norm, "*", opts))
            {
                var name = Path.GetFileName(fullEntry);
                if (!string.IsNullOrEmpty(name))
                    names.Add(name);
            }

            if (!FinalPathMatches(dirHandle, canonical) || HasReparsePointInPathStatic(norm))
                throw new IOException("Directory path changed or became a reparse point during enumeration.");

            names.Sort(StringComparer.Ordinal);
            return names;
        }
    }

    public FileSnapshot StatAndHash(string path)
    {
        var norm = NormalizePath(path);
        var vol = GetVolumeId(norm);
        var attrs = GetFileAttributesW(norm);
        if (attrs == 0xFFFFFFFF)
            return new FileSnapshot(FsEntryKind.Missing, 0, vol, false, default, "");
        if ((attrs & FileAttributeReparsePoint) != 0)
            return new FileSnapshot(FsEntryKind.ReparsePoint, 0, vol, true, default, "");
        if ((attrs & FileAttributeDirectory) != 0)
            return new FileSnapshot(FsEntryKind.Directory, 0, vol, false, default, "");

        using var handle = OpenNoFollow(norm, GenericRead, FileShareRead, OpenExisting, 0);
        if (handle.IsInvalid)
            throw new IOException($"Could not open '{norm}' for read (Win32 {Marshal.GetLastWin32Error()}).");
        if (!TryReadHandleMetadata(handle, out var length, out var identity, out var isReparse, out var isDir))
            throw new IOException($"Could not read file metadata for '{norm}'.");
        if (isReparse) return new FileSnapshot(FsEntryKind.ReparsePoint, 0, vol, true, default, "");
        if (isDir) return new FileSnapshot(FsEntryKind.Directory, 0, vol, false, default, "");

        var hash = HashOpenHandle(handle);
        return new FileSnapshot(FsEntryKind.File, length, vol, false, identity, hash);
    }

    public bool TryReadAllBytesWithIdentity(string path, out byte[] data, out FileIdentity identity)
    {
        data = [];
        identity = default;
        var norm = NormalizePath(path);
        if (HasReparsePointInPath(norm))
            throw new IOException("Refused to read through a reparse point.");

        var attrs = GetFileAttributesW(norm);
        if (attrs == 0xFFFFFFFF) return false;
        if ((attrs & FileAttributeReparsePoint) != 0)
            throw new IOException("Refused to read reparse point.");
        if ((attrs & FileAttributeDirectory) != 0)
            throw new IOException("Expected a file, found a directory.");

        using var handle = OpenNoFollow(norm, GenericRead, FileShareRead, OpenExisting, 0);
        if (handle.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            if (err is 2 or 3) return false;
            throw new IOException($"Could not open file for read (Win32 {err}).");
        }
        if (!TryReadHandleMetadata(handle, out var length, out identity, out var isReparse, out var isDir))
            throw new IOException("Could not read file identity.");
        if (isReparse || isDir)
            throw new IOException("Target is not a regular file.");

        data = ReadAllFromHandle(handle, length);
        return true;
    }

    public bool WriteAllBytesAtomicConditional(string path, byte[] data, FileIdentity? expectedIdentity, out FileIdentity newIdentity)
    {
        ArgumentNullException.ThrowIfNull(data);
        newIdentity = default;
        var norm = NormalizePath(path);

        // Fail closed on conditional overwrite of an existing file (expectedIdentity != null):
        // Windows NTFS has no non-deprecated kernel primitive to atomically verify an existing file's
        // (FileId, WriteGeneration) across an overwrite replacement without a check-then-overwrite window.
        // Rather than weakening the IFileSystem identity/crash-recovery contract, refuse without modifying path.
        if (expectedIdentity is not null)
            return false;

        return TryPublishNewFile(norm, data, out newIdentity) && newIdentity.IsValid;
    }

    private bool TryPublishNewFile(string norm, byte[] data, out FileIdentity newIdentity, Func<bool>? beforePublish = null)
    {
        newIdentity = default;
        if (HasReparsePointInPath(norm)) return false;

        var parent = Path.GetDirectoryName(norm);
        var fileName = Path.GetFileName(norm);
        if (string.IsNullOrEmpty(parent) || !IsSafeSingleSegmentName(fileName)) return false;
        EnsureDirectory(parent);

        if (!TryOpenVerifiedDirectory(parent, out var parentHandle, out var canonicalParent))
            return false;

        using (parentHandle)
        {
            var tempName = ".revifox-new-" + Guid.NewGuid().ToString("N") + ".tmp";
            string createdFileId;
            if (!TryCreateFileRelative(parentHandle, tempName, GenericRead | GenericWrite | DeleteAccess | Synchronize,
                    shareAccess: 0, NtFileCreate, NtFileWriteThrough, out var tmp, out _))
                return false;

            using (tmp)
            {
                try
                {
                    if (data.Length > 0)
                        RandomAccess.Write(tmp, data, 0);
                    FlushFileOrThrow(tmp);
                    if (!TryReadHandleMetadata(tmp, out _, out var preId, out _, out _) || !preId.IsValid)
                    {
                        UnlinkByHandle(tmp);
                        return false;
                    }
                    createdFileId = preId.FileId;

                    BeforeMutation?.Invoke("cas-create-before-link");

                    if (!FinalPathMatches(parentHandle, canonicalParent) || HasReparsePointInPathStatic(norm))
                    {
                        UnlinkByHandle(tmp);
                        return false;
                    }

                    if (beforePublish is not null && !beforePublish())
                    {
                        UnlinkByHandle(tmp);
                        return false;
                    }

                    // Kernel-enforced non-overwriting link (Flags = 0 -> STATUS_OBJECT_NAME_COLLISION if fileName exists).
                    if (!TryRenameRelativeNoReplaceByHandle(tmp, parentHandle, fileName, out _))
                    {
                        UnlinkByHandle(tmp);
                        return false;
                    }
                }
                catch
                {
                    UnlinkByHandle(tmp);
                    return false;
                }
            }

            _ = TryReadSettledIdentityRelative(parentHandle, fileName, createdFileId, out newIdentity);
            return true;
        }
    }

    public ConditionalFsResult AtomicMoveIfIdentityMatches(string sourcePath, string destPath, FileIdentity expectedSource, string? expectedSha256Hex = null)
    {
        if (!expectedSource.IsValid) return new(false, default, "invalid expected source identity");
        var src = NormalizePath(sourcePath);
        var dst = NormalizePath(destPath);
        if (!string.Equals(GetVolumeId(src), GetVolumeId(dst), StringComparison.OrdinalIgnoreCase))
            return new(false, default, "cross-volume atomic move is not supported");
        if (HasReparsePointInPath(src) || HasReparsePointInPath(dst))
            return new(false, default, "reparse point detected in source or destination path");

        var srcParent = Path.GetDirectoryName(src);
        var srcName = Path.GetFileName(src);
        var dstParent = Path.GetDirectoryName(dst);
        var dstName = Path.GetFileName(dst);
        if (string.IsNullOrEmpty(srcParent) || !IsSafeSingleSegmentName(srcName)
            || string.IsNullOrEmpty(dstParent) || !IsSafeSingleSegmentName(dstName))
            return new(false, default, "invalid source or destination path");

        EnsureDirectory(dstParent);
        if (!TryOpenVerifiedDirectory(srcParent, out var srcParentHandle, out var canonicalSrcParent))
            return new(false, default, "source parent directory could not be verified");

        using (srcParentHandle)
        {
            if (!TryOpenVerifiedDirectory(dstParent, out var dstParentHandle, out var canonicalDstParent))
                return new(false, default, "destination parent directory could not be verified");

            using (dstParentHandle)
            {
                // Open source relative to verified srcParentHandle with FileShareRead ONLY (no write or delete sharing).
                string movedFileId;
                if (!TryCreateFileRelative(srcParentHandle, srcName, GenericRead | DeleteAccess | Synchronize,
                        FileShareRead, NtFileOpen, 0, out var handle, out var openStatus))
                    return new(false, default, $"source could not be opened (NTSTATUS 0x{openStatus:X8})");

                using (handle)
                {
                    if (!TryReadHandleMetadata(handle, out _, out var curId, out var isReparse, out var isDir) || isReparse || isDir)
                        return new(false, default, "source is not a regular file");
                    if (!FinalPathMatches(handle, CombineCanonical(canonicalSrcParent, srcName)))
                        return new(false, default, "source canonical path verification failed");
                    if (curId != expectedSource)
                        return new(false, default, "source identity mismatch");
                    if (expectedSha256Hex is not null && !string.Equals(HashOpenHandle(handle), expectedSha256Hex, StringComparison.OrdinalIgnoreCase))
                        return new(false, default, "source hash mismatch");

                    movedFileId = curId.FileId;

                    BeforeMutation?.Invoke("move-before-rename");

                    // Re-verify destination parent has not been moved/swapped to a junction before committing rename.
                    if (!FinalPathMatches(dstParentHandle, canonicalDstParent) || HasReparsePointInPathStatic(dst))
                        return new(false, default, "destination parent directory changed or became a reparse point before rename");

                    // Handle-bound NT rename directly into verified dstParentHandle with ReplaceIfExists = false.
                    if (!TryRenameRelativeNoReplaceByHandle(handle, dstParentHandle, dstName, out var ntStatus))
                        return new(false, default, ntStatus == StatusObjectNameCollision
                            ? "destination already exists"
                            : $"handle-bound rename failed (NTSTATUS 0x{ntStatus:X8})");
                }

                return TryReadSettledIdentityRelative(dstParentHandle, dstName, movedFileId, out var afterId)
                    ? new(true, afterId)
                    : new(false, default, "moved destination could not be verified after close");
            }
        }
    }

    public ConditionalFsResult AtomicReplaceIfIdentitiesMatch(
        string sourcePath,
        FileIdentity expectedSource,
        string destPath,
        FileIdentity expectedDest,
        string? expectedSourceSha256Hex = null)
    {
        // Honest fail-closed refusal (IFileSystem contract): Windows NTFS has no kernel syscall that atomically
        // verifies an arbitrary destination file's (FileId, WriteGeneration) at the moment of overwrite replacement.
        // Because the atomic destination-identity guarantee cannot be met on real Windows NTFS, refuse without mutating.
        _ = NormalizePath(sourcePath);
        _ = NormalizePath(destPath);
        _ = expectedSource;
        _ = expectedDest;
        _ = expectedSourceSha256Hex;
        return new(false, default,
            "Windows NTFS cannot atomically verify destination file identity across overwrite replacement; refusing overwrite to preserve existing destination data");
    }

    public CopyFileResult CopyFileIfSourceIdentityMatches(string sourcePath, FileIdentity expectedSource, string expectedSha256Hex, string destPath)
    {
        if (!expectedSource.IsValid) return new(false, default, 0, "", "invalid expected source identity");
        var src = NormalizePath(sourcePath);
        var dst = NormalizePath(destPath);
        if (HasReparsePointInPath(src) || HasReparsePointInPath(dst))
            return new(false, default, 0, "", "reparse point detected");

        var srcParent = Path.GetDirectoryName(src);
        var srcName = Path.GetFileName(src);
        var dstParent = Path.GetDirectoryName(dst);
        var dstName = Path.GetFileName(dst);
        if (string.IsNullOrEmpty(srcParent) || !IsSafeSingleSegmentName(srcName)
            || string.IsNullOrEmpty(dstParent) || !IsSafeSingleSegmentName(dstName))
            return new(false, default, 0, "", "invalid source or destination path");

        EnsureDirectory(dstParent);
        if (!TryOpenVerifiedDirectory(srcParent, out var srcParentHandle, out var canonicalSrcParent))
            return new(false, default, 0, "", "source parent directory could not be verified");

        using (srcParentHandle)
        {
            if (!TryOpenVerifiedDirectory(dstParent, out var dstParentHandle, out var canonicalDstParent))
                return new(false, default, 0, "", "destination parent directory could not be verified");

            using (dstParentHandle)
            {
                if (!TryCreateFileRelative(srcParentHandle, srcName, GenericRead | Synchronize,
                        FileShareRead, NtFileOpen, 0, out var srcHandle, out _))
                    return new(false, default, 0, "", "source could not be opened");

                using (srcHandle)
                {
                    if (!TryReadHandleMetadata(srcHandle, out var srcLen, out var curSrc, out var sr, out var sd) || sr || sd || curSrc != expectedSource)
                        return new(false, default, 0, "", "source identity mismatch");
                    if (!FinalPathMatches(srcHandle, CombineCanonical(canonicalSrcParent, srcName)))
                        return new(false, default, 0, "", "source canonical path verification failed");

                    BeforeMutation?.Invoke("copy-before-stage");

                    // Re-verify destination parent before creating staging file relative to dstParentHandle.
                    if (!FinalPathMatches(dstParentHandle, canonicalDstParent) || HasReparsePointInPathStatic(dst))
                        return new(false, default, 0, "", "destination parent directory changed or became a reparse point before staging");

                    var stageName = ".revifox-copy-" + Guid.NewGuid().ToString("N") + ".tmp";
                    string createdFileId;
                    long dstLen;
                    string sha;
                    if (!TryCreateFileRelative(dstParentHandle, stageName, GenericRead | GenericWrite | DeleteAccess | Synchronize,
                            shareAccess: 0, NtFileCreate, NtFileWriteThrough, out var dstHandle, out var stageStatus))
                        return new(false, default, 0, "", $"staging CREATE_NEW failed (NTSTATUS 0x{stageStatus:X8})");

                    using (dstHandle)
                    {
                        try
                        {
                            using var incHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                            var buf = new byte[65536];
                            long offset = 0;
                            while (offset < srcLen)
                            {
                                var read = RandomAccess.Read(srcHandle, buf, offset);
                                if (read <= 0) break;
                                incHash.AppendData(buf, 0, read);
                                RandomAccess.Write(dstHandle, buf.AsSpan(0, read), offset);
                                offset += read;
                            }
                            FlushFileOrThrow(dstHandle);
                            sha = Convert.ToHexStringLower(incHash.GetCurrentHash());
                            if (!string.Equals(sha, expectedSha256Hex, StringComparison.OrdinalIgnoreCase) || offset != srcLen)
                            {
                                UnlinkByHandle(dstHandle);
                                return new(false, default, 0, "", "copied content hash did not match expected source hash");
                            }
                            if (!TryReadHandleMetadata(dstHandle, out dstLen, out var preDstId, out _, out _) || !preDstId.IsValid)
                            {
                                UnlinkByHandle(dstHandle);
                                return new(false, default, 0, "", "could not read created file identity");
                            }
                            createdFileId = preDstId.FileId;

                            BeforeMutation?.Invoke("copy-before-link");

                            if (!FinalPathMatches(dstParentHandle, canonicalDstParent) || HasReparsePointInPathStatic(dst))
                            {
                                UnlinkByHandle(dstHandle);
                                return new(false, default, 0, "", "destination parent directory changed or became a reparse point before link");
                            }

                            if (!TryRenameRelativeNoReplaceByHandle(dstHandle, dstParentHandle, dstName, out var renameStatus))
                            {
                                UnlinkByHandle(dstHandle);
                                return new(false, default, 0, "", renameStatus == StatusObjectNameCollision
                                    ? "destination already exists"
                                    : $"could not link copied file to destination (NTSTATUS 0x{renameStatus:X8})");
                            }
                        }
                        catch (Exception ex)
                        {
                            UnlinkByHandle(dstHandle);
                            return new(false, default, 0, "", ex.Message);
                        }
                    }

                    return TryReadSettledIdentityRelative(dstParentHandle, dstName, createdFileId, out var settledId)
                        ? new(true, settledId, dstLen, sha)
                        : new(false, default, 0, "", "copied destination identity changed after close");
                }
            }
        }
    }

    public ConditionalFsResult DeleteFileIfIdentityMatches(string path, FileIdentity expectedIdentity, string? expectedSha256Hex = null)
    {
        if (!expectedIdentity.IsValid) return new(false, default, "invalid expected identity");
        var norm = NormalizePath(path);
        if (HasReparsePointInPath(norm)) return new(false, default, "reparse point detected");

        var parent = Path.GetDirectoryName(norm);
        var name = Path.GetFileName(norm);
        if (string.IsNullOrEmpty(parent) || !IsSafeSingleSegmentName(name))
            return new(false, default, "invalid path");
        if (!TryOpenVerifiedDirectory(parent, out var parentHandle, out var canonicalParent))
            return new(false, default, "parent directory could not be verified");

        using (parentHandle)
        {
            if (!TryCreateFileRelative(parentHandle, name, GenericRead | DeleteAccess | Synchronize,
                    FileShareRead, NtFileOpen, 0, out var handle, out var openStatus))
                return new(false, default, $"could not open file for delete (NTSTATUS 0x{openStatus:X8})");

            using (handle)
            {
                if (!TryReadHandleMetadata(handle, out _, out var curId, out var isReparse, out var isDir) || isReparse || isDir)
                    return new(false, default, "target is not a regular file");
                if (!FinalPathMatches(handle, CombineCanonical(canonicalParent, name)))
                    return new(false, default, "target canonical path verification failed");
                if (curId != expectedIdentity)
                    return new(false, default, "identity mismatch");
                if (expectedSha256Hex is not null && !string.Equals(HashOpenHandle(handle), expectedSha256Hex, StringComparison.OrdinalIgnoreCase))
                    return new(false, default, "hash mismatch");

                return UnlinkByHandle(handle)
                    ? new(true, default)
                    : new(false, default, $"handle unlink failed (Win32 {Marshal.GetLastWin32Error()})");
            }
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
        if (!expectedIdentity.IsValid) return new(false, default, "invalid expected identity");
        var norm = NormalizePath(path);
        var normReceipt = NormalizePath(receiptPath);
        if (HasReparsePointInPath(norm) || HasReparsePointInPath(normReceipt))
            return new(false, default, "reparse point detected");

        var parent = Path.GetDirectoryName(norm);
        var name = Path.GetFileName(norm);
        if (string.IsNullOrEmpty(parent) || !IsSafeSingleSegmentName(name))
            return new(false, default, "invalid path");
        if (!TryOpenVerifiedDirectory(parent, out var parentHandle, out var canonicalParent))
            return new(false, default, "parent directory could not be verified");

        using (parentHandle)
        {
            if (!TryCreateFileRelative(parentHandle, name, GenericRead | DeleteAccess | Synchronize,
                    FileShareRead, NtFileOpen, 0, out var handle, out var openStatus))
                return new(false, default, $"could not open target for purge (NTSTATUS 0x{openStatus:X8})");

            using (handle)
            {
                if (!TryReadHandleMetadata(handle, out var length, out var curId, out var isReparse, out var isDir) || isReparse || isDir)
                    return new(false, default, "target is not a regular file");
                if (!FinalPathMatches(handle, CombineCanonical(canonicalParent, name)))
                    return new(false, default, "target canonical path verification failed");
                if (curId != expectedIdentity || length != expectedSizeBytes)
                    return new(false, default, "identity or size mismatch");
                if (!string.Equals(HashOpenHandle(handle), expectedSha256Hex, StringComparison.OrdinalIgnoreCase))
                    return new(false, default, "hash mismatch");

                var dto = new DeletionReceiptDto(entryId, transactionId, norm, curId.FileId, curId.WriteGeneration, length, expectedSha256Hex);
                var receiptBytes = JsonSerializer.SerializeToUtf8Bytes(dto, ReceiptJsonContext.Default.DeletionReceiptDto);

                // Prepare and flush the unpublished receipt while the verified payload still exists.
                // Unlink before publishing so crash recovery never sees a receipt for a deletion that has yet to occur.
                return TryPublishNewFile(normReceipt, receiptBytes, out _, beforePublish: () => UnlinkByHandle(handle))
                    ? new(true, default)
                    : new(false, default, "could not complete deletion and publish its receipt");
            }
        }
    }

    public bool TryReadDeletionReceipt(string receiptPath, out DeletionReceipt? receipt)
    {
        receipt = null;
        try
        {
            if (!TryReadAllBytesWithIdentity(receiptPath, out var data, out _)) return false;
            var dto = JsonSerializer.Deserialize(data, ReceiptJsonContext.Default.DeletionReceiptDto);
            if (dto is null) return false;
            receipt = new DeletionReceipt(
                dto.EntryId,
                dto.TransactionId,
                dto.TargetPath,
                new FileIdentity(dto.FileId, dto.WriteGeneration),
                dto.VerifiedSizeBytes,
                dto.VerifiedSha256Hex);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public bool TryDeleteDeletionReceipt(string receiptPath)
    {
        try
        {
            var norm = NormalizePath(receiptPath);
            if (HasReparsePointInPath(norm)) return false;
            using var handle = OpenNoFollow(norm, DeleteAccess | FileReadAttributes, FileShareRead, OpenExisting, 0);
            if (handle.IsInvalid) return false;
            if (!TryReadHandleMetadata(handle, out _, out _, out var isReparse, out var isDir) || isReparse || isDir)
                return false;
            return UnlinkByHandle(handle);
        }
        catch
        {
            return false;
        }
    }

    public bool TryAcquireTransactionLease(string lockPath, out IDisposable? lease)
    {
        lease = null;
        var norm = NormalizePath(lockPath);
        if (HasReparsePointInPath(norm)) return false;
        var parent = Path.GetDirectoryName(norm);
        if (!string.IsNullOrEmpty(parent)) EnsureDirectory(parent);

        // Non-shared OS handle (dwShareMode = 0) with FILE_FLAG_DELETE_ON_CLOSE: kernel enforces exclusivity and releases on crash.
        var handle = OpenNoFollow(norm, GenericRead | GenericWrite, shareMode: 0, OpenAlways, FileFlagDeleteOnClose);
        if (handle.IsInvalid)
        {
            handle.Dispose();
            return false;
        }
        lease = new HandleLease(handle);
        return true;
    }

    public ConditionalFsResult DeleteFileIfIdentityAndPeerMatch(
        string deletePath,
        FileIdentity expectedDeleteIdentity,
        string? expectedDeleteSha256Hex,
        string peerPath,
        FileIdentity expectedPeerIdentity,
        string expectedPeerSha256Hex)
    {
        if (!expectedDeleteIdentity.IsValid || !expectedPeerIdentity.IsValid)
            return new(false, default, "invalid expected identity");
        var del = NormalizePath(deletePath);
        var peer = NormalizePath(peerPath);
        if (HasReparsePointInPath(del) || HasReparsePointInPath(peer))
            return new(false, default, "reparse point detected");

        // Hold BOTH handles simultaneously (FILE_SHARE_READ, no write/delete sharing) so peer cannot be altered while deleting target.
        using var peerHandle = OpenNoFollow(peer, GenericRead, FileShareRead, OpenExisting, 0);
        if (peerHandle.IsInvalid) return new(false, default, "peer copy could not be opened");
        if (!TryReadHandleMetadata(peerHandle, out _, out var curPeer, out var pr, out var pd) || pr || pd || curPeer != expectedPeerIdentity)
            // The refusal stands; the detail says which part moved, so an intermittent mismatch can be diagnosed.
            return new(false, default, $"peer copy identity mismatch (file id {(curPeer.FileId == expectedPeerIdentity.FileId ? "same" : "differs")}, write generation {expectedPeerIdentity.WriteGeneration} then {curPeer.WriteGeneration})");
        if (!string.Equals(HashOpenHandle(peerHandle), expectedPeerSha256Hex, StringComparison.OrdinalIgnoreCase))
            return new(false, default, "peer copy hash mismatch");

        using var delHandle = OpenNoFollow(del, GenericRead | DeleteAccess, FileShareRead, OpenExisting, 0);
        if (delHandle.IsInvalid) return new(false, default, "target copy could not be opened");
        if (!TryReadHandleMetadata(delHandle, out _, out var curDel, out var dr, out var dd) || dr || dd || curDel != expectedDeleteIdentity)
            return new(false, default, "target identity mismatch");
        if (expectedDeleteSha256Hex is not null && !string.Equals(HashOpenHandle(delHandle), expectedDeleteSha256Hex, StringComparison.OrdinalIgnoreCase))
            return new(false, default, "target hash mismatch");

        return UnlinkByHandle(delHandle)
            ? new(true, default)
            : new(false, default, $"handle unlink failed (Win32 {Marshal.GetLastWin32Error()})");
    }

    // ------------------------------------------------------------ NT & Win32 handle helpers

    private sealed class HandleLease(SafeFileHandle handle) : IDisposable
    {
        public void Dispose() => handle.Dispose();
    }

    private static bool IsSafeSingleSegmentName(string? name) =>
        !string.IsNullOrEmpty(name)
        && name is not "." and not ".."
        && !name.Contains('\\')
        && !name.Contains('/')
        && !name.Contains(':')
        && !name.Contains('\0');

    private static SafeFileHandle OpenNoFollow(string path, uint desiredAccess, uint shareMode, uint creationDisposition, uint extraFlags) =>
        CreateFileW(path, desiredAccess, shareMode, IntPtr.Zero, creationDisposition, FileAttributeNormal | FileFlagOpenReparsePoint | extraFlags, IntPtr.Zero);

    private static bool TryOpenVerifiedDirectory(string dirPath, out SafeFileHandle dirHandle, out string canonicalDir)
    {
        dirHandle = new SafeFileHandle(IntPtr.Zero, ownsHandle: true);
        canonicalDir = "";
        if (HasReparsePointInPathStatic(dirPath)) return false;

        // Open WITHOUT FileShareDelete so the Windows NT kernel pins this directory and all ancestor directories
        // against rename/delete/junction-swap for the entire lifetime of the handle through the mutation syscall.
        var h = CreateFileW(
            dirPath,
            FileListDirectory | FileAddFile | FileTraverse | FileReadAttributes | Synchronize,
            FileShareRead | FileShareWrite,
            IntPtr.Zero,
            OpenExisting,
            FileFlagOpenReparsePoint | FileFlagBackupSemantics,
            IntPtr.Zero);
        if (h.IsInvalid)
        {
            h.Dispose();
            return false;
        }

        if (!GetFileInformationByHandle(h, out var info)
            || (info.FileAttributes & FileAttributeReparsePoint) != 0
            || (info.FileAttributes & FileAttributeDirectory) == 0)
        {
            h.Dispose();
            return false;
        }

        var finalPath = GetFinalPathFromHandle(h);
        var expected = @"\\?\" + dirPath.TrimEnd('\\');
        if (dirPath.Length == 3 && dirPath[1] == ':' && dirPath[2] == '\\') expected = @"\\?\" + dirPath;
        if (finalPath is null || !string.Equals(finalPath.TrimEnd('\\'), expected.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            h.Dispose();
            return false;
        }

        dirHandle = h;
        canonicalDir = finalPath;
        return true;
    }

    private static bool TryCreateFileRelative(
        SafeFileHandle rootDirHandle,
        string singleSegmentName,
        uint desiredAccess,
        uint shareAccess,
        uint ntCreateDisposition,
        uint extraCreateOptions,
        out SafeFileHandle fileHandle,
        out int ntStatus)
    {
        fileHandle = new SafeFileHandle(IntPtr.Zero, ownsHandle: true);
        ntStatus = StatusNotSupported;
        if (!IsSafeSingleSegmentName(singleSegmentName)) return false;

        var nameBytes = Encoding.Unicode.GetBytes(singleSegmentName);
        var nameBuf = Marshal.AllocHGlobal(nameBytes.Length + 2);
        var unicodeStrBuf = Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeString>());
        try
        {
            Marshal.Copy(nameBytes, 0, nameBuf, nameBytes.Length);
            Marshal.WriteInt16(nameBuf, nameBytes.Length, 0);

            var ustr = new UnicodeString
            {
                Length = checked((ushort)nameBytes.Length),
                MaximumLength = checked((ushort)(nameBytes.Length + 2)),
                Buffer = nameBuf,
            };
            Marshal.StructureToPtr(ustr, unicodeStrBuf, fDeleteOld: false);

            var oa = new ObjectAttributes
            {
                Length = Marshal.SizeOf<ObjectAttributes>(),
                RootDirectory = rootDirHandle.DangerousGetHandle(),
                ObjectName = unicodeStrBuf,
                Attributes = ObjCaseInsensitive,
                SecurityDescriptor = IntPtr.Zero,
                SecurityQualityOfService = IntPtr.Zero,
            };

            uint options = NtFileOpenReparsePoint | NtFileNonDirectoryFile | NtFileSynchronousIoNonAlert | extraCreateOptions;
            ntStatus = NtCreateFile(
                out var h,
                desiredAccess,
                ref oa,
                out _,
                IntPtr.Zero,
                FileAttributeNormal,
                shareAccess,
                ntCreateDisposition,
                options,
                IntPtr.Zero,
                0);

            if (ntStatus == StatusSuccess && !h.IsInvalid)
            {
                fileHandle = h;
                return true;
            }
            h.Dispose();
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(unicodeStrBuf);
            Marshal.FreeHGlobal(nameBuf);
        }
    }

    private static bool TryRenameRelativeNoReplaceByHandle(
        SafeFileHandle fileHandle,
        SafeFileHandle destParentDirHandle,
        string singleSegmentDestName,
        out int ntStatus)
    {
        ntStatus = StatusNotSupported;
        if (!IsSafeSingleSegmentName(singleSegmentDestName)) return false;

        var nameBytes = Encoding.Unicode.GetBytes(singleSegmentDestName);
        var headerSize = IntPtr.Size * 2 + 4; // Flags/ReplaceIfExists (0, padded to IntPtr.Size) + RootDirectory (IntPtr.Size) + FileNameLength (4)
        var totalSize = headerSize + nameBytes.Length + 2;
        var buffer = Marshal.AllocHGlobal(totalSize);
        try
        {
            for (var i = 0; i < totalSize; i++) Marshal.WriteByte(buffer, i, 0);
            // Flags = 0 (ReplaceIfExists = false): NTFS atomically fails with STATUS_OBJECT_NAME_COLLISION if destination exists.
            Marshal.WriteIntPtr(buffer, IntPtr.Size, destParentDirHandle.DangerousGetHandle());
            Marshal.WriteInt32(buffer, IntPtr.Size * 2, nameBytes.Length);
            Marshal.Copy(nameBytes, 0, IntPtr.Add(buffer, headerSize), nameBytes.Length);

            ntStatus = NtSetInformationFile(fileHandle, out _, buffer, (uint)totalSize, NtFileRenameInformationEx);
            if (ntStatus == StatusSuccess)
                return true;

            if (ntStatus is StatusInvalidInfoClass or StatusNotSupported)
            {
                ntStatus = NtSetInformationFile(fileHandle, out _, buffer, (uint)totalSize, NtFileRenameInformation);
                return ntStatus == StatusSuccess;
            }

            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool TryReadSettledIdentityRelative(SafeFileHandle parentHandle, string singleSegmentName, string expectedFileId, out FileIdentity identity)
    {
        identity = default;
        if (!TryCreateFileRelative(parentHandle, singleSegmentName, FileReadAttributes | Synchronize,
                FileShareRead | FileShareDelete, NtFileOpen, 0, out var settled, out _))
            return false;
        using (settled)
        {
            if (!TryReadHandleMetadata(settled, out _, out var id, out var isReparse, out var isDir)
                || isReparse || isDir || !id.IsValid)
                return false;
            if (!string.Equals(id.FileId, expectedFileId, StringComparison.Ordinal))
                return false;
            identity = id;
            return true;
        }
    }

    private static bool HasReparsePointInPathStatic(string norm)
    {
        if (norm.Length <= 3) return false;
        var parts = norm[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var current = norm[..3];
        foreach (var part in parts)
        {
            current = current.EndsWith('\\') ? current + part : current + "\\" + part;
            var attrs = GetFileAttributesW(current);
            if (attrs == 0xFFFFFFFF) continue;
            if ((attrs & FileAttributeReparsePoint) != 0) return true;
        }
        return false;
    }

    private static string CombineCanonical(string canonicalDir, string fileName) =>
        canonicalDir.EndsWith('\\') ? canonicalDir + fileName : canonicalDir + "\\" + fileName;

    private static bool FinalPathMatches(SafeFileHandle handle, string expectedCanonicalPath)
    {
        var actual = GetFinalPathFromHandle(handle);
        return actual is not null && string.Equals(actual.TrimEnd('\\'), expectedCanonicalPath.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
    }

    private static string? GetFinalPathFromHandle(SafeFileHandle handle)
    {
        var sb = new StringBuilder(512);
        var len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
        if (len == 0) return null;
        if (len >= sb.Capacity)
        {
            sb.EnsureCapacity((int)len + 1);
            len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
            if (len == 0 || len >= sb.Capacity) return null;
        }
        return sb.ToString(0, (int)len);
    }

    private static bool TryReadHandleMetadata(SafeFileHandle handle, out long length, out FileIdentity identity, out bool isReparse, out bool isDirectory)
    {
        length = 0;
        identity = default;
        isReparse = false;
        isDirectory = false;

        if (!GetFileInformationByHandle(handle, out var info)) return false;
        isReparse = (info.FileAttributes & FileAttributeReparsePoint) != 0;
        isDirectory = (info.FileAttributes & FileAttributeDirectory) != 0;
        length = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;

        if (!HasStableFileIdFilesystem(handle))
            return true; // identity stays default (IsValid == false -> fail closed)

        long changeGen = TryReadNtfsUsn(handle);
        if (changeGen <= 0 && GetFileInformationByHandleEx(handle, FileBasicInfoClass, out FileBasicInfo basic, (uint)Marshal.SizeOf<FileBasicInfo>()))
            changeGen = basic.ChangeTime > 0 ? basic.ChangeTime : basic.LastWriteTime;
        if (changeGen <= 0)
            changeGen = ((long)info.LastWriteTime.High << 32) | info.LastWriteTime.Low;
        if (changeGen <= 0) changeGen = 1;

        var fileId = $"{info.VolumeSerialNumber:X8}:{info.FileIndexHigh:X8}{info.FileIndexLow:X8}";
        identity = new FileIdentity(fileId, changeGen);
        return true;
    }

    private static long TryReadNtfsUsn(SafeFileHandle handle)
    {
        var outBuf = new byte[1024];
        if (!DeviceIoControl(handle, FsctlReadFileUsnData, IntPtr.Zero, 0, outBuf, (uint)outBuf.Length, out var returned, IntPtr.Zero) || returned < 32)
            return 0;
        var majorVersion = BitConverter.ToUInt16(outBuf, 4);
        if (majorVersion == 2 && returned >= 32)
            return BitConverter.ToInt64(outBuf, 24);
        if (majorVersion == 3 && returned >= 48)
            return BitConverter.ToInt64(outBuf, 40);
        return 0;
    }

    private static bool HasStableFileIdFilesystem(SafeFileHandle handle)
    {
        var fsName = new StringBuilder(64);
        if (!GetVolumeInformationByHandleW(handle, null, 0, out _, out _, out _, fsName, (uint)fsName.Capacity))
            return false;
        var name = fsName.ToString();
        return string.Equals(name, "NTFS", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "ReFS", StringComparison.OrdinalIgnoreCase);
    }

    private static byte[] ReadAllFromHandle(SafeFileHandle handle, long length)
    {
        if (length <= 0) return [];
        if (length > 64L * 1024 * 1024) throw new IOException("File exceeds maximum in-memory read size.");
        var result = new byte[(int)length];
        var offset = 0;
        while (offset < result.Length)
        {
            var n = RandomAccess.Read(handle, result.AsSpan(offset), offset);
            if (n <= 0) break;
            offset += n;
        }
        return offset == result.Length ? result : result[..offset];
    }

    private static string HashOpenHandle(SafeFileHandle handle)
    {
        using var inc = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[65536];
        long offset = 0;
        while (true)
        {
            var n = RandomAccess.Read(handle, buf, offset);
            if (n <= 0) break;
            inc.AppendData(buf, 0, n);
            offset += n;
        }
        return Convert.ToHexStringLower(inc.GetCurrentHash());
    }

    private void FlushFileOrThrow(SafeFileHandle handle)
    {
        if (!FlushFile(handle))
            throw new IOException($"Flushing staged file failed (Win32 {Marshal.GetLastPInvokeError()}).");
    }

    internal static bool UnlinkByHandle(SafeFileHandle handle)
    {
        var ex = new FileDispositionInfoEx { Flags = FileDispositionDelete | FileDispositionPosixSemantics };
        if (SetFileInformationByHandle(handle, FileDispositionInfoExClass, ref ex, (uint)Marshal.SizeOf<FileDispositionInfoEx>()))
            return true;
        var basic = new FileDispositionInfo { DeleteFile = 1 };
        return SetFileInformationByHandle(handle, FileDispositionInfoClass, ref basic, (uint)Marshal.SizeOf<FileDispositionInfo>());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock
    {
        public IntPtr Status;
        public IntPtr Information;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime { public uint Low; public uint High; }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public FileTime CreationTime;
        public FileTime LastAccessTime;
        public FileTime LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileBasicInfo
    {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileDispositionInfo { public byte DeleteFile; }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileDispositionInfoEx { public uint Flags; }

#pragma warning disable SYSLIB1054
    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NtCreateFile(
        out SafeFileHandle fileHandle,
        uint desiredAccess,
        ref ObjectAttributes objectAttributes,
        out IoStatusBlock ioStatusBlock,
        IntPtr allocationSize,
        uint fileAttributes,
        uint shareAccess,
        uint createDisposition,
        uint createOptions,
        IntPtr eaBuffer,
        uint eaLength);

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NtSetInformationFile(
        SafeFileHandle fileHandle,
        out IoStatusBlock ioStatusBlock,
        IntPtr fileInformation,
        uint length,
        int fileInformationClass);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(
        string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFileAttributesW(string fileName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleFileInformation info);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out FileBasicInfo info, uint size);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint maxChars, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationByHandleW(
        SafeFileHandle handle, StringBuilder? volumeName, uint volumeNameSize, out uint serialNumber,
        out uint maxComponentLen, out uint fsFlags, StringBuilder fsName, uint fsNameSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, ref FileDispositionInfoEx info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, ref FileDispositionInfo info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device, uint ioControlCode, IntPtr inBuffer, uint inBufferSize,
        [Out] byte[] outBuffer, uint outBufferSize, out uint bytesReturned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FlushFileBuffers(SafeFileHandle handle);
#pragma warning restore SYSLIB1054
}
