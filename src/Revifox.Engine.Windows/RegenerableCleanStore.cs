using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
namespace Revifox.Engine.Windows;

// Note: only TempSystem is used since the legacy engine was removed; the other members keep the old walker working until it is trimmed.
public enum RegenerableLocation { TempSystem, WuDownloadCache, WindowsErrorReports, ThumbnailCache, DeliveryOptimizationCache }

public sealed record RegenerableCleanResult(
    bool Succeeded,
    long BytesDeleted,
    int FilesDeleted,
    int ReparsePointsSkipped,
    int LockedSkipped,
    string Detail = "",
    bool Cancelled = false,
    bool LimitReached = false)
{
    public bool Partial => Cancelled || LimitReached || ReparsePointsSkipped > 0 || LockedSkipped > 0;
}

public interface IRegenerableCleanStore
{
    bool IsAvailable(RegenerableLocation location, out string? skipReason);
    long MeasureBytes(RegenerableLocation location);
    RegenerableCleanResult Clean(RegenerableLocation location);
    RegenerableCleanResult CleanBounded(RegenerableLocation location, CancellationToken cancellationToken) => Clean(location);
}

/// <summary>
/// Reparse-point-safe, handle-based regenerable location cleaner.
/// Resolves ONLY the five engine-defined <see cref="RegenerableLocation"/> enum members (never accepts catalog paths),
/// skips <see cref="RegenerableLocation.WuDownloadCache"/> while a Windows Update is pending, refuses symlinks/junctions/mount points
/// via <c>FILE_FLAG_OPEN_REPARSE_POINT</c>, verifies <c>GetFinalPathNameByHandleW</c> stays strictly under the intended root,
/// and deletes regular files strictly by open handle via <c>SetFileInformationByHandle</c>.
/// </summary>
public sealed partial class WindowsRegenerableCleanStore : IRegenerableCleanStore
{
    [GeneratedRegex(@"^thumbcache_[A-Za-z0-9_]+\.db\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ThumbnailCacheFileNamePattern();

    /// <summary>Explicit allow-list for <see cref="RegenerableLocation.ThumbnailCache"/> under Explorer: top-level <c>thumbcache_*.db</c> files only.</summary>
    public static bool IsAllowedThumbnailCacheFileName(string? fileName) =>
        !string.IsNullOrEmpty(fileName) && ThumbnailCacheFileNamePattern().IsMatch(fileName);
    private const uint DeleteAccess = 0x00010000;
    private const uint FileReadAttributes = 0x0080;
    private const uint FileShareRead = 0x00000001;
    private const uint OpenExisting = 3;
    private const uint FileAttributeReparsePoint = 0x0400;
    private const uint FileAttributeDirectory = 0x0010;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const int FileDispositionInfoClass = 4;
    private const int FileDispositionInfoExClass = 21;
    private const uint FileDispositionDelete = 0x00000001;
    private const uint FileDispositionPosixSemantics = 0x00000002;

    public const int DefaultMaxEntries = 50_000;

    private readonly Func<RegenerableLocation, string?> _resolver;
    private readonly Func<bool> _wuPendingCheck;
    private readonly int _maxEntries;

    public WindowsRegenerableCleanStore(
        Func<RegenerableLocation, string?>? resolver = null,
        Func<bool>? wuPendingCheck = null,
        int maxEntries = DefaultMaxEntries)
    {
        _resolver = resolver ?? ResolveDefaultPath;
        _wuPendingCheck = wuPendingCheck ?? IsWindowsUpdatePending;
        _maxEntries = maxEntries > 0 ? maxEntries : DefaultMaxEntries;
    }

    public bool IsAvailable(RegenerableLocation location, out string? skipReason)
    {
        skipReason = null;
        if (!Enum.IsDefined(location)) { skipReason = "unknown regenerable location"; return false; }
        if (location == RegenerableLocation.WuDownloadCache && _wuPendingCheck())
        {
            skipReason = "Windows Update is pending; download cache is skipped";
            return false;
        }
        var root = _resolver(location);
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
        {
            skipReason = "location directory does not exist";
            return false;
        }
        if (IsReparsePointPath(root))
        {
            skipReason = "location root is a reparse point; refused";
            return false;
        }
        return true;
    }

    public long MeasureBytes(RegenerableLocation location)
    {
        if (!IsAvailable(location, out _)) return 0;
        var root = _resolver(location)!;
        var canonicalRoot = GetCanonicalFinalPath(root, isDirectory: true);
        if (canonicalRoot is null) return 0;
        return Walk(location, root, canonicalRoot, delete: false, _maxEntries, CancellationToken.None).BytesDeleted;
    }

    public RegenerableCleanResult Clean(RegenerableLocation location) =>
        CleanBounded(location, CancellationToken.None);

    public RegenerableCleanResult CleanBounded(RegenerableLocation location, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
            return new(true, 0, 0, 0, 0, "cancelled before execution", Cancelled: true);
        if (!IsAvailable(location, out var skip))
            return new(false, 0, 0, 0, 0, skip ?? "unavailable");
        var root = _resolver(location)!;
        var canonicalRoot = GetCanonicalFinalPath(root, isDirectory: true);
        if (canonicalRoot is null)
            return new(false, 0, 0, 0, 0, "could not verify canonical root handle");
        return Walk(location, root, canonicalRoot, delete: true, _maxEntries, cancellationToken);
    }

    private static RegenerableCleanResult Walk(
        RegenerableLocation location,
        string dirPath,
        string canonicalRoot,
        bool delete,
        int maxEntries,
        CancellationToken ct,
        TimeSpan minAge = default)
    {
        var youngerThan = DateTime.UtcNow - minAge;
        var rootPrefix = canonicalRoot.EndsWith('\\') ? canonicalRoot : canonicalRoot + "\\";
        var thumbnailOnly = location == RegenerableLocation.ThumbnailCache;
        long bytes = 0;
        int files = 0, reparseSkipped = 0, lockedSkipped = 0, inspected = 0;
        bool cancelled = false, limitReached = false;

        var pendingDirs = new Stack<string>();
        pendingDirs.Push(dirPath);

        while (pendingDirs.Count > 0)
        {
            if (ct.IsCancellationRequested) { cancelled = true; break; }
            if (inspected >= maxEntries) { limitReached = true; break; }
            var current = pendingDirs.Pop();
            if (IsReparsePointPath(current)) { reparseSkipped++; continue; }
            var currentFinal = GetCanonicalFinalPath(current, isDirectory: true);
            if (currentFinal is null || (!string.Equals(currentFinal, canonicalRoot, StringComparison.OrdinalIgnoreCase)
                && !currentFinal.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)))
            {
                reparseSkipped++;
                continue;
            }

            IEnumerable<string> entries;
            try { entries = Directory.EnumerateFileSystemEntries(current); }
            catch { lockedSkipped++; continue; }

            foreach (var entry in entries)
            {
                if (ct.IsCancellationRequested) { cancelled = true; break; }
                if (inspected >= maxEntries) { limitReached = true; break; }
                inspected++;
                uint attrs = GetFileAttributesW(entry);
                if (attrs == 0xFFFFFFFF) { lockedSkipped++; continue; }
                if ((attrs & FileAttributeReparsePoint) != 0) { reparseSkipped++; continue; }
                if ((attrs & FileAttributeDirectory) != 0)
                {
                    // ThumbnailCache cleans ONLY explicitly allowed top-level thumbcache_*.db files; never recurse into subdirectories.
                    if (!thumbnailOnly) pendingDirs.Push(entry);
                    continue;
                }

                if (thumbnailOnly && !IsAllowedThumbnailCacheFileName(Path.GetFileName(entry)))
                    continue;

                // Regular file: open strictly by handle with FILE_FLAG_OPEN_REPARSE_POINT and verify final path stays inside canonicalRoot.
                var desiredAccess = delete ? (FileReadAttributes | DeleteAccess) : FileReadAttributes;
                using var handle = CreateFileW(entry, desiredAccess, FileShareRead, IntPtr.Zero, OpenExisting, FileFlagOpenReparsePoint, IntPtr.Zero);
                if (handle.IsInvalid) { lockedSkipped++; continue; }

                if (!GetFileInformationByHandle(handle, out var info)) { lockedSkipped++; continue; }
                if ((info.FileAttributes & FileAttributeReparsePoint) != 0 || (info.FileAttributes & FileAttributeDirectory) != 0)
                {
                    reparseSkipped++;
                    continue;
                }

                // Recently touched files may belong to a running app or installer: leave them (and their age is read from the handle we already hold, so it cannot be swapped).
                if (minAge > TimeSpan.Zero && NewestStamp(info) > youngerThan) continue;

                var finalPath = GetFinalPathFromHandle(handle);
                if (finalPath is null || !finalPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    reparseSkipped++;
                    continue;
                }

                if (thumbnailOnly)
                {
                    var relative = finalPath[rootPrefix.Length..];
                    if (relative.Contains('\\') || !IsAllowedThumbnailCacheFileName(relative))
                        continue;
                }

                var size = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
                if (!delete)
                {
                    bytes += size;
                    files++;
                    continue;
                }

                if (UnlinkByHandle(handle))
                {
                    bytes += size;
                    files++;
                }
                else
                {
                    lockedSkipped++;
                }
            }
        }

        var detail = cancelled
            ? "partial: cancelled during cleanup"
            : limitReached
                ? $"partial: entry bound ({maxEntries}) reached"
                : lockedSkipped > 0 || reparseSkipped > 0
                    ? $"partial: {lockedSkipped} locked, {reparseSkipped} reparse skipped"
                    : "";
        return new(true, bytes, files, reparseSkipped, lockedSkipped, detail, cancelled, limitReached);
    }

    /// <summary>
    /// Deletes (or, with <paramref name="delete"/> false, measures) the regular files under <paramref name="root"/> that were last written at least
    /// <paramref name="minAge"/> ago, by handle, never following junctions or symlinks, and never leaving the root. Files in use are skipped.
    /// </summary>
    // Note: bounded to 1,000,000 entries per call, so a huge tree is cleaned over several runs; raise it if that is ever too slow.
    internal static RegenerableCleanResult CleanTree(string root, TimeSpan minAge, bool delete)
    {
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root) || IsReparsePointPath(root))
            return new(false, 0, 0, 0, 0, "root missing or a reparse point");
        var canonicalRoot = GetCanonicalFinalPath(root, isDirectory: true);
        if (canonicalRoot is null) return new(false, 0, 0, 0, 0, "could not verify canonical root handle");
        var result = Walk(RegenerableLocation.TempSystem, root, canonicalRoot, delete, 1_000_000, CancellationToken.None, minAge);
        if (delete) RemoveEmptyDirectories(root, canonicalRoot, minAge);
        return result;
    }

    private static void RemoveEmptyDirectories(string root, string canonicalRoot, TimeSpan minAge)
    {
        var rootPrefix = canonicalRoot.EndsWith('\\') ? canonicalRoot : canonicalRoot + "\\";
        var cutoff = DateTime.UtcNow - minAge;
        var opts = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
        try
        {
            foreach (var dir in Directory.EnumerateDirectories(root, "*", opts).OrderByDescending(d => d.Length))
            {
                // Non-recursive RemoveDirectory fails on a non-empty directory, and on a junction it would only remove the link itself.
                try
                {
                    if (IsReparsePointPath(dir) || Directory.GetLastWriteTimeUtc(dir) > cutoff) continue;
                    var final = GetCanonicalFinalPath(dir, isDirectory: true);
                    if (final is null || !final.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)) continue;
                    Directory.Delete(dir, recursive: false);
                }
                catch { /* not empty, in use or gone */ }
            }
        }
        catch { /* inaccessible root */ }
    }

    private static DateTime NewestStamp(ByHandleFileInformation info)
    {
        static DateTime Of(FileTime t) => DateTime.FromFileTimeUtc((long)(((ulong)t.High << 32) | t.Low));
        var write = Of(info.LastWriteTime);
        var created = Of(info.CreationTime);
        return write > created ? write : created;
    }

    private static bool UnlinkByHandle(SafeFileHandle handle)
    {
        var ex = new FileDispositionInfoEx { Flags = FileDispositionDelete | FileDispositionPosixSemantics };
        if (SetFileInformationByHandle(handle, FileDispositionInfoExClass, ref ex, (uint)Marshal.SizeOf<FileDispositionInfoEx>()))
            return true;
        var basic = new FileDispositionInfo { DeleteFile = 1 };
        return SetFileInformationByHandle(handle, FileDispositionInfoClass, ref basic, (uint)Marshal.SizeOf<FileDispositionInfo>());
    }

    internal static bool IsReparsePointPath(string path)
    {
        var attrs = GetFileAttributesW(path);
        return attrs != 0xFFFFFFFF && (attrs & FileAttributeReparsePoint) != 0;
    }

    internal static string? GetCanonicalFinalPath(string path, bool isDirectory)
    {
        var flags = FileFlagOpenReparsePoint | (isDirectory ? FileFlagBackupSemantics : 0);
        using var handle = CreateFileW(path, FileReadAttributes, FileShareRead, IntPtr.Zero, OpenExisting, flags, IntPtr.Zero);
        if (handle.IsInvalid) return null;
        if (!GetFileInformationByHandle(handle, out var info)) return null;
        if ((info.FileAttributes & FileAttributeReparsePoint) != 0) return null;
        return GetFinalPathFromHandle(handle);
    }

    internal static string? StartupFileFingerprint(string path)
    {
        const uint genericRead = 0x80000000;
        using var handle = CreateFileW(path, genericRead, FileShareRead, IntPtr.Zero, OpenExisting, FileFlagOpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid || !GetFileInformationByHandle(handle, out var info)
            || (info.FileAttributes & (FileAttributeReparsePoint | FileAttributeDirectory)) != 0
            || info.NumberOfLinks != 1 || info.FileSizeHigh != 0 || info.FileSizeLow is 0 or > 1048576
            || !string.Equals(GetFinalPathFromHandle(handle), @"\\?\" + path, StringComparison.OrdinalIgnoreCase))
            return null;
        using var stream = new FileStream(handle, FileAccess.Read);
        var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(stream));
        return FormattableString.Invariant($"{info.VolumeSerialNumber}:{info.FileIndexHigh}:{info.FileIndexLow}:{hash}");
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

    public static string? ResolveDefaultPath(RegenerableLocation location)
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        return location switch
        {
            RegenerableLocation.TempSystem => string.IsNullOrEmpty(winDir) ? null : Path.Combine(winDir, "Temp"),
            RegenerableLocation.WuDownloadCache => string.IsNullOrEmpty(winDir) ? null : Path.Combine(winDir, @"SoftwareDistribution\Download"),
            RegenerableLocation.WindowsErrorReports => string.IsNullOrEmpty(progData) ? null : Path.Combine(progData, @"Microsoft\Windows\WER\ReportArchive"),
            RegenerableLocation.ThumbnailCache => string.IsNullOrEmpty(localApp) ? null : Path.Combine(localApp, @"Microsoft\Windows\Explorer"),
            RegenerableLocation.DeliveryOptimizationCache => string.IsNullOrEmpty(winDir) ? null : Path.Combine(winDir, @"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"),
            _ => null,
        };
    }

    public static bool IsWindowsUpdatePending()
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var wu = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", false);
            if (wu is not null) return true;
            using var cbs = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", false);
            if (cbs is not null) return true;
            return false;
        }
        catch
        {
            return true; // fail closed: treat unreadable pending status as pending
        }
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
    private struct FileDispositionInfo { public byte DeleteFile; }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileDispositionInfoEx { public uint Flags; }

#pragma warning disable SYSLIB1054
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

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint maxChars, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, ref FileDispositionInfoEx info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, ref FileDispositionInfo info, uint size);
#pragma warning restore SYSLIB1054
}
