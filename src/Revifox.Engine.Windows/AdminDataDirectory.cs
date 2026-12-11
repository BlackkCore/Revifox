using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Revifox.Core;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

/// <summary>
/// Production <see cref="IEngineDataDirectory"/> backed by the admin-only ProgramData engine folder
/// (<c>%ProgramData%\Revifox\engine</c>).
/// Verifies reparse-point safety and optional strict <see cref="AclProfile.AdminOnlyEngine"/> DACL,
/// and manages a 32-byte HMAC-SHA256 journal key protected with machine-scoped Windows DPAPI.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AdminDataDirectory : IEngineDataDirectory
{
    private static readonly byte[] JournalKeyEntropy = Encoding.UTF8.GetBytes("Revifox.ChangeJournal.MacKey.v1");

    private readonly string _root;
    private readonly bool _enforceAdminAcl;

    public AdminDataDirectory(string? rootDirectory = null, bool enforceAdminAcl = true)
    {
        _root = Path.GetFullPath(rootDirectory ?? AppPaths.DefaultEngineDataDirectory);
        _enforceAdminAcl = enforceAdminAcl;
    }

    public string RootPath => _root;
    public bool EnforcesAdminAcl => _enforceAdminAcl;

    /// <summary>Ensures the directory exists with the expected protection and returns the validated full path of a plain file name.</summary>
    public string GetFilePath(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName)
            || fileName is "." or ".."
            || fileName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0
            || fileName.IndexOfAny(['\\', '/', ':']) >= 0)
        {
            throw new ArgumentException("File name must be a single plain file name.", nameof(fileName));
        }

        EnsureSecureDirectory();

        var full = Path.Combine(_root, fileName);
        if (!AppPaths.IsPathUnderRoot(full, _root))
            throw new UnauthorizedAccessException("Resolved file path escapes the engine data directory.");
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(full).IsCompliant)
            throw new UnauthorizedAccessException("Refusing to access a reparse point inside the engine data directory.");

        return full;
    }

    /// <summary>Verifies an existing regular file under this directory is not a reparse point or multi-link hardlink alias.</summary>
    public static void VerifyRegularFileNoHardlink(string fullPath)
    {
        if (!PreMainActivationGuard.TryInspectFileIdentity(fullPath, out var id, out var err)
            || id.IsReparsePoint || !id.HasSingleHardLink)
        {
            throw new UnauthorizedAccessException("Refusing file with unsafe link/reparse identity: " + err);
        }
    }

    /// <summary>Creates (if absent) and verifies the engine data directory against reparse points and (when enabled) administrator ownership and the protected DACLs of it and its parent.</summary>
    public void EnsureSecureDirectory()
    {
        if (!_enforceAdminAcl)
        {
            var reparse = DirectoryAclGuard.VerifyNoReparsePointsInPath(_root);
            if (!reparse.IsCompliant)
                throw new UnauthorizedAccessException("Engine data directory path contains a reparse point: " + string.Join("; ", reparse.Violations));
            Directory.CreateDirectory(_root);
            return;
        }

        // The folder above counts too: whoever owns it can rename the engine folder away and put another in its place.
        var refused = DirectoryAclGuard.RequireAdminDirectory(Path.GetDirectoryName(_root)!, AclProfile.ExportReadOnly)
            ?? DirectoryAclGuard.RequireAdminDirectory(_root, AclProfile.AdminOnlyEngine);
        if (refused is not null)
            throw new UnauthorizedAccessException("Engine data directory refused: " + refused);
    }

    /// <summary>
    /// Loads (or creates on first run) the 32-byte HMAC-SHA256 journal MAC key stored in <c>journal.key</c>,
    /// encrypted at rest with machine-scoped Windows DPAPI (<c>CRYPTPROTECT_LOCAL_MACHINE</c>).
    /// </summary>
    public byte[] GetOrCreateJournalMacKey()
    {
        var keyPath = GetFilePath(AppPaths.JournalMacKeyFileName);
        if (File.Exists(keyPath))
        {
            VerifyRegularFileNoHardlink(keyPath);
            var blob = File.ReadAllBytes(keyPath);
            var key = UnprotectMachineBytes(blob, JournalKeyEntropy);
            if (key.Length < ChangeJournal.MinMacKeyBytes)
                throw new JournalTamperedException("stored journal MAC key has invalid length");
            return key;
        }

        var fresh = RandomNumberGenerator.GetBytes(ChangeJournal.MinMacKeyBytes);
        var protectedBlob = ProtectMachineBytes(fresh, JournalKeyEntropy);
        using (var fs = new FileStream(keyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            fs.Write(protectedBlob);
            fs.Flush(flushToDisk: true);
        }
        return fresh;
    }

    /// <summary>Opens the change journal in this directory with mandatory HMAC-SHA256 authentication.</summary>
    public ChangeJournal OpenAuthenticatedJournal(TimeProvider? time = null)
    {
        var key = GetOrCreateJournalMacKey();
        try
        {
            return ChangeJournal.Open(this, time, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public const string DefaultJournalBackupFileName = "journal.backup.db";

    /// <summary>
    /// Creates an authenticated, downgrade-protected backup of the live change journal inside this protected directory.
    /// Refuses to overwrite an intact newer backup with a lower <see cref="ChangeJournal.HeadSeq"/> and verifies the written backup
    /// with the same MAC key before returning.
    /// </summary>
    public bool CreateVerifiedJournalBackup(ChangeJournal liveJournal, string backupFileName = DefaultJournalBackupFileName)
    {
        ArgumentNullException.ThrowIfNull(liveJournal);
        var liveIntegrity = liveJournal.Recheck();
        if (!liveIntegrity.Ok)
            throw new JournalTamperedException(liveIntegrity.Reason);

        var sourcePath = GetFilePath(ChangeJournal.FileName);
        var backupPath = GetFilePath(backupFileName);
        var tmpPath = GetFilePath(backupFileName + ".tmp");
        if (File.Exists(backupPath))
        {
            VerifyRegularFileNoHardlink(backupPath);
            var existingHead = TryInspectBackupHeadSeq(backupPath);
            if (existingHead.HasValue && existingHead.Value > liveJournal.HeadSeq)
                throw new InvalidOperationException($"Refusing downgrade journal backup: existing backup head {existingHead.Value} exceeds live head {liveJournal.HeadSeq}.");
        }

        var key = GetOrCreateJournalMacKey();
        try
        {
            // Use SQLite online backup API so WAL-mode contents are captured atomically and consistently.
            using (var srcConn = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = sourcePath, Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadOnly, Pooling = false }.ToString()))
            using (var dstConn = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = tmpPath, Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString()))
            {
                srcConn.Open();
                dstConn.Open();
                srcConn.BackupDatabase(dstConn);
            }

            // Re-open the temp backup and authenticate it with the exact MAC key before replacing the live backup file.
            using (var verifyDir = new SingleFileJournalDirectory(tmpPath))
            using (var verifyJournal = ChangeJournal.Open(verifyDir, null, key))
            {
                if (!verifyJournal.Integrity.Ok || verifyJournal.HeadSeq != liveJournal.HeadSeq)
                    throw new JournalTamperedException("Journal backup failed post-write MAC verification.");
            }

            File.Move(tmpPath, backupPath, overwrite: true);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch (IOException) { }
        }
    }

    /// <summary>Verifies an existing authenticated journal backup using this directory's DPAPI-protected MAC key.</summary>
    public IntegrityResult VerifyJournalBackup(string backupFileName = DefaultJournalBackupFileName)
    {
        var backupPath = GetFilePath(backupFileName);
        if (!File.Exists(backupPath))
            return new IntegrityResult(false, "Journal backup does not exist.");

        VerifyRegularFileNoHardlink(backupPath);
        var key = GetOrCreateJournalMacKey();
        try
        {
            using var dir = new SingleFileJournalDirectory(backupPath);
            using var j = ChangeJournal.Open(dir, null, key);
            return j.Integrity;
        }
        catch (JournalTamperedException ex)
        {
            return new IntegrityResult(false, ex.Reason);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private long? TryInspectBackupHeadSeq(string backupPath)
    {
        var key = GetOrCreateJournalMacKey();
        try
        {
            using var dir = new SingleFileJournalDirectory(backupPath);
            using var j = ChangeJournal.Open(dir, null, key);
            return j.Integrity.Ok ? j.HeadSeq : null;
        }
        catch (JournalTamperedException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private sealed class SingleFileJournalDirectory(string journalPath) : IEngineDataDirectory, IDisposable
    {
        public string GetFilePath(string fileName) =>
            string.Equals(fileName, ChangeJournal.FileName, StringComparison.OrdinalIgnoreCase)
                ? journalPath
                : journalPath + "." + fileName;

        public void Dispose() { }
    }

    internal static byte[] ProtectMachineBytes(byte[] plain, byte[] entropy)
    {
        const uint CryptProtectLocalMachine = 0x04;
        const uint CryptProtectUiForbidden = 0x01;

        var inBlob = AllocBlob(plain);
        var entropyBlob = AllocBlob(entropy);
        var outBlob = default(DataBlob);
        try
        {
            if (!CryptProtectData(ref inBlob, null, ref entropyBlob, nint.Zero, nint.Zero,
                CryptProtectLocalMachine | CryptProtectUiForbidden, out outBlob))
            {
                throw new CryptographicException($"CryptProtectData failed with Win32 error {Marshal.GetLastWin32Error()}.");
            }
            var result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, result.Length);
            return result;
        }
        finally
        {
            FreeBlob(ref inBlob);
            FreeBlob(ref entropyBlob);
            if (outBlob.pbData != nint.Zero) LocalFree(outBlob.pbData);
        }
    }

    internal static byte[] UnprotectMachineBytes(byte[] encrypted, byte[] entropy)
    {
        const uint CryptProtectUiForbidden = 0x01;

        var inBlob = AllocBlob(encrypted);
        var entropyBlob = AllocBlob(entropy);
        var outBlob = default(DataBlob);
        try
        {
            if (!CryptUnprotectData(ref inBlob, nint.Zero, ref entropyBlob, nint.Zero, nint.Zero,
                CryptProtectUiForbidden, out outBlob))
            {
                throw new JournalTamperedException($"stored journal MAC key could not be decrypted (Win32 error {Marshal.GetLastWin32Error()})");
            }
            var result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, result.Length);
            return result;
        }
        finally
        {
            FreeBlob(ref inBlob);
            FreeBlob(ref entropyBlob);
            if (outBlob.pbData != nint.Zero) LocalFree(outBlob.pbData);
        }
    }

    private static DataBlob AllocBlob(byte[] bytes)
    {
        var ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return new DataBlob { cbData = bytes.Length, pbData = ptr };
    }

    private static void FreeBlob(ref DataBlob blob)
    {
        if (blob.pbData != nint.Zero)
        {
            Marshal.FreeHGlobal(blob.pbData);
            blob.pbData = nint.Zero;
            blob.cbData = 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public nint pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        ref DataBlob pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        nint ppszDataDescr,
        ref DataBlob pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint LocalFree(nint hMem);
}
