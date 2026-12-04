using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Revifox.Core;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

/// <summary>
/// Production <see cref="IEngineDataDirectory"/> backed by the admin-only ProgramData engine folder
/// (<c>%ProgramData%\Revifox\engine</c>, spec §17, threat T6).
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
