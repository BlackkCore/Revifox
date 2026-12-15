using System.Collections;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Revifox.Windows.Security;

/// <summary>OS-level file object identity returned by <c>GetFileInformationByHandle</c>.</summary>
public readonly record struct FileObjectIdentity(
    uint VolumeSerialNumber,
    uint FileIndexHigh,
    uint FileIndexLow,
    uint NumberOfLinks,
    uint FileAttributes,
    long FileSize)
{
    private const uint FileAttributeReparsePoint = 0x00000400;

    public bool IsReparsePoint => (FileAttributes & FileAttributeReparsePoint) != 0;
    public bool HasSingleHardLink => NumberOfLinks == 1;

    public bool SameObjectAs(FileObjectIdentity other) =>
        VolumeSerialNumber == other.VolumeSerialNumber
        && FileIndexHigh == other.FileIndexHigh
        && FileIndexLow == other.FileIndexLow;
}

public sealed record ActivationAuditResult(bool IsSafe, IReadOnlyList<string> Violations)
{
    public static ActivationAuditResult Safe { get; } = new(true, []);
}

/// <summary>
/// Pre-Main runtime activation and OS file-identity hardening.
/// Detects hostile .NET/CLR startup hooks, profilers, additional-deps and probing overrides,
/// and inspects exact NTFS/ReFS file identities and hardlink counts via Win32 handles.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class PreMainActivationGuard
{
    /// <summary>
    /// Environment variables capable of injecting managed/native code or altering runtime resolution before managed Main executes.
    /// Any non-empty value in a privileged host, setup action, or verifier process must fail closed.
    /// </summary>
    public static readonly IReadOnlyList<string> ForbiddenActivationVariables =
    [
        "DOTNET_STARTUP_HOOKS",
        "COMPLUS_StartupHooks",
        "CORECLR_ENABLE_PROFILING",
        "CORECLR_PROFILER",
        "CORECLR_PROFILER_PATH",
        "CORECLR_PROFILER_PATH_64",
        "CORECLR_PROFILER_PATH_32",
        "COR_ENABLE_PROFILING",
        "COR_PROFILER",
        "COR_PROFILER_PATH",
        "COR_PROFILER_PATH_64",
        "COR_PROFILER_PATH_32",
        "DOTNET_ADDITIONAL_DEPS",
        "DOTNET_SHARED_STORE",
        "DOTNET_MULTILEVEL_LOOKUP",
        "DOTNET_ROOT",
        "DOTNET_ROOT_X64",
        "DOTNET_ROOT_ARM64",
        "DOTNET_ROLL_FORWARD",
        "DOTNET_ROLL_FORWARD_ON_NO_CANDIDATE_FX",
        "DEVPATH",
        "APPDOMAIN_MANAGER_ASM",
        "APPDOMAIN_MANAGER_TYPE",
    ];

    /// <summary>Audits process (or supplied test) environment variables for pre-Main code-injection or probing overrides.</summary>
    public static ActivationAuditResult AuditEnvironment(IReadOnlyDictionary<string, string?>? environment = null)
    {
        var violations = new List<string>();
        if (environment is not null)
        {
            foreach (var kvp in environment)
            {
                if (!string.IsNullOrEmpty(kvp.Value) && IsForbiddenVariable(kvp.Key))
                    violations.Add($"Forbidden pre-Main runtime activation variable '{kvp.Key}' is set.");
            }
        }
        else
        {
            foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
            {
                if (entry.Key is string key && entry.Value is string val && !string.IsNullOrEmpty(val) && IsForbiddenVariable(key))
                    violations.Add($"Forbidden pre-Main runtime activation variable '{key}' is set.");
            }
        }

        return violations.Count == 0 ? ActivationAuditResult.Safe : new ActivationAuditResult(false, violations);
    }

    /// <summary>Strips every forbidden pre-Main activation variable from a child process's environment block.</summary>
    public static void SanitizeChildEnvironment(ProcessStartInfo startInfo)
    {
        ArgumentNullException.ThrowIfNull(startInfo);
        var toRemove = startInfo.Environment.Keys.Where(IsForbiddenVariable).ToList();
        foreach (var key in toRemove)
            startInfo.Environment.Remove(key);
    }

    public static bool IsForbiddenVariable(string name)
    {
        foreach (var forbidden in ForbiddenActivationVariables)
        {
            if (string.Equals(name, forbidden, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>Reads the OS-level <see cref="FileObjectIdentity"/> from an already-open handle without reopening by path.</summary>
    public static bool TryGetFileIdentity(SafeFileHandle handle, out FileObjectIdentity identity, out string error)
    {
        identity = default;
        error = "";
        if (handle is null || handle.IsInvalid || handle.IsClosed)
        {
            error = "File handle is invalid or closed.";
            return false;
        }

        if (!GetFileInformationByHandle(handle, out var info))
        {
            error = $"GetFileInformationByHandle failed with Win32 error {Marshal.GetLastWin32Error()}.";
            return false;
        }

        var size = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
        identity = new FileObjectIdentity(
            info.VolumeSerialNumber,
            info.FileIndexHigh,
            info.FileIndexLow,
            info.NumberOfLinks,
            info.FileAttributes,
            size);
        return true;
    }

    /// <summary>Opens <paramref name="filePath"/> read-only without following reparse points and inspects its OS file identity.</summary>
    public static bool TryInspectFileIdentity(string filePath, out FileObjectIdentity identity, out string error)
    {
        identity = default;
        error = "";
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            error = "File does not exist.";
            return false;
        }
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(filePath).IsCompliant)
        {
            error = "File path traverses or targets a reparse point.";
            return false;
        }

        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            return TryGetFileIdentity(fs.SafeFileHandle, out identity, out error);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = "Unable to inspect file identity: " + ex.Message;
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint LowDateTime;
        public uint HighDateTime;
    }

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

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation lpFileInformation);
}
