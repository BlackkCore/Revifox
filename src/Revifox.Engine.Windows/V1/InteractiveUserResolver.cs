using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace Revifox.Engine.Windows.V1;

/// <summary>
/// Information about the real interactive logged-in Windows user on the active console session,
/// distinct from the elevated Administrator account when a standard user elevates via UAC.
/// </summary>
public sealed record InteractiveUserInfo(
    string Sid,
    string ProfilePath,
    string CurrentProcessSid,
    bool IsSameAsProcessUser,
    int ActiveSessionId);

/// <summary>
/// Resolves the interactive desktop user so per-user registry writes and user-scoped WinGet operations
/// always target the logged-in user's profile instead of the Administrator account.
/// </summary>
public static partial class InteractiveUserResolver
{
    public static InteractiveUserInfo Resolve()
    {
        var currentSid = WindowsIdentity.GetCurrent().User?.Value ?? "";
        var currentProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var activeSessionId = unchecked((int)WTSGetActiveConsoleSessionId());

        if (activeSessionId >= 0 && TryResolveShellUserSid(activeSessionId, out var shellSid) && !string.IsNullOrEmpty(shellSid))
        {
            var same = string.Equals(shellSid, currentSid, StringComparison.OrdinalIgnoreCase);
            var profile = same ? currentProfile : (ReadProfilePath(shellSid) ?? currentProfile);
            return new InteractiveUserInfo(shellSid, profile, currentSid, same, activeSessionId);
        }

        return new InteractiveUserInfo(currentSid, currentProfile, currentSid, IsSameAsProcessUser: true, activeSessionId);
    }

    /// <summary>
    /// Opens the base registry hive for <paramref name="hive"/>. When <paramref name="hive"/> is HKCU and the
    /// interactive logged-in user differs from the elevated process user, transparently opens HKU\&lt;SID&gt;.
    /// </summary>
    public static RegistryKey? OpenSubKey(string hive, string subPath, bool writable, InteractiveUserInfo? user = null)
    {
        var info = user ?? Resolve();
        if (string.Equals(hive, "HKLM", StringComparison.OrdinalIgnoreCase))
            return OpenOrCreate(Registry.LocalMachine, subPath, writable);

        if (string.Equals(hive, "HKU", StringComparison.OrdinalIgnoreCase))
            return OpenOrCreate(Registry.Users, subPath, writable);

        if (string.Equals(hive, "HKCU", StringComparison.OrdinalIgnoreCase))
        {
            if (!info.IsSameAsProcessUser && !string.IsNullOrWhiteSpace(info.Sid))
            {
                var fullPath = string.IsNullOrEmpty(subPath) ? info.Sid : $"{info.Sid}\\{subPath}";
                return OpenOrCreate(Registry.Users, fullPath, writable);
            }
            return OpenOrCreate(Registry.CurrentUser, subPath, writable);
        }

        return null;
    }

    /// <summary>Opens an existing subkey for writing without creating missing keys (safe for deleting values).</summary>
    public static RegistryKey? OpenSubKeyExistingWritable(string hive, string subPath, InteractiveUserInfo? user = null)
    {
        var info = user ?? Resolve();
        if (string.Equals(hive, "HKLM", StringComparison.OrdinalIgnoreCase))
            return Registry.LocalMachine.OpenSubKey(subPath, writable: true);

        if (string.Equals(hive, "HKU", StringComparison.OrdinalIgnoreCase))
            return Registry.Users.OpenSubKey(subPath, writable: true);

        if (string.Equals(hive, "HKCU", StringComparison.OrdinalIgnoreCase))
        {
            if (!info.IsSameAsProcessUser && !string.IsNullOrWhiteSpace(info.Sid))
            {
                var fullPath = string.IsNullOrEmpty(subPath) ? info.Sid : $"{info.Sid}\\{subPath}";
                return Registry.Users.OpenSubKey(fullPath, writable: true);
            }
            return Registry.CurrentUser.OpenSubKey(subPath, writable: true);
        }

        return null;
    }

    /// <summary>Opens a read-only subkey without creating missing keys.</summary>
    public static RegistryKey? OpenSubKeyReadOnly(string hive, string subPath, InteractiveUserInfo? user = null)
    {
        var info = user ?? Resolve();
        try
        {
            if (string.Equals(hive, "HKLM", StringComparison.OrdinalIgnoreCase))
                return Registry.LocalMachine.OpenSubKey(subPath, writable: false);

            if (string.Equals(hive, "HKU", StringComparison.OrdinalIgnoreCase))
                return Registry.Users.OpenSubKey(subPath, writable: false);

            if (string.Equals(hive, "HKCU", StringComparison.OrdinalIgnoreCase))
            {
                if (!info.IsSameAsProcessUser && !string.IsNullOrWhiteSpace(info.Sid))
                {
                    var fullPath = string.IsNullOrEmpty(subPath) ? info.Sid : $"{info.Sid}\\{subPath}";
                    return Registry.Users.OpenSubKey(fullPath, writable: false);
                }
                return Registry.CurrentUser.OpenSubKey(subPath, writable: false);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return null;
        }
        return null;
    }

    public static void DeleteSubKeyTreeSafe(string hive, string subPath, InteractiveUserInfo? user = null)
    {
        var info = user ?? Resolve();
        try
        {
            if (string.Equals(hive, "HKLM", StringComparison.OrdinalIgnoreCase))
                Registry.LocalMachine.DeleteSubKeyTree(subPath, throwOnMissingSubKey: false);
            else if (string.Equals(hive, "HKU", StringComparison.OrdinalIgnoreCase))
                Registry.Users.DeleteSubKeyTree(subPath, throwOnMissingSubKey: false);
            else if (string.Equals(hive, "HKCU", StringComparison.OrdinalIgnoreCase))
            {
                if (!info.IsSameAsProcessUser && !string.IsNullOrWhiteSpace(info.Sid))
                    Registry.Users.DeleteSubKeyTree($"{info.Sid}\\{subPath}", throwOnMissingSubKey: false);
                else
                    Registry.CurrentUser.DeleteSubKeyTree(subPath, throwOnMissingSubKey: false);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException or ArgumentException)
        {
            // Best-effort removal when key does not exist or is locked.
        }
    }

    private static RegistryKey? OpenOrCreate(RegistryKey root, string subPath, bool writable)
    {
        return writable ? root.CreateSubKey(subPath, writable: true) : root.OpenSubKey(subPath, writable: false);
    }

    public static string? ReadProfilePath(string sid)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}", writable: false);
            var raw = key?.GetValue("ProfileImagePath") as string;
            return string.IsNullOrWhiteSpace(raw) ? null : Environment.ExpandEnvironmentVariables(raw);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return null;
        }
    }

    private static bool TryResolveShellUserSid(int sessionId, out string? sid)
    {
        sid = null;
        Process[] explorers;
        try { explorers = Process.GetProcessesByName("explorer"); }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { return false; }

        foreach (var proc in explorers)
        {
            using (proc)
            {
                try
                {
                    if (proc.SessionId != sessionId) continue;
                    if (!OpenProcessToken(proc.Handle, TokenQuery, out var tokenHandle)) continue;
                    try
                    {
                        using var identity = new WindowsIdentity(tokenHandle);
                        if (identity.User?.Value is { Length: > 0 } value)
                        {
                            sid = value;
                            return true;
                        }
                    }
                    finally { CloseHandle(tokenHandle); }
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException)
                {
                    // Try next explorer instance if any.
                }
            }
        }
        return false;
    }

    private const uint TokenQuery = 0x0008;

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll")]
    private static partial uint WTSGetActiveConsoleSessionId();

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}
