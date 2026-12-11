using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Revifox.Ipc.Server;

/// <summary>
/// OS-backed endpoint identity lookup for both server-side client authentication and client-side server authentication.
/// Reads client/server PID from the live pipe handle, opens the process handle, and extracts creation time, token SID,
/// logon authentication ID (LUID), elevation state, network-logon presence, Windows session, and full image path.
/// Nothing from any IPC message is trusted. Any failure returns null (fail closed).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsCallerIdentityProvider : ICallerIdentityProvider, IServerIdentityProvider
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;
    private const int TokenStatisticsClass = 10;
    private const int TokenElevationClass = 20;
    private static readonly SecurityIdentifier NetworkSid = new(WellKnownSidType.NetworkSid, null);

    public CallerIdentity? Identify(NamedPipeServerStream connected)
    {
        try
        {
            var handle = connected.SafePipeHandle.DangerousGetHandle();
            if (!GetNamedPipeClientProcessId(handle, out var pid) || pid == 0) return null;
            return InspectProcess(pid);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or UnauthorizedAccessException or IOException or ObjectDisposedException)
        {
            return null;
        }
    }

    public CallerIdentity? IdentifyServer(NamedPipeClientStream connected)
    {
        try
        {
            var handle = connected.SafePipeHandle.DangerousGetHandle();
            if (!GetNamedPipeServerProcessId(handle, out var pid) || pid == 0) return null;
            return InspectProcess(pid);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or UnauthorizedAccessException or IOException or ObjectDisposedException)
        {
            return null;
        }
    }

    private static CallerIdentity? InspectProcess(uint pid)
    {
        if (!ProcessIdToSessionId(pid, out var session)) return null;
        var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process == IntPtr.Zero) return null;
        try
        {
            long creationFileTime = 0;
            if (GetProcessTimes(process, out var ct, out _, out _, out _))
                creationFileTime = ((long)ct.HighDateTime << 32) | ct.LowDateTime;

            if (!OpenProcessToken(process, TokenQuery, out var token)) return null;
            string? sid;
            string? logonId;
            bool isRemote = false;
            bool isElevated;
            try
            {
                using var identity = new WindowsIdentity(token);
                sid = identity.User?.Value;
                if (identity.Groups is not null)
                {
                    foreach (var group in identity.Groups)
                    {
                        if (group.Equals(NetworkSid)) { isRemote = true; break; }
                    }
                }
                logonId = ReadLogonIdHex(token);
                isElevated = ReadIsElevated(token);
            }
            finally { CloseHandle(token); }

            var buffer = new char[1024];
            var size = (uint)buffer.Length;
            if (sid is null || !QueryFullProcessImageName(process, 0, ref buffer[0], ref size) || size == 0) return null;
            return new CallerIdentity(
                pid,
                sid,
                (int)session,
                new string(buffer, 0, (int)size),
                creationFileTime,
                logonId,
                isRemote,
                isElevated);
        }
        finally { CloseHandle(process); }
    }

    private static unsafe string? ReadLogonIdHex(IntPtr token)
    {
        TokenStatistics stats = default;
        if (!GetTokenInformation(token, TokenStatisticsClass, &stats, (uint)sizeof(TokenStatistics), out _))
            return null;
        var combined = ((ulong)(uint)stats.AuthenticationId.HighPart << 32) | stats.AuthenticationId.LowPart;
        return combined.ToString("x16", CultureInfo.InvariantCulture);
    }

    private static unsafe bool ReadIsElevated(IntPtr token)
    {
        uint elevated = 0;
        return GetTokenInformation(token, TokenElevationClass, &elevated, sizeof(uint), out _) && elevated != 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint LowDateTime;
        public uint HighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenStatistics
    {
        public Luid TokenId;
        public Luid AuthenticationId;
        public long ExpirationTime;
        public uint TokenType;
        public uint ImpersonationLevel;
        public uint DynamicCharged;
        public uint DynamicAvailable;
        public uint GroupCount;
        public uint PrivilegeCount;
        public Luid ModifiedId;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(IntPtr pipe, out uint serverProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(IntPtr process, out FileTime creationTime, out FileTime exitTime, out FileTime kernelTime, out FileTime userTime);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetTokenInformation(IntPtr token, int tokenInformationClass, void* tokenInformation, uint tokenInformationLength, out uint returnLength);

    [LibraryImport("kernel32.dll", SetLastError = true, EntryPoint = "QueryFullProcessImageNameW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageName(IntPtr process, uint flags, ref char exeName, ref uint size);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}
