using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Revifox.Ipc.Server;

/// <summary>
/// The real identity lookup: client PID from the pipe handle, then that process's token user, session and image path. Nothing from the
/// message is used. Needs no impersonation (which only works after a read). A failure anywhere returns null = refused.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsCallerIdentityProvider : ICallerIdentityProvider
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;

    public CallerIdentity? Identify(NamedPipeServerStream connected)
    {
        try
        {
            if (!GetNamedPipeClientProcessId(connected.SafePipeHandle.DangerousGetHandle(), out var pid) || pid == 0) return null;
            if (!ProcessIdToSessionId(pid, out var session)) return null;
            var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (process == IntPtr.Zero) return null;
            try
            {
                if (!OpenProcessToken(process, TokenQuery, out var token)) return null;
                string? sid;
                try
                {
                    using var identity = new WindowsIdentity(token);
                    sid = identity.User?.Value;
                }
                finally { CloseHandle(token); }

                var buffer = new char[1024];
                var size = (uint)buffer.Length;
                if (sid is null || !QueryFullProcessImageName(process, 0, ref buffer[0], ref size) || size == 0) return null;
                return new CallerIdentity(pid, sid, (int)session, new string(buffer, 0, (int)size));
            }
            finally { CloseHandle(process); }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or UnauthorizedAccessException or IOException or ObjectDisposedException)
        {
            return null;
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

    [LibraryImport("kernel32.dll", SetLastError = true, EntryPoint = "QueryFullProcessImageNameW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageName(IntPtr process, uint flags, ref char exeName, ref uint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}
