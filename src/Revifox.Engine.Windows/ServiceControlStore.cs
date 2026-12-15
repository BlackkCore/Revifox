using Revifox.Core;
using System.Runtime.InteropServices;

namespace Revifox.Engine.Windows;

/// <summary>Windows Update repair: stops the update service, moves its download cache aside and starts the service again.</summary>
public static class WindowsServiceControlStore
{
    private const uint ScManagerConnect = 0x0001;

    private static (bool IsOk, string Reason) Fail(string reason) => (false, reason);

    internal static (bool IsOk, string Reason) ResetWindowsUpdateDownloadCache()
    {
        const uint stopped = 1, running = 4;
        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero) return Fail(RuntimeText.T("svc.scm", "Cannot open Service Control Manager."));
        try
        {
            var service = OpenServiceW(scm, "wuauserv", 0x0004 | 0x0010 | 0x0020); // QUERY_STATUS, START, STOP
            if (service == IntPtr.Zero) return Fail(RuntimeText.T("svc.wuOpen", "Cannot open the Windows Update service."));
            try
            {
                if (!QueryServiceStatus(service, out var status) || status.CurrentState is not (stopped or running))
                    return Fail(RuntimeText.T("svc.wuBusy", "Windows Update service is transitioning. Retry when it is idle."));

                var windows = Path.GetDirectoryName(Environment.SystemDirectory)!;
                var parent = Path.Combine(windows, "SoftwareDistribution");
                var cache = Path.Combine(parent, "Download");
                try
                {
                    if (!Directory.Exists(cache)) return Fail(RuntimeText.T("svc.noCache", "Windows Update has no download cache to reset."));
                    if (new[] { windows, parent, cache }.Any(path => File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)))
                        return Fail(RuntimeText.T("svc.redirected", "Windows Update cache uses a redirected path."));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Fail(RuntimeText.T("svc.inspect", "Windows Update cache could not be inspected."));
                }

                var wasRunning = status.CurrentState == running;
                var stopRequested = false;
                var restarted = true;
                var result = (IsOk: true, Reason: "");
                try
                {
                    if (wasRunning) stopRequested = ControlService(service, 1, out _);
                    if (wasRunning && !stopRequested || !WaitForService(service, stopped))
                        result = Fail(RuntimeText.T("svc.stop", "Windows Update service could not be stopped."));
                    else
                        Directory.Move(cache, Path.Combine(parent, "Download.Revifox-" + Guid.NewGuid().ToString("N")));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    result = Fail(RuntimeText.T("svc.move", "Windows Update download cache could not be moved."));
                }
                finally
                {
                    if (stopRequested)
                    {
                        var stoppedNow = WaitForService(service, stopped);
                        restarted = stoppedNow && (StartServiceW(service, 0, IntPtr.Zero) || Marshal.GetLastWin32Error() == 1056)
                            && WaitForService(service, running);
                    }
                }
                return restarted ? result : Fail(RuntimeText.T("svc.restart", "Windows Update service could not be restarted."));
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(scm); }
    }

    private static bool WaitForService(IntPtr service, uint desiredState)
    {
        var deadline = System.Diagnostics.Stopwatch.StartNew();
        do
        {
            if (!QueryServiceStatus(service, out var status)) return false;
            if (status.CurrentState == desiredState) return true;
            Thread.Sleep(150);
        } while (deadline.Elapsed < TimeSpan.FromSeconds(15));
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeServiceStatus
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
    }


#pragma warning disable SYSLIB1054
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenServiceW(IntPtr scManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr service, out NativeServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(IntPtr service, uint control, out NativeServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceW(IntPtr service, uint argumentCount, IntPtr arguments);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
#pragma warning restore SYSLIB1054
}
