using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Revifox.Catalog;

namespace Revifox.Engine.Windows;

public sealed record ServiceObservation(
    bool Exists,
    ServiceStartType? StartType,
    string BinaryPath,
    bool PublisherIsMicrosoft,
    bool PolicyControlled,
    string Fingerprint,
    string Detail = "");

public interface IServiceHandle : IDisposable
{
    ServiceObservation Query();
    AdapterResult SetStartType(ServiceStartType startType);
}

public interface IServiceControlStore
{
    ServiceObservation? Probe(string serviceName);
    IServiceHandle? OpenForWrite(string serviceName, out string error);
}

/// <summary>
/// Handle-bound Windows Service Control Manager (SCM) store using <c>advapi32.dll</c> (<c>OpenSCManagerW</c>, <c>OpenServiceW</c>,
/// <c>QueryServiceConfigW</c>, <c>QueryServiceConfig2W</c>, <c>ChangeServiceConfigW</c>, <c>ChangeServiceConfig2W</c>).
/// Refuses protected security targets (ENGINE-MUST 3) and determines Microsoft publisher from the real service binary path (ENGINE-MUST 2).
/// </summary>
public sealed class WindowsServiceControlStore : IServiceControlStore
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceChangeConfig = 0x0002;
    private const uint ServiceNoChange = 0xFFFFFFFF;
    private const uint ServiceAutoStart = 2;
    private const uint ServiceDemandStart = 3;
    private const uint ServiceDisabled = 4;
    private const uint ServiceConfigDelayedAutoStartInfo = 3;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorServiceDoesNotExist = 1060;

    public ServiceObservation? Probe(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName) || SecurityDenyList.IsProtected(serviceName))
            return null;

        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero) return null;
        try
        {
            var svc = OpenServiceW(scm, serviceName, ServiceQueryConfig);
            if (svc == IntPtr.Zero) return null;
            try { return QueryOnHandle(svc); }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    public IServiceHandle? OpenForWrite(string serviceName, out string error)
    {
        error = "";
        if (string.IsNullOrWhiteSpace(serviceName) || SecurityDenyList.IsProtected(serviceName))
        {
            error = "service is protected or invalid";
            return null;
        }

        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero)
        {
            error = $"OpenSCManagerW failed (Win32 {Marshal.GetLastWin32Error()})";
            return null;
        }
        var svc = OpenServiceW(scm, serviceName, ServiceQueryConfig | ServiceChangeConfig);
        if (svc == IntPtr.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            CloseServiceHandle(scm);
            error = err == ErrorServiceDoesNotExist ? "service does not exist" : $"OpenServiceW failed (Win32 {err})";
            return null;
        }
        return new NativeServiceHandle(scm, svc);
    }

    private sealed class NativeServiceHandle(IntPtr scm, IntPtr svc) : IServiceHandle
    {
        public ServiceObservation Query() => QueryOnHandle(svc);

        public AdapterResult SetStartType(ServiceStartType startType)
        {
            uint winStart = startType switch
            {
                ServiceStartType.Automatic => ServiceAutoStart,
                ServiceStartType.AutomaticDelayed => ServiceAutoStart,
                ServiceStartType.Manual => ServiceDemandStart,
                ServiceStartType.Disabled => ServiceDisabled,
                _ => throw new ArgumentOutOfRangeException(nameof(startType)),
            };

            if (!ChangeServiceConfigW(svc, ServiceNoChange, winStart, ServiceNoChange,
                    null, null, IntPtr.Zero, null, null, null, null))
                return AdapterResult.Failed($"ChangeServiceConfigW failed (Win32 {Marshal.GetLastWin32Error()})");

            if (startType is ServiceStartType.Automatic or ServiceStartType.AutomaticDelayed)
            {
                var delayed = new ServiceDelayedAutoStartInfo { DelayedAutoStart = startType == ServiceStartType.AutomaticDelayed ? 1 : 0 };
                var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<ServiceDelayedAutoStartInfo>());
                try
                {
                    Marshal.StructureToPtr(delayed, ptr, false);
                    if (!ChangeServiceConfig2W(svc, ServiceConfigDelayedAutoStartInfo, ptr))
                        return AdapterResult.Failed($"ChangeServiceConfig2W failed (Win32 {Marshal.GetLastWin32Error()})");
                }
                finally { Marshal.FreeHGlobal(ptr); }
            }

            return AdapterResult.Ok;
        }

        public void Dispose()
        {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    private static ServiceObservation QueryOnHandle(IntPtr svc)
    {
        _ = QueryServiceConfigW(svc, IntPtr.Zero, 0, out var needed);
        if (needed == 0)
            return new(false, null, "", true, false, StateSnapshot.NoFingerprint, $"QueryServiceConfigW failed (Win32 {Marshal.GetLastWin32Error()})");

        var buf = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!QueryServiceConfigW(svc, buf, needed, out _))
                return new(false, null, "", true, false, StateSnapshot.NoFingerprint, $"QueryServiceConfigW failed (Win32 {Marshal.GetLastWin32Error()})");

            var cfg = Marshal.PtrToStructure<QueryServiceConfigStruct>(buf);
            var binaryPath = cfg.BinaryPathName is { } p && p != IntPtr.Zero ? (Marshal.PtrToStringUni(p) ?? "") : "";
            var delayed = QueryDelayedAutoStart(svc);
            var startType = StartTypeOf(cfg.StartType, delayed);

            var isMicrosoft = LooksLikeWindowsOrMicrosoftBinary(binaryPath);
            var imageHash = HashToken(binaryPath);
            return new(true, startType, binaryPath, isMicrosoft, PolicyControlled: false, $"image:{imageHash},policy:none",
                startType is null && cfg.StartType == ServiceAutoStart ? "delayed-start flag could not be read" : "");
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    internal static ServiceStartType? StartTypeOf(uint start, bool? delayed) => start switch
    {
        // an unknown delayed flag is not "not delayed": Undo would restore the wrong start type
        ServiceAutoStart => delayed is { } d ? d ? ServiceStartType.AutomaticDelayed : ServiceStartType.Automatic : null,
        ServiceDemandStart => ServiceStartType.Manual,
        ServiceDisabled => ServiceStartType.Disabled,
        _ => null,
    };

    private static bool? QueryDelayedAutoStart(IntPtr svc)
    {
        _ = QueryServiceConfig2W(svc, ServiceConfigDelayedAutoStartInfo, IntPtr.Zero, 0, out var needed);
        var err = Marshal.GetLastWin32Error();
        if (needed == 0 || err != ErrorInsufficientBuffer) return null;
        var buf = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!QueryServiceConfig2W(svc, ServiceConfigDelayedAutoStartInfo, buf, needed, out _)) return null;
            return Marshal.PtrToStructure<ServiceDelayedAutoStartInfo>(buf).DelayedAutoStart != 0;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    internal static bool LooksLikeWindowsOrMicrosoftBinary(string binaryPath)
    {
        if (string.IsNullOrWhiteSpace(binaryPath)) return true; // fail closed toward Microsoft (never Safe)
        var cleaned = binaryPath.Trim();
        if (cleaned.StartsWith('"'))
        {
            var end = cleaned.IndexOf('"', 1);
            if (end > 1) cleaned = cleaned[1..end];
        }
        else
        {
            var space = cleaned.IndexOf(' ');
            if (space > 0 && cleaned[..space].EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                cleaned = cleaned[..space];
        }
        var expanded = Environment.ExpandEnvironmentVariables(cleaned);
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(winDir) && expanded.StartsWith(winDir, StringComparison.OrdinalIgnoreCase))
            return true;
        return expanded.Contains(@"\Microsoft", StringComparison.OrdinalIgnoreCase)
            || expanded.Contains(@"\WindowsApps\Microsoft.", StringComparison.OrdinalIgnoreCase)
            || IsUnderProgramFilesWindows(expanded);
    }

    /// <summary>Windows components installed under Program Files ("Windows Defender", "Windows Mail", ...). The trailing space keeps WindowsApps out.</summary>
    internal static bool IsUnderProgramFilesWindows(string path)
    {
        var expanded = Environment.ExpandEnvironmentVariables(path ?? "");
        return expanded.Contains(@"\Program Files\Windows ", StringComparison.OrdinalIgnoreCase)
            || expanded.Contains(@"\Program Files (x86)\Windows ", StringComparison.OrdinalIgnoreCase);
    }

    internal static string HashToken(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes((text ?? "").Trim().ToUpperInvariant())))[..16];

    [StructLayout(LayoutKind.Sequential)]
    private struct QueryServiceConfigStruct
    {
        public uint ServiceType;
        public uint StartType;
        public uint ErrorControl;
        public IntPtr BinaryPathName;
        public IntPtr LoadOrderGroup;
        public uint TagId;
        public IntPtr Dependencies;
        public IntPtr ServiceStartName;
        public IntPtr DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceDelayedAutoStartInfo
    {
        public int DelayedAutoStart;
    }

#pragma warning disable SYSLIB1054
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenServiceW(IntPtr scManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfigW(IntPtr service, IntPtr buffer, uint bufferSize, out uint bytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig2W(IntPtr service, uint infoLevel, IntPtr buffer, uint bufferSize, out uint bytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfigW(
        IntPtr service, uint serviceType, uint startType, uint errorControl,
        string? binaryPathName, string? loadOrderGroup, IntPtr tagId, string? dependencies,
        string? serviceStartName, string? password, string? displayName);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig2W(IntPtr service, uint infoLevel, IntPtr info);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
#pragma warning restore SYSLIB1054
}
