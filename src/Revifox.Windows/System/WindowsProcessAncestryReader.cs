using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Testable read-only seam for observed process ancestry & logon session identity.</summary>
public interface IProcessAncestrySource
{
    IReadOnlyList<ObservedProcessAncestry> ReadAncestry(CancellationToken cancellationToken = default);
}

/// <summary>
/// Read-only Windows process ancestry reader using documented Win32/NT query APIs:
/// <c>NtQueryInformationProcess(ProcessBasicInformation)</c> for parent PID, <c>QueryFullProcessImageNameW</c>
/// (hashed immediately into a privacy-safe fingerprint), and <c>OpenProcessToken</c> (<c>TokenUser</c> + <c>TokenStatistics</c>
/// AuthenticationId logon LUID). Never persists raw paths or usernames and fails closed on denied processes.
/// </summary>
public sealed class WindowsProcessAncestrySource(int maxProcesses = 512) : IProcessAncestrySource
{
    private readonly int _maxProcesses = Math.Max(1, maxProcesses);

    public IReadOnlyList<ObservedProcessAncestry> ReadAncestry(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return [];
        cancellationToken.ThrowIfCancellationRequested();

        Process[] procs;
        try { procs = Process.GetProcesses(); }
        catch (Exception) { return []; }

        var metaByPid = new Dictionary<int, (DateTimeOffset CreatedUtc, string ExeName, string? ImageFp, int ParentPid, string Owner, string? LogonId, string? CmdLineFp)>();
        try
        {
            for (var i = 0; i < procs.Length && metaByPid.Count < _maxProcesses; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var p = procs[i];
                try
                {
                    var pid = p.Id;
                    if (pid <= 4) continue;
                    var exe = NormalizeExe(p.ProcessName);
                    var created = p.StartTime.ToUniversalTime();
                    var parentPid = TryReadParentPid(p.Handle);
                    var imageFp = TryReadImagePathFingerprint(p.Handle);
                    var (owner, logonId) = TryReadTokenIdentity(p.Handle);
                    var cmdLineFp = TryReadCommandLineFingerprint(p.Handle);
                    metaByPid[pid] = (created, exe, imageFp, parentPid, owner, logonId, cmdLineFp);
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
                {
                    // Protected or exited process: fail closed by omitting from verified ancestry.
                }
            }
        }
        finally
        {
            foreach (var p in procs) p.Dispose();
        }

        var result = new List<ObservedProcessAncestry>(metaByPid.Count);
        foreach (var (pid, m) in metaByPid)
        {
            DateTimeOffset? parentCreated = null;
            string? parentExe = null;
            if (m.ParentPid > 4 && metaByPid.TryGetValue(m.ParentPid, out var pm))
            {
                parentCreated = pm.CreatedUtc;
                parentExe = pm.ExeName;
            }

            result.Add(new ObservedProcessAncestry(
                ProcessId: pid,
                ProcessCreationTimeUtc: m.CreatedUtc,
                ExecutableFileName: m.ExeName,
                ImagePathFingerprint: m.ImageFp,
                ParentProcessId: m.ParentPid,
                ParentCreationTimeUtc: parentCreated,
                ParentExecutableFileName: parentExe,
                OwnerPseudoKey: m.Owner,
                LogonSessionId: m.LogonId,
                CommandLineFingerprint: m.CmdLineFp,
                // Without an explicit Windows ETW/Security-4688 Run-loader provenance record, ancestry + command-line
                // inspection stays CorrelationOnlyUnverified so RunLaunchAttributor fails closed honestly.
                OriginSource: StartupLaunchOriginSource.CorrelationOnlyUnverified));
        }

        return result;
    }

    private static string NormalizeExe(string name)
    {
        var t = (name ?? "").Trim().ToLowerInvariant();
        if (t.Length == 0) return "";
        return t.EndsWith(".exe", StringComparison.Ordinal) ? t : t + ".exe";
    }

    private static int TryReadParentPid(nint handle)
    {
        var status = NtQueryInformationProcess(handle, 0, out var pbi, Marshal.SizeOf<ProcessBasicInformation>(), out _);
        return status == 0 ? (int)pbi.InheritedFromUniqueProcessId : 0;
    }

    private static string? TryReadCommandLineFingerprint(nint handle)
    {
        // Read-only PEB ProcessParameters.CommandLine via NtQueryInformationProcess + ReadProcessMemory.
        // Fails closed cleanly on cross-architecture, protected, or inaccessible processes; never persists raw command text.
        if (IntPtr.Size != 8) return null;
        if (NtQueryInformationProcess(handle, 0, out var pbi, Marshal.SizeOf<ProcessBasicInformation>(), out _) != 0 || pbi.PebBaseAddress == nint.Zero)
            return null;

        // x64 PEB.ProcessParameters is at offset 0x20; RTL_USER_PROCESS_PARAMETERS.CommandLine (UNICODE_STRING) is at offset 0x70.
        var ptrBuf = new byte[8];
        if (!ReadProcessMemory(handle, pbi.PebBaseAddress + 0x20, ptrBuf, 8, out var read) || read != 8)
            return null;
        var procParams = (nint)BitConverter.ToInt64(ptrBuf, 0);
        if (procParams == nint.Zero) return null;

        var usBuf = new byte[16];
        if (!ReadProcessMemory(handle, procParams + 0x70, usBuf, 16, out read) || read != 16)
            return null;
        var lengthBytes = BitConverter.ToUInt16(usBuf, 0);
        var strPtr = (nint)BitConverter.ToInt64(usBuf, 8);
        if (lengthBytes == 0 || lengthBytes > 8192 || strPtr == nint.Zero) return null;

        var rawCmd = new byte[lengthBytes];
        if (!ReadProcessMemory(handle, strPtr, rawCmd, lengthBytes, out read) || read != lengthBytes)
            return null;
        var cmdText = System.Text.Encoding.Unicode.GetString(rawCmd);
        return RunLaunchAttributor.ComputeCommandLineFingerprint(cmdText);
    }

    private static string? TryReadImagePathFingerprint(nint handle)
    {
        var buf = new char[1024];
        var len = (uint)buf.Length;
        if (!QueryFullProcessImageNameW(handle, 0, buf, ref len) || len == 0)
            return null;
        var fullPath = new string(buf, 0, (int)len).Trim().ToLowerInvariant();
        return EvidenceRecord.PrivacySafeFingerprint("exe-path", fullPath);
    }

    private static (string OwnerPseudoKey, string? LogonSessionId) TryReadTokenIdentity(nint handle)
    {
        const uint TokenQuery = 0x0008;
        if (!OpenProcessToken(handle, TokenQuery, out var token))
            return ("UNKNOWN", null);
        try
        {
            var owner = "UNKNOWN";
            var logonId = (string?)null;

            // Owner SID -> privacy-safe pseudo key.
            if (TryReadTokenOwnerSid(token) is { } sid)
                owner = EvidenceRecord.PseudonymousOwnerKey(sid, isMachineWide: false);

            // TokenStatistics -> AuthenticationId (Logon LUID matching WindowsSessionIdentityProvider).
            if (GetTokenInformationStats(token, 10, out var stats, Marshal.SizeOf<TokenStatistics>(), out _))
            {
                var luid = ((ulong)(uint)stats.AuthenticationIdHigh << 32) | stats.AuthenticationIdLow;
                logonId = $"0x{luid:x16}";
            }

            return (owner, logonId);
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private static string? TryReadTokenOwnerSid(nint token)
    {
        GetTokenInformationRaw(token, 1, nint.Zero, 0, out var needed);
        if (needed <= 0 || needed > 4096) return null;
        var mem = Marshal.AllocHGlobal(needed);
        try
        {
            if (!GetTokenInformationRaw(token, 1, mem, needed, out _)) return null;
            var sidPtr = Marshal.ReadIntPtr(mem);
            return sidPtr == nint.Zero ? null : new SecurityIdentifier(sidPtr).Value;
        }
        finally
        {
            Marshal.FreeHGlobal(mem);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public nint Reserved1;
        public nint PebBaseAddress;
        public nint Reserved2_0;
        public nint Reserved2_1;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenStatistics
    {
        public uint TokenIdLow;
        public int TokenIdHigh;
        public uint AuthenticationIdLow;
        public int AuthenticationIdHigh;
        public long ExpirationTime;
        public uint TokenType;
        public uint ImpersonationLevel;
        public uint DynamicCharged;
        public uint DynamicAvailable;
        public uint GroupCount;
        public uint PrivilegeCount;
        public uint ModifiedIdLow;
        public int ModifiedIdHigh;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(nint processHandle, int processInformationClass, out ProcessBasicInformation pbi, int processInformationLength, out int returnLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(nint hProcess, uint dwFlags, [Out] char[] lpExeName, ref uint lpdwSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static extern bool GetTokenInformationRaw(nint tokenHandle, int tokenInformationClass, nint tokenInformation, int tokenInformationLength, out int returnLength);

    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static extern bool GetTokenInformationStats(nint tokenHandle, int tokenInformationClass, out TokenStatistics tokenInformation, int tokenInformationLength, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(nint hProcess, nint lpBaseAddress, [Out] byte[] lpBuffer, int nSize, out int lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(nint hObject);
}
