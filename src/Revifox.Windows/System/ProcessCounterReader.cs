using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Testable read-only seam for allowed process CPU-ms and I/O byte counters.</summary>
public interface IProcessCounterSource
{
    ReaderResult<IReadOnlyList<ProcessCounterSample>> ReadSnapshot(CancellationToken cancellationToken = default);

    ReaderResult<IReadOnlyList<ProcessCounterSample>> ReadBounded(BootLogonIdentity context, TimeProvider clock, CancellationToken ct)
    {
        var start = clock.GetUtcNow();
        if (context.LogonTimeUtc is not { } logon || start < logon || start >= logon.AddSeconds(59))
            return ReaderResult<IReadOnlyList<ProcessCounterSample>>.NotAvailable([]);
        var baseline = ReadSnapshot(ct);
        if (ct.WaitHandle.WaitOne(TimeSpan.FromMilliseconds(500))) ct.ThrowIfCancellationRequested();
        var sample = ReadSnapshot(ct);
        return StartupEvidenceJoinerCore.ComputeBoundedDelta(baseline, sample, start, clock.GetUtcNow());
    }
}

/// <summary>
/// Read-only Windows process counter collector using standard <see cref="Process"/> metadata plus
/// <c>GetProcessIoCounters</c> and <c>OpenProcessToken</c> (for owner pseudonymous key only).
/// Bounded to <see cref="MaxProcesses"/>, respects cancellation, never persists raw command lines or usernames,
/// and records access-denied processes with <see cref="SourceStatus.AccessDenied"/> rather than failing the scan.
/// </summary>
public sealed class WindowsProcessCounterSource(int maxProcesses = 512) : IProcessCounterSource
{
    private readonly int _maxProcesses = Math.Max(1, maxProcesses);

    public ReaderResult<IReadOnlyList<ProcessCounterSample>> ReadSnapshot(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return ReaderResult<IReadOnlyList<ProcessCounterSample>>.NotAvailable([]);

        cancellationToken.ThrowIfCancellationRequested();
        Process[] procs;
        try { procs = Process.GetProcesses(); }
        catch (Win32Exception) { return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Denied([]); }
        catch (Exception) { return ReaderResult<IReadOnlyList<ProcessCounterSample>>.ReadError([]); }

        var samples = new List<ProcessCounterSample>(Math.Min(procs.Length, _maxProcesses));
        try
        {
            for (var i = 0; i < procs.Length && samples.Count < _maxProcesses; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var p = procs[i];
                try
                {
                    var pid = p.Id;
                    if (pid <= 4) continue; // System Idle / System kernel pseudo-processes
                    var exeName = NormalizeExeName(p.ProcessName);
                    var createdUtc = p.StartTime.ToUniversalTime();
                    var cpuMs = p.TotalProcessorTime.TotalMilliseconds;
                    var (ioOk, readBytes, writeBytes) = TryReadIoCounters(p.Handle);
                    var ownerPseudo = TryReadOwnerPseudoKey(p.Handle);
                    samples.Add(new ProcessCounterSample(
                        pid,
                        createdUtc,
                        exeName,
                        ownerPseudo,
                        double.IsFinite(cpuMs) && cpuMs >= 0 ? cpuMs : null,
                        ioOk ? readBytes : null,
                        ioOk ? writeBytes : null,
                        ioOk ? SourceStatus.Ok : SourceStatus.AccessDenied,
                        SampledAtUtc: DateTimeOffset.UtcNow));
                }
                catch (Win32Exception)
                {
                    // Protected or elevated process we cannot inspect: record denied metadata only if PID/name are available.
                    try
                    {
                        var pid = p.Id;
                        if (pid > 4)
                            samples.Add(new ProcessCounterSample(pid, DateTimeOffset.MinValue, NormalizeExeName(p.ProcessName), "UNKNOWN", null, null, null, SourceStatus.AccessDenied));
                    }
                    catch { /* process exited */ }
                }
                catch (InvalidOperationException)
                {
                    // Process exited between enumeration and inspection.
                }
            }
        }
        finally
        {
            foreach (var p in procs) p.Dispose();
        }

        return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok(samples);
    }

    private static string NormalizeExeName(string processName)
    {
        var trimmed = (processName ?? "").Trim().ToLowerInvariant();
        if (trimmed.Length == 0) return "";
        return trimmed.EndsWith(".exe", StringComparison.Ordinal) ? trimmed : trimmed + ".exe";
    }

    private static (bool Ok, long ReadBytes, long WriteBytes) TryReadIoCounters(nint processHandle)
    {
        if (!GetProcessIoCounters(processHandle, out var io))
            return (false, 0, 0);
        var read = io.ReadTransferCount > long.MaxValue ? long.MaxValue : (long)io.ReadTransferCount;
        var write = io.WriteTransferCount > long.MaxValue ? long.MaxValue : (long)io.WriteTransferCount;
        return (true, read, write);
    }

    private static string TryReadOwnerPseudoKey(nint processHandle)
    {
        const uint TokenQuery = 0x0008;
        if (!OpenProcessToken(processHandle, TokenQuery, out var tokenHandle))
            return "UNKNOWN";
        try
        {
            using var identity = new WindowsIdentity(tokenHandle);
            return EvidenceRecord.PseudonymousOwnerKey(identity.User?.Value, isMachineWide: false);
        }
        catch (Exception)
        {
            return "UNKNOWN";
        }
        finally
        {
            CloseHandle(tokenHandle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessIoCounters(nint hProcess, out IoCounters lpIoCounters);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);
}
