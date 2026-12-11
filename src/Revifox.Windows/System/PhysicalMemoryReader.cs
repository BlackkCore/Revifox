using System.Runtime.InteropServices;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Installed (OS-usable) physical RAM from kernel32 <c>GlobalMemoryStatusEx</c>; read-only. It is what <see cref="HealthScoreHardware.RamClassFromGigabytes"/> expects.</summary>
public static class PhysicalMemoryReader
{
    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
    }

    // Blittable only (int, not a marshalled bool) and exact spelling, like the Probes native surface.
    [DllImport("kernel32.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GlobalMemoryStatusEx(ref MemoryStatusEx status);

    public static ReaderResult<long> ReadTotalBytes() => ReadBytes(available: false);

    public static ReaderResult<long> ReadAvailableBytes() => ReadBytes(available: true);

    private static ReaderResult<long> ReadBytes(bool available)
    {
        try
        {
            var s = new MemoryStatusEx { Length = (uint)Marshal.SizeOf<MemoryStatusEx>() };
            if (GlobalMemoryStatusEx(ref s) == 0 || s.TotalPhys == 0 || s.AvailPhys > s.TotalPhys)
                return ReaderResult<long>.NotAvailable();
            var bytes = available ? s.AvailPhys : s.TotalPhys;
            return bytes <= long.MaxValue ? ReaderResult<long>.Ok((long)bytes) : ReaderResult<long>.NotAvailable();
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException)
        {
            return ReaderResult<long>.NotAvailable();
        }
    }
}
