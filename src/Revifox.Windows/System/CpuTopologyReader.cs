using System.Runtime.InteropServices;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Raw processor core record extracted from <c>GetLogicalProcessorInformationEx</c> for deterministic parsing and unit testing.</summary>
public readonly record struct RawProcessorCoreRecord(byte EfficiencyClass, int LogicalCount, bool HasSmt);

/// <summary>
/// Read-only Windows CPU topology reader backed by <c>GetLogicalProcessorInformationEx</c>.
/// Captures physical/logical counts, processor groups, NUMA nodes, SMT, and per-core efficiency classes
/// (supporting hybrid x64 P/E cores and native ARM64 big.LITTLE).
/// </summary>
public static class CpuTopologyReader
{
    private const int RelationProcessorCore = 0;
    private const int RelationNumaNode = 1;
    private const int RelationGroup = 4;
    private const int ErrorInsufficientBuffer = 122;

    public static CpuTopologyInfo Read()
    {
        var arch = RuntimeInformation.OSArchitecture.ToString();
        if (!OperatingSystem.IsWindows())
            return new CpuTopologyInfo(arch, 0, 0, 0, 0, false, false, [], EvidenceQuality.Unsupported, Reason: "non-windows");

        try
        {
            if (!TryQueryCores(out var cores, out var err))
                return new CpuTopologyInfo(arch, 0, Environment.ProcessorCount, 1, 1, false, false, [], EvidenceQuality.Unknown, Reason: err);

            var numaCount = Math.Max(1, TryCountRelations(RelationNumaNode));
            var groupCount = Math.Max(1, TryReadActiveGroupCount());
            return BuildFromRaw(arch, cores, groupCount, numaCount);
        }
        catch (Exception)
        {
            return new CpuTopologyInfo(arch, 0, Environment.ProcessorCount, 1, 1, false, false, [], EvidenceQuality.Unknown, Reason: "topology-query-failed");
        }
    }

    /// <summary>Pure deterministic aggregation over raw core records (testable for hybrid x64, ARM64, and edge cases).</summary>
    public static CpuTopologyInfo BuildFromRaw(
        string architecture,
        IReadOnlyList<RawProcessorCoreRecord> cores,
        int processorGroups,
        int numaNodes)
    {
        if (cores is null || cores.Count == 0)
            return new CpuTopologyInfo(architecture, 0, 0, Math.Max(0, processorGroups), Math.Max(0, numaNodes), false, false, [], EvidenceQuality.Unknown, Reason: "no-processor-cores-reported");

        var byClass = cores
            .GroupBy(c => c.EfficiencyClass)
            .OrderByDescending(g => g.Key)
            .Select(g => new CpuEfficiencyClassSummary(g.Key, g.Count(), g.Sum(x => Math.Max(1, x.LogicalCount))))
            .ToList();

        var physical = cores.Count;
        var logical = cores.Sum(c => Math.Max(1, c.LogicalCount));
        var hasSmt = cores.Any(c => c.HasSmt || c.LogicalCount > 1);
        var isHybrid = byClass.Count > 1;

        return new CpuTopologyInfo(
            Architecture: string.IsNullOrWhiteSpace(architecture) ? "Unknown" : architecture,
            PhysicalCores: physical,
            LogicalProcessors: logical,
            ProcessorGroups: Math.Max(1, processorGroups),
            NumaNodes: Math.Max(1, numaNodes),
            HasSmt: hasSmt,
            IsHybrid: isHybrid,
            EfficiencyClasses: byClass,
            Quality: EvidenceQuality.Measured);
    }

    private static bool TryQueryCores(out List<RawProcessorCoreRecord> cores, out string error)
    {
        cores = [];
        error = "";
        if (!TryGetRawBuffer(RelationProcessorCore, out var buf, out error))
            return false;

        var offset = 0;
        while (offset + 8 <= buf.Length)
        {
            var relationship = BitConverter.ToInt32(buf, offset);
            var size = BitConverter.ToInt32(buf, offset + 4);
            if (size < 32 || offset + size > buf.Length) break;

            if (relationship == RelationProcessorCore)
            {
                // SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX:
                // +0 Relationship, +4 Size, +8 Flags, +9 EfficiencyClass, +10..29 Reserved, +30 GroupCount, +32 GroupMask[GroupCount] (each 16 bytes on 64-bit: Mask 8, Group 2, Reserved 6)
                var flags = buf[offset + 8];
                var efficiencyClass = buf[offset + 9];
                var groupCount = BitConverter.ToUInt16(buf, offset + 30);
                var logical = 0;
                var maskOffset = offset + 32;
                var entrySize = IntPtr.Size == 8 ? 16 : 12;
                for (var g = 0; g < groupCount && maskOffset + entrySize <= offset + size; g++)
                {
                    ulong mask = IntPtr.Size == 8
                        ? BitConverter.ToUInt64(buf, maskOffset)
                        : BitConverter.ToUInt32(buf, maskOffset);
                    logical += System.Numerics.BitOperations.PopCount(mask);
                    maskOffset += entrySize;
                }
                cores.Add(new RawProcessorCoreRecord(efficiencyClass, Math.Max(1, logical), (flags & 1) != 0));
            }
            offset += size;
        }

        return cores.Count > 0;
    }

    private static int TryCountRelations(int relation)
    {
        if (!TryGetRawBuffer(relation, out var buf, out _)) return 0;
        var count = 0;
        var offset = 0;
        while (offset + 8 <= buf.Length)
        {
            var size = BitConverter.ToInt32(buf, offset + 4);
            if (size < 8 || offset + size > buf.Length) break;
            count++;
            offset += size;
        }
        return count;
    }

    private static int TryReadActiveGroupCount()
    {
        if (!TryGetRawBuffer(RelationGroup, out var buf, out _) || buf.Length < 12) return 1;
        // GROUP_RELATIONSHIP: +8 MaximumGroupCount (ushort), +10 ActiveGroupCount (ushort)
        return Math.Max(1, (int)BitConverter.ToUInt16(buf, 10));
    }

    private static bool TryGetRawBuffer(int relation, out byte[] buffer, out string error)
    {
        buffer = [];
        error = "";
        uint len = 0;
        GetLogicalProcessorInformationEx(relation, nint.Zero, ref len);
        var lastErr = Marshal.GetLastWin32Error();
        if (lastErr != ErrorInsufficientBuffer || len == 0 || len > 4 * 1024 * 1024)
        {
            error = $"GetLogicalProcessorInformationEx({relation}) failed with Win32 error {lastErr}.";
            return false;
        }

        buffer = new byte[len];
        var handle = GCHandle.Alloc(buffer, GCHandleType.Pinned);
        try
        {
            if (!GetLogicalProcessorInformationEx(relation, handle.AddrOfPinnedObject(), ref len))
            {
                error = $"GetLogicalProcessorInformationEx({relation}) read failed with Win32 error {Marshal.GetLastWin32Error()}.";
                return false;
            }
            return true;
        }
        finally
        {
            handle.Free();
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetLogicalProcessorInformationEx(int relationshipType, nint buffer, ref uint returnedLength);
}
