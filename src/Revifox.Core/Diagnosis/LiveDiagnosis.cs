using System.Globalization;

namespace Revifox.Core;

/// <summary>
/// One program's share during a live snapshot. <see cref="Name"/> is shown locally only: it is never persisted, logged or sent anywhere.
/// <see cref="CpuPercent"/> is a percentage of the whole CPU (all cores); <see cref="DiskBytesPerSec"/> is its disk I/O rate.
/// </summary>
public sealed record LiveProcess(string Name, double CpuPercent, double DiskBytesPerSec);

/// <summary>
/// What a live snapshot measured, as plain values. null / empty = "not available" (never "healthy", never zero).
/// <see cref="DiskActivePercent"/> and <see cref="DiskQueueLength"/> describe the busiest disk; <see cref="Disk"/> carries the busiest disk's latency and
/// whether the system drive is a hard drive (null when unknown, e.g. several internal disks of different kinds).
/// </summary>
public sealed record LiveSnapshotData(
    TimeSpan Duration,
    int SampleCount,
    CpuEvidenceInput Cpu,
    MemoryPressureResult? Memory,
    DiskEvidenceInput Disk,
    double? DiskActivePercent,
    double? DiskQueueLength,
    GpuEvidenceInput Gpu,
    IReadOnlyList<LiveProcess> TopByCpu,
    IReadOnlyList<LiveProcess> TopByDisk);

/// <summary>
/// Basis: <see cref="EvidenceBasis.Measured"/> = the statement only restates counters and settings read in this snapshot;
/// <see cref="EvidenceBasis.Estimated"/> = it also infers a cause. An Estimated statement is never <see cref="EvidenceLabel.Confirmed"/>.
/// <see cref="Text"/> contains program names (local display only).
/// </summary>
/// <param name="Args">The numbers and program names the statement is built from, invariant-culture text in the order its sentence uses them (the UI picks the sentence by <see cref="Id"/> and the number of args, and formats the numbers itself); null when the statement has none. <see cref="Text"/> stays the English fallback.</param>
public sealed record LiveStatement(string Id, EvidenceBasis Basis, EvidenceLabel Label, FindingSeverity Severity, string Text, IReadOnlyList<string>? Args = null);

/// <param name="NotMeasured">Keys of the parts that could not be measured (cpu, cpu-clock, memory, memory-paging, disk, disk-activity, disk-latency, gpu, processes): shown so silence is never read as health.</param>
public sealed record LiveExplanation(IReadOnlyList<LiveStatement> Statements, IReadOnlyList<string> NotMeasured);

/// <summary>
/// Plain-language reading of a live snapshot (spec sections 6, 20). Pure and deterministic. Rules:
/// a cause is only named when every piece of evidence for it was measured (a missing piece drops the claim to a weaker, generic statement, never a stronger one);
/// every statement is labelled measured or estimated; a PC with nothing wrong gets "Nothing wrong found", but only when the core measurements exist.
/// </summary>
/// <remarks>Texts are English prose built here because the snapshot is a local one-shot with no UI yet; the localisation pass (M5) moves them to resources.</remarks>
public static class LiveDiagnosis
{
    // v0 assumption: calibrate on the test fleet. Sustained (10 s median) CPU at or above 90% is "busy".
    public const double CpuBusyPercent = 90;
    // v0 assumption: a disk that is active at least 90% of the time is "busy" (Task Manager's disk percentage).
    public const double DiskBusyPercent = 90;
    // v0 assumption: a program must read/write at least 1 MB/s to be named as a disk user; below that it is noise.
    public const double MinNamedDiskBytesPerSec = 1_000_000;
    // v0 assumption: a program must use at least 10% of the whole CPU to be named as a CPU user.
    public const double MinNamedCpuPercent = 10;

    private static readonly string[] SearchProcesses = ["SearchIndexer", "SearchProtocolHost", "SearchFilterHost"];

    public static LiveExplanation Explain(LiveSnapshotData d)
    {
        ArgumentNullException.ThrowIfNull(d);
        var list = new List<LiveStatement>();
        Cpu(d, list);
        Disk(d, list);
        Memory(d, list);
        Gpu(d, list);
        Clock(d, list);

        var cpuOk = HardwareEvidence.Valid(d.Cpu.CpuDemandPercent) is not null;
        var diskOk = HardwareEvidence.Valid(d.DiskActivePercent) is not null || HardwareEvidence.Valid(d.Disk.ReadLatencySeconds) is not null || HardwareEvidence.Valid(d.Disk.WriteLatencySeconds) is not null;
        var memOk = d.Memory is not null;
        var gpuOk = HardwareEvidence.Valid(d.Gpu.EngineUtilizationPercent) is not null || HardwareEvidence.Valid(d.Gpu.DedicatedUsageBytes) is not null;
        var clockOk = HardwareEvidence.Valid(d.Cpu.ClockPercentOfMax) is not null;
        // The Confirmed "nothing wrong" statement needs the disk fully checked (activity AND both latency directions) and the memory fully checked (paging rate too).
        var diskActivityOk = HardwareEvidence.Valid(d.DiskActivePercent) is not null;
        var diskLatencyFull = HasBothLatencies(d.Disk);
        var pagingOk = d.Memory is { PagingMeasured: true };
        var missing = new List<string>();
        if (!cpuOk) missing.Add("cpu");
        if (!clockOk) missing.Add("cpu-clock");
        if (!memOk) missing.Add("memory");
        else if (!pagingOk) missing.Add("memory-paging");
        if (!diskOk) missing.Add("disk");
        else
        {
            if (!diskActivityOk) missing.Add("disk-activity");
            if (!diskLatencyFull) missing.Add("disk-latency");
        }
        if (!gpuOk) missing.Add("gpu");
        if (d.TopByCpu.Count == 0 && d.TopByDisk.Count == 0) missing.Add("processes");

        if (list.Count == 0)
        {
            var core = (cpuOk ? 1 : 0) + (memOk ? 1 : 0) + (diskOk ? 1 : 0);
            var full = cpuOk && memOk && pagingOk && diskActivityOk && diskLatencyFull;
            list.Add(core == 0
                ? new("live.nodata", EvidenceBasis.Measured, EvidenceLabel.Unknown, FindingSeverity.Info,
                    "Not enough could be measured to say whether anything is wrong.")
                : full
                    ? new("live.healthy", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Info,
                        "Nothing wrong found: the CPU, memory and disk show no problem in this short check.")
                    : new("live.healthy.partial", EvidenceBasis.Measured, EvidenceLabel.Suspected, FindingSeverity.Info,
                        "Nothing wrong found in the parts that could be measured; some parts could not be measured."));
        }

        return new LiveExplanation(list.OrderByDescending(s => s.Severity).ThenBy(s => s.Id, StringComparer.Ordinal).ToArray(), missing);
    }

    private static bool HasBothLatencies(DiskEvidenceInput disk) =>
        HardwareEvidence.Valid(disk.ReadLatencySeconds) is not null && HardwareEvidence.Valid(disk.WriteLatencySeconds) is not null;

    private static void Cpu(LiveSnapshotData d, List<LiveStatement> list)
    {
        if (HardwareEvidence.Valid(d.Cpu.CpuDemandPercent) is not { } cpu || cpu < CpuBusyPercent) return;
        var top = d.TopByCpu.Where(p => p.CpuPercent >= MinNamedCpuPercent).OrderByDescending(p => p.CpuPercent).FirstOrDefault();
        var text = top is null
            ? $"The CPU is busy ({Pct(cpu)}), but no single program was measured using a large share of it."
            : $"The CPU is busy ({Pct(cpu)}). The busiest program is {top.Name}, using about {Pct(top.CpuPercent)} of it.";
        list.Add(new("cpu.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Notice, text,
            top is null ? [Pct(cpu)] : [Pct(cpu), top.Name, Pct(top.CpuPercent)]));
    }

    private static void Disk(LiveSnapshotData d, List<LiveStatement> list)
    {
        var slow = HardwareEvidence.Assess(d.Disk);
        if (slow.Kind == DiskFindingKind.SlowDisk)
        {
            var ms = Math.Max(HardwareEvidence.Valid(d.Disk.ReadLatencySeconds) ?? 0, HardwareEvidence.Valid(d.Disk.WriteLatencySeconds) ?? 0) * 1000;
            list.Add(new("disk.slow", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Notice,
                $"The disk is answering slowly: about {ms.ToString("0", CultureInfo.InvariantCulture)} ms per request.", [ms.ToString("0", CultureInfo.InvariantCulture)]));
        }

        if (HardwareEvidence.Valid(d.DiskActivePercent) is not { } active || active < DiskBusyPercent) return;
        var top = d.TopByDisk.Where(p => p.DiskBytesPerSec >= MinNamedDiskBytesPerSec).OrderByDescending(p => p.DiskBytesPerSec).FirstOrDefault();
        if (top is null)
        {
            list.Add(new("disk.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Notice,
                $"Disk at {Pct(active)}, but which program is using it could not be measured.", [Pct(active)]));
        }
        else if (SearchProcesses.Contains(top.Name, StringComparer.OrdinalIgnoreCase) && d.Disk.IsHdd == true)
        {
            // Needs all three: busy disk (measured), Windows Search as the top disk user (measured), a hard drive (read from the drive's own type).
            // The conclusion "indexing" is an inference, so it is Estimated and at most Suspected.
            list.Add(new("disk.busy.indexing", EvidenceBasis.Estimated, EvidenceLabel.Suspected, FindingSeverity.Notice,
                $"Disk at {Pct(active)}: Windows Search is probably indexing files on a hard drive, which is slow at that.", [Pct(active)]));
        }
        else
        {
            // The per-program counter covers all input/output (disk and network), not disk alone, so naming it as the disk's user is a guess.
            list.Add(new("disk.busy.program", EvidenceBasis.Estimated, EvidenceLabel.Suspected, FindingSeverity.Notice,
                $"Disk at {Pct(active)}. The program doing the most input and output (disk and network combined) is {top.Name}, about {(top.DiskBytesPerSec / 1_000_000).ToString("0.#", CultureInfo.InvariantCulture)} MB/s.",
                [Pct(active), top.Name, (top.DiskBytesPerSec / 1_000_000).ToString("0.#", CultureInfo.InvariantCulture)]));
        }
    }

    private static void Memory(LiveSnapshotData d, List<LiveStatement> list)
    {
        if (d.Memory is not { Level: not MemoryPressureLevel.Normal } m) return;
        var high = m.Level == MemoryPressureLevel.High;
        list.Add(new(high ? "memory.pressure.high" : "memory.pressure.elevated", EvidenceBasis.Measured, EvidenceLabel.Confirmed,
            high ? FindingSeverity.Warning : FindingSeverity.Notice,
            $"Memory is under {(high ? "high" : "some")} pressure: {Pct(m.CommitRatio * 100)} of the memory Windows can promise is already promised.", [Pct(m.CommitRatio * 100)]));
    }

    private static void Gpu(LiveSnapshotData d, List<LiveStatement> list)
    {
        var g = HardwareEvidence.Assess(d.Gpu);
        if (g.Kind == GpuFindingKind.VramPressure)
            list.Add(new("gpu.vram", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Notice, "The graphics card's own memory is almost full."));
        else if (g.Kind == GpuFindingKind.EngineSaturated)
            list.Add(new("gpu.busy", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Notice,
                $"The graphics card is working at its limit ({Pct(d.Gpu.EngineUtilizationPercent!.Value)} on its busiest part).", [Pct(d.Gpu.EngineUtilizationPercent!.Value)]));
    }

    private static void Clock(LiveSnapshotData d, List<LiveStatement> list)
    {
        var f = HardwareEvidence.Assess(d.Cpu);
        var clock = HardwareEvidence.Valid(d.Cpu.ClockPercentOfMax) ?? 0;
        var slower = $"The CPU is running at {Pct(clock)} of its rated speed while busy";
        switch (f.Kind)
        {
            case HardwareFindingKind.ThermalThrottling:
                list.Add(new("cpu.slow.thermal", EvidenceBasis.Measured, f.Label, FindingSeverity.Notice, $"{slower}, and Windows reports a heat limit.", [Pct(clock)]));
                break;
            case HardwareFindingKind.BatterySaving:
                list.Add(new("cpu.slow.powersaving", EvidenceBasis.Measured, f.Label, FindingSeverity.Info, $"{slower}, because power saving is on (battery, battery saver or the power-saving mode).", [Pct(clock)]));
                break;
            case HardwareFindingKind.PowerLimitThrottling:
                list.Add(new("cpu.slow.powerlimit", EvidenceBasis.Estimated, f.Label, FindingSeverity.Notice, $"{slower}, and Windows reports a performance limit; its cause could not be confirmed.", [Pct(clock)]));
                break;
            case HardwareFindingKind.RunningSlowerCauseUnknown:
                list.Add(new("cpu.slow.unknown", EvidenceBasis.Measured, f.Label, FindingSeverity.Notice, $"{slower}; the cause could not be determined.", [Pct(clock)]));
                break;
        }
    }

    private static string Pct(double v) => v.ToString("0", CultureInfo.InvariantCulture) + "%";
}
