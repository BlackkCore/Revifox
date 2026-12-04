using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Diagnostics;

/// <summary>
/// The live snapshot (spec section 5/6): one short PDH sampling run (default 10 s, read-only, nothing elevated) of CPU, memory pressure, disk activity,
/// queue and latency, GPU, clock speed against rated, throttling counters and the top programs by CPU and disk.
/// The result is plain data for <see cref="LiveDiagnosis.Explain"/>. Program names live in the returned object only: this class has no store, writes no file
/// and logs nothing, so they are shown locally and never persisted. A counter that cannot be read leaves its field null (never zero, never "healthy").
/// </summary>
public sealed class LiveSnapshot(ICounterSource counters, IHardwareInfoSource hardware, Func<ReaderResult<PowerState>>? power = null, int? logicalCpus = null)
{
    public static readonly TimeSpan DefaultDuration = TimeSpan.FromSeconds(10);
    public const int IntervalMs = 1000, TopCount = 5, MaxNameLength = 64;

    private static readonly string[] Wanted =
    [
        CounterPaths.ProcessorUtility, CounterPaths.ProcessorPerformance, CounterPaths.ProcessorPerformanceLimitFlags,
        CounterPaths.ThermalZoneTemperature, CounterPaths.ThermalZonePassiveLimit, CounterPaths.ThermalZoneThrottleReasons,
        CounterPaths.MemoryCommittedBytes, CounterPaths.MemoryCommitLimit, CounterPaths.MemoryPagesInputPerSec,
        CounterPaths.PhysicalDiskIdleTime, CounterPaths.PhysicalDiskQueueLength, CounterPaths.PhysicalDiskLatencyRead, CounterPaths.PhysicalDiskLatencyWrite,
        CounterPaths.GpuEngineUtilization, CounterPaths.GpuAdapterDedicatedUsage,
        CounterPaths.ProcessCpuTime, CounterPaths.ProcessIoDataBytes,
    ];

    public LiveSnapshotData Run(TimeSpan? duration = null, CancellationToken ct = default)
    {
        var span = duration ?? DefaultDuration;
        var samples = Math.Max(2, (int)(span.TotalMilliseconds / IntervalMs));
        var r = counters.Sample(Wanted, samples, IntervalMs, ct);
        var all = r.Status == SourceStatus.Ok ? r.Data.Where(s => s.Status == SourceStatus.Ok).ToList() : [];

        double? Single(string path) => Median(all.Where(s => string.Equals(s.Path, path, StringComparison.OrdinalIgnoreCase)));
        List<(string Instance, IReadOnlyList<double> Values)> Instances(string wildcardPath) =>
            Matching(all, wildcardPath, out var prefix, out var suffix).Select(s => (s.Path[prefix.Length..^suffix.Length], s.Values)).ToList();
        // Busiest physical disk; "_Total" is skipped so one disk's figure is not hidden by an average.
        double? MaxDisk(string path, Func<double, double> map) =>
            Instances(path).Where(i => !i.Instance.Equals("_Total", StringComparison.OrdinalIgnoreCase)).Select(i => Median(i.Values) is { } m ? map(m) : (double?)null).Max();

        var cpu = Single(CounterPaths.ProcessorUtility) is { } u ? Math.Clamp(u, 0, 100) : (double?)null;
        var flags = Finite(all, CounterPaths.ProcessorPerformanceLimitFlags);
        var cpuEvidence = new CpuEvidenceInput(cpu, Single(CounterPaths.ProcessorPerformance), PowerOrNull(), Thermal(all), flags.Count == 0 ? null : (int)flags.Max(), false);

        MemoryPressureResult? memory = null;
        if (Single(CounterPaths.MemoryCommittedBytes) is { } committed && Single(CounterPaths.MemoryCommitLimit) is { } limit && limit >= 1 && committed >= 0)
            memory = MemoryPressure.Compute((long)committed, (long)limit, Single(CounterPaths.MemoryPagesInputPerSec)); // a missing paging rate stays missing (PagingMeasured = false), never 0

        var hw = HardwareClassifier.Classify(hardware.Read());
        bool? isHdd = hw.Storage is { } sc ? sc == HealthScoreStorageClass.Hdd : null;
        var disk = new DiskEvidenceInput(isHdd, MaxDisk(CounterPaths.PhysicalDiskLatencyRead, m => m), MaxDisk(CounterPaths.PhysicalDiskLatencyWrite, m => m));
        var active = MaxDisk(CounterPaths.PhysicalDiskIdleTime, idle => Math.Clamp(100 - idle, 0, 100));
        var queue = MaxDisk(CounterPaths.PhysicalDiskQueueLength, m => m);

        var gpu = new GpuEvidenceInput(Instances(CounterPaths.GpuAdapterDedicatedUsage).Select(i => Median(i.Values)).Max(), null, BusiestGpuEngine(Instances(CounterPaths.GpuEngineUtilization)));

        var (byCpu, byDisk) = Programs(Instances(CounterPaths.ProcessCpuTime), Instances(CounterPaths.ProcessIoDataBytes), Math.Max(1, logicalCpus ?? Environment.ProcessorCount));
        return new LiveSnapshotData(span, samples, cpuEvidence, memory, disk, active, queue, gpu, byCpu, byDisk);
    }

    private PowerState? PowerOrNull()
    {
        var p = (power ?? PowerStateReader.Read)();
        return p.Status == SourceStatus.Ok ? p.Data : null;
    }

    // Series of a wildcard counter: "\Group(*)\Name" matches "\Group(<instance>)\Name" with a non-empty instance.
    private static IEnumerable<CounterSeries> Matching(List<CounterSeries> all, string wildcardPath, out string prefix, out string suffix)
    {
        var at = wildcardPath.IndexOf("(*)", StringComparison.Ordinal);
        string pre = prefix = wildcardPath[..(at + 1)], suf = suffix = wildcardPath[(at + 2)..];
        return all.Where(s => s.Path.Length > pre.Length + suf.Length && s.Path.StartsWith(pre, StringComparison.OrdinalIgnoreCase) && s.Path.EndsWith(suf, StringComparison.OrdinalIgnoreCase));
    }

    private static IReadOnlyList<double> Finite(IEnumerable<CounterSeries> all, string path) =>
        all.Where(s => string.Equals(s.Path, path, StringComparison.OrdinalIgnoreCase)).SelectMany(s => s.Values).Where(double.IsFinite).ToList();

    private static double? Median(IEnumerable<CounterSeries> series) => Median(series.SelectMany(s => s.Values));

    private static double? Median(IEnumerable<double> values) => Stats.Median(values.Where(double.IsFinite).ToList());

    // Null when no thermal counter was read at all (then thermal throttling can never be claimed); constant readings are "no evidence" inside ThermalEvidence.
    private static ThermalAssessment? Thermal(List<CounterSeries> all)
    {
        List<CounterSeries> Of(string wildcard) => Matching(all, wildcard, out _, out _).ToList();
        var t = Of(CounterPaths.ThermalZoneTemperature);
        var p = Of(CounterPaths.ThermalZonePassiveLimit);
        var h = Of(CounterPaths.ThermalZoneThrottleReasons);
        return t.Count + p.Count + h.Count == 0 ? null : ThermalEvidence.AssessZones(t, p, h);
    }

    // Engines are grouped without the program id (the same engine used by many programs adds up); the busiest engine counts. Never per program.
    private static double? BusiestGpuEngine(List<(string Instance, IReadOnlyList<double> Values)> instances) =>
        instances.Select(i => (Key: StripPid(i.Instance), Mean: Mean(i.Values)))
            .Where(i => i.Mean is not null)
            .GroupBy(i => i.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => (double?)Math.Min(100, g.Sum(i => i.Mean!.Value)))
            .Max(); // double? so an empty list (no GPU) is null, not an exception

    private static string StripPid(string instance)
    {
        if (!instance.StartsWith("pid_", StringComparison.OrdinalIgnoreCase)) return instance;
        var next = instance.IndexOf('_', 4);
        return next < 0 ? instance : instance[(next + 1)..];
    }

    private static double? Mean(IReadOnlyList<double> v)
    {
        var f = v.Where(double.IsFinite).ToList();
        return f.Count == 0 ? null : f.Average();
    }

    private static (IReadOnlyList<LiveProcess>, IReadOnlyList<LiveProcess>) Programs(
        List<(string Instance, IReadOnlyList<double> Values)> cpu, List<(string Instance, IReadOnlyList<double> Values)> io, int logicalCpus)
    {
        var table = new Dictionary<string, (double Cpu, double Disk)>(StringComparer.OrdinalIgnoreCase);
        void Add(List<(string Instance, IReadOnlyList<double> Values)> source, bool isCpu)
        {
            foreach (var (instance, values) in source)
            {
                var name = ProgramName(instance);
                if (name is null || Mean(values) is not { } m) continue;
                var cur = table.GetValueOrDefault(name);
                table[name] = isCpu ? (cur.Cpu + Math.Max(0, m) / logicalCpus, cur.Disk) : (cur.Cpu, cur.Disk + Math.Max(0, m));
            }
        }
        Add(cpu, true);
        Add(io, false);
        var all = table.Select(kv => new LiveProcess(kv.Key, Math.Min(100, kv.Value.Cpu), kv.Value.Disk)).ToList();
        return (all.Where(p => p.CpuPercent > 0).OrderByDescending(p => p.CpuPercent).ThenBy(p => p.Name, StringComparer.Ordinal).Take(TopCount).ToList(),
            all.Where(p => p.DiskBytesPerSec > 0).OrderByDescending(p => p.DiskBytesPerSec).ThenBy(p => p.Name, StringComparer.Ordinal).Take(TopCount).ToList());
    }

    // "chrome#2" -> "chrome"; the system pseudo-instances are not programs.
    private static string? ProgramName(string instance)
    {
        var hash = instance.LastIndexOf('#');
        var name = hash > 0 && instance[(hash + 1)..].All(char.IsAsciiDigit) ? instance[..hash] : instance;
        if (name.Length == 0 || name.Equals("_Total", StringComparison.OrdinalIgnoreCase) || name.Equals("Idle", StringComparison.OrdinalIgnoreCase)) return null;
        name = PathPrivacy.Sanitize(name);
        return name.Length > MaxNameLength ? name[..MaxNameLength] : name;
    }
}
