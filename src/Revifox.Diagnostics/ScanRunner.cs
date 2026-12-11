using System.Diagnostics;
using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.Diagnostics;

public enum ScanItemStatus { Collected, Missing }

/// <param name="Input">One of the scan's inputs (see <see cref="ScanRunner"/>); <paramref name="Reason"/> is a fixed phrase for a missing one, never data.</param>
public sealed record ScanItem(string Input, ScanItemStatus Status, string? Reason = null);

public sealed record ScanResult(
    DateTimeOffset RunAtUtc,
    HardwareClass Hardware,
    IReadOnlyList<ScanItem> Items,
    int SamplesStored,
    IReadOnlyDictionary<string, long>? CollectorDurationsMs = null);

/// <summary>
/// Gathers the six health-score inputs, read-only, and stores them as metric samples (aggregates only). A input that cannot be measured is recorded as
/// <see cref="ScanItemStatus.Missing"/> with a reason and NO sample: nothing is invented and nothing stale is reused.
/// <list type="bullet">
/// <item>boot: median of the newest <see cref="BootWindowSize"/> comparable stored boots (same selection as the timeline);</item>
/// <item>memory pressure and background load: one short PDH sample, reduced to a median + spread before storing; background CPU only counts when the PC is idle;</item>
/// <item>storage: system-drive free percent, and the file probe's p95 read latency;</item>
/// <item>stability: crash events of the last 30 days;</item>
/// <item>responsiveness: <see cref="IProbeRunner"/>.</item>
/// </list>
/// Process and counter-instance names never reach the store: only the fixed <see cref="MetricNames"/> are written.
/// </summary>
public sealed class ScanRunner(MeasurementStore store, ICounterSource counters, IEventSource events, IDriveSpaceSource drives,
    IHardwareInfoSource hardware, IProbeRunner probes, IConditionsSource? conditions = null, TimeProvider? time = null,
    IMeasurementReader? historyReader = null)
{
    // v0 assumption: a "short" sample is 5 readings, 1 s apart (about 5 s), enough for a median without making the scan slow.
    public const int PdhSamples = 5, PdhIntervalMs = 1000;

    // v0 assumption: the boot input is the median of the newest 10 comparable boots (about a week or two of use), so a real change moves it within days, not weeks.
    public const int BootWindowSize = 10;

    public const string InputBoot = "boot", InputMemory = "memory", InputBackground = "background", InputFreeSpace = "storage-free",
        InputLatency = "storage-latency", InputStability = "stability", InputResponsiveness = "responsiveness";

    /// <summary>The reason for an input whose source threw: a fixed phrase, never the exception's text.</summary>
    public const string UnavailableReason = "this measurement is not available on this PC";

    public ScanResult Run(CancellationToken ct = default)
    {
        var runAt = (time ?? TimeProvider.System).GetUtcNow();
        var samples = new List<MetricSample>();
        var items = new List<ScanItem>();
        var durations = new Dictionary<string, long>(StringComparer.Ordinal);
        void Collected(string input) => items.Add(new ScanItem(input, ScanItemStatus.Collected));
        void Missing(string input, string reason) => items.Add(new ScanItem(input, ScanItemStatus.Missing, reason));
        MetricSample Single(string name, string unit, double value) => new(name, value, unit, runAt, MetricKind.Single, 1, 0, runAt);
        MetricSample Aggregate(string name, string unit, IReadOnlyList<double> values) =>
            new(name, Stats.Median(values)!.Value, unit, runAt, MetricKind.Aggregate, values.Count, Stats.Spread(values), runAt);
        MetricSample FromSummary(string name, string unit, ProbeSummary s) => new(name, s.Median, unit, runAt, MetricKind.Aggregate, s.Samples, s.Spread, runAt);

        // A source that throws (a counter set, event log or API that this Windows version or architecture lacks) costs only its own inputs.
        void Measure(string stage, Action read, params string[] inputs)
        {
            var sw = Stopwatch.StartNew();
            try { read(); }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                foreach (var input in inputs.Where(n => items.All(x => x.Input != n))) Missing(input, UnavailableReason);
            }
            finally
            {
                sw.Stop();
                durations[stage] = sw.ElapsedMilliseconds;
            }
        }

        var hw = new HardwareClass(null, null); // unknown unless the read succeeds
        Measure("hardware", () => hw = HardwareClassifier.Classify(hardware.Read()));
        var history = historyReader ?? store;
        var stored = history.GetBoots();

        // Boot.
        var updateTimes = history.GetTimelineEvents()
            .Where(e => e.Kind == TimelineEventKind.WindowsUpdateInstalled && ServicingRelevance.IsRelevant(e)).Select(e => e.TimeUtc);
        var boots = BootSelector.SelectComparable(stored, updateTimes).TakeLast(BootWindowSize).Select(b => b.TotalMs!.Value / 1000.0).ToList();
        if (boots.Count > 0) { samples.Add(Aggregate(MetricNames.BootSeconds, "s", boots)); Collected(InputBoot); }
        else Missing(InputBoot, "no comparable boots stored");

        // Stability.
        Measure("stability", () =>
        {
            var crashes = CrashEventReader.ReadDetailed(events);
            if (crashes.Result.Status != SourceStatus.Ok || crashes.ApplicationLog != SourceStatus.Ok || crashes.SystemLog != SourceStatus.Ok)
                Missing(InputStability, "an event log could not be read"); // an unreadable log's crashes are absent, so zero would be a lie
            else if (LogCoverage.Days(events) is not { } coveredDays)
                Missing(InputStability, "an event log could not be read"); // how far back the logs reach is unknown, so "no crashes" would be unproven
            else
            {
                var stability = StabilityInputs.From(crashes.Result.Data, runAt, coveredDays);
                samples.Add(Single(MetricNames.AppCrashes, "count", stability.AppCrashes));
                samples.Add(Single(MetricNames.BlueScreens, "count", stability.BlueScreens));
                samples.Add(Single(MetricNames.UnexpectedShutdowns, "count", stability.UnexpectedShutdowns));
                samples.Add(Single(MetricNames.DaysObserved, "days", stability.DaysObserved));
                Collected(InputStability);
            }
        }, InputStability);

        // Storage free space.
        Measure("storage-free", () =>
        {
            var drive = drives.ReadSystemDrive();
            if (drive.Status == SourceStatus.Ok && drive.Data is { TotalBytes: > 0 } space)
            {
                samples.Add(Single(MetricNames.FreePercent, "percent", 100.0 * space.FreeBytes / space.TotalBytes));
                Collected(InputFreeSpace);
            }
            else Missing(InputFreeSpace, "system drive size could not be read");
        }, InputFreeSpace);

        // Memory pressure and background load from one short PDH sample, stored as aggregates only.
        Measure("pdh", () =>
        {
            var pdh = counters.Sample([CounterPaths.MemoryCommittedBytes, CounterPaths.MemoryCommitLimit, CounterPaths.ProcessorUtility], PdhSamples, PdhIntervalMs, ct);
            CounterSeries? Series(string path) => pdh.Status == SourceStatus.Ok
                ? pdh.Data.FirstOrDefault(s => s.Status == SourceStatus.Ok && string.Equals(s.Path, path, StringComparison.OrdinalIgnoreCase)) : null;
            var committed = Series(CounterPaths.MemoryCommittedBytes);
            var limit = Series(CounterPaths.MemoryCommitLimit);
            var ratios = committed is null || limit is null ? []
                : committed.Values.Zip(limit.Values).Where(p => p.Second > 0 && p.First >= 0).Select(p => p.First / p.Second).ToList();
            if (ratios.Count > 0) { samples.Add(Aggregate(MetricNames.MemoryCommitRatio, "ratio", ratios)); Collected(InputMemory); }
            else Missing(InputMemory, "memory counters unavailable");

            var cpu = Series(CounterPaths.ProcessorUtility)?.Values.Where(v => double.IsFinite(v) && v >= 0).ToList() ?? [];
            switch (IdleRule.Decide(cpu))
            {
                case IdleDecision.Idle: samples.Add(Aggregate(MetricNames.BackgroundCpuPercent, "percent", cpu)); Collected(InputBackground); break;
                case IdleDecision.Busy: Missing(InputBackground, "PC was not idle, so the load is not background load"); break;
                default: Missing(InputBackground, "CPU counter unavailable"); break;
            }
        }, InputMemory, InputBackground);

        // Responsiveness (and the file probe's read latency for the storage score).
        Measure("probes", () =>
        {
            var probe = probes.Run(ct);
            if (probe is { Status: ProbeRunStatus.Ok, Start: { } start, Window: { } window, File: { } file, ReadP95Ms: { } p95 })
            {
                var index = ResponsivenessIndex.Combine(start, window, file, hw.Storage);
                samples.Add(new MetricSample(MetricNames.ResponsivenessTotalMs, index.TotalMs, "ms", runAt, MetricKind.Aggregate, index.Samples, index.SpreadMs, runAt));
                samples.Add(FromSummary(MetricNames.ProbeStartMs, "ms", start));
                samples.Add(FromSummary(MetricNames.ProbeWindowMs, "ms", window));
                samples.Add(FromSummary(MetricNames.ProbeFileMs, "ms", file));
                samples.Add(FromSummary(MetricNames.ReadLatencyP95Ms, "ms", p95));
                Collected(InputResponsiveness);
                Collected(InputLatency);
            }
            else
            {
                var reason = probe.Status switch
                {
                    ProbeRunStatus.NotIdle => "PC was not idle",
                    ProbeRunStatus.ProbeMissing => "probe program not found in the app folder",
                    _ => "a probe did not give enough valid runs",
                };
                Missing(InputResponsiveness, reason);
                Missing(InputLatency, reason);
            }
        }, InputResponsiveness, InputLatency);

        // Dead band: next to each banded metric store its basis (see ScoreBasis), computed against the previous complete scan's basis.
        var previousRun = ScoreBasis.PreviousRun(store, runAt);
        foreach (var (metric, band) in ScoreBasis.Banded(hw))
            if (samples.Find(x => x.Name == metric) is { } sample
                && HealthScoreCalculator.BasisOf(ScoreBasis.ToMetric(sample, ScoreBasis.PreviousBasis(store, metric, previousRun)), band) is { } basis)
                samples.Add(Single(ScoreBasis.NameOf(metric), sample.Unit, basis));

        // Persist: conditions, then every sample plus, last, the class markers (they make the scan visible to HealthScoreService) in ONE transaction.
        MeasurementConditions? c = null;
        Measure("conditions", () => c = conditions?.Read(runAt));
        if (c is not null) store.RecordConditions(runAt, c);
        samples.Add(Single(MetricNames.StorageClass, "class", hw.Storage is { } sc ? (int)sc : MetricNames.UnknownClass));
        samples.Add(Single(MetricNames.RamClass, "class", hw.Ram is { } rc ? (int)rc : MetricNames.UnknownClass));
        store.RecordMetrics(samples);
        return new ScanResult(runAt, hw, items, samples.Count, durations);
    }
}
