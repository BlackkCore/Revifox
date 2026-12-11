using Microsoft.Extensions.Time.Testing;
using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.Diagnostics;

internal sealed class FakeCounters(ReaderResult<IReadOnlyList<CounterSeries>> result) : ICounterSource
{
    public static readonly string[] Wanted = [CounterPaths.MemoryCommittedBytes, CounterPaths.MemoryCommitLimit, CounterPaths.ProcessorUtility];

    public static FakeCounters Normal(double cpu = 2, double commitRatio = 0.5) => new(ReaderResult<IReadOnlyList<CounterSeries>>.Ok(
    [
        new(CounterPaths.MemoryCommittedBytes, SourceStatus.Ok, [commitRatio * 1000, commitRatio * 1000, commitRatio * 1000, commitRatio * 1000, commitRatio * 1000]),
        new(CounterPaths.MemoryCommitLimit, SourceStatus.Ok, [1000, 1000, 1000, 1000, 1000]),
        new(CounterPaths.ProcessorUtility, SourceStatus.Ok, [cpu, cpu, cpu, cpu, cpu]),
        // A series the scan never asked for (raw instance names must never be stored).
        new(@"\Process(secret-app)\% Processor Time", SourceStatus.Ok, [50, 50]),
    ]));

    public ReaderResult<IReadOnlyList<CounterSeries>> Sample(IReadOnlyList<string> counterPaths, int samples, int intervalMs, CancellationToken ct = default) => result;
}

/// <summary>Crash queries get the scripted events; the coverage probe ("any event at least N days old?") is answered from the per-log coverage in days.</summary>
internal sealed class FakeEvents(EventQueryResult application, EventQueryResult system, int applicationCoverageDays = 40, int systemCoverageDays = 40) : IEventSource
{
    public static FakeEvents Quiet() => new(new(SourceStatus.Ok, []), new(SourceStatus.Ok, []));

    public EventQueryResult Query(string channel, string xpath, IReadOnlyList<string> dataFields, int maxEvents)
    {
        var scripted = channel == "Application" ? application : system;
        const string marker = ">= ";
        var at = xpath.IndexOf(marker, StringComparison.Ordinal);
        if (at < 0) return scripted;
        var days = long.Parse(xpath[(at + marker.Length)..xpath.IndexOf(']', at)], System.Globalization.CultureInfo.InvariantCulture) / 86_400_000L;
        var covered = channel == "Application" ? applicationCoverageDays : systemCoverageDays;
        return new EventQueryResult(scripted.Status, covered >= days ? [new EventRecordData(1, "p", DateTimeOffset.UnixEpoch, [])] : []);
    }
}

internal sealed class FakeDrives(ReaderResult<DriveSpace> r) : IDriveSpaceSource
{
    public ReaderResult<DriveSpace> ReadSystemDrive() => r;
}

internal sealed class FakeHardware(HardwareInfo info) : IHardwareInfoSource
{
    public HardwareInfo Read() => info;
}

internal sealed class FakeProbes(ProbeRunResult r) : IProbeRunner
{
    public ProbeRunResult Run(CancellationToken ct = default) => r;
}

internal sealed class FakeConditions(MeasurementConditions? c) : IConditionsSource
{
    public MeasurementConditions? Read(DateTimeOffset nowUtc) => c;
}

public sealed class ScanRunnerTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "RevifoxScanTests-" + Guid.NewGuid().ToString("N"));
    private readonly MeasurementStore _store;

    public ScanRunnerTests()
    {
        Directory.CreateDirectory(_dir);
        _store = MeasurementStore.Open(Path.Combine(_dir, "m.db"));
        _store.UpsertBoots(Enumerable.Range(1, 6).Select(i => new BootRecord(Now.AddDays(-i), BootType.Cold, 20_000 + i * 1000, null, null, null)));
    }

    public void Dispose()
    {
        _store.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private static readonly HardwareInfo Nvme32 = new(SourceStatus.Ok,
        [new StorageHealth("disk0", StorageMediaType.Ssd, StorageBusType.Nvme, 1_000_000_000_000, null, null, null, SourceStatus.AccessDenied)], null, 32L * 1024 * 1024 * 1024);

    private static ProbeRunResult GoodProbes => new(ProbeRunStatus.Ok, new(15, 1, 5), new(5, 1, 5), new(150, 5, 5), new(0.15, 0.01, 5));

    private ScanRunner Runner(ICounterSource? counters = null, IEventSource? events = null, ReaderResult<DriveSpace>? drive = null, HardwareInfo? hw = null,
        ProbeRunResult? probes = null, MeasurementConditions? conditions = null, DateTimeOffset? at = null) =>
        new(_store, counters ?? FakeCounters.Normal(), events ?? FakeEvents.Quiet(),
            new FakeDrives(drive ?? ReaderResult<DriveSpace>.Ok(new DriveSpace(1000, 400))),
            new FakeHardware(hw ?? Nvme32), new FakeProbes(probes ?? GoodProbes), conditions is null ? null : new FakeConditions(conditions), new FakeTimeProvider(at ?? Now));

    private ScanItem Item(ScanResult r, string input) => r.Items.Single(i => i.Input == input);

    [Fact]
    public void Full_scan_stores_the_six_inputs_and_the_score_comes_from_the_store()
    {
        var scan = Runner(conditions: new MeasurementConditions(true, "Balanced", 100, false, 26100, false)).Run(TestContext.Current.CancellationToken);
        Assert.All(scan.Items, i => Assert.Equal(ScanItemStatus.Collected, i.Status));
        Assert.Equal(40.0, _store.GetLatestMetric(MetricNames.FreePercent)!.Value, 6);
        var boot = _store.GetLatestMetric(MetricNames.BootSeconds)!;
        Assert.Equal(MetricKind.Aggregate, boot.Kind);
        Assert.Equal(23.5, boot.Value, 6); // median of 21..26 s
        Assert.Equal(6, boot.Samples);
        Assert.Equal(0.5, _store.GetLatestMetric(MetricNames.MemoryCommitRatio)!.Value, 6);
        Assert.Equal(170, _store.GetLatestMetric(MetricNames.ResponsivenessTotalMs)!.Value, 6);
        Assert.Equal(0.15, _store.GetLatestMetric(MetricNames.ReadLatencyP95Ms)!.Value, 6);
        Assert.NotNull(_store.GetLastConditions());

        var score = new HealthScoreService(_store).Compute();
        Assert.NotNull(score);
        Assert.Equal(scan.RunAtUtc, score.RunAtUtc);
        Assert.Equal(6, score.Result.BasedOn);
        Assert.NotNull(score.Result.Overall);
        Assert.Equal(HealthScoreStorageClass.Nvme, score.Hardware.Storage);
        Assert.Equal(HealthScoreRamClass.Gb32Plus, score.Hardware.Ram);
        Assert.Equal(HealthScoreModel.Version, score.Result.Version);
    }

    private sealed class Broken : ICounterSource, IEventSource, IDriveSpaceSource, IHardwareInfoSource, IProbeRunner, IConditionsSource
    {
        private static Exception Boom() => new System.ComponentModel.Win32Exception("not on this Windows version");
        public ReaderResult<IReadOnlyList<CounterSeries>> Sample(IReadOnlyList<string> counterPaths, int samples, int intervalMs, CancellationToken ct = default) => throw Boom();
        public EventQueryResult Query(string channel, string xpath, IReadOnlyList<string> dataFields, int maxEvents) => throw Boom();
        public ReaderResult<DriveSpace> ReadSystemDrive() => throw Boom();
        HardwareInfo IHardwareInfoSource.Read() => throw Boom();
        public ProbeRunResult Run(CancellationToken ct = default) => throw Boom();
        public MeasurementConditions? Read(DateTimeOffset nowUtc) => throw Boom();
    }

    [Fact]
    public void A_source_that_throws_leaves_only_its_own_inputs_missing_and_the_scan_finishes()
    {
        var broken = new Broken();
        var allBroken = new ScanRunner(_store, broken, broken, broken, broken, broken, broken, new FakeTimeProvider(Now)).Run(TestContext.Current.CancellationToken);
        Assert.Equal(7, allBroken.Items.Count);
        Assert.Equal(ScanItemStatus.Collected, Item(allBroken, ScanRunner.InputBoot).Status); // stored history still reads
        Assert.All(allBroken.Items.Where(i => i.Input != ScanRunner.InputBoot), i =>
        {
            Assert.Equal(ScanItemStatus.Missing, i.Status);
            Assert.Equal(ScanRunner.UnavailableReason, i.Reason); // a fixed phrase, never the exception text
        });
        Assert.NotNull(new HealthScoreService(_store).Compute());

        var eventsOnly = Runner(events: broken, at: Now.AddMinutes(1)).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ScanItemStatus.Missing, Item(eventsOnly, ScanRunner.InputStability).Status);
        Assert.All(eventsOnly.Items.Where(i => i.Input != ScanRunner.InputStability), i => Assert.Equal(ScanItemStatus.Collected, i.Status));
    }

    [Fact]
    public void Cancelling_during_a_source_still_cancels_the_scan()
    {
        var cancelled = new FakeProbes(GoodProbes);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var runner = new ScanRunner(_store, new CancellingCounters(), FakeEvents.Quiet(), new FakeDrives(ReaderResult<DriveSpace>.Ok(new DriveSpace(1000, 400))),
            new FakeHardware(Nvme32), cancelled, time: new FakeTimeProvider(Now));
        Assert.Throws<OperationCanceledException>(() => runner.Run(cts.Token));
    }

    private sealed class CancellingCounters : ICounterSource
    {
        public ReaderResult<IReadOnlyList<CounterSeries>> Sample(IReadOnlyList<string> counterPaths, int samples, int intervalMs, CancellationToken ct = default) =>
            throw new OperationCanceledException(ct);
    }

    [Fact]
    public void Only_fixed_metric_names_are_stored_and_no_counter_instance_or_process_name()
    {
        var scan = Runner().Run(TestContext.Current.CancellationToken);
        var stored = MetricNames.All.Sum(n => _store.GetMetrics(n).Count);
        Assert.Equal(scan.SamplesStored, stored);
        Assert.DoesNotContain(MetricNames.All, n => n.Contains('\\') || n.Contains('(') || n.Contains("secret", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Score_is_reproducible_from_the_stored_data_alone()
    {
        Runner().Run(TestContext.Current.CancellationToken);
        var service = new HealthScoreService(_store);
        var a = service.Compute()!;
        var b = new HealthScoreService(_store).Compute()!;
        Assert.Equal(a.Result.Overall, b.Result.Overall);
        Assert.Equal(a.Result.SubScores.Select(s => (s.Score, s.Confidence, s.Contribution)), b.Result.SubScores.Select(s => (s.Score, s.Confidence, s.Contribution)));
        Assert.Equal(a.Result.Uncertainty, b.Result.Uncertainty);
    }

    [Fact]
    public void A_busy_PC_gives_no_probe_numbers_and_the_score_says_based_on_five()
    {
        var scan = Runner(probes: ProbeRunResult.None(ProbeRunStatus.NotIdle)).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ScanItemStatus.Missing, Item(scan, ScanRunner.InputResponsiveness).Status);
        Assert.Equal(ScanItemStatus.Missing, Item(scan, ScanRunner.InputLatency).Status);
        Assert.Null(_store.GetLatestMetric(MetricNames.ResponsivenessTotalMs));
        Assert.Null(_store.GetLatestMetric(MetricNames.ReadLatencyP95Ms));
        var score = new HealthScoreService(_store).Compute()!;
        Assert.Equal(5, score.Result.BasedOn);
        Assert.Null(score.Result.SubScores.Single(s => s.Kind == HealthScoreKind.Responsiveness).Score);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.NotAvailable)]
    public void An_unreadable_event_log_makes_stability_missing_and_never_zero_crashes(SourceStatus failed)
    {
        var events = new FakeEvents(new(SourceStatus.Ok, []), new(failed, []));
        var scan = Runner(events: events).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ScanItemStatus.Missing, Item(scan, ScanRunner.InputStability).Status);
        Assert.Empty(_store.GetMetrics(MetricNames.AppCrashes));
        Assert.Null(new HealthScoreService(_store).Compute()!.Result.SubScores.Single(s => s.Kind == HealthScoreKind.Stability).Score);
    }

    [Fact]
    public void Crash_events_are_counted_and_a_blue_screens_power_event_is_not_counted_twice()
    {
        var app = new EventQueryResult(SourceStatus.Ok,
        [
            new(1000, "Application Error", Now.AddDays(-2), ["a.exe", "1.0", "c0000005", "m.dll"]),
            new(1000, "Application Error", Now.AddDays(-60), ["old.exe", "1.0", "c0000005", "m.dll"]), // outside the 30 days
        ]);
        var sys = new EventQueryResult(SourceStatus.Ok,
        [
            new(1001, "Microsoft-Windows-WER-SystemErrorReporting", Now.AddDays(-3), ["0x000000d1 (0x1, 0x2)"]),
            new(41, "Microsoft-Windows-Kernel-Power", Now.AddDays(-3).AddMinutes(1), ["209"]), // same crash
            new(41, "Microsoft-Windows-Kernel-Power", Now.AddDays(-5), ["0"]), // a real power loss
        ]);
        Runner(events: new FakeEvents(app, sys)).Run(TestContext.Current.CancellationToken);
        Assert.Equal(1, _store.GetLatestMetric(MetricNames.AppCrashes)!.Value);
        Assert.Equal(1, _store.GetLatestMetric(MetricNames.BlueScreens)!.Value);
        Assert.Equal(1, _store.GetLatestMetric(MetricNames.UnexpectedShutdowns)!.Value);
        Assert.Equal(30, _store.GetLatestMetric(MetricNames.DaysObserved)!.Value);
    }

    [Theory]
    [InlineData(40, 40, 30)]
    [InlineData(25, 40, 21)] // the shorter log decides
    [InlineData(40, 10, 7)]
    [InlineData(3, 40, 1)]
    public void Observed_days_come_from_the_shorter_log_not_from_the_stored_boot_history(int appDays, int systemDays, int expected)
    {
        // The stored boots reach back a year; that says nothing about how far the event logs go.
        _store.UpsertBoots([new BootRecord(Now.AddDays(-365), BootType.Cold, 30_000, null, null, null)]);
        var events = new FakeEvents(new(SourceStatus.Ok, []), new(SourceStatus.Ok, []), appDays, systemDays);
        Runner(events: events).Run(TestContext.Current.CancellationToken);
        Assert.Equal(expected, _store.GetLatestMetric(MetricNames.DaysObserved)!.Value);
    }

    [Fact]
    public void Old_events_in_one_log_do_not_extend_the_coverage_of_the_other()
    {
        var app = new EventQueryResult(SourceStatus.Ok, [new(1000, "Application Error", Now.AddDays(-60), ["a.exe", "1.0", "c0000005", "m.dll"])]);
        Runner(events: new FakeEvents(app, new(SourceStatus.Ok, []), 40, 5)).Run(TestContext.Current.CancellationToken);
        Assert.Equal(1, _store.GetLatestMetric(MetricNames.DaysObserved)!.Value);
    }

    [Fact]
    public void No_comparable_boots_means_boot_is_missing()
    {
        _store.Dispose();
        using var empty = MeasurementStore.Open(Path.Combine(_dir, "empty.db"));
        var runner = new ScanRunner(empty, FakeCounters.Normal(), FakeEvents.Quiet(), new FakeDrives(ReaderResult<DriveSpace>.Ok(new DriveSpace(1000, 400))),
            new FakeHardware(Nvme32), new FakeProbes(GoodProbes), null, new FakeTimeProvider(Now));
        var scan = runner.Run(TestContext.Current.CancellationToken);
        Assert.Equal(ScanItemStatus.Missing, Item(scan, ScanRunner.InputBoot).Status);
        Assert.Equal(ScanItemStatus.Collected, Item(scan, ScanRunner.InputStability).Status); // stability does not depend on stored boots
        Assert.Null(empty.GetLatestMetric(MetricNames.BootSeconds));
    }

    [Fact]
    public void Missing_counters_make_memory_and_background_missing()
    {
        var scan = Runner(counters: new FakeCounters(ReaderResult<IReadOnlyList<CounterSeries>>.NotAvailable([]))).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ScanItemStatus.Missing, Item(scan, ScanRunner.InputMemory).Status);
        Assert.Equal(ScanItemStatus.Missing, Item(scan, ScanRunner.InputBackground).Status);
        Assert.Null(_store.GetLatestMetric(MetricNames.MemoryCommitRatio));
    }

    [Fact]
    public void Busy_cpu_is_not_background_load_but_memory_is_still_stored()
    {
        var scan = Runner(counters: FakeCounters.Normal(cpu: 70)).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ScanItemStatus.Missing, Item(scan, ScanRunner.InputBackground).Status);
        Assert.Equal(ScanItemStatus.Collected, Item(scan, ScanRunner.InputMemory).Status);
        Assert.Null(_store.GetLatestMetric(MetricNames.BackgroundCpuPercent));
    }

    [Fact]
    public void Unknown_drive_size_means_free_space_missing()
    {
        var scan = Runner(drive: ReaderResult<DriveSpace>.ReadError()).Run(TestContext.Current.CancellationToken);
        Assert.Equal(ScanItemStatus.Missing, Item(scan, ScanRunner.InputFreeSpace).Status);
        Assert.Null(_store.GetLatestMetric(MetricNames.FreePercent));
    }

    [Fact]
    public void Unknown_hardware_is_stored_as_unknown_and_responsiveness_and_boot_drop_out_of_the_score()
    {
        var hw = new HardwareInfo(SourceStatus.AccessDenied, [], null, null);
        Runner(hw: hw).Run(TestContext.Current.CancellationToken);
        Assert.Equal(MetricNames.UnknownClass, _store.GetLatestMetric(MetricNames.StorageClass)!.Value);
        Assert.Equal(MetricNames.UnknownClass, _store.GetLatestMetric(MetricNames.RamClass)!.Value);
        var score = new HealthScoreService(_store).Compute()!;
        Assert.Null(score.Hardware.Storage);
        Assert.Null(score.Hardware.Ram);
        var bySubScore = score.Result.SubScores.ToDictionary(s => s.Kind, s => s.Score);
        Assert.Null(bySubScore[HealthScoreKind.Boot]);
        Assert.Null(bySubScore[HealthScoreKind.Responsiveness]);
        Assert.Null(bySubScore[HealthScoreKind.MemoryPressure]);
        Assert.Null(score.Result.Overall); // 3 of 6 left: not enough measurements
    }

    [Fact]
    public void Mixed_drive_pc_scores_responsiveness_when_windows_volume_resolves_and_withholds_it_when_ambiguous()
    {
        var mixedDrives = ReaderResult<IReadOnlyList<StorageHealth>>.Ok(
        [
            new("disk0", StorageMediaType.Hdd, StorageBusType.Sata, 1_000_000_000_000, null, null, null, SourceStatus.AccessDenied),
            new("disk1", StorageMediaType.Ssd, StorageBusType.Nvme, 1_000_000_000_000, null, null, null, SourceStatus.AccessDenied),
            new("disk2", StorageMediaType.Ssd, StorageBusType.Nvme, 256_000_000_000, null, null, null, SourceStatus.AccessDenied),
        ]);

        static byte[] VolumeExtents(params uint[] diskNumbers)
        {
            var buffer = new byte[8 + diskNumbers.Length * 24];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buffer, (uint)diskNumbers.Length);
            for (var i = 0; i < diskNumbers.Length; i++)
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(8 + i * 24, 4), diskNumbers[i]);
            return buffer;
        }

        var probes = new ProbeRunResult(ProbeRunStatus.Ok, new(15, 1, 5), new(5, 1, 5), new(150, 5, 5), new(0.2, 0.01, 5));

        // Unambiguous Windows volume on OS disk 2 (matched to NVMe SSD disk2) among mixed HDD + NVMe drives -> Responsiveness is scored.
        var resolvedDiskNumber = SystemVolumeDiskReader.ParseVolumeDiskNumber(VolumeExtents(2));
        Assert.Equal(2, resolvedDiskNumber);
        var resolvedId = "disk" + resolvedDiskNumber;
        var resolvedScan = new ScanRunner(_store, FakeCounters.Normal(), FakeEvents.Quiet(),
            new FakeDrives(ReaderResult<DriveSpace>.Ok(new DriveSpace(1000, 400))),
            new HardwareInfoSource(mixedDrives, resolvedId), new FakeProbes(probes), time: new FakeTimeProvider(Now)).Run(TestContext.Current.CancellationToken);
        Assert.Equal(HealthScoreStorageClass.Nvme, resolvedScan.Hardware.Storage);
        var resolvedScore = new HealthScoreService(_store).Compute(Now)!;
        Assert.Equal(HealthScoreStorageClass.Nvme, resolvedScore.Hardware.Storage);
        Assert.NotNull(resolvedScore.Result.SubScores.Single(s => s.Kind == HealthScoreKind.Responsiveness).Score);

        // Ambiguous multi-disk volume (spans disk 0 + disk 2) -> drive stays unknown and Responsiveness stays unmeasured despite 0.2 ms latency.
        var spannedDiskNumber = SystemVolumeDiskReader.ParseVolumeDiskNumber(VolumeExtents(0, 2));
        Assert.Null(spannedDiskNumber);
        var ambiguousAt = Now.AddHours(1);
        var ambiguousScan = new ScanRunner(_store, FakeCounters.Normal(), FakeEvents.Quiet(),
            new FakeDrives(ReaderResult<DriveSpace>.Ok(new DriveSpace(1000, 400))),
            new HardwareInfoSource(mixedDrives, null), new FakeProbes(probes), time: new FakeTimeProvider(ambiguousAt)).Run(TestContext.Current.CancellationToken);
        Assert.Null(ambiguousScan.Hardware.Storage);
        var ambiguousScore = new HealthScoreService(_store).Compute(ambiguousAt)!;
        Assert.Null(ambiguousScore.Hardware.Storage);
        Assert.Null(ambiguousScore.Result.SubScores.Single(s => s.Kind == HealthScoreKind.Responsiveness).Score);

        // Windows volume resolves to a drive whose type is unknown -> Responsiveness stays unmeasured.
        var unknownTypeDrives = ReaderResult<IReadOnlyList<StorageHealth>>.Ok(
        [
            new("disk0", StorageMediaType.Hdd, StorageBusType.Sata, 1_000_000_000_000, null, null, null, SourceStatus.AccessDenied),
            new("disk2", StorageMediaType.Unknown, StorageBusType.Sata, 256_000_000_000, null, null, null, SourceStatus.AccessDenied),
        ]);
        var unknownTypeAt = Now.AddHours(2);
        var unknownTypeScan = new ScanRunner(_store, FakeCounters.Normal(), FakeEvents.Quiet(),
            new FakeDrives(ReaderResult<DriveSpace>.Ok(new DriveSpace(1000, 400))),
            new HardwareInfoSource(unknownTypeDrives, resolvedId), new FakeProbes(probes), time: new FakeTimeProvider(unknownTypeAt)).Run(TestContext.Current.CancellationToken);
        Assert.Null(unknownTypeScan.Hardware.Storage);
        var unknownTypeScore = new HealthScoreService(_store).Compute(unknownTypeAt)!;
        Assert.Null(unknownTypeScore.Hardware.Storage);
        Assert.Null(unknownTypeScore.Result.SubScores.Single(s => s.Kind == HealthScoreKind.Responsiveness).Score);
    }

    [Fact]
    public void A_scan_that_never_finished_is_invisible_to_the_score()
    {
        _store.RecordMetric(new MetricSample(MetricNames.BootSeconds, 25, "s", Now, MetricKind.Aggregate, 3, 1, Now)); // no class markers = no complete scan
        Assert.Null(new HealthScoreService(_store).Compute());
    }

    [Fact]
    public void Each_score_uses_only_its_own_scan_and_the_latest_scan_wins()
    {
        Runner(at: Now).Run(TestContext.Current.CancellationToken);
        Runner(at: Now.AddHours(1), drive: ReaderResult<DriveSpace>.Ok(new DriveSpace(1000, 20))).Run(TestContext.Current.CancellationToken);
        var service = new HealthScoreService(_store);
        var latest = service.Compute()!;
        var first = service.Compute(Now)!;
        Assert.Equal(Now.AddHours(1), latest.RunAtUtc);
        Assert.Equal(Now, first.RunAtUtc);
        double? free(StoredHealthScore s) => s.Result.SubScores.Single(x => x.Kind == HealthScoreKind.Storage).ObservedValue;
        Assert.Equal(2.0, free(latest));
        Assert.Equal(40.0, free(first));
        Assert.Null(service.Compute(Now.AddDays(1)));
    }

    // ---- I-3: the boot input is the median of the newest comparable boots, not of all history ----

    [Fact]
    public void Boot_input_is_the_median_of_the_newest_ten_comparable_boots_so_a_recent_regression_shows_up()
    {
        // Long fast history (40 x 30 s) plus the 6 fast boots from the fixture, then 10 slow boots (50 s) in the last 10 hours.
        _store.UpsertBoots(Enumerable.Range(10, 40).Select(i => new BootRecord(Now.AddDays(-i), BootType.Cold, 30_000, null, null, null)));
        _store.UpsertBoots(Enumerable.Range(1, 10).Select(i => new BootRecord(Now.AddHours(-i), BootType.Cold, 50_000, null, null, null)));
        Runner().Run(TestContext.Current.CancellationToken);
        var boot = _store.GetLatestMetric(MetricNames.BootSeconds)!;
        Assert.Equal(ScanRunner.BootWindowSize, boot.Samples);
        Assert.Equal(10, ScanRunner.BootWindowSize);
        Assert.Equal(50.0, boot.Value, 6); // an all-history median would still say 30 s
        Assert.Equal(0.0, boot.Spread);
    }

    [Fact]
    public void Boot_input_with_a_short_history_uses_every_comparable_boot()
    {
        Runner().Run(TestContext.Current.CancellationToken);
        Assert.Equal(6, _store.GetLatestMetric(MetricNames.BootSeconds)!.Samples);
    }

    // ---- I-4: the dead band is in effect, from stored data only ----

    private static ProbeRunResult WithLatency(double p95Ms, double spread) =>
        new(ProbeRunStatus.Ok, new(15, 1, 5), new(5, 1, 5), new(150, 5, 5), new(p95Ms, spread, 5));

    private HealthSubScore Storage(StoredHealthScore s) => s.Result.SubScores.Single(x => x.Kind == HealthScoreKind.Storage);

    [Fact]
    public void A_move_within_the_measured_spread_keeps_the_previous_score_and_basis_is_stored()
    {
        Runner(at: Now, probes: WithLatency(8, 1)).Run(TestContext.Current.CancellationToken);
        Runner(at: Now.AddHours(1), probes: WithLatency(8.5, 1)).Run(TestContext.Current.CancellationToken);
        var service = new HealthScoreService(_store);
        var first = Storage(service.Compute(Now)!);
        var second = Storage(service.Compute()!);
        Assert.False(first.HeldByDeadBand);
        Assert.Equal(8.0, first.MetricValue);
        Assert.True(second.HeldByDeadBand);
        Assert.Equal(first.Score, second.Score);
        Assert.Equal(8.0, second.MetricValue);
        Assert.Equal(8.5, second.ObservedValue);
        // the raw observation is still what was measured
        Assert.Equal(8.5, _store.GetLatestMetric(MetricNames.ReadLatencyP95Ms)!.Value);
        Assert.Equal(8.0, _store.GetLatestMetric(ScoreBasis.NameOf(MetricNames.ReadLatencyP95Ms))!.Value);
    }

    [Fact]
    public void Slow_creep_cannot_defeat_the_dead_band_because_the_basis_not_the_last_observation_is_compared()
    {
        Runner(at: Now, probes: WithLatency(8, 1)).Run(TestContext.Current.CancellationToken);
        Runner(at: Now.AddHours(1), probes: WithLatency(8.9, 1)).Run(TestContext.Current.CancellationToken);   // within 1 of 8: held, basis stays 8
        Runner(at: Now.AddHours(2), probes: WithLatency(9.7, 1)).Run(TestContext.Current.CancellationToken);   // 0.8 from the last observation but 1.7 from the basis: moves
        var third = Storage(new HealthScoreService(_store).Compute()!);
        Assert.False(third.HeldByDeadBand);
        Assert.Equal(9.7, third.MetricValue);
    }

    [Fact]
    public void A_move_beyond_the_spread_changes_the_score_and_the_first_scan_has_no_dead_band()
    {
        Runner(at: Now, probes: WithLatency(8, 1)).Run(TestContext.Current.CancellationToken);
        Runner(at: Now.AddHours(1), probes: WithLatency(10, 1)).Run(TestContext.Current.CancellationToken);
        var service = new HealthScoreService(_store);
        Assert.False(Storage(service.Compute(Now)!).HeldByDeadBand);
        var second = Storage(service.Compute()!);
        Assert.False(second.HeldByDeadBand);
        Assert.Equal(10.0, second.MetricValue);
        Assert.True(second.Score < Storage(service.Compute(Now)!).Score);
    }

    [Fact]
    public void The_dead_band_score_is_reproducible_from_stored_data_and_an_older_score_does_not_change_when_a_newer_scan_arrives()
    {
        Runner(at: Now, probes: WithLatency(8, 1)).Run(TestContext.Current.CancellationToken);
        Runner(at: Now.AddHours(1), probes: WithLatency(8.5, 1)).Run(TestContext.Current.CancellationToken);
        var service = new HealthScoreService(_store);
        var a = service.Compute()!;
        var b = new HealthScoreService(_store).Compute()!;
        Assert.Equal(a.Result.Overall, b.Result.Overall);
        Assert.Equal(a.Result.SubScores, b.Result.SubScores);
        var firstBefore = service.Compute(Now)!;
        Runner(at: Now.AddHours(2), probes: WithLatency(12, 1)).Run(TestContext.Current.CancellationToken);
        Assert.Equal(firstBefore.Result.SubScores, service.Compute(Now)!.Result.SubScores);
        Assert.Equal(a.Result.SubScores, service.Compute(Now.AddHours(1))!.Result.SubScores);
    }

    [Fact]
    public void A_metric_missing_from_the_previous_scan_has_no_dead_band_and_no_basis_row()
    {
        Runner(at: Now, probes: ProbeRunResult.None(ProbeRunStatus.NotIdle)).Run(TestContext.Current.CancellationToken);
        Assert.Null(_store.GetLatestMetric(ScoreBasis.NameOf(MetricNames.ReadLatencyP95Ms)));
        Runner(at: Now.AddHours(1), probes: WithLatency(8.5, 1)).Run(TestContext.Current.CancellationToken);
        Assert.False(Storage(new HealthScoreService(_store).Compute()!).HeldByDeadBand);
    }

    [Fact]
    public void Unknown_hardware_class_stores_no_basis_for_class_dependent_metrics()
    {
        Runner(hw: new HardwareInfo(SourceStatus.AccessDenied, [], null, null)).Run(TestContext.Current.CancellationToken);
        Assert.Null(_store.GetLatestMetric(ScoreBasis.NameOf(MetricNames.BootSeconds)));
        Assert.Null(_store.GetLatestMetric(ScoreBasis.NameOf(MetricNames.MemoryCommitRatio)));
        Assert.NotNull(_store.GetLatestMetric(ScoreBasis.NameOf(MetricNames.FreePercent))); // class-independent
    }

    // ---- M-1: a scan becomes visible all at once, marker last ----

    [Fact]
    public void A_scan_whose_write_fails_leaves_nothing_visible()
    {
        using (var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Path.Combine(_dir, "m.db")};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = $"CREATE TRIGGER boom BEFORE INSERT ON metrics WHEN NEW.name = '{MetricNames.RamClass}' BEGIN SELECT RAISE(ABORT, 'boom'); END;";
            cmd.ExecuteNonQuery();
        }
        Assert.ThrowsAny<Exception>(() => Runner().Run(TestContext.Current.CancellationToken));
        Assert.Null(_store.GetLatestMetric(MetricNames.StorageClass));
        Assert.Null(_store.GetLatestMetric(MetricNames.BootSeconds));
        Assert.Null(new HealthScoreService(_store).Compute());
    }

    [Fact]
    public void The_score_service_never_touches_the_PC_it_has_no_windows_inputs()
    {
        // Compile-time guarantee pinned as a test: its only constructor argument is the store.
        var ctor = Assert.Single(typeof(HealthScoreService).GetConstructors());
        Assert.Equal([typeof(MeasurementStore)], ctor.GetParameters().Select(p => p.ParameterType));
    }
}
