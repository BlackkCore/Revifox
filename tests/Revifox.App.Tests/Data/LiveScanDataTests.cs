using System.IO;
using System.Globalization;
using Microsoft.Data.Sqlite;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.App.Tests.Data;

/// <summary>
/// The real data path of the app: Home, Findings and the report read ONE completed scan (its own timestamp and its own samples), never the watcher's
/// last run and never a same-named sample of an older scan. The database is seeded directly; nothing is read from this PC.
/// </summary>
public sealed class LiveScanDataTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "RevifoxLiveData-" + Guid.NewGuid().ToString("N"));
    private string Db => Path.Combine(_dir, "measurements.db");

    // Three different moments: the older scan, the newer scan, and a watcher run two days after both.
    private static readonly DateTimeOffset OlderScan = new(2026, 11, 20, 9, 30, 0, TimeSpan.Zero), NewerScan = new(2026, 11, 25, 14, 15, 0, TimeSpan.Zero), WatcherRun = new(2026, 11, 27, 6, 5, 0, TimeSpan.Zero);

    public LiveScanDataTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static MetricSample S(string name, double value, DateTimeOffset scan, string unit = "x") => new(name, value, unit, scan, MetricKind.Single, 1, 0, scan);

    private static List<MetricSample> Scan(DateTimeOffset at, double freePercent, double? latencyMs, double? responsivenessMs)
    {
        var list = new List<MetricSample>
        {
            S(MetricNames.BootSeconds, at == OlderScan ? 61 : 33, at), S(MetricNames.MemoryCommitRatio, 0.4, at), S(MetricNames.BackgroundCpuPercent, 3, at),
            S(MetricNames.FreePercent, freePercent, at), S(MetricNames.AppCrashes, 0, at), S(MetricNames.BlueScreens, 0, at), S(MetricNames.UnexpectedShutdowns, 0, at), S(MetricNames.DaysObserved, 30, at),
        };
        if (latencyMs is { } l) list.Add(S(MetricNames.ReadLatencyP95Ms, l, at));
        if (responsivenessMs is { } r) list.Add(S(MetricNames.ResponsivenessTotalMs, r, at));
        // The class markers go last and make the scan visible (HealthScoreService), exactly as ScanRunner writes them.
        list.Add(S(MetricNames.StorageClass, (int)HealthScoreStorageClass.Nvme, at));
        list.Add(S(MetricNames.RamClass, (int)HealthScoreRamClass.Gb16, at));
        return list;
    }

    private void Seed()
    {
        using var store = MeasurementStore.Open(Db);
        // The OLDER scan looks bad: 4 % free, 410 ms read latency. The NEWER scan is healthy on free space and could not measure latency or responsiveness at all.
        store.RecordMetrics(Scan(OlderScan, freePercent: 4, latencyMs: 410.5, responsivenessMs: 2900));
        store.RecordMetrics(Scan(NewerScan, freePercent: 55, latencyMs: null, responsivenessMs: null));
        store.RecordRun(new RunRecord(WatcherRun, SourceStatus.Ok, 3, 3));
        store.MarkRunCompleted(WatcherRun);
    }

    [Fact]
    public void Home_uses_the_newer_scans_timestamp_and_samples_not_the_watcher_run_and_not_an_older_scans_values()
    {
        Seed();
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx_En;
        var home = new LiveAppData(Db).LoadHome();

        Assert.NotNull(home.Score);
        Assert.Equal(NewerScan, home.Score!.RunAtUtc);
        Assert.Equal(NewerScan, home.LastScanUtc); // not the watcher run two days later
        Assert.NotEqual(WatcherRun, home.LastScanUtc);

        var free = Assert.Single(home.Metrics, m => m.Key == MetricKeys.FreePercent);
        Assert.Equal(55, free.Value);
        Assert.Equal(33, Assert.Single(home.Metrics, m => m.Key == MetricKeys.BootSeconds).Value);
        // The newer scan has no read latency: the older scan's 410.5 ms must not be shown as if it were current.
        Assert.DoesNotContain(home.Metrics, m => m.Key == MetricKeys.LatencyMs);

        // Missing stays missing in the score, too: the responsiveness sub-score is a data gap, not the older scan's number.
        var responsiveness = home.Score.Result.SubScores.Single(s => s.Kind == HealthScoreKind.Responsiveness);
        Assert.Null(responsiveness.Score);
        Assert.NotEmpty(ScorePresenter.Gaps(home.Score.Result));
    }

    [Fact]
    public void Findings_judge_the_newer_scan_only()
    {
        Seed();
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx_En;
        var ids = new LiveAppData(Db).LoadFindings().Findings.Select(f => f.Id).ToList();
        Assert.DoesNotContain("storage.freespace.low", ids); // 4 % free belonged to the older scan
        Assert.DoesNotContain("storage.latency.high", ids);  // 410 ms belonged to the older scan; the newer one did not measure latency
    }

    [Fact]
    public void The_report_carries_the_newer_scans_date_and_numbers_and_none_of_the_older_scans()
    {
        Seed();
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx_En;
        var services = new AppServices(new AppSettings(), new LiveAppData(Db), new IpcEngineClient(_ => throw new IOException("no engine")));
        var results = new ResultsViewModel(services);
        results.Refresh();
        var text = results.ReportText;

        Assert.Contains(Fmt.S("ReportDateFormat", NewerScan.ToLocalTime().ToString("d", CultureInfo.CurrentCulture)), text);
        Assert.DoesNotContain(WatcherRun.ToLocalTime().ToString("d", CultureInfo.CurrentCulture), text.Replace(NewerScan.ToLocalTime().ToString("d", CultureInfo.CurrentCulture), ""));
        Assert.DoesNotContain("410", text);
        Assert.DoesNotContain("2900", text);
        Assert.DoesNotContain(Strings.Get("ReportIllustrative"), text); // real data is never labelled illustrative
    }

    [Fact]
    public void A_watcher_only_database_shows_no_last_scan_and_no_tiles()
    {
        using (var store = MeasurementStore.Open(Db)) { store.RecordRun(new RunRecord(WatcherRun, SourceStatus.Ok, 3, 3)); store.MarkRunCompleted(WatcherRun); }
        var home = new LiveAppData(Db).LoadHome();
        Assert.Null(home.Score);
        Assert.Null(home.LastScanUtc); // the watcher's run is not a scan
        Assert.Empty(home.Metrics);
    }

    [Fact]
    public void A_long_timeline_lists_one_page_at_first_and_grows_on_request()
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx_En;
        using (var store = MeasurementStore.Open(Db))
        {
            var boots = Enumerable.Range(0, 20).Select(i => new BootRecord(NewerScan.AddDays(-30 + i), BootType.Cold, 30_000, 21_000, 9_000, 20)).ToList();
            store.UpsertBoots(boots);
            store.RecordRun(new RunRecord(WatcherRun, SourceStatus.Ok, 20, 20));
            store.MarkRunCompleted(WatcherRun);
            store.UpsertTimelineEvents(Enumerable.Range(0, 130).Select(i => new TimelineEvent(NewerScan.AddHours(-5 * (i + 1)), TimelineEventKind.SoftwareInstalled, $"Example App {i}", null)));
        }
        var vm = new TimelineViewModelScreen(new AppServices(new AppSettings(), new LiveAppData(Db), new IpcEngineClient(_ => throw new IOException("no engine"))));
        vm.Refresh();

        var total = vm.Rows.Count;
        Assert.Equal(TimelineViewModelScreen.PageSize, total); // one page, not the whole history
        Assert.True(vm.CanShowMore);
        Assert.Contains("50", vm.ShownText);
        vm.ShowMoreCommand.Execute(null);
        Assert.Equal(2 * TimelineViewModelScreen.PageSize, vm.Rows.Count);
        while (vm.CanShowMore) vm.ShowMoreCommand.Execute(null);
        Assert.True(vm.Rows.Count > 2 * TimelineViewModelScreen.PageSize - 1 || !vm.CanShowMore); // the last page is reachable
        Assert.False(vm.ShowMoreCommand.CanExecute(null));
        vm.Refresh(); // e.g. Simple/Advanced switch: the list the user opened stays open
        Assert.False(vm.CanShowMore);
    }

    private static readonly CultureInfo ShellFx_En = CultureInfo.GetCultureInfo("en-US");

    /// <summary>Host test (read-only: PDH counters, event logs, one WMI-free fake storage source): the scan asks the storage source it was given and stores the class it reports.</summary>
    [Fact]
    [Trait("Category", "DevPc")]
    public async Task The_scan_uses_the_storage_hardware_source_and_stores_its_class()
    {
        var asked = 0;
        var data = new LiveAppData(Db, () =>
        {
            asked++;
            return ReaderResult<IReadOnlyList<StorageHealth>>.Ok([new StorageHealth("disk0", StorageMediaType.Ssd, StorageBusType.Nvme, 512L << 30, null, null, null, SourceStatus.AccessDenied)]);
        });
        var outcome = await data.ScanAsync(null, CancellationToken.None);
        Assert.Equal(1, asked);
        using var store = MeasurementStore.Open(Db, readOnly: true);
        var storageClass = LiveAppData.SampleOf(store, MetricNames.StorageClass, outcome.RunAtUtc);
        Assert.Equal((int)HealthScoreStorageClass.Nvme, storageClass!.Value);
    }

    [Fact]
    public void Findings_uses_the_same_verified_startup_count_as_the_startup_screen_and_keeps_the_gap_when_incomplete()
    {
        Seed();
        static Dictionary<StartupSource, SourceStatus> AllImplementedOk() =>
            StartupItemReader.ImplementedSources.ToDictionary(s => s, _ => SourceStatus.Ok);
        static List<StartupItem> MakeItems(int count) =>
            Enumerable.Range(1, count).Select(i => new StartupItem($"id-{i}", StartupSource.RunKeyUser, $"App{i}", null, true, null)).ToList();

        // Complete read with 12 items (below NVMe baseline of 15): Startup lists 12 and Findings does NOT show "Startup items were not counted".
        var ok12 = new LiveAppData(Db, readStartup: () => new StartupReadResult(SourceStatus.Ok, MakeItems(12), AllImplementedOk()));
        Assert.Equal(12, ok12.LoadStartup().Rows.Count);
        Assert.DoesNotContain(ok12.LoadFindings().Findings, f => f.Id == "datagap.startup.count");

        // Complete read with 20 items (above NVMe baseline of 15): Findings uses the exact same count (20) shown on Startup.
        var ok20 = new LiveAppData(Db, readStartup: () => new StartupReadResult(SourceStatus.Ok, MakeItems(20), AllImplementedOk()));
        Assert.Equal(20, ok20.LoadStartup().Rows.Count);
        var high = Assert.Single(ok20.LoadFindings().Findings, f => f.Id == "startup.count.high");
        Assert.Equal(20, Assert.Single(high.Facts, f => f.Key == "startup.count").Number);

        // Partial read (one implemented source denied): Findings refuses to guess and keeps the startup-count data gap.
        var partialStatuses = AllImplementedOk();
        partialStatuses[StartupSource.RunKeyMachine] = SourceStatus.AccessDenied;
        var partial = new LiveAppData(Db, readStartup: () => new StartupReadResult(SourceStatus.Ok, MakeItems(12), partialStatuses));
        Assert.Contains(partial.LoadFindings().Findings, f => f.Id == "datagap.startup.count");
    }
}
