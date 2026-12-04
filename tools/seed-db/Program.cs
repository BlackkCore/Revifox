using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Storage;

// Usage: Revifox.SeedDb <new database file>   (synthetic data only; the file must not exist; never under %LOCALAPPDATA%\Revifox-dev)
if (args.Length != 1) { Console.Error.WriteLine("Usage: Revifox.SeedDb <new database file>"); return 1; }
var path = Path.GetFullPath(args[0]);
var protectedDir = Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revifox-dev"));
if (path.StartsWith(protectedDir, StringComparison.OrdinalIgnoreCase)) { Console.Error.WriteLine("Refusing to write under the dev database folder."); return 1; }
if (File.Exists(path)) { Console.Error.WriteLine("The file already exists; this tool never overwrites."); return 1; }
Directory.CreateDirectory(Path.GetDirectoryName(path)!);

var rng = new Random(20261130);
var end = new DateTimeOffset(2026, 11, 29, 8, 0, 0, TimeSpan.Zero);
using var store = MeasurementStore.Open(path);

// 400 days of boots (about one a day, a few skipped), a step up in boot time 60 days ago.
var boots = new List<BootRecord>();
for (var d = 400; d >= 0; d--)
{
    if (rng.Next(10) == 0) continue;
    var at = end.AddDays(-d).AddMinutes(rng.Next(0, 120));
    var baseMs = d > 60 ? 24_000 : 36_000;
    var total = baseMs + rng.Next(-3_000, 3_000);
    var type = rng.Next(12) == 0 ? BootType.FastStartup : BootType.Cold;
    boots.Add(new BootRecord(at, type, total, (int)(total * 0.7), (int)(total * 0.3), 18 + (d > 60 ? 0 : 6) + rng.Next(0, 3)));
}
store.UpsertBoots(boots);

// About 700 timeline events of every kind, with made-up titles.
var kinds = Enum.GetValues<TimelineEventKind>();
var events = new List<TimelineEvent>();
for (var i = 0; i < 700; i++)
{
    var kind = kinds[rng.Next(kinds.Length)];
    var at = end.AddDays(-rng.Next(0, 400)).AddMinutes(rng.Next(0, 1440));
    var title = kind switch
    {
        TimelineEventKind.WindowsUpdateInstalled => $"Example cumulative update {rng.Next(1000, 9999)}",
        TimelineEventKind.SoftwareInstalled or TimelineEventKind.SoftwareRemoved => $"Example App {rng.Next(1, 90)} {rng.Next(1, 9)}.{rng.Next(0, 9)}",
        TimelineEventKind.DriverInstalled => $"Example Driver {rng.Next(1, 40)}",
        TimelineEventKind.StartupItemAdded or TimelineEventKind.StartupItemRemoved => $"Example Helper {rng.Next(1, 60)}",
        _ => $"Example event {i}",
    };
    events.Add(new TimelineEvent(at, kind, title, TimelineEvent.DetectedByWatcher));
}
store.UpsertTimelineEvents(events);

// 30 weekly-ish watcher runs and 14 complete scans, each scan with the full set of samples.
for (var i = 0; i < 30; i++)
{
    var at = end.AddDays(-i * 3);
    store.RecordRun(new RunRecord(at, SourceStatus.Ok, 3, 3));
    store.MarkRunCompleted(at);
}
MetricSample S(string name, double v, DateTimeOffset at, string unit = "x") => new(name, v, unit, at, MetricKind.Aggregate, 5, 0.5, at);
for (var i = 13; i >= 0; i--)
{
    var at = end.AddDays(-i * 7).AddHours(1);
    var s = new List<MetricSample>
    {
        S(MetricNames.BootSeconds, i > 8 ? 26 : 35 + rng.Next(0, 3), at, "s"), S(MetricNames.MemoryCommitRatio, 0.55 + rng.NextDouble() * 0.1, at), S(MetricNames.BackgroundCpuPercent, 3 + rng.NextDouble() * 3, at),
        S(MetricNames.FreePercent, 30 - i * 0.8, at, "percent"), S(MetricNames.ReadLatencyP95Ms, 0.2 + rng.NextDouble() * 0.2, at, "ms"), S(MetricNames.ResponsivenessTotalMs, 280 + rng.Next(0, 60), at, "ms"),
        S(MetricNames.AppCrashes, rng.Next(0, 4), at), S(MetricNames.BlueScreens, 0, at), S(MetricNames.UnexpectedShutdowns, 0, at), S(MetricNames.DaysObserved, 30, at),
        S(MetricNames.StorageClass, (int)HealthScoreStorageClass.Nvme, at), S(MetricNames.RamClass, (int)HealthScoreRamClass.Gb16, at),
    };
    store.RecordMetrics(s);
}
store.AddSuppression("storage.freespace.low", end.AddDays(-5));
Console.WriteLine($"Seeded {boots.Count} boots, {events.Count} events, 30 runs, 14 scans into the new file.");
return 0;
