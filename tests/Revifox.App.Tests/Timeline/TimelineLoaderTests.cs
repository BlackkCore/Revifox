using System.IO;
using Revifox.App.Resources;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Tests.Timeline;

public sealed class TimelineLoaderTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);

    private readonly string _dir = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), "revifox-app-tests-" + Guid.NewGuid().ToString("N"))).FullName;

    private string DbPath => Path.Combine(_dir, "m.db");

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    // A finished watcher run: RecordRun, then MarkRunCompleted (the watcher's last write). Without it the run reads as interrupted.
    private void Seed(SourceStatus status, params BootRecord[] boots) => SeedRun(completed: true, status, boots);

    private void SeedRun(bool completed, SourceStatus status, params BootRecord[] boots)
    {
        using var store = MeasurementStore.Open(DbPath);
        store.UpsertBoots(boots);
        store.RecordRun(new RunRecord(T0, status, boots.Length, boots.Length));
        if (completed) store.MarkRunCompleted(T0);
    }

    private static BootRecord Cold(int day, int totalMs) => new(T0.AddDays(day), BootType.Cold, totalMs, null, null, null);

    [Fact]
    public void MissingFile_NoWatcherRunYet_AndNothingIsCreated()
    {
        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(TimelineState.NoWatcherRunYet, screen.ViewModel.State);
        Assert.False(screen.DatabaseError);
        Assert.Equal(Strings.NoWatcherRunYet, screen.Message);
        Assert.Empty(Directory.GetFileSystemEntries(_dir));
    }

    [Fact]
    public void UninitialisedFile_SetsErrorFlag_AndShowsDatabaseError()
    {
        File.WriteAllBytes(DbPath, []);

        var screen = TimelineLoader.Load(DbPath);

        Assert.True(screen.DatabaseError);
        Assert.Equal(Strings.DatabaseError, screen.Message);
        Assert.False(screen.ShowChart);
    }

    [Fact]
    public void AccessDeniedRun_NeedsAdminRun_WithItsMessage_AndNoChart()
    {
        Seed(SourceStatus.AccessDenied);

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(TimelineState.NeedsAdminRun, screen.ViewModel.State);
        Assert.Equal(Strings.NeedsAdminRun, screen.Message);
        Assert.False(screen.ShowChart);
    }

    [Fact]
    public void ThreeColdBoots_Ready_NoMessage_ConfirmedMedianLabel_StoreIsReleased()
    {
        Seed(SourceStatus.Ok, Cold(0, 30_000), Cold(1, 40_000), Cold(2, 50_000));

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(TimelineState.Ready, screen.ViewModel.State);
        Assert.Null(screen.Message);
        Assert.True(screen.ShowChart);
        Assert.StartsWith(Strings.MedianLabel + ":", screen.MedianText);
        Assert.Contains("40", screen.MedianText);
        File.Delete(DbPath); // throws if the loader still holds the file open
    }

    [Fact]
    public void TwoColdBoots_MedianLabelIsPreliminary()
    {
        Seed(SourceStatus.Ok, Cold(0, 30_000), Cold(1, 40_000));

        var screen = TimelineLoader.Load(DbPath);

        Assert.StartsWith(Strings.MedianPreliminaryLabel + ":", screen.MedianText);
    }

    [Fact]
    public void OkRunWithOnlyFastStartupBoots_NotEnoughData()
    {
        Seed(SourceStatus.Ok, new BootRecord(T0, BootType.FastStartup, 20_000, null, null, null));

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(Strings.NotEnoughData, screen.Message);
    }

    [Fact]
    public void DeniedRun_WithStoredBoots_ShowsBannerAndChart()
    {
        Seed(SourceStatus.AccessDenied, Cold(0, 30_000), Cold(1, 40_000), Cold(2, 50_000));

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(TimelineState.Ready, screen.ViewModel.State);
        Assert.True(screen.ShowChart);
        Assert.Equal(Strings.BannerBootLogDenied, screen.LastRunBanner);
    }

    [Fact]
    public void InterruptedRun_WithBoots_ShowsInterruptedBannerAndChart()
    {
        SeedRun(completed: false, SourceStatus.Ok, Cold(0, 30_000), Cold(1, 40_000), Cold(2, 50_000));

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(LastRunHealth.Interrupted, screen.ViewModel.LastRunHealth);
        Assert.Equal(Strings.BannerInterrupted, screen.LastRunBanner);
        Assert.Equal(TimelineState.Ready, screen.ViewModel.State);
        Assert.True(screen.ShowChart);
    }

    [Fact]
    public void InterruptedRun_DeniedBootLog_WithBoots_InterruptedBannerWinsOverDenied()
    {
        SeedRun(completed: false, SourceStatus.AccessDenied, Cold(0, 30_000), Cold(1, 40_000), Cold(2, 50_000));

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(Strings.BannerInterrupted, screen.LastRunBanner);
        Assert.True(screen.ShowChart);
    }

    // Rule (TimelineViewModel): the state follows the recorded boot-log status, so an interrupted run that recorded "denied" and has no
    // boots still says "run as administrator"; the interrupted banner is shown on top because it is a different fact.
    [Fact]
    public void InterruptedRun_DeniedBootLog_NoBoots_NeedsAdminRunMessage_PlusInterruptedBanner()
    {
        SeedRun(completed: false, SourceStatus.AccessDenied);

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(TimelineState.NeedsAdminRun, screen.ViewModel.State);
        Assert.Equal(Strings.NeedsAdminRun, screen.Message);
        Assert.Equal(Strings.BannerInterrupted, screen.LastRunBanner);
        Assert.False(screen.ShowChart);
    }

    [Fact]
    public void InterruptedRun_OkBootLog_NoBoots_NotEnoughData_PlusInterruptedBanner()
    {
        SeedRun(completed: false, SourceStatus.Ok);

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(TimelineState.NotEnoughData, screen.ViewModel.State);
        Assert.Equal(Strings.NotEnoughData, screen.Message);
        Assert.Equal(Strings.BannerInterrupted, screen.LastRunBanner);
    }

    [Fact]
    public void PreV3Database_AfterMigration_IsInterrupted_UntilTheNextRunCompletes()
    {
        // The v1/v2 DDL is the verbatim shipped copy from the Storage tests (linked into this project).
        using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={DbPath};Pooling=False"))
        {
            connection.Open();
            using var cmd = connection.CreateCommand();
            cmd.CommandText = Revifox.Storage.Tests.SchemaFixtures.V1Ddl + Revifox.Storage.Tests.SchemaFixtures.V2AddedDdl + """
                INSERT INTO boots VALUES ('2026-11-01T08:00:00.0000000+00:00', 0, 30000, NULL, NULL, NULL);
                INSERT INTO runs VALUES ('2026-11-01T08:00:00.0000000+00:00', 0, 1, 1);
                """;
            cmd.ExecuteNonQuery();
        }
        // A read-only open of the v2 file knows nothing about completion, so it shows no banner (and does not migrate).
        Assert.Null(TimelineLoader.Load(DbPath).LastRunBanner);

        using (MeasurementStore.Open(DbPath)) { } // the writable open (the watcher's) migrates to v3; old runs are not known complete

        var migrated = TimelineLoader.Load(DbPath);
        Assert.Equal(Strings.BannerInterrupted, migrated.LastRunBanner);
        Assert.True(migrated.ShowChart);

        using (var store = MeasurementStore.Open(DbPath)) store.MarkRunCompleted(T0);

        var completed = TimelineLoader.Load(DbPath);
        Assert.Null(completed.LastRunBanner);
        Assert.True(completed.ShowChart);
    }

    [Fact]
    public void LogMissingRun_NoBoots_LogUnavailable_WithItsMessage()
    {
        Seed(SourceStatus.LogMissing);

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(TimelineState.LogUnavailable, screen.ViewModel.State);
        Assert.Equal(Strings.LogUnavailable, screen.Message);
        Assert.False(screen.ShowChart);
    }

    [Fact]
    public void V2Events_AreListed_NewestFirst()
    {
        Seed(SourceStatus.Ok, Cold(0, 30_000));
        using (var store = MeasurementStore.Open(DbPath))
            store.UpsertTimelineEvents(
            [
                new TimelineEvent(T0, TimelineEventKind.SoftwareInstalled, "Fake Tool", null),
                new TimelineEvent(T0.AddDays(1), TimelineEventKind.DriverInstalled, "Fake Driver", null),
            ]);

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal(["Fake Driver", "Fake Tool"], screen.Rows.Where(r => r.Kind != Strings.KindBoot).Select(r => r.Title));
    }

    [Fact]
    public void UpdateEvents_InTheStore_ExcludeTheBootRightAfter()
    {
        Seed(SourceStatus.Ok, Cold(0, 30_000), Cold(1, 99_000), Cold(2, 50_000));
        using (var store = MeasurementStore.Open(DbPath))
            store.UpsertTimelineEvents([new TimelineEvent(T0.AddDays(1).AddMinutes(-20), TimelineEventKind.WindowsUpdateInstalled, "Cumulative Update for Windows 11 (KB5099999)", null)]);

        var screen = TimelineLoader.Load(DbPath);

        Assert.Equal([30.0, 50.0], screen.ViewModel.Points.Select(p => p.Seconds));
    }

    [Fact]
    public void V1Database_OpensReadOnly_ShowsChart_AndHasNoEvents()
    {
        using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={DbPath};Pooling=False"))
        {
            connection.Open();
            using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE schema_version(version INTEGER); INSERT INTO schema_version VALUES (1);
                CREATE TABLE boots(boot_time_utc TEXT PRIMARY KEY, boot_type INTEGER, total_ms INTEGER NULL, main_path_ms INTEGER NULL, post_boot_ms INTEGER NULL, startup_apps INTEGER NULL);
                CREATE TABLE runs(run_at_utc TEXT PRIMARY KEY, boot_perf_status INTEGER, boots_read INTEGER, boots_stored INTEGER);
                INSERT INTO boots VALUES ('2026-11-01T08:00:00.0000000+00:00', 0, 30000, NULL, NULL, NULL);
                INSERT INTO runs VALUES ('2026-11-01T08:00:00.0000000+00:00', 0, 1, 1);
                """;
            cmd.ExecuteNonQuery();
        }
        var before = File.ReadAllBytes(DbPath);

        var screen = TimelineLoader.Load(DbPath);

        Assert.False(screen.DatabaseError);
        Assert.Single(screen.ViewModel.Points);
        Assert.DoesNotContain(screen.Rows, r => r.Kind != Strings.KindBoot); // boots only, no events
        Assert.Equal(before, File.ReadAllBytes(DbPath)); // read-only: not migrated, not touched
    }
}
