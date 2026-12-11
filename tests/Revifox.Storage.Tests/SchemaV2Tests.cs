using Microsoft.Data.Sqlite;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.Storage.Tests;

public sealed class SchemaV2Tests : IDisposable
{
    private const string V1Ddl = SchemaFixtures.V1Ddl;

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-tests-" + Guid.NewGuid().ToString("N"));
    private string DbPath => Path.Combine(_dir, "measurements.db");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static DateTimeOffset T(int day, int hour = 8) => new(2026, 11, day, hour, 0, 0, TimeSpan.Zero);

    private static BootRecord Boot(int day) => new(T(day), BootType.Cold, 30_000, 20_000, 10_000, 7);

    private static TimelineEvent Ev(int day, TimelineEventKind kind, string title, string? detail = null) => new(T(day), kind, title, detail);

    private static StartupItem Startup(string name) =>
        new(StartupItem.MakeId(StartupSource.RunKeyUser, name), StartupSource.RunKeyUser, name, "%USERPROFILE%\\fake.exe", true, null);

    private static InstalledApp App(string name) => new("app:" + name.ToLowerInvariant(), name, "Fake Publisher", "1.0", null, true);

    private static OsInfo Os(int build = 26300, int ubr = 100, string version = "26H2", long uptime = 1000) =>
        new(build, ubr, version, "Pro", "x64", uptime, true, true);

    private long Scalar(string sql)
    {
        using var c = new SqliteConnection($"Data Source={DbPath};Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar());
    }

    private void Exec(string sql)
    {
        Directory.CreateDirectory(_dir);
        using var c = new SqliteConnection($"Data Source={DbPath};Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private void CreateV1Fixture()
    {
        Exec(V1Ddl + """
            INSERT INTO boots VALUES('2026-11-01T08:00:00.0000000+00:00', 0, 30000, 20000, 10000, 7);
            INSERT INTO boots VALUES('2026-11-02T08:00:00.0000000+00:00', 1, NULL, NULL, NULL, NULL);
            INSERT INTO runs VALUES('2026-11-02T09:00:00.0000000+00:00', 1, 0, 0);
            """);
    }

    private long TableCount(string name) => Scalar($"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='{name}'");

    // ---- migrations ----

    [Fact]
    public void FreshDatabase_IsSchemaV2WithAllTables()
    {
        using (var s = MeasurementStore.Open(DbPath)) Assert.Equal(5, s.SchemaVersion);
        foreach (var t in new[] { "timeline_events", "startup_snapshot", "app_snapshot", "os_builds", "conditions" })
            Assert.Equal(1, TableCount(t));
        Assert.Equal(5, Scalar("SELECT version FROM schema_version"));
    }

    [Fact]
    public void FreshCreate_FailureMidway_LeavesNoTables()
    {
        Assert.Throws<InvalidOperationException>(() =>
            MeasurementStore.Open(DbPath, false, step => { if (step == 3) throw new InvalidOperationException("boom"); }));
        Assert.Equal(0, Scalar("SELECT count(*) FROM sqlite_master"));

        using var s = MeasurementStore.Open(DbPath); // a retry creates everything normally
        Assert.Equal(5, s.SchemaVersion);
    }

    [Fact]
    public void WritableOpen_OfV1Fixture_MigratesAndPreservesBootsAndRuns()
    {
        CreateV1Fixture();
        using var s = MeasurementStore.Open(DbPath);
        Assert.Equal(5, s.SchemaVersion);
        Assert.Equal(2, s.GetBoots().Count);
        Assert.Equal(BootType.FastStartup, s.GetBoots()[1].Type);
        Assert.Equal(new RunRecord(new DateTimeOffset(2026, 11, 2, 9, 0, 0, TimeSpan.Zero), SourceStatus.AccessDenied, 0, 0), s.GetLastRun());
        Assert.Equal(1, TableCount("timeline_events"));
        Assert.Equal(1, s.UpsertTimelineEvents([Ev(1, TimelineEventKind.AppCrash, "x")]));
    }

    [Fact]
    public void Migration_FailureMidway_LeavesV1DatabaseUnchanged()
    {
        CreateV1Fixture();
        Assert.Throws<InvalidOperationException>(() =>
            MeasurementStore.Open(DbPath, false, step => { if (step == 6) throw new InvalidOperationException("boom"); }));

        Assert.Equal(1, Scalar("SELECT version FROM schema_version"));
        Assert.Equal(0, TableCount("timeline_events"));
        Assert.Equal(0, TableCount("startup_snapshot"));
        Assert.Equal(2, Scalar("SELECT count(*) FROM boots"));
    }

    [Fact]
    public void Migration_ConflictingExistingTable_LeavesV1DatabaseUnchanged()
    {
        CreateV1Fixture();
        Exec("CREATE TABLE conditions(poison INTEGER);"); // the last v2 CREATE collides
        Assert.Throws<SqliteException>(() => MeasurementStore.Open(DbPath));

        Assert.Equal(1, Scalar("SELECT version FROM schema_version"));
        Assert.Equal(0, TableCount("timeline_events"));
        Assert.Equal(0, TableCount("os_builds"));
    }

    [Fact]
    public void ReadOnlyOpen_OfV1_DoesNotMigrate_ReadsM1Data_AndV2ReadersAreEmpty()
    {
        CreateV1Fixture();
        var before = File.ReadAllBytes(DbPath);

        using (var r = MeasurementStore.Open(DbPath, readOnly: true))
        {
            Assert.Equal(1, r.SchemaVersion);
            Assert.Equal(2, r.GetBoots().Count);
            Assert.NotNull(r.GetLastRun());
            Assert.Empty(r.GetTimelineEvents());
            Assert.Null(r.GetLastConditions());
            Assert.Equal(LastRunHealth.BootLogDenied, r.GetLastRunHealth());
        }

        Assert.Equal(before, File.ReadAllBytes(DbPath));
        Assert.Equal(0, TableCount("timeline_events"));
    }

    [Fact]
    public void NewerSchemaVersion_ThrowsAndTouchesNothing()
    {
        using (MeasurementStore.Open(DbPath)) { }
        Exec("UPDATE schema_version SET version = 6");
        SqliteConnection.ClearAllPools();
        var before = File.ReadAllBytes(DbPath);

        var ex = Assert.Throws<InvalidOperationException>(() => MeasurementStore.Open(DbPath));
        Assert.Contains("schema version 6", ex.Message);
        Assert.Throws<InvalidOperationException>(() => MeasurementStore.Open(DbPath, readOnly: true));
        Assert.Equal(before, File.ReadAllBytes(DbPath));
    }

    // ---- timeline events ----

    [Fact]
    public void UpsertTimelineEvents_IsIdempotent_AndReturnsOnlyRowsInserted()
    {
        using var s = MeasurementStore.Open(DbPath);
        var a = Ev(1, TimelineEventKind.AppCrash, "fake.exe");
        var b = Ev(2, TimelineEventKind.DriverInstalled, "Fake driver", "1.2");

        Assert.Equal(2, s.UpsertTimelineEvents([a, b]));
        Assert.Equal(0, s.UpsertTimelineEvents([a, b]));
        Assert.Equal(1, s.UpsertTimelineEvents([a, Ev(3, TimelineEventKind.AppCrash, "fake.exe")]));
        Assert.Equal(1, s.UpsertTimelineEvents([Ev(5, TimelineEventKind.BlueScreen, "x"), Ev(5, TimelineEventKind.BlueScreen, "x")]));
        Assert.Equal(4, s.GetTimelineEvents().Count);
        Assert.Equal(b, s.GetTimelineEvents()[1]);
    }

    [Fact]
    public void GetTimelineEvents_IsAscending_AndFiltersByInclusiveUtcRange()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.UpsertTimelineEvents([Ev(20, TimelineEventKind.AppCrash, "c"), Ev(3, TimelineEventKind.AppCrash, "a"), Ev(11, TimelineEventKind.AppCrash, "b")]);

        Assert.Equal(["a", "b", "c"], s.GetTimelineEvents().Select(e => e.Title));
        Assert.Equal(["b", "c"], s.GetTimelineEvents(fromUtc: T(11)).Select(e => e.Title));
        Assert.Equal(["a", "b"], s.GetTimelineEvents(toUtc: T(11)).Select(e => e.Title));
        // the same instant expressed with a non-UTC offset selects the same rows
        var plus3 = new DateTimeOffset(2026, 11, 11, 11, 0, 0, TimeSpan.FromHours(3));
        Assert.Equal(["b"], s.GetTimelineEvents(plus3, plus3).Select(e => e.Title));
        Assert.All(s.GetTimelineEvents(), e => Assert.Equal(TimeSpan.Zero, e.TimeUtc.Offset));
    }

    [Fact]
    public void GetTimelineEvents_SkipsRowsWithUndefinedKind()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.UpsertTimelineEvents([Ev(1, TimelineEventKind.AppCrash, "ok")]);
        Exec("INSERT INTO timeline_events VALUES('2026-11-02T08:00:00.0000000+00:00', 999, 'from newer code', NULL)");
        Assert.Equal(["ok"], s.GetTimelineEvents().Select(e => e.Title));
    }

    // ---- startup snapshot ----

    [Fact]
    public void FirstStartupSnapshot_OnlyBaselines_NoEvents()
    {
        using var s = MeasurementStore.Open(DbPath);
        var r = s.RecordStartupSnapshot(T(1), [Startup("One"), Startup("Two")], true);
        Assert.Equal(new SnapshotResult(0, 0, 2), r);
        Assert.Empty(s.GetTimelineEvents());
    }

    [Fact]
    public void StartupSnapshot_DiffEmitsAddedAndRemoved_AndUnchangedEmitsNothing()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordStartupSnapshot(T(1), [Startup("One"), Startup("Two")], true);
        Assert.Equal(new SnapshotResult(0, 0, 0), s.RecordStartupSnapshot(T(2), [Startup("One"), Startup("Two")], true));

        var r = s.RecordStartupSnapshot(T(3), [Startup("Two"), Startup("Three")], true);

        Assert.Equal(new SnapshotResult(1, 1, 0), r);
        Assert.Equal(
            new[] { Ev(3, TimelineEventKind.StartupItemAdded, "Three", TimelineEvent.DetectedByWatcher), Ev(3, TimelineEventKind.StartupItemRemoved, "One", TimelineEvent.DetectedByWatcher) }.OrderBy(e => e.Kind),
            s.GetTimelineEvents().OrderBy(e => e.Kind));
        Assert.Equal(T(3).ToString("o"), ReadText("SELECT last_seen_utc FROM startup_snapshot WHERE name='Two'"));
        Assert.Equal(T(2).ToString("o"), ReadText("SELECT last_seen_utc FROM startup_snapshot WHERE name='One'"));
        Assert.Equal(T(3).ToString("o"), ReadText("SELECT removed_utc FROM startup_snapshot WHERE name='One'"));
    }

    private string ReadText(string sql)
    {
        using var c = new SqliteConnection($"Data Source={DbPath};Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return (string)cmd.ExecuteScalar()!;
    }

    [Fact]
    public void StartupSnapshot_RemovedThenReappearing_IsAddedAgain_AndClearsRemoved()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordStartupSnapshot(T(1), [Startup("One"), Startup("Two")], true);
        s.RecordStartupSnapshot(T(2), [Startup("Two")], true);
        Assert.Equal(1, Scalar("SELECT count(*) FROM startup_snapshot WHERE removed_utc IS NOT NULL"));

        var r = s.RecordStartupSnapshot(T(3), [Startup("One"), Startup("Two")], true);

        Assert.Equal(new SnapshotResult(1, 0, 0), r);
        Assert.Equal(0, Scalar("SELECT count(*) FROM startup_snapshot WHERE removed_utc IS NOT NULL"));
        Assert.Equal(2, Scalar("SELECT count(*) FROM startup_snapshot"));
        Assert.Equal([TimelineEventKind.StartupItemRemoved, TimelineEventKind.StartupItemAdded], s.GetTimelineEvents().Select(e => e.Kind));
    }

    [Fact]
    public void EmptyFirstSnapshot_StillBaselines_SoLaterItemsAreEvents()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Equal(new SnapshotResult(0, 0, 0), s.RecordStartupSnapshot(T(1), [], true));
        Assert.Equal(new SnapshotResult(1, 0, 0), s.RecordStartupSnapshot(T(2), [Startup("One")], true));
        Assert.Single(s.GetTimelineEvents());
    }

    // ---- completeness contract ----

    private string Dump(string table) =>
        ReadText($"SELECT ifnull(group_concat(id || '|' || name || '|' || first_seen_utc || '|' || last_seen_utc || '|' || ifnull(removed_utc, '-'), ';'), '') FROM (SELECT * FROM {table} ORDER BY id)");

    [Fact]
    public void IncompleteRead_OnFirstCall_DoesNotBaseline_LaterCompleteReadStillBaselinesWithoutEvents()
    {
        using var s = MeasurementStore.Open(DbPath);
        var skipped = s.RecordStartupSnapshot(T(1), [Startup("One")], readComplete: false);
        Assert.Equal(new SnapshotResult(0, 0, 0, true), skipped);
        Assert.Equal(0, Scalar("SELECT count(*) FROM startup_snapshot"));
        Assert.Equal(0, Scalar("SELECT count(*) FROM snapshot_meta"));

        var r = s.RecordStartupSnapshot(T(2), [Startup("One"), Startup("Two")], readComplete: true);
        Assert.Equal(new SnapshotResult(0, 0, 2), r);
        Assert.Empty(s.GetTimelineEvents());
    }

    [Fact]
    public void IncompleteRead_MidLife_ChangesNothing_ForBothKinds()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordStartupSnapshot(T(1), [Startup("One"), Startup("Two")], true);
        s.RecordAppSnapshot(T(1), [App("Alpha"), App("Beta")], true);
        var startupBefore = Dump("startup_snapshot");
        var appsBefore = Dump("app_snapshot");

        Assert.True(s.RecordStartupSnapshot(T(2), [Startup("One")], readComplete: false).Skipped);
        Assert.True(s.RecordStartupSnapshot(T(2), [], readComplete: false, allowEmpty: true).Skipped);
        Assert.True(s.RecordAppSnapshot(T(2), [App("Alpha"), App("New")], readComplete: false).Skipped);

        Assert.Equal(startupBefore, Dump("startup_snapshot"));
        Assert.Equal(appsBefore, Dump("app_snapshot"));
        Assert.Empty(s.GetTimelineEvents());
    }

    [Fact]
    public void EmptyListOverNonEmptyPrevious_IsSkippedByDefault_ProtectingAgainstMassRemoval()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordStartupSnapshot(T(1), [Startup("One"), Startup("Two")], true);
        s.RecordAppSnapshot(T(1), [App("Alpha")], true);
        var before = Dump("startup_snapshot");

        Assert.Equal(new SnapshotResult(0, 0, 0, true), s.RecordStartupSnapshot(T(2), [], readComplete: true));
        Assert.Equal(new SnapshotResult(0, 0, 0, true), s.RecordAppSnapshot(T(2), [], readComplete: true));

        Assert.Equal(before, Dump("startup_snapshot"));
        Assert.Equal(0, Scalar("SELECT count(*) FROM app_snapshot WHERE removed_utc IS NOT NULL"));
        Assert.Empty(s.GetTimelineEvents());
    }

    [Fact]
    public void EmptyList_WithAllowEmpty_RecordsGenuineRemovals()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordStartupSnapshot(T(1), [Startup("One"), Startup("Two")], true);

        var r = s.RecordStartupSnapshot(T(2), [], readComplete: true, allowEmpty: true);

        Assert.Equal(new SnapshotResult(0, 2, 0), r);
        Assert.Equal(2, s.GetTimelineEvents().Count(e => e.Kind == TimelineEventKind.StartupItemRemoved));
        // already-empty (all removed) previous snapshot: an empty list is no longer suspicious and is a plain no-op
        Assert.Equal(new SnapshotResult(0, 0, 0), s.RecordStartupSnapshot(T(3), [], readComplete: true));
    }

    [Fact]
    public void Snapshot_StoresColumnsAsGiven_AndSameIdWithNewNameUpdatesRowWithoutEvent()
    {
        using var s = MeasurementStore.Open(DbPath);
        var id = StartupItem.MakeId(StartupSource.RunKeyUser, "x");
        s.RecordStartupSnapshot(T(1), [new StartupItem(id, StartupSource.RunKey32, "Old Name", "%USERPROFILE%\\a.exe", false, null)], true);
        Assert.Equal(2, Scalar("SELECT source FROM startup_snapshot"));
        Assert.Equal("%USERPROFILE%\\a.exe", ReadText("SELECT command_path FROM startup_snapshot"));
        Assert.Equal(0, Scalar("SELECT enabled FROM startup_snapshot"));

        var r = s.RecordStartupSnapshot(T(2), [new StartupItem(id, StartupSource.RunKey32, "New Name", null, null, null)], true);

        Assert.Equal(new SnapshotResult(0, 0, 0), r);
        Assert.Equal("New Name", ReadText("SELECT name FROM startup_snapshot"));
        Assert.Equal(1, Scalar("SELECT command_path IS NULL AND enabled IS NULL FROM startup_snapshot"));
        Assert.Equal(T(1).ToString("o"), ReadText("SELECT first_seen_utc FROM startup_snapshot"));
        Assert.Empty(s.GetTimelineEvents());

        var install = new DateTimeOffset(2026, 10, 5, 0, 0, 0, TimeSpan.Zero);
        s.RecordAppSnapshot(T(1), [new InstalledApp("a", "Alpha", "Pub", "2.0", install, false)], true);
        Assert.Equal("Pub", ReadText("SELECT publisher FROM app_snapshot"));
        Assert.Equal("2.0", ReadText("SELECT version FROM app_snapshot"));
        Assert.Equal(install.ToString("o"), ReadText("SELECT install_date_utc FROM app_snapshot"));
        Assert.Equal(0, Scalar("SELECT machine_wide FROM app_snapshot"));
    }

    [Fact]
    public void Snapshot_DuplicateIdsInOneList_FirstWins()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordAppSnapshot(T(1), [App("Alpha")], true);
        var r = s.RecordAppSnapshot(T(2), [new InstalledApp("dup", "First", null, null, null, true), new InstalledApp("dup", "Second", null, null, null, true), App("Alpha")], true);

        Assert.Equal(new SnapshotResult(1, 0, 0), r);
        Assert.Equal("First", ReadText("SELECT name FROM app_snapshot WHERE id = 'dup'"));
        Assert.Equal(["First"], s.GetTimelineEvents().Select(e => e.Title));
    }

    // ---- app snapshot ----

    [Fact]
    public void AppSnapshot_BaselinesThenEmitsInstalledRemovedAndReappear()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Equal(new SnapshotResult(0, 0, 2), s.RecordAppSnapshot(T(1), [App("Alpha"), App("Beta")], true));
        Assert.Empty(s.GetTimelineEvents());

        Assert.Equal(new SnapshotResult(1, 1, 0), s.RecordAppSnapshot(T(2), [App("Beta"), App("Gamma")], true));
        Assert.Equal(new SnapshotResult(1, 0, 0), s.RecordAppSnapshot(T(3), [App("Beta"), App("Gamma"), App("Alpha")], true));

        var events = s.GetTimelineEvents();
        Assert.Equal(2, events.Count(e => e.Kind is TimelineEventKind.SoftwareInstalled));
        Assert.Equal([T(2)], events.Where(e => e.Kind is TimelineEventKind.SoftwareRemoved).Select(e => e.TimeUtc));
        Assert.Contains(events, e => e.Kind == TimelineEventKind.SoftwareInstalled && e.Title == "Alpha" && e.TimeUtc == T(3) && e.Detail == TimelineEvent.DetectedByWatcher);
        Assert.Equal(0, Scalar("SELECT count(*) FROM app_snapshot WHERE removed_utc IS NOT NULL"));
    }

    // ---- snapshot events vs. event-log events ----

    private static TimelineEvent Msi(TimelineEventKind kind, string title, DateTimeOffset at) => new(at, kind, title, null);

    private static IReadOnlyList<TimelineEvent> Software(MeasurementStore s) =>
        s.GetTimelineEvents().Where(e => e.Kind is TimelineEventKind.SoftwareInstalled or TimelineEventKind.SoftwareRemoved).ToList();

    [Fact]
    public void SnapshotInstall_AfterTheEventLogAlreadyReportedIt_IsNotDuplicated()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordAppSnapshot(T(1), [App("Alpha")], true);
        s.UpsertTimelineEvents([Msi(TimelineEventKind.SoftwareInstalled, "Beta", T(2, 10))]);

        s.RecordAppSnapshot(T(3), [App("Alpha"), App("Beta")], true);

        var e = Assert.Single(Software(s));
        Assert.Equal((T(2, 10), null), (e.TimeUtc, e.Detail)); // the real install time wins
    }

    [Fact]
    public void SnapshotInstall_WithoutAnEventLogEvent_IsOneEventWithTheWatcherMarker()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordAppSnapshot(T(1), [App("Alpha")], true);

        s.RecordAppSnapshot(T(3), [App("Alpha"), App("Beta")], true);
        s.RecordAppSnapshot(T(4), [App("Alpha"), App("Beta")], true);

        var e = Assert.Single(Software(s));
        Assert.Equal((T(3), TimelineEvent.DetectedByWatcher, "Beta"), (e.TimeUtc, e.Detail, e.Title));
        Assert.Equal("detected by watcher", TimelineEvent.DetectedByWatcher); // a stored key, not prose: never change it
    }

    [Fact]
    public void SnapshotRemoval_AfterTheEventLogAlreadyReportedIt_IsNotDuplicated_TitleCaseInsensitive()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordAppSnapshot(T(1), [App("Alpha"), App("Beta")], true);
        s.UpsertTimelineEvents([Msi(TimelineEventKind.SoftwareRemoved, "BETA", T(2, 10))]);

        s.RecordAppSnapshot(T(3), [App("Alpha")], true);

        var e = Assert.Single(Software(s));
        Assert.Equal((T(2, 10), TimelineEventKind.SoftwareRemoved), (e.TimeUtc, e.Kind));
    }

    [Fact]
    public void SameTitleAndKind_OutsideTheWindow_StillInserts()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordAppSnapshot(T(1), [App("Alpha")], true);
        s.RecordAppSnapshot(T(5), [App("Alpha")], true); // previous snapshot is now day 5, not the baseline
        // An older install of the same name (before the previous snapshot) and a different kind in the window do not hide a new one.
        s.UpsertTimelineEvents([Msi(TimelineEventKind.SoftwareInstalled, "Beta", T(3)), Msi(TimelineEventKind.SoftwareRemoved, "Beta", T(6))]);

        s.RecordAppSnapshot(T(8), [App("Alpha"), App("Beta")], true);

        Assert.Equal([T(3), T(6), T(8)], Software(s).Select(e => e.TimeUtc).Order());
        Assert.Equal(1, Software(s).Count(e => e.Detail == TimelineEvent.DetectedByWatcher));
    }

    [Fact]
    public void WindowIsInclusive_OnTheFirstDiffAfterTheBaseline()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordAppSnapshot(T(1), [App("Alpha")], true);
        s.UpsertTimelineEvents([Msi(TimelineEventKind.SoftwareInstalled, "Beta", T(1)), Msi(TimelineEventKind.SoftwareInstalled, "Gamma", T(3))]);

        s.RecordAppSnapshot(T(3), [App("Alpha"), App("Beta"), App("Gamma")], true);

        Assert.Equal(2, Software(s).Count);
        Assert.DoesNotContain(Software(s), e => e.Detail == TimelineEvent.DetectedByWatcher && e.Title is "Beta" or "Gamma");
    }

    [Fact]
    public void StartupSnapshotEvents_AlsoCarryTheMarker()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordStartupSnapshot(T(1), [Startup("One")], true);
        s.RecordStartupSnapshot(T(2), [Startup("Two")], true);
        Assert.All(s.GetTimelineEvents(), e => Assert.Equal(TimelineEvent.DetectedByWatcher, e.Detail));
        Assert.Equal(2, s.GetTimelineEvents().Count);
    }

    [Fact]
    public void Snapshots_OfStartupAndApps_BaselineIndependently()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordStartupSnapshot(T(1), [Startup("One")], true);
        Assert.Equal(new SnapshotResult(0, 0, 1), s.RecordAppSnapshot(T(2), [App("Alpha")], true));
        Assert.Empty(s.GetTimelineEvents());
    }

    // ---- OS build and conditions ----

    [Fact]
    public void RecordOsBuild_FirstRowNoEvent_SameRowNotRepeated_ChangeEmitsEvent()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordOsBuild(T(1), Os());
        s.RecordOsBuild(T(2), Os(uptime: 99_999));
        Assert.Equal(1, Scalar("SELECT count(*) FROM os_builds"));
        Assert.Empty(s.GetTimelineEvents());

        s.RecordOsBuild(T(3), Os(ubr: 200));
        s.RecordOsBuild(T(4), Os(ubr: 200));

        Assert.Equal(2, Scalar("SELECT count(*) FROM os_builds"));
        var e = Assert.Single(s.GetTimelineEvents());
        Assert.Equal(TimelineEventKind.OsBuildChanged, e.Kind);
        Assert.Equal(T(3), e.TimeUtc);
    }

    [Fact]
    public void RecordOsBuild_EventOnlyWhenRowWasActuallyInserted()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordOsBuild(T(1), Os());
        s.RecordOsBuild(T(1), Os(ubr: 200)); // same instant: the row insert is ignored, so no event either
        Assert.Equal(1, Scalar("SELECT count(*) FROM os_builds"));
        Assert.Equal(100, Scalar("SELECT ubr FROM os_builds"));
        Assert.Empty(s.GetTimelineEvents());
    }

    [Fact]
    public void RecordConditions_RoundTripsLatest_IncludingNulls()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Null(s.GetLastConditions());
        var full = new MeasurementConditions(true, "Balanced", 123, true, 26300, true);
        var nulls = new MeasurementConditions(null, null, 5, false, 26301, false);
        s.RecordConditions(T(2), nulls);
        s.RecordConditions(T(1), full);
        Assert.Equal(nulls, s.GetLastConditions());
        s.RecordConditions(T(3), full);
        Assert.Equal(full, s.GetLastConditions());
        s.RecordConditions(T(3), nulls); // same instant replaces, no throw
        Assert.Equal(nulls, s.GetLastConditions());
    }

    // ---- honesty carry-forwards ----

    [Fact]
    public void UndefinedStoredEnums_MapToSafeValues()
    {
        using (var s = MeasurementStore.Open(DbPath)) { }
        Exec("""
            INSERT INTO boots VALUES('2026-11-01T08:00:00.0000000+00:00', 77, 1, 2, 3, 4);
            INSERT INTO runs VALUES('2026-11-02T09:00:00.0000000+00:00', 88, 1, 1, 1);
            """);
        using var r = MeasurementStore.Open(DbPath);
        Assert.Equal(BootType.Unknown, r.GetBoots().Single().Type);
        Assert.Equal(SourceStatus.NotAvailable, r.GetLastRun()!.BootPerfStatus);
        Assert.Equal(LastRunHealth.BootLogUnavailable, r.GetLastRunHealth());
    }

    [Theory]
    [InlineData(SourceStatus.Ok, LastRunHealth.Ok)]
    [InlineData(SourceStatus.AccessDenied, LastRunHealth.BootLogDenied)]
    [InlineData(SourceStatus.LogMissing, LastRunHealth.BootLogUnavailable)]
    [InlineData(SourceStatus.NotAvailable, LastRunHealth.BootLogUnavailable)]
    [InlineData(SourceStatus.ReadError, LastRunHealth.BootLogUnavailable)]
    public void GetLastRunHealth_MapsLastRunStatus(SourceStatus status, LastRunHealth expected)
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Equal(LastRunHealth.NoRun, s.GetLastRunHealth());
        s.RecordRun(new RunRecord(T(1), SourceStatus.AccessDenied, 0, 0));
        s.RecordRun(new RunRecord(T(2), status, 1, 1));
        s.MarkRunCompleted(T(2)); // an unfinished run reads as Interrupted whatever its boot status (see SchemaV3Tests)
        Assert.Equal(expected, s.GetLastRunHealth());
    }
}
