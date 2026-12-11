using Microsoft.Data.Sqlite;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.Storage.Tests;

public sealed class SchemaV3Tests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-tests-" + Guid.NewGuid().ToString("N"));
    private string DbPath => Path.Combine(_dir, "measurements.db");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static DateTimeOffset T(int day, int hour = 8) => new(2026, 11, day, hour, 0, 0, TimeSpan.Zero);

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

    private long TableCount(string name) => Scalar($"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='{name}'");

    private long RunsHasCompleted() => Scalar("SELECT count(*) FROM pragma_table_info('runs') WHERE name='completed'");

    private void CreateV1Fixture() => Exec(SchemaFixtures.V1Ddl + """
        INSERT INTO boots VALUES('2026-11-01T08:00:00.0000000+00:00', 0, 30000, 20000, 10000, 7);
        INSERT INTO runs VALUES('2026-11-02T09:00:00.0000000+00:00', 1, 0, 0);
        """);

    private void CreateV2Fixture() => Exec(SchemaFixtures.V1Ddl + SchemaFixtures.V2AddedDdl + """
        INSERT INTO boots VALUES('2026-11-01T08:00:00.0000000+00:00', 0, 30000, 20000, 10000, 7);
        INSERT INTO runs VALUES('2026-11-02T09:00:00.0000000+00:00', 0, 1, 1);
        INSERT INTO timeline_events VALUES('2026-11-01T08:00:00.0000000+00:00', 1, 'Fake event', NULL);
        INSERT INTO conditions VALUES('2026-11-02T09:00:00.0000000+00:00', 1, 'Balanced', 3600, 0, 26300, 1);
        INSERT INTO os_builds VALUES('2026-11-01T08:00:00.0000000+00:00', 26300, 100, '26H2');
        """);

    // ---- migrations ----

    [Fact]
    public void FreshDatabase_IsV3WithTheNewTablesAndColumn()
    {
        using (var s = MeasurementStore.Open(DbPath)) Assert.Equal(5, s.SchemaVersion);
        foreach (var t in new[] { "run_sources", "metrics", "suppressions" }) Assert.Equal(1, TableCount(t));
        Assert.Equal(1, RunsHasCompleted());
        Assert.Equal(1, Scalar("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_metrics_name_time'"));
        Assert.Equal(5, Scalar("SELECT version FROM schema_version"));
    }

    [Fact]
    public void V2Fixture_MigratesToV3_PreservingData_AndOldRunsAreNotKnownComplete()
    {
        CreateV2Fixture();
        using var s = MeasurementStore.Open(DbPath);

        Assert.Equal(5, s.SchemaVersion);
        Assert.Single(s.GetBoots());
        Assert.Single(s.GetTimelineEvents());
        Assert.NotNull(s.GetLastConditions());
        Assert.Equal(new RunRecord(T(2, 9), SourceStatus.Ok, 1, 1), s.GetLastRun());
        Assert.Equal(0, Scalar("SELECT completed FROM runs"));
        Assert.Equal(LastRunHealth.Interrupted, s.GetLastRunHealth()); // pre-v3 row: complete is not known
        Assert.Empty(s.GetRunSources(T(2, 9)));
    }

    [Fact]
    public void V1Fixture_MigratesThroughV2ToV3_PreservingData()
    {
        CreateV1Fixture();
        using var s = MeasurementStore.Open(DbPath);

        Assert.Equal(5, s.SchemaVersion);
        Assert.Single(s.GetBoots());
        Assert.Equal(SourceStatus.AccessDenied, s.GetLastRun()!.BootPerfStatus);
        foreach (var t in new[] { "timeline_events", "conditions", "run_sources", "metrics", "suppressions" }) Assert.Equal(1, TableCount(t));
        Assert.Equal(1, RunsHasCompleted());
    }

    [Fact]
    public void V2Migration_RunsOnlyTheV3Steps()
    {
        CreateV2Fixture();
        var steps = new List<int>();
        using (MeasurementStore.Open(DbPath, false, steps.Add)) { }
        Assert.Equal(Enumerable.Range(1, Schema.V3.Length + Schema.V4.Length + Schema.V5.Length), steps);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(6)]
    public void V2Migration_FailureAtAnyStep_LeavesTheV2DatabaseUnchanged(int failAt)
    {
        CreateV2Fixture();
        Assert.Throws<InvalidOperationException>(() =>
            MeasurementStore.Open(DbPath, false, step => { if (step == failAt) throw new InvalidOperationException("boom"); }));

        Assert.Equal(2, Scalar("SELECT version FROM schema_version"));
        foreach (var t in new[] { "run_sources", "metrics", "suppressions" }) Assert.Equal(0, TableCount(t));
        Assert.Equal(0, RunsHasCompleted());
        Assert.Equal(1, Scalar("SELECT count(*) FROM runs"));

        using var s = MeasurementStore.Open(DbPath); // a retry migrates normally
        Assert.Equal(5, s.SchemaVersion);
    }

    [Theory]
    [InlineData(1)] // first v1 statement
    [InlineData(4)] // last v1 statement
    [InlineData(5)] // first v2 statement
    [InlineData(11)] // the statement that sets version = 2
    [InlineData(12)] // first v3 statement
    [InlineData(17)] // the statement that sets version = 3 (last)
    public void V1Migration_FailureAtAnyStep_LeavesTheV1DatabaseUnchanged(int failAt)
    {
        Assert.Equal(17, Schema.V1.Length + Schema.V2.Length + Schema.V3.Length); // keeps the inline data honest if a schema step is ever added
        CreateV1Fixture();
        Assert.Throws<InvalidOperationException>(() =>
            MeasurementStore.Open(DbPath, false, step => { if (step == failAt) throw new InvalidOperationException("boom"); }));

        Assert.Equal(1, Scalar("SELECT version FROM schema_version"));
        foreach (var t in new[] { "timeline_events", "conditions", "run_sources", "metrics", "suppressions" }) Assert.Equal(0, TableCount(t));
        Assert.Equal(0, RunsHasCompleted());
        Assert.Equal(1, Scalar("SELECT count(*) FROM boots"));
        Assert.Equal(1, Scalar("SELECT count(*) FROM runs"));

        using var s = MeasurementStore.Open(DbPath); // a retry migrates normally
        Assert.Equal(5, s.SchemaVersion);
        Assert.Single(s.GetBoots());
    }

    [Fact]
    public void V2Migration_ConflictingExistingTable_LeavesTheV2DatabaseUnchanged()
    {
        CreateV2Fixture();
        Exec("CREATE TABLE suppressions(poison INTEGER);");
        Assert.Throws<SqliteException>(() => MeasurementStore.Open(DbPath));

        Assert.Equal(2, Scalar("SELECT version FROM schema_version"));
        Assert.Equal(0, TableCount("run_sources"));
        Assert.Equal(0, RunsHasCompleted());
    }

    [Fact]
    public void ReadOnlyOpen_OfV2_NeverWrites_AndTheNewReadsAreEmpty()
    {
        CreateV2Fixture();
        var before = File.ReadAllBytes(DbPath);

        using (var r = MeasurementStore.Open(DbPath, readOnly: true))
        {
            Assert.Equal(2, r.SchemaVersion);
            Assert.Empty(r.GetRunSources(T(2, 9)));
            Assert.Equal(new RunSourceHistory(RunSourceKeys.EventsMsi, 0, 0), r.GetSourceHistory(RunSourceKeys.EventsMsi, 5));
            Assert.Empty(r.GetMetrics("boot.median"));
            Assert.Null(r.GetLatestMetric("boot.median"));
            Assert.Empty(r.GetSuppressions());
            Assert.Equal(LastRunHealth.Ok, r.GetLastRunHealth()); // no completed flag in v2: only the boot-log status is known
            Assert.Throws<SqliteException>(() => r.AddSuppression("x", T(1)));
        }

        Assert.Equal(before, File.ReadAllBytes(DbPath));
        Assert.Equal(0, TableCount("run_sources"));
    }

    [Fact]
    public void ReadOnlyOpen_OfV1_NewReadsAreEmpty()
    {
        CreateV1Fixture();
        using var r = MeasurementStore.Open(DbPath, readOnly: true);
        Assert.Empty(r.GetRunSources(T(2, 9)));
        Assert.Empty(r.GetMetrics("m"));
        Assert.Empty(r.GetSuppressions());
    }

    [Fact]
    public void Version6_IsRefused_WritableAndReadOnly_AndTouchesNothing()
    {
        using (MeasurementStore.Open(DbPath)) { }
        Exec("UPDATE schema_version SET version = 6");
        SqliteConnection.ClearAllPools();
        var before = File.ReadAllBytes(DbPath);

        Assert.Throws<InvalidOperationException>(() => MeasurementStore.Open(DbPath));
        Assert.Throws<InvalidOperationException>(() => MeasurementStore.Open(DbPath, readOnly: true));
        Assert.Equal(before, File.ReadAllBytes(DbPath));
    }

    [Fact]
    public void ConcurrentOpensOfAV2Database_BothSucceedAndMigrateOnce()
    {
        CreateV2Fixture();
        using var gate = new Barrier(2);
        var versions = new int[2];
        var errors = new Exception?[2];
        var threads = Enumerable.Range(0, 2).Select(i => new Thread(() =>
        {
            try
            {
                gate.SignalAndWait();
                using var s = MeasurementStore.Open(DbPath);
                versions[i] = s.SchemaVersion;
            }
            catch (Exception e) { errors[i] = e; }
        })).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => t.Join());

        Assert.Equal([null, null], errors);

        Assert.Equal([5, 5], versions);
        Assert.Equal(1, RunsHasCompleted()); // a second ALTER would have thrown "duplicate column"
        Assert.Equal(1, Scalar("SELECT count(*) FROM runs"));
    }

    [Fact]
    public void SecondOpener_SeesV3_AndRunsNoMigrationStep()
    {
        using (MeasurementStore.Open(DbPath)) { }
        var steps = 0;
        using var s = MeasurementStore.Open(DbPath, false, _ => steps++);
        Assert.Equal(5, s.SchemaVersion);
        Assert.Equal(0, steps);
    }

    // ---- run sources ----

    [Fact]
    public void RunSources_RoundTrip_OrderedByKey_WithNullableDetail()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordRunSources(T(1), [
            new(RunSourceKeys.StartupItems, SourceStatus.Ok),
            new(RunSourceKeys.EventsCrashApp, SourceStatus.AccessDenied, "denied"),
            new(RunSourceKeys.BootHistory, SourceStatus.LogMissing)]);

        Assert.Equal([RunSourceKeys.BootHistory, RunSourceKeys.EventsCrashApp, RunSourceKeys.StartupItems], s.GetRunSources(T(1)).Select(x => x.Source));
        Assert.Equal(new RunSourceStatus(RunSourceKeys.EventsCrashApp, SourceStatus.AccessDenied, "denied"), s.GetRunSources(T(1))[1]);
        Assert.Null(s.GetRunSources(T(1))[0].Detail);
        Assert.Empty(s.GetRunSources(T(2)));
    }

    [Fact]
    public void RunSources_Upsert_IsIdempotent_AndLaterStatusReplaces()
    {
        using var s = MeasurementStore.Open(DbPath);
        var one = new RunSourceStatus(RunSourceKeys.EventsMsi, SourceStatus.Ok);
        s.RecordRunSources(T(1), [one]);
        s.RecordRunSources(T(1), [one]);
        Assert.Single(s.GetRunSources(T(1)));

        s.RecordRunSources(T(1), [new(RunSourceKeys.EventsMsi, SourceStatus.ReadError, "later")]);
        Assert.Equal(new RunSourceStatus(RunSourceKeys.EventsMsi, SourceStatus.ReadError, "later"), s.GetRunSources(T(1)).Single());
        Assert.Equal(1, Scalar("SELECT count(*) FROM run_sources"));
    }

    [Fact]
    public void RunSources_AreKeptPerRun_AndNonUtcInstantsNormalise()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordRunSources(T(1), [new(RunSourceKeys.OsInfo, SourceStatus.Ok)]);
        s.RecordRunSources(T(2), [new(RunSourceKeys.OsInfo, SourceStatus.NotAvailable)]);
        Assert.Equal(SourceStatus.Ok, s.GetRunSources(T(1)).Single().Status);
        Assert.Equal(SourceStatus.NotAvailable, s.GetRunSources(T(2)).Single().Status);
        var plus3 = new DateTimeOffset(2026, 11, 1, 11, 0, 0, TimeSpan.FromHours(3)); // = T(1)
        Assert.Single(s.GetRunSources(plus3));
    }

    [Fact]
    public void RunSources_EmptyKey_IsRefused_AndWritesNothingOfTheBatch()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Throws<ArgumentException>(() => s.RecordRunSources(T(1), [new(RunSourceKeys.OsInfo, SourceStatus.Ok), new("", SourceStatus.Ok)]));
        Assert.Empty(s.GetRunSources(T(1)));
    }

    [Fact]
    public void RunSources_UnknownStoredStatus_ReadsAsNotAvailable()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordRunSources(T(1), [new(RunSourceKeys.OsInfo, SourceStatus.Ok)]);
        Exec($"UPDATE run_sources SET status = 99 WHERE run_at_utc = '{T(1):o}'");
        Assert.Equal(SourceStatus.NotAvailable, s.GetRunSources(T(1)).Single().Status);
    }

    // ---- completed flag / last run health ----

    [Fact]
    public void RunWithoutCompletedFlag_IsInterrupted_NotOk()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordRun(new RunRecord(T(1), SourceStatus.Ok, 1, 1));
        Assert.Equal(LastRunHealth.Interrupted, s.GetLastRunHealth());

        s.MarkRunCompleted(T(1));
        Assert.Equal(LastRunHealth.Ok, s.GetLastRunHealth());
    }

    [Fact]
    public void InterruptedWinsOverTheBootStatus_AndOnlyTheLastRunMatters()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordRun(new RunRecord(T(1), SourceStatus.Ok, 1, 1)); // interrupted earlier run
        s.RecordRun(new RunRecord(T(2), SourceStatus.AccessDenied, 0, 0));
        s.MarkRunCompleted(T(2));
        Assert.Equal(LastRunHealth.BootLogDenied, s.GetLastRunHealth());

        s.RecordRun(new RunRecord(T(3), SourceStatus.AccessDenied, 0, 0)); // newest never finished
        Assert.Equal(LastRunHealth.Interrupted, s.GetLastRunHealth());
    }

    [Fact]
    public void RecordingTheSameRunAgain_ClearsTheCompletedFlag()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordRun(new RunRecord(T(1), SourceStatus.Ok, 1, 1));
        s.MarkRunCompleted(T(1));
        s.RecordRun(new RunRecord(T(1), SourceStatus.Ok, 1, 1));
        Assert.Equal(LastRunHealth.Interrupted, s.GetLastRunHealth());
    }

    [Fact]
    public void MarkRunCompleted_UnknownRun_IsANoOp_AndOtherRunsAreUntouched()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordRun(new RunRecord(T(1), SourceStatus.Ok, 1, 1));
        s.MarkRunCompleted(T(5));
        Assert.Equal(0, Scalar("SELECT count(*) FROM runs WHERE completed = 1"));
        s.MarkRunCompleted(T(1));
        s.MarkRunCompleted(T(1)); // idempotent
        Assert.Equal(1, Scalar("SELECT count(*) FROM runs WHERE completed = 1"));
    }

    // ---- source history ----

    private static void Run(MeasurementStore s, int day, SourceStatus? status, bool completed = true)
    {
        s.RecordRun(new RunRecord(T(day), SourceStatus.Ok, 1, 1));
        if (status is { } st) s.RecordRunSources(T(day), [new(RunSourceKeys.EventsCrashSystem, st)]);
        if (completed) s.MarkRunCompleted(T(day));
    }

    [Fact]
    public void SourceHistory_CountsOkRunsAmongTheLastNCompletedRuns()
    {
        using var s = MeasurementStore.Open(DbPath);
        Run(s, 1, SourceStatus.Ok);
        Run(s, 2, SourceStatus.AccessDenied);
        Run(s, 3, SourceStatus.Ok);
        Run(s, 4, SourceStatus.ReadError);

        Assert.Equal(new RunSourceHistory(RunSourceKeys.EventsCrashSystem, 4, 2), s.GetSourceHistory(RunSourceKeys.EventsCrashSystem, 10));
        Assert.Equal(new RunSourceHistory(RunSourceKeys.EventsCrashSystem, 2, 1), s.GetSourceHistory(RunSourceKeys.EventsCrashSystem, 2));
    }

    [Fact]
    public void SourceHistory_IgnoresInterruptedRuns_AndCountsMissingRowsAsNotOk()
    {
        using var s = MeasurementStore.Open(DbPath);
        Run(s, 1, SourceStatus.AccessDenied);
        Run(s, 2, SourceStatus.Ok, completed: false); // interrupted: not evidence
        Run(s, 3, null); // completed, source never recorded
        var h = s.GetSourceHistory(RunSourceKeys.EventsCrashSystem, 5);
        Assert.Equal(new RunSourceHistory(RunSourceKeys.EventsCrashSystem, 2, 0), h);
        Assert.True(h.NeverOk);
    }

    [Fact]
    public void SourceHistory_NoRunsOrZeroWindow_IsEmpty_AndNegativeThrows()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Equal(new RunSourceHistory("x", 0, 0), s.GetSourceHistory("x", 5));
        Assert.False(s.GetSourceHistory("x", 5).NeverOk);
        Run(s, 1, SourceStatus.Ok);
        Assert.Equal(0, s.GetSourceHistory(RunSourceKeys.EventsCrashSystem, 0).Runs);
        Assert.Throws<ArgumentOutOfRangeException>(() => s.GetSourceHistory("x", -1));
    }

    // ---- metrics ----

    [Fact]
    public void Metrics_RoundTrip_IncludingNullablesAndUtc()
    {
        using var s = MeasurementStore.Open(DbPath);
        var plain = new MetricSample("memory.pressure", 0.1 + 0.2, "ratio", T(1));
        var full = new MetricSample("boot.median", 31_250.5, "ms", new DateTimeOffset(2026, 11, 2, 11, 0, 0, TimeSpan.FromHours(3)), MetricKind.Aggregate, 5, 1200.25, T(2));
        s.RecordMetric(plain);
        s.RecordMetric(full);

        Assert.Equal(plain, s.GetMetrics("memory.pressure").Single());
        var back = s.GetMetrics("boot.median").Single();
        Assert.Equal(full with { MeasuredAtUtc = T(2) }, back);
        Assert.Equal(TimeSpan.Zero, back.MeasuredAtUtc.Offset);
        Assert.Null(plain.Samples);
        Assert.Null(s.GetMetrics("memory.pressure").Single().RunAtUtc);
    }

    [Fact]
    public void Metrics_FilterByNameAndInclusiveRange_Ascending()
    {
        using var s = MeasurementStore.Open(DbPath);
        foreach (var d in new[] { 20, 3, 11 }) s.RecordMetric(new MetricSample("a", d, "u", T(d)));
        s.RecordMetric(new MetricSample("b", 99, "u", T(5)));

        Assert.Equal([3.0, 11.0, 20.0], s.GetMetrics("a").Select(m => m.Value));
        Assert.Equal([11.0, 20.0], s.GetMetrics("a", fromUtc: T(11)).Select(m => m.Value));
        Assert.Equal([3.0, 11.0], s.GetMetrics("a", toUtc: T(11)).Select(m => m.Value));
        Assert.Equal([11.0], s.GetMetrics("a", T(11), T(11)).Select(m => m.Value));
        Assert.Empty(s.GetMetrics("missing"));
    }

    [Fact]
    public void LatestMetric_IsNewestByTime_TieGoesToTheLastInserted_NullWhenNone()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Null(s.GetLatestMetric("a"));
        s.RecordMetric(new MetricSample("a", 1, "u", T(5)));
        s.RecordMetric(new MetricSample("a", 2, "u", T(9)));
        s.RecordMetric(new MetricSample("a", 3, "u", T(9)));
        s.RecordMetric(new MetricSample("a", 4, "u", T(2)));
        Assert.Equal(3.0, s.GetLatestMetric("a")!.Value);
    }

    [Fact]
    public void Metrics_RowsOfAnUnknownKind_AreSkipped()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordMetric(new MetricSample("a", 1, "u", T(1)));
        Exec($"INSERT INTO metrics(name, value, unit, measured_at_utc, kind) VALUES('a', 2, 'u', '{T(9):o}', 77)");
        Assert.Equal(1.0, s.GetLatestMetric("a")!.Value);
        Assert.Single(s.GetMetrics("a"));
    }

    [Fact]
    public void Metrics_InvalidInput_IsRefused()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Throws<ArgumentException>(() => s.RecordMetric(new MetricSample("", 1, "u", T(1))));
        Assert.Throws<ArgumentException>(() => s.RecordMetric(new MetricSample("a", double.NaN, "u", T(1))));
        Assert.Throws<ArgumentException>(() => s.RecordMetric(new MetricSample("a", double.PositiveInfinity, "u", T(1))));
        Assert.Throws<ArgumentException>(() => s.RecordMetric(new MetricSample("a", 1, "u", T(1), MetricKind.Aggregate, 3, double.NaN)));
        Assert.Throws<ArgumentException>(() => s.RecordMetric(new MetricSample("a", 1, "u", T(1), (MetricKind)9)));
        Assert.Empty(s.GetMetrics("a"));
    }

    [Fact]
    public void RecordMetrics_WritesAllInOrderInOneTransaction()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordMetrics([new MetricSample("a", 1, "u", T(1)), new MetricSample("b", 2, "u", T(1)), new MetricSample("a", 3, "u", T(1))]);
        Assert.Equal([1.0, 3.0], s.GetMetrics("a").Select(m => m.Value));
        Assert.Equal(2.0, s.GetMetrics("b").Single().Value);
        s.RecordMetrics([]); // nothing to write is fine
    }

    [Fact]
    public void RecordMetrics_OneInvalidSample_WritesNothing()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Throws<ArgumentException>(() => s.RecordMetrics([new MetricSample("a", 1, "u", T(1)), new MetricSample("b", double.NaN, "u", T(1))]));
        Assert.Empty(s.GetMetrics("a"));
        Assert.Throws<ArgumentNullException>(() => s.RecordMetrics(null!));
    }

    [Fact]
    public void RecordMetrics_FailureInsideTheTransaction_RollsEverythingBack()
    {
        using var s = MeasurementStore.Open(DbPath);
        // A database error on the second row (forced with a trigger) must undo the first row too.
        Exec("CREATE TRIGGER boom BEFORE INSERT ON metrics WHEN NEW.name = 'bad' BEGIN SELECT RAISE(ABORT, 'boom'); END;");
        Assert.ThrowsAny<Exception>(() => s.RecordMetrics([new MetricSample("a", 1, "u", T(1)), new MetricSample("bad", 2, "u", T(1)), new MetricSample("c", 3, "u", T(1))]));
        Assert.Empty(s.GetMetrics("a"));
        Assert.Empty(s.GetMetrics("c"));
    }

    // ---- suppressions ----

    [Fact]
    public void Suppressions_AddGetRemove_AreIdempotentAndOrdered()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Empty(s.GetSuppressions());
        Assert.True(s.AddSuppression("startup.count", T(2)));
        Assert.False(s.AddSuppression("startup.count", T(9))); // already kept as is; the first time stays
        Assert.True(s.AddSuppression("storage.free", T(1)));

        Assert.Equal([new Suppression("storage.free", T(1)), new Suppression("startup.count", T(2))], s.GetSuppressions());
        Assert.True(s.RemoveSuppression("storage.free"));
        Assert.False(s.RemoveSuppression("storage.free"));
        Assert.Equal(["startup.count"], s.GetSuppressions().Select(x => x.FindingId));
    }

    [Fact]
    public void Suppressions_EmptyId_IsRefused_AndTheyPersistAcrossReopen()
    {
        using (var s = MeasurementStore.Open(DbPath))
        {
            Assert.Throws<ArgumentException>(() => s.AddSuppression("", T(1)));
            s.AddSuppression("a", T(1));
        }

        using var again = MeasurementStore.Open(DbPath);
        Assert.Single(again.GetSuppressions());
    }

    // ---- pinned values ----

    [Fact]
    public void PersistedEnumValues_ArePinned_AppendOnly()
    {
        Assert.Equal([0, 1, 2, 3, 4], Enum.GetValues<LastRunHealth>().Select(v => (int)v));
        Assert.Equal(4, (int)LastRunHealth.Interrupted);
        Assert.Equal(0, (int)MetricKind.Single);
        Assert.Equal(1, (int)MetricKind.Aggregate);
        Assert.Equal(2, Enum.GetValues<MetricKind>().Length);
        Assert.Equal([0, 1, 2, 3, 4], Enum.GetValues<SourceStatus>().Select(v => (int)v));
    }

    [Fact]
    public void RunSourceKeys_ArePinned_Unique_AndAllListed()
    {
        Assert.Equal(
            ["boot-history", "events-windows-update", "events-msi", "events-drivers", "events-crash-app", "events-crash-system",
             "startup-items", "installed-apps", "os-info", "power-state", "conditions", "boot-type-events"],
            RunSourceKeys.All);
        Assert.Equal(RunSourceKeys.All.Count, RunSourceKeys.All.Distinct().Count());
    }
}
