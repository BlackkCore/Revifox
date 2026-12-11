using Microsoft.Data.Sqlite;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.Storage.Tests;

public sealed class MeasurementStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-tests-" + Guid.NewGuid().ToString("N"));
    private string DbPath => Path.Combine(_dir, "sub", "measurements.db");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static BootRecord Boot(int day, int? totalMs = 30_000) =>
        new(new DateTimeOffset(2026, 11, day, 8, 0, 0, TimeSpan.Zero), BootType.Cold, totalMs, 20_000, 10_000, 7);

    private static RunRecord Run(int hour) =>
        new(new DateTimeOffset(2026, 11, 28, hour, 0, 0, TimeSpan.Zero), SourceStatus.Ok, 5, 3);

    [Fact]
    public void Open_SetsWalAndCurrentSchemaVersion()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Equal("wal", s.JournalMode);
        Assert.Equal(5, s.SchemaVersion);
    }

    [Fact]
    public void Open_CreatesMissingDirectory()
    {
        Assert.False(Directory.Exists(Path.GetDirectoryName(DbPath)));
        using var s = MeasurementStore.Open(DbPath);
        Assert.True(File.Exists(DbPath));
    }

    [Fact]
    public void UpsertBoots_Twice_NoDuplicates()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.UpsertBoots([Boot(1), Boot(2)]);
        s.UpsertBoots([Boot(1), Boot(2)]);
        Assert.Equal(2, s.GetBoots().Count);
    }

    [Fact]
    public void UpsertBoots_ReturnsRowsInsertedOrUpdated_AndUpdatesExisting()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Equal(2, s.UpsertBoots([Boot(1), Boot(2)]));
        Assert.Equal(3, s.UpsertBoots([Boot(1, totalMs: 99), Boot(2), Boot(3)]));
        Assert.Equal(99, s.GetBoots()[0].TotalMs);
        Assert.Equal(0, s.UpsertBoots([]));
    }

    [Fact]
    public void UpsertBoots_LessInformativeLaterRun_DoesNotDowngradeStoredBoot()
    {
        using var s = MeasurementStore.Open(DbPath);
        var original = Boot(1);
        s.UpsertBoots([original]);

        s.UpsertBoots([original with { Type = BootType.Unknown, TotalMs = null, MainPathMs = null, PostBootMs = null, StartupAppCount = null }]);

        Assert.Equal(original, s.GetBoots().Single());
    }

    [Fact]
    public void UpsertBoots_MoreInformativeLaterRun_ReplacesUnknownBoot()
    {
        using var s = MeasurementStore.Open(DbPath);
        var unknown = Boot(1) with { Type = BootType.Unknown, TotalMs = null, MainPathMs = null, PostBootMs = null, StartupAppCount = null };
        s.UpsertBoots([unknown]);

        s.UpsertBoots([Boot(1)]);

        Assert.Equal(Boot(1), s.GetBoots().Single());
    }

    [Fact]
    public void UpsertBoots_RoundTripsNullableFieldsAndAllTypes()
    {
        using var s = MeasurementStore.Open(DbPath);
        var b = new BootRecord(new DateTimeOffset(2026, 11, 1, 1, 2, 3, TimeSpan.Zero), BootType.HibernateResume, null, null, null, null);
        s.UpsertBoots([b]);
        Assert.Equal(b, s.GetBoots().Single());
    }

    [Fact]
    public void GetBoots_IsOrderedAscendingByBootTime()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.UpsertBoots([Boot(20), Boot(3), Boot(11)]);
        Assert.Equal([Boot(3), Boot(11), Boot(20)], s.GetBoots());
    }

    [Fact]
    public void Reopen_PersistsBoots()
    {
        var b1 = Boot(1);
        using (var w = MeasurementStore.Open(DbPath)) w.UpsertBoots([b1]);
        using var reopened = MeasurementStore.Open(DbPath);
        Assert.Equal([b1], reopened.GetBoots());
        Assert.Equal(5, reopened.SchemaVersion);
    }

    [Fact]
    public void BootTime_RoundTripsAsSameInstantInUtc()
    {
        using var s = MeasurementStore.Open(DbPath);
        var input = new DateTimeOffset(2026, 11, 28, 8, 0, 0, TimeSpan.FromHours(3.5));
        s.UpsertBoots([Boot(1) with { BootTimeUtc = input }]);
        var back = s.GetBoots().Single().BootTimeUtc;
        Assert.Equal(input.UtcDateTime, back.UtcDateTime);
        Assert.Equal(TimeSpan.Zero, back.Offset);
    }

    [Fact]
    public void RecordRun_GetLastRun_ReturnsLatest()
    {
        using var s = MeasurementStore.Open(DbPath);
        var run1 = Run(9);
        var run2 = Run(10) with { BootPerfStatus = SourceStatus.AccessDenied, BootsRead = 0, BootsStored = 0 };
        s.RecordRun(run2);
        s.RecordRun(run1);
        Assert.Equal(run2, s.GetLastRun());
    }

    [Fact]
    public void RecordRun_SameInstantTwice_DoesNotThrow_AndKeepsLatestValues()
    {
        using var s = MeasurementStore.Open(DbPath);
        s.RecordRun(Run(9));
        var again = Run(9) with { BootsRead = 8, BootsStored = 8 };
        s.RecordRun(again);
        Assert.Equal(again, s.GetLastRun());
    }

    [Fact]
    public void GetLastRun_EmptyDatabase_IsNull()
    {
        using var s = MeasurementStore.Open(DbPath);
        Assert.Null(s.GetLastRun());
    }

    [Fact]
    public void OpenReadOnly_WhileWriterOpen_ReadsData()
    {
        using var w = MeasurementStore.Open(DbPath);
        w.UpsertBoots([Boot(1)]);
        w.RecordRun(Run(9));
        using var r = MeasurementStore.Open(DbPath, readOnly: true);
        Assert.Single(r.GetBoots());
        Assert.Equal(Run(9), r.GetLastRun());
        Assert.Equal(5, r.SchemaVersion);
        Assert.Equal("wal", r.JournalMode);
    }

    [Fact]
    public void OpenReadOnly_MissingFile_ThrowsAndCreatesNothing()
    {
        Assert.Throws<SqliteException>(() => MeasurementStore.Open(DbPath, readOnly: true));
        Assert.False(File.Exists(DbPath));
        Assert.False(Directory.Exists(Path.GetDirectoryName(DbPath)));
    }

    [Fact]
    public void OpenReadOnly_DoesNotModifyDatabaseFile()
    {
        using (var w = MeasurementStore.Open(DbPath)) w.UpsertBoots([Boot(1)]);
        var before = File.ReadAllBytes(DbPath);
        var stamp = File.GetLastWriteTimeUtc(DbPath);
        using (var r = MeasurementStore.Open(DbPath, readOnly: true)) Assert.Single(r.GetBoots());
        Assert.Equal(before, File.ReadAllBytes(DbPath));
        Assert.Equal(stamp, File.GetLastWriteTimeUtc(DbPath));
    }

    [Fact]
    public void OpenReadOnly_WriteIsRejected()
    {
        using (var w = MeasurementStore.Open(DbPath)) w.UpsertBoots([Boot(1)]);
        using var r = MeasurementStore.Open(DbPath, readOnly: true);
        Assert.Throws<SqliteException>(() => r.UpsertBoots([Boot(2)]));
    }

    [Fact]
    public void Open_NewerSchemaVersion_ThrowsAndLeavesFileUntouched()
    {
        using (var w = MeasurementStore.Open(DbPath)) w.UpsertBoots([Boot(1)]);
        using (var c = new SqliteConnection($"Data Source={DbPath};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE schema_version SET version = 6";
            cmd.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();
        var before = File.ReadAllBytes(DbPath);

        var ex = Assert.Throws<InvalidOperationException>(() => MeasurementStore.Open(DbPath));
        Assert.Contains("schema version 6", ex.Message);
        Assert.Throws<InvalidOperationException>(() => MeasurementStore.Open(DbPath, readOnly: true));
        Assert.Equal(before, File.ReadAllBytes(DbPath));
    }
}
