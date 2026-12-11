using Microsoft.Data.Sqlite;
using Revifox.Core;
using Xunit;

namespace Revifox.Storage.Tests;

/// <summary>
/// Additive v3->v4 migration in existing MeasurementStore (no new database),
/// read-only compatibility with older v3 stores, bounded startup observation &amp; evidence record roundtrip,
/// 30-day batch retention pruning, and 50 MiB cap integration.
/// </summary>
public sealed class StartupObservationStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-scan02s-" + Guid.NewGuid().ToString("N")[..10]);
    private string DbPath => Path.Combine(_dir, "measurements.db");

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); }
        catch { /* best effort */ }
    }

    private void CreateV3Fixture()
    {
        Directory.CreateDirectory(_dir);
        using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = DbPath, Pooling = false }.ToString());
        c.Open();
        foreach (var sql in Schema.V1.Concat(Schema.V2).Concat(Schema.V3))
        {
            using var cmd = c.CreateCommand();
            cmd.CommandText = sql;
            cmd.ExecuteNonQuery();
        }
        using var ins = c.CreateCommand();
        ins.CommandText = "INSERT INTO boots(boot_time_utc, boot_type, total_ms, main_path_ms, post_boot_ms, startup_apps) VALUES('2026-12-01T08:00:00.0000000+00:00', 0, 21000, 14000, 7000, 6);";
        ins.ExecuteNonQuery();
    }

    [Fact]
    public void Old_v3_store_stays_readable_readonly_and_migrates_atomically_to_v4_on_writable_open()
    {
        CreateV3Fixture();

        // 1. Read-only open on v3 fixture succeeds without migrating and returns empty for v4 tables.
        using (var ro = MeasurementStore.Open(DbPath, readOnly: true))
        {
            Assert.Equal(3, ro.SchemaVersion);
            Assert.Single(ro.GetBoots());
            Assert.Empty(ro.GetStartupObservations());
            Assert.Empty(ro.GetEvidence());
        }

        // 2. Simulated failure mid-V4 migration rolls back cleanly leaving v3 intact.
        Assert.Throws<InvalidOperationException>(() =>
            MeasurementStore.Open(DbPath, readOnly: false, afterMigrationStep: step => { if (step == 2) throw new InvalidOperationException("crash-v4"); }));
        using (var roAfterCrash = MeasurementStore.Open(DbPath, readOnly: true))
        {
            Assert.Equal(3, roAfterCrash.SchemaVersion);
            Assert.Single(roAfterCrash.GetBoots());
        }

        // 3. Writable open migrates cleanly v3 -> v4 preserving all existing rows.
        using var rw = MeasurementStore.Open(DbPath, readOnly: false);
        Assert.Equal(5, rw.SchemaVersion);
        Assert.Single(rw.GetBoots());
    }

    [Fact]
    public void Startup_observations_and_evidence_roundtrip_and_respect_30_day_batch_retention_without_touching_boots()
    {
        var now = new DateTimeOffset(2026, 12, 6, 16, 0, 0, TimeSpan.Zero);
        using var store = MeasurementStore.Open(DbPath);
        store.UpsertBoots([new BootRecord(now.AddDays(-45), BootType.Cold, 19_000, 12_000, 7_000, 8)]);

        var oldObs = new StartupObservationRecord(
            RunAtUtc: now.AddDays(-35),
            BootId: "boot:old:Cold",
            LogonSessionId: "0000000000001111",
            BootType: BootType.Cold,
            OwnerPseudoKey: "user:aaaaaaaaaaaaaaaaaaaaaaaa",
            TargetRef: "hkcu.acmeupdater.0123456789ab",
            CommandFingerprint: "fp-old",
            ObservedAtUtc: now.AddDays(-35),
            WindowMs: 60_000,
            ReadinessMs: 12_400,
            ReadinessSource: "Diagnostics-Performance/100",
            CpuMs: 850.5,
            ReadBytes: 12_000_000,
            WriteBytes: 250_000,
            LaunchMatched: true,
            ProcessCreationUtc: now.AddDays(-35).AddSeconds(3),
            Quality: EvidenceQuality.Measured,
            Reason: null,
            ExpiresAtUtc: now.AddDays(-34));

        var recentObs = oldObs with
        {
            RunAtUtc = now.AddDays(-2),
            BootId = "boot:recent:Cold",
            ObservedAtUtc = now.AddDays(-2),
            ProcessCreationUtc = now.AddDays(-2).AddSeconds(2),
            ExpiresAtUtc = now.AddDays(5),
        };

        Assert.Equal(2, store.RecordStartupObservations([oldObs, recentObs]));
        Assert.Equal(2, store.GetStartupObservations().Count);
        Assert.Single(store.GetStartupObservations(bootId: "boot:recent:Cold"));

        var oldEv = new EvidenceRecord("ev-old", EvidenceRecord.CurrentSchema, "s1", now.AddDays(-40), TimeSpan.FromMilliseconds(12), now.AddDays(-39),
            "scan-01s/1.1.0", "startup.target_discovery", "hkcu.acmeupdater.0123456789ab", EvidenceScope.User, "StartupItemReader", "enabled=true", null, EvidenceQuality.Reported);
        var recentEv = oldEv with { Id = "ev-recent", ObservedAtUtc = now.AddDays(-1), ExpiresAtUtc = now.AddDays(1) };

        Assert.Equal(2, store.RecordEvidence([oldEv, recentEv]));
        Assert.Equal(2, store.GetEvidence(capability: "startup.target_discovery").Count);

        // Prune routine observations > 30 days: old rows removed, recent rows and old boots preserved!
        var pruned = store.PruneRoutineObservations(now, retentionDays: 30, batchSize: 10);
        Assert.Equal(1, pruned.ObservationsPruned);
        Assert.Equal(1, pruned.EvidencePruned);
        Assert.Equal("boot:recent:Cold", Assert.Single(store.GetStartupObservations()).BootId);
        Assert.Equal("ev-recent", Assert.Single(store.GetEvidence()).Id);
        Assert.Single(store.GetBoots()); // boot history untouched!
    }
}
