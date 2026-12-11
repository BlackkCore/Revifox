using System.Globalization;
using Microsoft.Data.Sqlite;
using Revifox.Core;

namespace Revifox.Storage;

public sealed record DatabaseCapResult(long BeforeBytes, long AfterBytes, int MetricsRolledUp, int RowsPruned, bool WithinCap);

public sealed class MeasurementStore : IMeasurementReader, IDisposable
{
    public const long DefaultMaxDatabaseBytes = 50L * 1024 * 1024;
    public const int DefaultRoutineRetentionDays = 30;

    // Fixed-width round-trip format of a UTC instant; sorts chronologically as text.
    private const string TimeFormat = "o";

    private readonly SqliteConnection _connection;
    private readonly string _path;
    private readonly bool _readOnly;
    private readonly bool _checkpointToDeleteOnClose;

    private MeasurementStore(SqliteConnection connection, int schemaVersion, string path, bool readOnly, bool checkpointToDeleteOnClose)
    {
        _connection = connection;
        SchemaVersion = schemaVersion;
        _path = path;
        _readOnly = readOnly;
        _checkpointToDeleteOnClose = checkpointToDeleteOnClose;
    }

    public int SchemaVersion { get; }

    public string JournalMode
    {
        get
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "PRAGMA journal_mode;";
            return (string)cmd.ExecuteScalar()!;
        }
    }

    /// <summary>
    /// Opens the database. Writable opens create the directory, file and current schema when absent and migrate older
    /// versions (all in one transaction: complete or unchanged). Read-only opens never create or migrate anything: a missing
    /// file throws <see cref="SqliteException"/>, and a v1/v2 database stays readable — the newer readers
    /// (<see cref="GetTimelineEvents"/>, <see cref="GetLastConditions"/>, run sources, metrics, suppressions) return empty/unknown results there.
    /// A database newer than this code supports throws <see cref="InvalidOperationException"/> and is left untouched.
    /// </summary>
    public static MeasurementStore Open(string path, bool readOnly = false) => Open(path, readOnly, null, checkpointToDeleteOnClose: false);

    /// <summary>
    /// Opens the database with an explicit close policy. When <paramref name="checkpointToDeleteOnClose"/> is true on a writable open,
    /// <see cref="Dispose"/> checkpoints WAL and switches the database back to <c>DELETE</c> journal mode so standard users with
    /// read-only NTFS permissions on an admin-owned directory can read the file without needing to create <c>-shm</c>/<c>-wal</c> sidecars.
    /// </summary>
    public static MeasurementStore Open(string path, bool readOnly, bool checkpointToDeleteOnClose) =>
        Open(path, readOnly, null, checkpointToDeleteOnClose);

    // afterMigrationStep: test hook, called with a 1-based step count after each migration statement (inside the transaction).
    internal static MeasurementStore Open(string path, bool readOnly, Action<int>? afterMigrationStep, bool checkpointToDeleteOnClose = false)
    {
        var fullPath = Path.GetFullPath(path);
        if (!readOnly)
        {
            var dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        }

        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath,
            Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate,
            Pooling = false, // release the file handle on Dispose
        }.ToString();

        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();

            var version = ReadSchemaVersion(connection);
            if (version > Schema.CurrentVersion)
                throw new InvalidOperationException(
                    $"Database schema version {version} is newer than supported version {Schema.CurrentVersion}.");

            if (readOnly)
            {
                if (version == 0) throw new InvalidOperationException("Database is not initialized.");
            }
            else
            {
                Execute(connection, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
                if (version < Schema.CurrentVersion) version = Migrate(connection, afterMigrationStep);
            }

            return new MeasurementStore(connection, version, fullPath, readOnly, !readOnly && checkpointToDeleteOnClose);
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Flushes and truncates the WAL journal and switches the database to <c>DELETE</c> mode so no <c>-wal</c>/<c>-shm</c>
    /// sidecar files remain on disk. Standard users with read-only access to the admin-owned directory can then open the
    /// database safely without write permissions (2 standard-user read-only WAL fix).
    /// </summary>
    public void PrepareForStandardUserReads()
    {
        if (_readOnly) return;
        Execute(_connection, "PRAGMA wal_checkpoint(TRUNCATE);");
        Execute(_connection, "PRAGMA journal_mode=DELETE;");
    }

    /// <summary>Total on-disk size in bytes of the database file plus any active SQLite sidecars (<c>-wal</c>, <c>-shm</c>, <c>-journal</c>).</summary>
    public long GetDatabaseSizeBytes()
    {
        long total = 0;
        foreach (var suffix in new[] { "", "-wal", "-shm", "-journal" })
        {
            var file = _path + suffix;
            if (File.Exists(file))
                total += new FileInfo(file).Length;
        }
        return total;
    }

    /// <summary>
    /// Enforces the database size cap (default 50 MiB) by rolling up old granular metric samples into daily
    /// aggregates and pruning excess historical rows, then checkpointing and vacuuming. Suppressions and recent boots are preserved.
    /// </summary>
    public DatabaseCapResult EnforceSizeCap(long maxBytes = DefaultMaxDatabaseBytes, DateTimeOffset? nowUtc = null, bool forceRollup = false)
    {
        if (_readOnly) throw new InvalidOperationException("Cannot enforce size cap on a read-only database.");
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxBytes, 0);

        var beforeBytes = GetDatabaseSizeBytes();
        if (!forceRollup && beforeBytes <= maxBytes)
            return new DatabaseCapResult(beforeBytes, beforeBytes, 0, 0, true);

        var now = (nowUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var metricsRolledUp = 0;
        var rowsPruned = 0;

        // 1. Roll up single/granular metric samples older than 90 days into daily aggregates (preserves long-term trend).
        if (SchemaVersion >= 3)
        {
            var cutoff = ToText(now.AddDays(-90));
            metricsRolledUp = RollUpOldMetrics(cutoff);
        }

        // 1b. Prune routine v4 startup observations and evidence records older than 30 days in bounded batches.
        if (SchemaVersion >= 4)
        {
            var pruned = PruneRoutineObservations(now, DefaultRoutineRetentionDays);
            rowsPruned += pruned.ObservationsPruned + pruned.EvidencePruned;
        }

        // 2. Prune old runs/run_sources/conditions beyond the latest 200 runs, and timeline events beyond the latest 2,000.
        if (GetDatabaseSizeBytes() > maxBytes || forceRollup)
        {
            rowsPruned += PruneOldHistory(keepRuns: 200, keepEvents: 2000);
            CompactDatabase();
        }

        // 3. If still above cap (e.g. tight cap or massive synthetic surge), aggressively trim oldest metrics & events while keeping recent rows.
        for (var round = 0; round < 6 && GetDatabaseSizeBytes() > maxBytes; round++)
        {
            var trimmed = TrimOldestPercent();
            if (trimmed == 0) break;
            rowsPruned += trimmed;
            CompactDatabase();
        }

        var afterBytes = GetDatabaseSizeBytes();
        return new DatabaseCapResult(beforeBytes, afterBytes, metricsRolledUp, rowsPruned, afterBytes <= maxBytes);
    }

    private int RollUpOldMetrics(string cutoffUtc)
    {
        var groups = new Dictionary<(string Name, string Unit, string Day), List<double>>();
        var idsToDelete = new List<long>();

        using (var q = _connection.CreateCommand())
        {
            q.CommandText = """
                SELECT id, name, unit, value, substr(measured_at_utc, 1, 10)
                FROM metrics
                WHERE measured_at_utc < $cutoff AND kind = $single;
                """;
            q.Parameters.AddWithValue("$cutoff", cutoffUtc);
            q.Parameters.AddWithValue("$single", (int)MetricKind.Single);
            using var r = q.ExecuteReader();
            while (r.Read())
            {
                idsToDelete.Add(r.GetInt64(0));
                var key = (r.GetString(1), r.GetString(2), r.GetString(4));
                if (!groups.TryGetValue(key, out var list))
                {
                    list = [];
                    groups[key] = list;
                }
                list.Add(r.GetDouble(3));
            }
        }

        if (idsToDelete.Count == 0) return 0;

        using var tx = _connection.BeginTransaction();
        using (var del = _connection.CreateCommand())
        {
            del.Transaction = tx;
            del.CommandText = "DELETE FROM metrics WHERE measured_at_utc < $cutoff AND kind = $single;";
            del.Parameters.AddWithValue("$cutoff", cutoffUtc);
            del.Parameters.AddWithValue("$single", (int)MetricKind.Single);
            del.ExecuteNonQuery();
        }

        foreach (var ((name, unit, day), values) in groups)
        {
            if (values.Count == 0) continue;
            var median = Stats.Median(values);
            if (median is null || !double.IsFinite(median.Value)) continue;
            var spread = Stats.Spread(values);
            if (!DateTimeOffset.TryParseExact(day + "T12:00:00.0000000+00:00", TimeFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dayMid))
                continue;
            Insert(new MetricSample(name, median.Value, unit, dayMid, MetricKind.Aggregate, values.Count, spread, null), tx);
        }

        tx.Commit();
        return idsToDelete.Count;
    }

    private int PruneOldHistory(int keepRuns, int keepEvents)
    {
        var pruned = 0;
        using var tx = _connection.BeginTransaction();

        using (var cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            if (SchemaVersion >= 3)
            {
                cmd.CommandText = """
                    DELETE FROM run_sources WHERE run_at_utc NOT IN (SELECT run_at_utc FROM runs ORDER BY run_at_utc DESC LIMIT $keep);
                    """;
                cmd.Parameters.AddWithValue("$keep", keepRuns);
                pruned += cmd.ExecuteNonQuery();
            }

            if (SchemaVersion >= 2)
            {
                cmd.Parameters.Clear();
                cmd.CommandText = """
                    DELETE FROM conditions WHERE run_at_utc NOT IN (SELECT run_at_utc FROM runs ORDER BY run_at_utc DESC LIMIT $keep);
                    """;
                cmd.Parameters.AddWithValue("$keep", keepRuns);
                pruned += cmd.ExecuteNonQuery();

                cmd.Parameters.Clear();
                cmd.CommandText = """
                    DELETE FROM timeline_events WHERE rowid NOT IN (SELECT rowid FROM timeline_events ORDER BY time_utc DESC LIMIT $keep);
                    """;
                cmd.Parameters.AddWithValue("$keep", keepEvents);
                pruned += cmd.ExecuteNonQuery();
            }

            cmd.Parameters.Clear();
            cmd.CommandText = """
                DELETE FROM runs WHERE run_at_utc NOT IN (SELECT run_at_utc FROM runs ORDER BY run_at_utc DESC LIMIT $keep);
                """;
            cmd.Parameters.AddWithValue("$keep", keepRuns);
            pruned += cmd.ExecuteNonQuery();
        }

        tx.Commit();
        return pruned;
    }

    private int TrimOldestPercent()
    {
        var pruned = 0;
        using var tx = _connection.BeginTransaction();
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;

        if (SchemaVersion >= 3)
        {
            cmd.CommandText = "SELECT count(*) FROM metrics;";
            var metricCount = (long)cmd.ExecuteScalar()!;
            if (metricCount > 100)
            {
                var toDelete = Math.Max(1, metricCount / 3);
                cmd.CommandText = "DELETE FROM metrics WHERE id IN (SELECT id FROM metrics ORDER BY measured_at_utc ASC, id ASC LIMIT $n);";
                cmd.Parameters.Clear();
                cmd.Parameters.AddWithValue("$n", toDelete);
                pruned += cmd.ExecuteNonQuery();
            }
        }

        if (SchemaVersion >= 2)
        {
            cmd.Parameters.Clear();
            cmd.CommandText = "SELECT count(*) FROM timeline_events;";
            var eventCount = (long)cmd.ExecuteScalar()!;
            if (eventCount > 100)
            {
                var toDelete = Math.Max(1, eventCount / 3);
                cmd.CommandText = "DELETE FROM timeline_events WHERE rowid IN (SELECT rowid FROM timeline_events ORDER BY time_utc ASC LIMIT $n);";
                cmd.Parameters.Clear();
                cmd.Parameters.AddWithValue("$n", toDelete);
                pruned += cmd.ExecuteNonQuery();
            }
        }

        tx.Commit();
        return pruned;
    }

    private void CompactDatabase()
    {
        Execute(_connection, "PRAGMA wal_checkpoint(TRUNCATE);");
        Execute(_connection, "VACUUM;");
        Execute(_connection, "PRAGMA wal_checkpoint(TRUNCATE);");
    }

    /// <summary>Inserts or updates all boots in one transaction (never downgrading stored information); returns the number of rows inserted or updated.</summary>
    public int UpsertBoots(IEnumerable<BootRecord> boots)
    {
        using var tx = _connection.BeginTransaction();
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO boots(boot_time_utc, boot_type, total_ms, main_path_ms, post_boot_ms, startup_apps)
            VALUES($t, $type, $total, $main, $post, $apps)
            ON CONFLICT(boot_time_utc) DO UPDATE SET
                boot_type = CASE WHEN excluded.boot_type = $unknown THEN boots.boot_type ELSE excluded.boot_type END,
                total_ms = COALESCE(excluded.total_ms, boots.total_ms),
                main_path_ms = COALESCE(excluded.main_path_ms, boots.main_path_ms),
                post_boot_ms = COALESCE(excluded.post_boot_ms, boots.post_boot_ms),
                startup_apps = COALESCE(excluded.startup_apps, boots.startup_apps);
            """;
        // A later run that read less (e.g. the System log rotated event 27 out) must not erase what is already stored.
        cmd.Parameters.AddWithValue("$unknown", (int)BootType.Unknown);
        var t = cmd.Parameters.Add("$t", SqliteType.Text);
        var type = cmd.Parameters.Add("$type", SqliteType.Integer);
        var total = cmd.Parameters.Add("$total", SqliteType.Integer);
        var main = cmd.Parameters.Add("$main", SqliteType.Integer);
        var post = cmd.Parameters.Add("$post", SqliteType.Integer);
        var apps = cmd.Parameters.Add("$apps", SqliteType.Integer);

        var changed = 0;
        foreach (var b in boots)
        {
            t.Value = ToText(b.BootTimeUtc);
            type.Value = (int)b.Type;
            total.Value = ToDb(b.TotalMs);
            main.Value = ToDb(b.MainPathMs);
            post.Value = ToDb(b.PostBootMs);
            apps.Value = ToDb(b.StartupAppCount);
            changed += cmd.ExecuteNonQuery();
        }

        tx.Commit();
        return changed;
    }

    public void RecordRun(RunRecord run)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO runs(run_at_utc, boot_perf_status, boots_read, boots_stored)
            VALUES($at, $status, $read, $stored)
            ON CONFLICT(run_at_utc) DO UPDATE SET
                boot_perf_status = excluded.boot_perf_status,
                boots_read = excluded.boots_read,
                boots_stored = excluded.boots_stored,
                completed = 0;
            """;
        cmd.Parameters.AddWithValue("$at", ToText(run.RunAtUtc));
        cmd.Parameters.AddWithValue("$status", (int)run.BootPerfStatus);
        cmd.Parameters.AddWithValue("$read", run.BootsRead);
        cmd.Parameters.AddWithValue("$stored", run.BootsStored);
        cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<BootRecord> GetBoots()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            SELECT boot_time_utc, boot_type, total_ms, main_path_ms, post_boot_ms, startup_apps
            FROM boots ORDER BY boot_time_utc ASC;
            """;
        using var reader = cmd.ExecuteReader();
        var list = new List<BootRecord>();
        while (reader.Read())
        {
            list.Add(new BootRecord(
                FromText(reader.GetString(0)),
                ToEnum((BootType)reader.GetInt32(1), BootType.Unknown),
                NullableInt(reader, 2),
                NullableInt(reader, 3),
                NullableInt(reader, 4),
                NullableInt(reader, 5)));
        }
        return list;
    }

    public RunRecord? GetLastRun()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            SELECT run_at_utc, boot_perf_status, boots_read, boots_stored
            FROM runs ORDER BY run_at_utc DESC LIMIT 1;
            """;
        using var reader = cmd.ExecuteReader();
        return reader.Read()
            ? new RunRecord(FromText(reader.GetString(0)), ToEnum((SourceStatus)reader.GetInt32(1), SourceStatus.NotAvailable), reader.GetInt32(2), reader.GetInt32(3))
            : null;
    }

    /// <summary>
    /// Health of the last run: <see cref="LastRunHealth.Interrupted"/> when that run was never marked completed (schema v3+; a watchdog kill or
    /// crash leaves such a row, and so do rows written before v3), otherwise its boot-log status; an unrecognised stored status counts as unavailable.
    /// A v1/v2 database (read-only open) has no completed flag, so only the boot-log status is known there.
    /// </summary>
    public LastRunHealth GetLastRunHealth()
    {
        var last = GetLastRun();
        if (last is null) return LastRunHealth.NoRun;
        if (SchemaVersion >= 3 && !IsRunCompleted(last.RunAtUtc)) return LastRunHealth.Interrupted;
        return last.BootPerfStatus switch
        {
            SourceStatus.Ok => LastRunHealth.Ok,
            SourceStatus.AccessDenied => LastRunHealth.BootLogDenied,
            SourceStatus.LogMissing or SourceStatus.NotAvailable or SourceStatus.ReadError => LastRunHealth.BootLogUnavailable,
            _ => LastRunHealth.BootLogUnavailable, // unknown future value
        };
    }

    private bool IsRunCompleted(DateTimeOffset runAtUtc)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT completed FROM runs WHERE run_at_utc = $at;";
        cmd.Parameters.AddWithValue("$at", ToText(runAtUtc));
        return cmd.ExecuteScalar() is long c && c == 1;
    }

    /// <summary>Marks a run as finished; the watcher calls this as its LAST store write (a run without it was interrupted). No-op for an unknown run.</summary>
    public void MarkRunCompleted(DateTimeOffset runAtUtc)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "UPDATE runs SET completed = 1 WHERE run_at_utc = $at;";
        cmd.Parameters.AddWithValue("$at", ToText(runAtUtc));
        cmd.ExecuteNonQuery();
    }

    /// <summary>Records per-source outcomes of a run (same run and source replaces: idempotent). Detail must never hold names or paths.</summary>
    public void RecordRunSources(DateTimeOffset runAtUtc, IReadOnlyList<RunSourceStatus> sources)
    {
        foreach (var s in sources)
            if (string.IsNullOrEmpty(s.Source)) throw new ArgumentException("A run source needs a key.", nameof(sources));

        using var tx = _connection.BeginTransaction();
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO run_sources(run_at_utc, source, status, detail) VALUES($at, $src, $status, $detail)
            ON CONFLICT(run_at_utc, source) DO UPDATE SET status = excluded.status, detail = excluded.detail;
            """;
        cmd.Parameters.AddWithValue("$at", ToText(runAtUtc));
        var src = cmd.Parameters.Add("$src", SqliteType.Text);
        var status = cmd.Parameters.Add("$status", SqliteType.Integer);
        var detail = cmd.Parameters.Add("$detail", SqliteType.Text);
        foreach (var s in sources)
        {
            src.Value = s.Source;
            status.Value = (int)s.Status;
            detail.Value = Db(s.Detail);
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    /// <summary>Per-source outcomes of one run, ordered by source key; empty when none were recorded (also on a v1/v2 database). Unknown stored statuses read as NotAvailable.</summary>
    public IReadOnlyList<RunSourceStatus> GetRunSources(DateTimeOffset runAtUtc)
    {
        var list = new List<RunSourceStatus>();
        if (SchemaVersion < 3) return list;
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT source, status, detail FROM run_sources WHERE run_at_utc = $at ORDER BY source ASC;";
        cmd.Parameters.AddWithValue("$at", ToText(runAtUtc));
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new RunSourceStatus(r.GetString(0), ToEnum((SourceStatus)r.GetInt32(1), SourceStatus.NotAvailable), r.IsDBNull(2) ? null : r.GetString(2)));
        return list;
    }

    /// <summary>
    /// How <paramref name="source"/> did over the last <paramref name="lastRuns"/> COMPLETED runs (interrupted runs are not evidence either way).
    /// A completed run without a row for the source counts as not Ok. Zero runs on a v1/v2 database.
    /// </summary>
    public RunSourceHistory GetSourceHistory(string source, int lastRuns)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(lastRuns);
        if (SchemaVersion < 3 || lastRuns == 0) return new RunSourceHistory(source, 0, 0);
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            SELECT count(*), coalesce(sum(status = $ok), 0) FROM (
                SELECT s.status AS status FROM runs r
                LEFT JOIN run_sources s ON s.run_at_utc = r.run_at_utc AND s.source = $src
                WHERE r.completed = 1 ORDER BY r.run_at_utc DESC LIMIT $n);
            """;
        cmd.Parameters.AddWithValue("$ok", (int)SourceStatus.Ok);
        cmd.Parameters.AddWithValue("$src", source);
        cmd.Parameters.AddWithValue("$n", lastRuns);
        using var r = cmd.ExecuteReader();
        r.Read();
        return new RunSourceHistory(source, (int)r.GetInt64(0), (int)r.GetInt64(1));
    }

    /// <summary>Stores one metric sample. Non-finite numbers are refused (SQLite would store NaN as NULL and lose the row on read).</summary>
    public void RecordMetric(MetricSample m)
    {
        Validate(m);
        Insert(m, null);
    }

    /// <summary>Stores all samples in order in ONE transaction: all of them or none (a sample that fails validation or the insert undoes the whole batch).</summary>
    public void RecordMetrics(IReadOnlyList<MetricSample> samples)
    {
        ArgumentNullException.ThrowIfNull(samples);
        foreach (var m in samples) Validate(m);
        if (samples.Count == 0) return;
        using var tx = _connection.BeginTransaction();
        foreach (var m in samples) Insert(m, tx);
        tx.Commit();
    }

    private static void Validate(MetricSample m)
    {
        if (string.IsNullOrEmpty(m.Name)) throw new ArgumentException("A metric needs a name.", nameof(m));
        if (!double.IsFinite(m.Value) || (m.Spread is { } sp && !double.IsFinite(sp))) throw new ArgumentException("Metric numbers must be finite.", nameof(m));
        if (!Enum.IsDefined(m.Kind)) throw new ArgumentException("Unknown metric kind.", nameof(m));
    }

    private void Insert(MetricSample m, SqliteTransaction? tx)
    {
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO metrics(run_at_utc, name, value, unit, measured_at_utc, kind, samples, spread)
            VALUES($run, $name, $value, $unit, $at, $kind, $samples, $spread);
            """;
        cmd.Parameters.AddWithValue("$run", m.RunAtUtc is { } run ? ToText(run) : DBNull.Value);
        cmd.Parameters.AddWithValue("$name", m.Name);
        cmd.Parameters.AddWithValue("$value", m.Value);
        cmd.Parameters.AddWithValue("$unit", m.Unit);
        cmd.Parameters.AddWithValue("$at", ToText(m.MeasuredAtUtc));
        cmd.Parameters.AddWithValue("$kind", (int)m.Kind);
        cmd.Parameters.AddWithValue("$samples", ToDb(m.Samples));
        cmd.Parameters.AddWithValue("$spread", m.Spread is { } s ? s : DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    /// <summary>Samples of a metric with <paramref name="fromUtc"/> &lt;= measured &lt;= <paramref name="toUtc"/> (both inclusive, optional), ascending; empty on a v1/v2 database. Rows with an unknown kind are skipped.</summary>
    public IReadOnlyList<MetricSample> GetMetrics(string name, DateTimeOffset? fromUtc = null, DateTimeOffset? toUtc = null)
    {
        var list = new List<MetricSample>();
        if (SchemaVersion < 3) return list;
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = $"""
            SELECT {MetricColumns} FROM metrics
            WHERE name = $name AND ($from IS NULL OR measured_at_utc >= $from) AND ($to IS NULL OR measured_at_utc <= $to)
            ORDER BY measured_at_utc ASC, id ASC;
            """;
        cmd.Parameters.AddWithValue("$name", name);
        cmd.Parameters.AddWithValue("$from", fromUtc is { } f ? ToText(f) : DBNull.Value);
        cmd.Parameters.AddWithValue("$to", toUtc is { } t ? ToText(t) : DBNull.Value);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            if (ReadMetric(r) is { } m) list.Add(m);
        return list;
    }

    /// <summary>The newest sample of a metric (ties: the last inserted), or null; null on a v1/v2 database.</summary>
    public MetricSample? GetLatestMetric(string name)
    {
        if (SchemaVersion < 3) return null;
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = $"SELECT {MetricColumns} FROM metrics WHERE name = $name ORDER BY measured_at_utc DESC, id DESC;";
        cmd.Parameters.AddWithValue("$name", name);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            if (ReadMetric(r) is { } m) return m; // skips rows of an unknown kind
        return null;
    }

    private const string MetricColumns = "name, value, unit, measured_at_utc, kind, samples, spread, run_at_utc";

    private static MetricSample? ReadMetric(SqliteDataReader r)
    {
        var kind = r.GetInt32(4);
        if (!Enum.IsDefined((MetricKind)kind)) return null;
        return new MetricSample(r.GetString(0), r.GetDouble(1), r.GetString(2), FromText(r.GetString(3)), (MetricKind)kind,
            NullableInt(r, 5), r.IsDBNull(6) ? null : r.GetDouble(6), r.IsDBNull(7) ? null : FromText(r.GetString(7)));
    }

    /// <summary>Remembers a "Keep as is" decision; returns false when the finding was already suppressed (the first time is kept).</summary>
    public bool AddSuppression(string findingId, DateTimeOffset createdUtc)
    {
        if (string.IsNullOrEmpty(findingId)) throw new ArgumentException("A finding id is required.", nameof(findingId));
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "INSERT OR IGNORE INTO suppressions(finding_id, created_utc) VALUES($id, $at);";
        cmd.Parameters.AddWithValue("$id", findingId);
        cmd.Parameters.AddWithValue("$at", ToText(createdUtc));
        return cmd.ExecuteNonQuery() == 1;
    }

    /// <summary>Forgets a suppression; returns whether one existed.</summary>
    public bool RemoveSuppression(string findingId)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "DELETE FROM suppressions WHERE finding_id = $id;";
        cmd.Parameters.AddWithValue("$id", findingId);
        return cmd.ExecuteNonQuery() == 1;
    }

    /// <summary>All suppressions, oldest first; empty on a v1/v2 database.</summary>
    public IReadOnlyList<Suppression> GetSuppressions()
    {
        var list = new List<Suppression>();
        if (SchemaVersion < 3) return list;
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT finding_id, created_utc FROM suppressions ORDER BY created_utc ASC, finding_id ASC;";
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new Suppression(r.GetString(0), FromText(r.GetString(1))));
        return list;
    }

    /// <summary>
    /// Inserts events that are not stored yet (key: time, kind, title) in one transaction and returns the number of rows
    /// actually inserted — duplicates (also within the batch) are not counted.
    /// </summary>
    public int UpsertTimelineEvents(IEnumerable<TimelineEvent> events)
    {
        using var tx = _connection.BeginTransaction();
        var inserted = InsertEvents(tx, events);
        tx.Commit();
        return inserted;
    }

    /// <summary>
    /// Events with <paramref name="fromUtc"/> &lt;= time &lt;= <paramref name="toUtc"/> (both inclusive, optional), ascending.
    /// Empty on a v1 database. Rows whose stored kind this code does not know (written by newer code) are skipped, because
    /// the enum has no safe "unknown" member and mislabelling an event would be worse than omitting it.
    /// </summary>
    public IReadOnlyList<TimelineEvent> GetTimelineEvents(DateTimeOffset? fromUtc = null, DateTimeOffset? toUtc = null)
    {
        var list = new List<TimelineEvent>();
        if (SchemaVersion < 2) return list;
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            SELECT time_utc, kind, title, detail FROM timeline_events
            WHERE ($from IS NULL OR time_utc >= $from) AND ($to IS NULL OR time_utc <= $to)
            ORDER BY time_utc ASC, kind ASC, title ASC;
            """;
        cmd.Parameters.AddWithValue("$from", fromUtc is { } f ? ToText(f) : DBNull.Value);
        cmd.Parameters.AddWithValue("$to", toUtc is { } t ? ToText(t) : DBNull.Value);
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var kind = reader.GetInt32(1);
            if (!Enum.IsDefined((TimelineEventKind)kind)) continue;
            list.Add(new TimelineEvent(FromText(reader.GetString(0)), (TimelineEventKind)kind, reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3)));
        }
        return list;
    }

    /// <summary>
    /// Records the current startup items and diffs them against the previous snapshot. The very first snapshot only baselines
    /// (no events). Later: new ids emit <see cref="TimelineEventKind.StartupItemAdded"/>, ids gone since last time are marked
    /// removed and emit <see cref="TimelineEventKind.StartupItemRemoved"/>; a removed id that returns is Added again.
    /// <param name="nowUtc">Time of the snapshot (event time).</param>
    /// <param name="items">The items read.</param>
    /// <param name="readComplete">
    /// Must be true ONLY when every source feeding <paramref name="items"/> was read successfully (every per-source status Ok).
    /// When false nothing at all is written (no baseline, removal, last-seen update or event) and the result has
    /// <see cref="SnapshotResult.Skipped"/> = true, because a partial list would otherwise be recorded as mass removals
    /// or as a wrong baseline.
    /// </param>
    /// <param name="allowEmpty">
    /// Default false: an EMPTY list while the previous snapshot still has active items is treated as a failed read and
    /// skipped like <c>readComplete: false</c>. Pass true only to record a genuinely empty system (removals are then recorded).
    /// </param>
    public SnapshotResult RecordStartupSnapshot(DateTimeOffset nowUtc, IReadOnlyList<StartupItem> items, bool readComplete, bool allowEmpty = false) =>
        !readComplete ? SnapshotResult.SkippedResult : RecordSnapshot("startup", "startup_snapshot", nowUtc, allowEmpty,
            items.Select(i => new SnapshotRow(i.Id, i.Name, [(int)i.Source, i.Name, Db(i.CommandPath), i.Enabled is { } e ? (e ? 1 : 0) : DBNull.Value])).ToList(),
            ["source", "name", "command_path", "enabled"],
            TimelineEventKind.StartupItemAdded, TimelineEventKind.StartupItemRemoved);

    /// <summary>
    /// Same contract as <see cref="RecordStartupSnapshot"/> for installed software (<c>SoftwareInstalled</c> / <c>SoftwareRemoved</c>),
    /// including <paramref name="readComplete"/> (all sources Ok, else nothing is written) and <paramref name="allowEmpty"/>
    /// (an empty list over a non-empty previous snapshot is skipped unless true).
    /// </summary>
    public SnapshotResult RecordAppSnapshot(DateTimeOffset nowUtc, IReadOnlyList<InstalledApp> apps, bool readComplete, bool allowEmpty = false) =>
        !readComplete ? SnapshotResult.SkippedResult : RecordSnapshot("apps", "app_snapshot", nowUtc, allowEmpty,
            apps.Select(a => new SnapshotRow(a.Id, a.Name,
                [a.Name, Db(a.Publisher), Db(a.Version), a.InstallDateUtc is { } d ? ToText(d) : DBNull.Value, a.IsMachineWide ? 1 : 0])).ToList(),
            ["name", "publisher", "version", "install_date_utc", "machine_wide"],
            TimelineEventKind.SoftwareInstalled, TimelineEventKind.SoftwareRemoved);

    /// <summary>Stores a row only when build, UBR or display version differ from the latest row; a change (never the first row) also emits <c>OsBuildChanged</c>.</summary>
    public void RecordOsBuild(DateTimeOffset seenUtc, OsInfo os)
    {
        using var tx = _connection.BeginTransaction();
        int? prevBuild = null, prevUbr = null;
        string? prevVersion = null;
        using (var q = _connection.CreateCommand())
        {
            q.Transaction = tx;
            q.CommandText = "SELECT build, ubr, display_version FROM os_builds ORDER BY seen_utc DESC LIMIT 1;";
            using var r = q.ExecuteReader();
            if (r.Read()) { prevBuild = r.GetInt32(0); prevUbr = r.GetInt32(1); prevVersion = r.GetString(2); }
        }

        if (prevBuild == os.Build && prevUbr == os.Ubr && prevVersion == os.DisplayVersion) return;

        int rowsInserted;
        using (var ins = _connection.CreateCommand())
        {
            ins.Transaction = tx;
            ins.CommandText = "INSERT OR IGNORE INTO os_builds(seen_utc, build, ubr, display_version) VALUES($t, $b, $u, $v);";
            ins.Parameters.AddWithValue("$t", ToText(seenUtc));
            ins.Parameters.AddWithValue("$b", os.Build);
            ins.Parameters.AddWithValue("$u", os.Ubr);
            ins.Parameters.AddWithValue("$v", os.DisplayVersion);
            rowsInserted = ins.ExecuteNonQuery();
        }

        // The event is only emitted for a row that really was inserted (an ignored same-instant row records nothing).
        if (rowsInserted == 1 && prevBuild is not null)
            InsertEvents(tx, [new TimelineEvent(seenUtc.ToUniversalTime(), TimelineEventKind.OsBuildChanged,
                $"Windows build changed to {os.Build}.{os.Ubr}", $"from {prevBuild}.{prevUbr} ({prevVersion}) to {os.Build}.{os.Ubr} ({os.DisplayVersion})")]);
        tx.Commit();
    }

    /// <summary>Stores the measurement conditions of a run (same instant replaces).</summary>
    public void RecordConditions(DateTimeOffset runAtUtc, MeasurementConditions c)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            INSERT OR REPLACE INTO conditions(run_at_utc, on_ac, power_mode, uptime_seconds, update_servicing, os_build, fast_startup_effective)
            VALUES($at, $ac, $mode, $up, $upd, $build, $fast);
            """;
        cmd.Parameters.AddWithValue("$at", ToText(runAtUtc));
        cmd.Parameters.AddWithValue("$ac", c.OnAc is { } ac ? (ac ? 1 : 0) : DBNull.Value);
        cmd.Parameters.AddWithValue("$mode", Db(c.PowerMode));
        cmd.Parameters.AddWithValue("$up", c.UptimeSeconds);
        cmd.Parameters.AddWithValue("$upd", c.UpdateServicingDuringBoot ? 1 : 0);
        cmd.Parameters.AddWithValue("$build", c.OsBuild);
        cmd.Parameters.AddWithValue("$fast", c.FastStartupEffective ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    /// <summary>Conditions of the latest recorded run, or null (also on a v1 database).</summary>
    public MeasurementConditions? GetLastConditions()
    {
        if (SchemaVersion < 2) return null;
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            SELECT on_ac, power_mode, uptime_seconds, update_servicing, os_build, fast_startup_effective
            FROM conditions ORDER BY run_at_utc DESC LIMIT 1;
            """;
        using var r = cmd.ExecuteReader();
        return r.Read()
            ? new MeasurementConditions(r.IsDBNull(0) ? null : r.GetInt32(0) != 0, r.IsDBNull(1) ? null : r.GetString(1),
                r.GetInt64(2), r.GetInt32(3) != 0, r.GetInt32(4), r.GetInt32(5) != 0)
            : null;
    }

    public void Dispose()
    {
        if (_checkpointToDeleteOnClose)
        {
            try { PrepareForStandardUserReads(); }
            catch (SqliteException) { /* best-effort checkpoint on close */ }
        }
        _connection.Dispose();
    }

    private sealed record SnapshotRow(string Id, string Name, object[] Values);

    // Table/column names below are code constants, never user data; all values are parameters.
    private SnapshotResult RecordSnapshot(string kind, string table, DateTimeOffset nowUtc, bool allowEmpty, IReadOnlyList<SnapshotRow> rows,
        string[] columns, TimelineEventKind addedKind, TimelineEventKind removedKind)
    {
        var now = ToText(nowUtc);
        using var tx = _connection.BeginTransaction();

        bool baselined;
        using (var q = _connection.CreateCommand())
        {
            q.Transaction = tx;
            q.CommandText = "SELECT count(*) FROM snapshot_meta WHERE kind = $k;";
            q.Parameters.AddWithValue("$k", kind);
            baselined = (long)q.ExecuteScalar()! > 0;
        }

        var known = new Dictionary<string, (string Name, bool Removed)>(StringComparer.Ordinal);
        using (var q = _connection.CreateCommand())
        {
            q.Transaction = tx;
            q.CommandText = $"SELECT id, name, removed_utc IS NOT NULL FROM {table};";
            using var r = q.ExecuteReader();
            while (r.Read()) known[r.GetString(0)] = (r.GetString(1), r.GetInt32(2) != 0);
        }

        // An empty list over a live snapshot looks like a failed read; nothing has been written yet, so the dispose rolls back.
        if (rows.Count == 0 && !allowEmpty && known.Values.Any(k => !k.Removed)) return SnapshotResult.SkippedResult;

        // Start of the dedupe window: when the previous snapshot last saw anything (the baseline time for the first diff).
        string? previousSnapshot;
        using (var q = _connection.CreateCommand())
        {
            q.Transaction = tx;
            q.CommandText = $"SELECT max(coalesce((SELECT max(last_seen_utc) FROM {table}), ''), coalesce((SELECT baselined_utc FROM snapshot_meta WHERE kind = $k), ''));";
            q.Parameters.AddWithValue("$k", kind);
            previousSnapshot = q.ExecuteScalar() as string;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var events = new List<TimelineEvent>();
        int added = 0, removed = 0, baseline = 0;

        using var insert = _connection.CreateCommand();
        insert.Transaction = tx;
        insert.CommandText = $"INSERT INTO {table}(id, {string.Join(", ", columns)}, first_seen_utc, last_seen_utc, removed_utc) " +
            $"VALUES($id, {string.Join(", ", columns.Select((_, i) => "$v" + i))}, $now, $now, NULL);";
        using var update = _connection.CreateCommand();
        update.Transaction = tx;
        update.CommandText = $"UPDATE {table} SET {string.Join(", ", columns.Select((c, i) => $"{c} = $v{i}"))}, last_seen_utc = $now, removed_utc = NULL WHERE id = $id;";
        foreach (var cmd in new[] { insert, update })
        {
            cmd.Parameters.AddWithValue("$id", "");
            cmd.Parameters.AddWithValue("$now", now);
            for (var i = 0; i < columns.Length; i++) cmd.Parameters.AddWithValue("$v" + i, DBNull.Value);
        }

        foreach (var row in rows)
        {
            if (!seen.Add(row.Id)) continue; // duplicate id in one snapshot: first wins
            var isNew = !known.TryGetValue(row.Id, out var prior);
            var cmd = isNew ? insert : update;
            cmd.Parameters["$id"].Value = row.Id;
            for (var i = 0; i < columns.Length; i++) cmd.Parameters["$v" + i].Value = row.Values[i];
            cmd.ExecuteNonQuery();

            if (isNew && !baselined) baseline++;
            else if (isNew || prior.Removed)
            {
                added++;
                events.Add(new TimelineEvent(nowUtc.ToUniversalTime(), addedKind, row.Name, TimelineEvent.DetectedByWatcher));
            }
        }

        using var markRemoved = _connection.CreateCommand();
        markRemoved.Transaction = tx;
        markRemoved.CommandText = $"UPDATE {table} SET removed_utc = $now WHERE id = $id;";
        markRemoved.Parameters.AddWithValue("$now", now);
        var idParam = markRemoved.Parameters.AddWithValue("$id", "");
        foreach (var (id, info) in known)
        {
            if (info.Removed || seen.Contains(id)) continue;
            idParam.Value = id;
            markRemoved.ExecuteNonQuery();
            removed++;
            events.Add(new TimelineEvent(nowUtc.ToUniversalTime(), removedKind, info.Name, TimelineEvent.DetectedByWatcher));
        }

        if (!baselined)
        {
            using var meta = _connection.CreateCommand();
            meta.Transaction = tx;
            meta.CommandText = "INSERT INTO snapshot_meta(kind, baselined_utc) VALUES($k, $now);";
            meta.Parameters.AddWithValue("$k", kind);
            meta.Parameters.AddWithValue("$now", now);
            meta.ExecuteNonQuery();
        }

        // An event-log reader (e.g. MSI 11707/11724) may already have reported the same change at its real time; the (time, kind, title) key cannot
        // see that, so a snapshot event is dropped when the same kind and title (ASCII case-insensitive) is stored inside the window.
        if (!string.IsNullOrEmpty(previousSnapshot)) events.RemoveAll(e => AlreadyReported(tx, e, previousSnapshot, now));
        InsertEvents(tx, events);
        tx.Commit();
        return new SnapshotResult(added, removed, baseline);
    }

    private bool AlreadyReported(SqliteTransaction tx, TimelineEvent e, string fromUtc, string toUtc)
    {
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT 1 FROM timeline_events WHERE kind = $k AND title = $title COLLATE NOCASE AND time_utc >= $from AND time_utc <= $to LIMIT 1;";
        cmd.Parameters.AddWithValue("$k", (int)e.Kind);
        cmd.Parameters.AddWithValue("$title", e.Title);
        cmd.Parameters.AddWithValue("$from", fromUtc);
        cmd.Parameters.AddWithValue("$to", toUtc);
        return cmd.ExecuteScalar() is not null;
    }

    private int InsertEvents(SqliteTransaction tx, IEnumerable<TimelineEvent> events)
    {
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "INSERT OR IGNORE INTO timeline_events(time_utc, kind, title, detail) VALUES($t, $k, $title, $d);";
        var t = cmd.Parameters.AddWithValue("$t", "");
        var k = cmd.Parameters.AddWithValue("$k", 0);
        var title = cmd.Parameters.AddWithValue("$title", "");
        var d = cmd.Parameters.AddWithValue("$d", DBNull.Value);
        var inserted = 0;
        foreach (var e in events)
        {
            t.Value = ToText(e.TimeUtc);
            k.Value = (int)e.Kind;
            title.Value = e.Title;
            d.Value = Db(e.Detail);
            inserted += cmd.ExecuteNonQuery(); // 0 when the event already exists
        }
        return inserted;
    }

    private static object Db(string? v) => v is null ? DBNull.Value : v;

    // Unknown stored ints (written by newer code or corrupted) map to the caller's documented safe value.
    private static T ToEnum<T>(T stored, T fallback) where T : struct, Enum => Enum.IsDefined(stored) ? stored : fallback;

    private static string ToText(DateTimeOffset t) => t.ToUniversalTime().ToString(TimeFormat, CultureInfo.InvariantCulture);

    private static DateTimeOffset FromText(string s) => DateTimeOffset.ParseExact(s, TimeFormat, CultureInfo.InvariantCulture);

    private static object ToDb(int? v) => v.HasValue ? v.Value : DBNull.Value;

    private static int? NullableInt(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetInt32(i);

    private static void Execute(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    // ---- v4 bounded startup observations & canonical evidence records ----

    /// <summary>Persists a bounded batch of startup observations in one transaction (v4+).</summary>
    public int RecordStartupObservations(IReadOnlyList<StartupObservationRecord> observations, int maxPerBatch = 1024)
    {
        ArgumentNullException.ThrowIfNull(observations);
        if (_readOnly) throw new InvalidOperationException("Cannot write startup observations to a read-only database.");
        if (SchemaVersion < 4) throw new InvalidOperationException("Startup observations require schema version 4.");
        if (observations.Count == 0) return 0;

        var limit = Math.Max(1, maxPerBatch);
        var inserted = 0;
        using var tx = _connection.BeginTransaction();
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO startup_observations(
                run_at_utc, boot_id, logon_id, boot_type, owner_pseudo_key, target_ref, command_fingerprint,
                observed_at_utc, window_ms, readiness_ms, readiness_source, cpu_ms, read_bytes, write_bytes,
                launch_matched, process_creation_utc, quality, reason, expires_at_utc, comparable_context)
            VALUES(
                $run, $boot, $logon, $btype, $owner, $target, $cmdfp,
                $obs, $win, $ready, $rsrc, $cpu, $rb, $wb,
                $matched, $pcreated, $qual, $reason, $exp, $context);
            """;
        var pRun = cmd.Parameters.AddWithValue("$run", "");
        var pBoot = cmd.Parameters.AddWithValue("$boot", "");
        var pLogon = cmd.Parameters.AddWithValue("$logon", DBNull.Value);
        var pBtype = cmd.Parameters.AddWithValue("$btype", 0);
        var pOwner = cmd.Parameters.AddWithValue("$owner", "");
        var pTarget = cmd.Parameters.AddWithValue("$target", "");
        var pCmdFp = cmd.Parameters.AddWithValue("$cmdfp", DBNull.Value);
        var pObs = cmd.Parameters.AddWithValue("$obs", "");
        var pWin = cmd.Parameters.AddWithValue("$win", 0L);
        var pReady = cmd.Parameters.AddWithValue("$ready", DBNull.Value);
        var pRsrc = cmd.Parameters.AddWithValue("$rsrc", DBNull.Value);
        var pCpu = cmd.Parameters.AddWithValue("$cpu", DBNull.Value);
        var pRb = cmd.Parameters.AddWithValue("$rb", DBNull.Value);
        var pWb = cmd.Parameters.AddWithValue("$wb", DBNull.Value);
        var pMatched = cmd.Parameters.AddWithValue("$matched", 0);
        var pPcreated = cmd.Parameters.AddWithValue("$pcreated", DBNull.Value);
        var pQual = cmd.Parameters.AddWithValue("$qual", 0);
        var pReason = cmd.Parameters.AddWithValue("$reason", DBNull.Value);
        var pExp = cmd.Parameters.AddWithValue("$exp", DBNull.Value);
        var pContext = cmd.Parameters.AddWithValue("$context", DBNull.Value);

        foreach (var o in observations)
        {
            if (inserted >= limit) break;
            pRun.Value = ToText(o.RunAtUtc);
            pBoot.Value = o.BootId;
            pLogon.Value = Db(o.LogonSessionId);
            pBtype.Value = (int)o.BootType;
            pOwner.Value = o.OwnerPseudoKey;
            pTarget.Value = o.TargetRef;
            pCmdFp.Value = Db(o.CommandFingerprint);
            pObs.Value = ToText(o.ObservedAtUtc);
            pWin.Value = o.WindowMs;
            pReady.Value = o.ReadinessMs.HasValue && double.IsFinite(o.ReadinessMs.Value) ? o.ReadinessMs.Value : DBNull.Value;
            pRsrc.Value = Db(o.ReadinessSource);
            pCpu.Value = o.CpuMs.HasValue && double.IsFinite(o.CpuMs.Value) ? o.CpuMs.Value : DBNull.Value;
            pRb.Value = o.ReadBytes.HasValue ? o.ReadBytes.Value : DBNull.Value;
            pWb.Value = o.WriteBytes.HasValue ? o.WriteBytes.Value : DBNull.Value;
            pMatched.Value = o.LaunchMatched ? 1 : 0;
            pPcreated.Value = o.ProcessCreationUtc.HasValue ? ToText(o.ProcessCreationUtc.Value) : DBNull.Value;
            pQual.Value = (int)o.Quality;
            pReason.Value = Db(o.Reason);
            pExp.Value = o.ExpiresAtUtc.HasValue ? ToText(o.ExpiresAtUtc.Value) : DBNull.Value;
            pContext.Value = Db(o.ComparableContext);
            inserted += cmd.ExecuteNonQuery();
        }
        tx.Commit();
        return inserted;
    }

    /// <summary>Queries stored startup observations ascending by observed time; returns empty on pre-v4 databases.</summary>
    public IReadOnlyList<StartupObservationRecord> GetStartupObservations(
        string? bootId = null,
        string? targetRef = null,
        DateTimeOffset? fromUtc = null,
        DateTimeOffset? toUtc = null,
        int limit = 2000)
    {
        if (SchemaVersion < 4) return [];
        var list = new List<StartupObservationRecord>();
        using var cmd = _connection.CreateCommand();
        var clauses = new List<string>();
        if (!string.IsNullOrWhiteSpace(bootId))
        {
            clauses.Add("boot_id = $boot");
            cmd.Parameters.AddWithValue("$boot", bootId);
        }
        if (!string.IsNullOrWhiteSpace(targetRef))
        {
            clauses.Add("target_ref = $target");
            cmd.Parameters.AddWithValue("$target", targetRef);
        }
        if (fromUtc.HasValue)
        {
            clauses.Add("observed_at_utc >= $from");
            cmd.Parameters.AddWithValue("$from", ToText(fromUtc.Value));
        }
        if (toUtc.HasValue)
        {
            clauses.Add("observed_at_utc <= $to");
            cmd.Parameters.AddWithValue("$to", ToText(toUtc.Value));
        }
        var where = clauses.Count == 0 ? "" : "WHERE " + string.Join(" AND ", clauses);
        var context = SchemaVersion >= 5 ? "comparable_context" : "NULL";
        cmd.CommandText = $"""
            SELECT run_at_utc, boot_id, logon_id, boot_type, owner_pseudo_key, target_ref, command_fingerprint,
                   observed_at_utc, window_ms, readiness_ms, readiness_source, cpu_ms, read_bytes, write_bytes,
                   launch_matched, process_creation_utc, quality, reason, expires_at_utc, {context}
            FROM startup_observations
            {where}
            ORDER BY observed_at_utc ASC, id ASC
            LIMIT $lim;
            """;
        cmd.Parameters.AddWithValue("$lim", Math.Max(1, limit));
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            list.Add(new StartupObservationRecord(
                RunAtUtc: FromText(r.GetString(0)),
                BootId: r.GetString(1),
                LogonSessionId: r.IsDBNull(2) ? null : r.GetString(2),
                BootType: ToEnum((BootType)r.GetInt32(3), BootType.Unknown),
                OwnerPseudoKey: r.GetString(4),
                TargetRef: r.GetString(5),
                CommandFingerprint: r.IsDBNull(6) ? null : r.GetString(6),
                ObservedAtUtc: FromText(r.GetString(7)),
                WindowMs: r.GetInt64(8),
                ReadinessMs: r.IsDBNull(9) ? null : r.GetDouble(9),
                ReadinessSource: r.IsDBNull(10) ? null : r.GetString(10),
                CpuMs: r.IsDBNull(11) ? null : r.GetDouble(11),
                ReadBytes: r.IsDBNull(12) ? null : r.GetInt64(12),
                WriteBytes: r.IsDBNull(13) ? null : r.GetInt64(13),
                LaunchMatched: r.GetInt32(14) != 0,
                ProcessCreationUtc: r.IsDBNull(15) ? null : FromText(r.GetString(15)),
                Quality: ToEnum((EvidenceQuality)r.GetInt32(16), EvidenceQuality.Unknown),
                Reason: r.IsDBNull(17) ? null : r.GetString(17),
                ExpiresAtUtc: r.IsDBNull(18) ? null : FromText(r.GetString(18)),
                ComparableContext: r.IsDBNull(19) ? null : r.GetString(19)));
        }
        return list;
    }

    /// <summary>Persists a bounded batch of canonical <see cref="EvidenceRecord"/>s (v4+).</summary>
    public int RecordEvidence(IReadOnlyList<EvidenceRecord> records, int maxPerBatch = 2048)
    {
        ArgumentNullException.ThrowIfNull(records);
        if (_readOnly) throw new InvalidOperationException("Cannot write evidence records to a read-only database.");
        if (SchemaVersion < 4) throw new InvalidOperationException("Evidence records require schema version 4.");
        if (records.Count == 0) return 0;

        var limit = Math.Max(1, maxPerBatch);
        var written = 0;
        using var tx = _connection.BeginTransaction();
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT OR REPLACE INTO evidence_records(
                id, schema_name, scan_id, observed_at_utc, duration_ms, expires_at_utc,
                collector_version, capability, target_ref, scope, source, value_text, unit, quality, reason)
            VALUES(
                $id, $schema, $scan, $obs, $dur, $exp,
                $ver, $cap, $target, $scope, $src, $val, $unit, $qual, $reason);
            """;
        var pId = cmd.Parameters.AddWithValue("$id", "");
        var pSchema = cmd.Parameters.AddWithValue("$schema", "");
        var pScan = cmd.Parameters.AddWithValue("$scan", "");
        var pObs = cmd.Parameters.AddWithValue("$obs", "");
        var pDur = cmd.Parameters.AddWithValue("$dur", 0L);
        var pExp = cmd.Parameters.AddWithValue("$exp", "");
        var pVer = cmd.Parameters.AddWithValue("$ver", "");
        var pCap = cmd.Parameters.AddWithValue("$cap", "");
        var pTarget = cmd.Parameters.AddWithValue("$target", "");
        var pScope = cmd.Parameters.AddWithValue("$scope", 0);
        var pSrc = cmd.Parameters.AddWithValue("$src", "");
        var pVal = cmd.Parameters.AddWithValue("$val", DBNull.Value);
        var pUnit = cmd.Parameters.AddWithValue("$unit", DBNull.Value);
        var pQual = cmd.Parameters.AddWithValue("$qual", 0);
        var pReason = cmd.Parameters.AddWithValue("$reason", DBNull.Value);

        foreach (var rec in records)
        {
            if (written >= limit) break;
            pId.Value = rec.Id;
            pSchema.Value = rec.Schema;
            pScan.Value = rec.ScanId;
            pObs.Value = ToText(rec.ObservedAtUtc);
            pDur.Value = (long)Math.Max(0, rec.Duration.TotalMilliseconds);
            pExp.Value = ToText(rec.ExpiresAtUtc);
            pVer.Value = rec.CollectorVersion;
            pCap.Value = rec.Capability;
            pTarget.Value = rec.TargetRef;
            pScope.Value = (int)rec.Scope;
            pSrc.Value = rec.Source;
            pVal.Value = Db(rec.Value);
            pUnit.Value = Db(rec.Unit);
            pQual.Value = (int)rec.Quality;
            pReason.Value = Db(rec.Reason);
            written += cmd.ExecuteNonQuery();
        }
        tx.Commit();
        return written;
    }

    /// <summary>Queries stored canonical <see cref="EvidenceRecord"/>s; returns empty on pre-v4 databases.</summary>
    public IReadOnlyList<EvidenceRecord> GetEvidence(
        string? capability = null,
        string? targetRef = null,
        DateTimeOffset? fromUtc = null,
        int limit = 2000)
    {
        if (SchemaVersion < 4) return [];
        var list = new List<EvidenceRecord>();
        using var cmd = _connection.CreateCommand();
        var clauses = new List<string>();
        if (!string.IsNullOrWhiteSpace(capability))
        {
            clauses.Add("capability = $cap");
            cmd.Parameters.AddWithValue("$cap", capability);
        }
        if (!string.IsNullOrWhiteSpace(targetRef))
        {
            clauses.Add("target_ref = $target");
            cmd.Parameters.AddWithValue("$target", targetRef);
        }
        if (fromUtc.HasValue)
        {
            clauses.Add("observed_at_utc >= $from");
            cmd.Parameters.AddWithValue("$from", ToText(fromUtc.Value));
        }
        var where = clauses.Count == 0 ? "" : "WHERE " + string.Join(" AND ", clauses);
        cmd.CommandText = $"""
            SELECT id, schema_name, scan_id, observed_at_utc, duration_ms, expires_at_utc,
                   collector_version, capability, target_ref, scope, source, value_text, unit, quality, reason
            FROM evidence_records
            {where}
            ORDER BY observed_at_utc ASC, id ASC
            LIMIT $lim;
            """;
        cmd.Parameters.AddWithValue("$lim", Math.Max(1, limit));
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            list.Add(new EvidenceRecord(
                Id: r.GetString(0),
                Schema: r.GetString(1),
                ScanId: r.GetString(2),
                ObservedAtUtc: FromText(r.GetString(3)),
                Duration: TimeSpan.FromMilliseconds(r.GetInt64(4)),
                ExpiresAtUtc: FromText(r.GetString(5)),
                CollectorVersion: r.GetString(6),
                Capability: r.GetString(7),
                TargetRef: r.GetString(8),
                Scope: ToEnum((EvidenceScope)r.GetInt32(9), EvidenceScope.Unknown),
                Source: r.GetString(10),
                Value: r.IsDBNull(11) ? null : r.GetString(11),
                Unit: r.IsDBNull(12) ? null : r.GetString(12),
                Quality: ToEnum((EvidenceQuality)r.GetInt32(13), EvidenceQuality.Unknown),
                Reason: r.IsDBNull(14) ? null : r.GetString(14)));
        }
        return list;
    }

    /// <summary>
    /// Prunes routine v4 startup observations and evidence records older than <paramref name="retentionDays"/>
    /// (default 30 days) in bounded batches. Never touches boots, suppressions, or recovery records.
    /// </summary>
    public StartupObservationRetentionResult PruneRoutineObservations(
        DateTimeOffset nowUtc,
        int retentionDays = DefaultRoutineRetentionDays,
        int batchSize = 500)
    {
        if (_readOnly) throw new InvalidOperationException("Cannot prune observations on a read-only database.");
        if (SchemaVersion < 4) return new StartupObservationRetentionResult(0, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(retentionDays, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(batchSize, 0);

        var cutoff = ToText(nowUtc.ToUniversalTime().AddDays(-retentionDays));
        var obsPruned = 0;
        var evPruned = 0;

        for (var round = 0; round < 32; round++)
        {
            using var tx = _connection.BeginTransaction();
            int removedObs, removedEv;
            using (var cmd = _connection.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    DELETE FROM startup_observations
                    WHERE id IN (SELECT id FROM startup_observations WHERE observed_at_utc < $cutoff ORDER BY observed_at_utc ASC LIMIT $batch);
                    """;
                cmd.Parameters.AddWithValue("$cutoff", cutoff);
                cmd.Parameters.AddWithValue("$batch", batchSize);
                removedObs = cmd.ExecuteNonQuery();
            }
            using (var cmd = _connection.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    DELETE FROM evidence_records
                    WHERE id IN (SELECT id FROM evidence_records WHERE observed_at_utc < $cutoff ORDER BY observed_at_utc ASC LIMIT $batch);
                    """;
                cmd.Parameters.AddWithValue("$cutoff", cutoff);
                cmd.Parameters.AddWithValue("$batch", batchSize);
                removedEv = cmd.ExecuteNonQuery();
            }
            tx.Commit();
            obsPruned += removedObs;
            evPruned += removedEv;
            if (removedObs < batchSize && removedEv < batchSize) break;
        }

        return new StartupObservationRetentionResult(obsPruned, evPruned);
    }

    // One transaction (BEGIN IMMEDIATE): either every statement lands and the version becomes current, or nothing changes.
    // The version is re-read under the write lock so two racing openers cannot both migrate.
    private static int Migrate(SqliteConnection c, Action<int>? afterStep)
    {
        using var tx = c.BeginTransaction();
        var version = ReadSchemaVersion(c, tx);
        if (version > Schema.CurrentVersion)
            throw new InvalidOperationException(
                $"Database schema version {version} is newer than supported version {Schema.CurrentVersion}.");
        if (version == Schema.CurrentVersion) return version;

        var step = 0;
        // Only the steps above the stored version run (V2/V3/V4 use plain CREATE/ALTER and must not run twice). The v1 statements are
        // idempotent (IF NOT EXISTS), which also heals a v1 database that an old crash left half-created.
        IEnumerable<string> statements = version switch
        {
            4 => Schema.V5,
            3 => Schema.V4.Concat(Schema.V5),
            2 => Schema.V3.Concat(Schema.V4).Concat(Schema.V5),
            _ => Schema.V1.Concat(Schema.V2).Concat(Schema.V3).Concat(Schema.V4).Concat(Schema.V5),
        };
        foreach (var sql in statements)
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = sql;
            cmd.ExecuteNonQuery();
            afterStep?.Invoke(++step);
        }

        tx.Commit();
        return Schema.CurrentVersion;
    }

    private static int ReadSchemaVersion(SqliteConnection c, SqliteTransaction? tx = null)
    {
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_version';";
        if ((long)cmd.ExecuteScalar()! == 0) return 0;
        cmd.CommandText = "SELECT version FROM schema_version LIMIT 1;";
        return cmd.ExecuteScalar() is long v ? (int)v : 0;
    }
}
