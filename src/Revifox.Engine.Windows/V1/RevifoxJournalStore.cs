using System.Text.Json;
using Microsoft.Data.Sqlite;
using Revifox.Core;

namespace Revifox.Engine.Windows.V1;

public enum ActionReversibility
{
    Reversible,
    PartlyReversible,
    NotReversible,
}

public enum ActionRecordState
{
    Applied,
    Reverted,
    Conflict,
    Failed,
    NotReversible,
}

/// <summary>
/// One deduplicated latest-state action row in the persistent Revifox Undo &amp; Proof journal.
/// Each distinct <see cref="ActionId"/> appears strictly once, showing its latest state.
/// </summary>
public sealed record RevifoxActionRecord(
    string ActionId,
    string Title,
    string Category,
    string Source,
    ActionReversibility Reversibility,
    ActionRecordState State,
    string? OriginalSnapshotJson,
    string? AppliedSnapshotJson,
    string LastNote,
    string UpdatedUtc,
    int ApplyCount);

/// <summary>
/// Persisted Before &amp; After report from a Scan &amp; Boost optimization run.
/// </summary>
public sealed record ScanBoostReportRecord(
    string ReportId,
    string CreatedUtc,
    long DiskSpaceRecoveredBytes,
    int AppsRemovedCount,
    int ServicesChangedCount,
    int StartupItemsChangedCount,
    int SucceededCount,
    int FailedCount,
    bool RestartRecommended,
    string Summary,
    string DetailsJson);

/// <summary>
/// Persistent SQLite store (WAL, synchronous=FULL) for Revifox deduplicated Undo history
/// and Scan &amp; Boost Before/After Proof reports.
/// </summary>
public sealed class RevifoxJournalStore : IDisposable
{
    private readonly SqliteConnection _db;
    private readonly object _gate = new();
    private bool _disposed;

    public string DatabasePath { get; }

    public RevifoxJournalStore(string? databasePath = null)
    {
        DatabasePath = string.IsNullOrWhiteSpace(databasePath)
            ? DefaultPath()
            : databasePath;

        var dir = Path.GetDirectoryName(DatabasePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var cs = new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString();

        _db = new SqliteConnection(cs);
        _db.Open();
        ExecuteNonQuery("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
        ExecuteNonQuery("""
            CREATE TABLE IF NOT EXISTS actions (
                action_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                source TEXT NOT NULL,
                reversibility TEXT NOT NULL,
                state TEXT NOT NULL,
                original_snapshot_json TEXT,
                applied_snapshot_json TEXT,
                last_note TEXT NOT NULL,
                updated_utc TEXT NOT NULL,
                apply_count INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS scan_reports (
                report_id TEXT PRIMARY KEY,
                created_utc TEXT NOT NULL,
                disk_recovered_bytes INTEGER NOT NULL,
                apps_removed INTEGER NOT NULL,
                services_changed INTEGER NOT NULL,
                startup_changed INTEGER NOT NULL,
                succeeded_count INTEGER NOT NULL,
                failed_count INTEGER NOT NULL,
                restart_recommended INTEGER NOT NULL,
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS perf_snapshots (
                slot TEXT PRIMARY KEY,
                captured_utc TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            """);
    }

    public static string DefaultPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Revifox", "engine", "revifox-v1.db");

    /// <summary>
    /// Records an applied action in-place (deduplicated by <paramref name="actionId"/>).
    /// Keeps the earliest <paramref name="originalSnapshotJson"/> for as long as Revifox's change is still in place: the row is Applied, or a failed/partial
    /// apply or undo (Failed) or an outside edit (Conflict) left it half done. A later apply would otherwise record an already-changed state as "original".
    /// Only a Reverted row has truly gone back, so only then is the original captured afresh.
    /// </summary>
    public void RecordApply(
        string actionId,
        string title,
        string category,
        string source,
        ActionReversibility reversibility,
        ActionRecordState state,
        string? originalSnapshotJson,
        string? appliedSnapshotJson,
        string note)
    {
        lock (_gate)
        {
            if (_disposed) return;
            var existing = GetActionUnlocked(actionId);
            var preservedOriginal = existing is { State: ActionRecordState.Applied or ActionRecordState.Failed or ActionRecordState.Conflict, OriginalSnapshotJson: { Length: > 0 } prev }
                ? prev
                : originalSnapshotJson;
            var count = existing is null ? 1 : existing.ApplyCount + 1;
            var now = DateTimeOffset.UtcNow.ToString("O");

            using var cmd = _db.CreateCommand();
            cmd.CommandText = """
                INSERT INTO actions (action_id, title, category, source, reversibility, state, original_snapshot_json, applied_snapshot_json, last_note, updated_utc, apply_count)
                VALUES ($id, $title, $cat, $src, $rev, $state, $orig, $app, $note, $utc, $cnt)
                ON CONFLICT(action_id) DO UPDATE SET
                    title = excluded.title,
                    category = excluded.category,
                    source = excluded.source,
                    reversibility = excluded.reversibility,
                    state = excluded.state,
                    original_snapshot_json = excluded.original_snapshot_json,
                    applied_snapshot_json = excluded.applied_snapshot_json,
                    last_note = excluded.last_note,
                    updated_utc = excluded.updated_utc,
                    apply_count = excluded.apply_count;
                """;
            cmd.Parameters.AddWithValue("$id", actionId);
            cmd.Parameters.AddWithValue("$title", title);
            cmd.Parameters.AddWithValue("$cat", category);
            cmd.Parameters.AddWithValue("$src", source);
            cmd.Parameters.AddWithValue("$rev", reversibility.ToString());
            cmd.Parameters.AddWithValue("$state", state.ToString());
            cmd.Parameters.AddWithValue("$orig", (object?)preservedOriginal ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$app", (object?)appliedSnapshotJson ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$note", note);
            cmd.Parameters.AddWithValue("$utc", now);
            cmd.Parameters.AddWithValue("$cnt", count);
            cmd.ExecuteNonQuery();
        }
    }

    public void UpdateState(string actionId, ActionRecordState state, string note)
    {
        lock (_gate)
        {
            if (_disposed) return;
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "UPDATE actions SET state = $state, last_note = $note, updated_utc = $utc WHERE action_id = $id;";
            cmd.Parameters.AddWithValue("$id", actionId);
            cmd.Parameters.AddWithValue("$state", state.ToString());
            cmd.Parameters.AddWithValue("$note", note);
            cmd.Parameters.AddWithValue("$utc", DateTimeOffset.UtcNow.ToString("O"));
            cmd.ExecuteNonQuery();
        }
    }

    public RevifoxActionRecord? GetAction(string actionId)
    {
        lock (_gate) return _disposed ? null : GetActionUnlocked(actionId);
    }

    public IReadOnlyList<RevifoxActionRecord> GetLatestActions()
    {
        lock (_gate)
        {
            if (_disposed) return [];
            var list = new List<RevifoxActionRecord>();
            using var cmd = _db.CreateCommand();
            cmd.CommandText = """
                SELECT action_id, title, category, source, reversibility, state,
                       original_snapshot_json, applied_snapshot_json, last_note, updated_utc, apply_count
                FROM actions
                ORDER BY updated_utc DESC;
                """;
            using var r = cmd.ExecuteReader();
            while (r.Read()) list.Add(ReadRow(r));
            return list;
        }
    }

    public void SaveScanReport(ScanBoostReportRecord report)
    {
        lock (_gate)
        {
            if (_disposed) return;
            using var cmd = _db.CreateCommand();
            cmd.CommandText = """
                INSERT OR REPLACE INTO scan_reports
                (report_id, created_utc, disk_recovered_bytes, apps_removed, services_changed, startup_changed,
                 succeeded_count, failed_count, restart_recommended, summary, details_json)
                VALUES ($id, $utc, $disk, $apps, $svc, $start, $ok, $fail, $reboot, $sum, $det);
                """;
            cmd.Parameters.AddWithValue("$id", report.ReportId);
            cmd.Parameters.AddWithValue("$utc", report.CreatedUtc);
            cmd.Parameters.AddWithValue("$disk", report.DiskSpaceRecoveredBytes);
            cmd.Parameters.AddWithValue("$apps", report.AppsRemovedCount);
            cmd.Parameters.AddWithValue("$svc", report.ServicesChangedCount);
            cmd.Parameters.AddWithValue("$start", report.StartupItemsChangedCount);
            cmd.Parameters.AddWithValue("$ok", report.SucceededCount);
            cmd.Parameters.AddWithValue("$fail", report.FailedCount);
            cmd.Parameters.AddWithValue("$reboot", report.RestartRecommended ? 1 : 0);
            cmd.Parameters.AddWithValue("$sum", report.Summary);
            cmd.Parameters.AddWithValue("$det", report.DetailsJson);
            cmd.ExecuteNonQuery();
        }
    }

    public IReadOnlyList<ScanBoostReportRecord> GetScanReports(int limit = 20)
    {
        lock (_gate)
        {
            if (_disposed) return [];
            var list = new List<ScanBoostReportRecord>();
            using var cmd = _db.CreateCommand();
            cmd.CommandText = """
                SELECT report_id, created_utc, disk_recovered_bytes, apps_removed, services_changed, startup_changed,
                       succeeded_count, failed_count, restart_recommended, summary, details_json
                FROM scan_reports
                ORDER BY created_utc DESC
                LIMIT $lim;
                """;
            cmd.Parameters.AddWithValue("$lim", limit);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                list.Add(new ScanBoostReportRecord(
                    r.GetString(0),
                    r.GetString(1),
                    r.GetInt64(2),
                    r.GetInt32(3),
                    r.GetInt32(4),
                    r.GetInt32(5),
                    r.GetInt32(6),
                    r.GetInt32(7),
                    r.GetInt32(8) != 0,
                    r.GetString(9),
                    r.GetString(10)));
            }
            return list;
        }
    }

    private RevifoxActionRecord? GetActionUnlocked(string actionId)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = """
            SELECT action_id, title, category, source, reversibility, state,
                   original_snapshot_json, applied_snapshot_json, last_note, updated_utc, apply_count
            FROM actions
            WHERE action_id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", actionId);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadRow(r) : null;
    }

    private static RevifoxActionRecord ReadRow(SqliteDataReader r) => new(
        r.GetString(0),
        r.GetString(1),
        r.GetString(2),
        r.GetString(3),
        Enum.TryParse<ActionReversibility>(r.GetString(4), out var rev) ? rev : ActionReversibility.NotReversible,
        Enum.TryParse<ActionRecordState>(r.GetString(5), out var st) ? st : ActionRecordState.Applied,
        r.IsDBNull(6) ? null : r.GetString(6),
        r.IsDBNull(7) ? null : r.GetString(7),
        r.GetString(8),
        r.GetString(9),
        r.GetInt32(10));

    public const string WindowsBaselineSlot = "windows_baseline";
    public const string WindowsAfterSlot = "windows_after";
    public const string GamingBaselineSlot = "gaming_baseline";
    public const string GamingAfterSlot = "gaming_after";

    /// <summary>Saves a Windows baseline ONLY if no baseline is currently stored (never silently overwrites).</summary>
    public bool SaveWindowsBaselineIfMissing(PersistedWindowsSnapshot snapshot)
    {
        lock (_gate)
        {
            if (_disposed) return false;
            if (LoadSnapshotJsonUnlocked(WindowsBaselineSlot) is not null)
                return false;
            SaveSnapshotJsonUnlocked(WindowsBaselineSlot, snapshot.CapturedAtUtc.ToString("O"),
                JsonSerializer.Serialize(snapshot, RevifoxV1JsonContext.Default.PersistedWindowsSnapshot));
            return true;
        }
    }

    public void SaveWindowsSnapshot(string slot, PersistedWindowsSnapshot snapshot)
    {
        lock (_gate)
        {
            if (_disposed) return;
            SaveSnapshotJsonUnlocked(slot, snapshot.CapturedAtUtc.ToString("O"),
                JsonSerializer.Serialize(snapshot, RevifoxV1JsonContext.Default.PersistedWindowsSnapshot));
        }
    }

    public PersistedWindowsSnapshot? LoadWindowsSnapshot(string slot)
    {
        lock (_gate)
        {
            if (_disposed) return null;
            var json = LoadSnapshotJsonUnlocked(slot);
            if (string.IsNullOrWhiteSpace(json)) return null;
            try { return JsonSerializer.Deserialize(json, RevifoxV1JsonContext.Default.PersistedWindowsSnapshot); }
            catch { return null; }
        }
    }

    public void SaveGamingSnapshot(string slot, GamingBenchmarkSnapshot snapshot)
    {
        lock (_gate)
        {
            if (_disposed) return;
            SaveSnapshotJsonUnlocked(slot, snapshot.CapturedAtUtc.ToString("O"),
                JsonSerializer.Serialize(snapshot, RevifoxV1JsonContext.Default.GamingBenchmarkSnapshot));
        }
    }

    public GamingBenchmarkSnapshot? LoadGamingSnapshot(string slot)
    {
        lock (_gate)
        {
            if (_disposed) return null;
            var json = LoadSnapshotJsonUnlocked(slot);
            if (string.IsNullOrWhiteSpace(json)) return null;
            try { return JsonSerializer.Deserialize(json, RevifoxV1JsonContext.Default.GamingBenchmarkSnapshot); }
            catch { return null; }
        }
    }

    public void DeleteSnapshot(string slot)
    {
        lock (_gate)
        {
            if (_disposed) return;
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "DELETE FROM perf_snapshots WHERE slot = $slot;";
            cmd.Parameters.AddWithValue("$slot", slot);
            cmd.ExecuteNonQuery();
        }
    }

    private void SaveSnapshotJsonUnlocked(string slot, string capturedUtc, string json)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = """
            INSERT INTO perf_snapshots (slot, captured_utc, payload_json)
            VALUES ($slot, $utc, $json)
            ON CONFLICT(slot) DO UPDATE SET
                captured_utc = excluded.captured_utc,
                payload_json = excluded.payload_json;
            """;
        cmd.Parameters.AddWithValue("$slot", slot);
        cmd.Parameters.AddWithValue("$utc", capturedUtc);
        cmd.Parameters.AddWithValue("$json", json);
        cmd.ExecuteNonQuery();
    }

    private string? LoadSnapshotJsonUnlocked(string slot)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT payload_json FROM perf_snapshots WHERE slot = $slot;";
        cmd.Parameters.AddWithValue("$slot", slot);
        return cmd.ExecuteScalar() as string;
    }

    private void ExecuteNonQuery(string sql)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _db.Dispose();
        }
    }
}

/// <summary>Typed snapshot payload saved in <see cref="RevifoxJournalStore"/> for exact restore and external-edit conflict detection.</summary>
public sealed record ActionStateSnapshot(
    IReadOnlyList<RegistryValueSnapshot> Registry,
    IReadOnlyList<ServiceStateSnapshot> Services,
    IReadOnlyList<TaskStateSnapshot> Tasks,
    IReadOnlyList<StartupStateSnapshot> Startups,
    IReadOnlyDictionary<string, string>? Extra = null)
{
    public string ToJson() => JsonSerializer.Serialize(this, RevifoxV1JsonContext.Default.ActionStateSnapshot);
    public static ActionStateSnapshot? FromJson(string? json) =>
        string.IsNullOrWhiteSpace(json) ? null : JsonSerializer.Deserialize(json, RevifoxV1JsonContext.Default.ActionStateSnapshot);
}

public sealed record RegistryValueSnapshot(string Hive, string Path, string Name, string ValueKind, string? Value, bool Existed);
/// <param name="DelayedAutoStart">For an automatic service, whether it was "Automatic (Delayed Start)"; null when not recorded (1.0.0 history) or not automatic.</param>
public sealed record ServiceStateSnapshot(string ServiceName, int StartType, bool Existed, bool? DelayedAutoStart = null);
public sealed record TaskStateSnapshot(string TaskPath, bool Enabled, bool Existed);
public sealed record StartupStateSnapshot(string Scope, string Name, bool Enabled, bool Existed);
