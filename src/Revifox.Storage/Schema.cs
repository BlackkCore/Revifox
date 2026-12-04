namespace Revifox.Storage;

internal static class Schema
{
    public const int CurrentVersion = 3;

    // Timestamps are TEXT in the fixed-width UTC "o" format, so lexicographic order == chronological order.
    // Each statement runs separately inside the migration transaction (so a test hook can fail between steps).
    public static readonly string[] V1 =
    [
        "CREATE TABLE IF NOT EXISTS schema_version(version INTEGER);",
        "INSERT INTO schema_version(version) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM schema_version);",
        """
        CREATE TABLE IF NOT EXISTS boots(
            boot_time_utc TEXT PRIMARY KEY,
            boot_type INTEGER,
            total_ms INTEGER NULL,
            main_path_ms INTEGER NULL,
            post_boot_ms INTEGER NULL,
            startup_apps INTEGER NULL);
        """,
        """
        CREATE TABLE IF NOT EXISTS runs(
            run_at_utc TEXT PRIMARY KEY,
            boot_perf_status INTEGER,
            boots_read INTEGER,
            boots_stored INTEGER);
        """,
    ];

    public static readonly string[] V2 =
    [
        """
        CREATE TABLE timeline_events(
            time_utc TEXT, kind INTEGER, title TEXT, detail TEXT NULL,
            PRIMARY KEY(time_utc, kind, title));
        """,
        """
        CREATE TABLE startup_snapshot(
            id TEXT PRIMARY KEY, source INTEGER, name TEXT, command_path TEXT NULL, enabled INTEGER NULL,
            first_seen_utc TEXT, last_seen_utc TEXT, removed_utc TEXT NULL);
        """,
        """
        CREATE TABLE app_snapshot(
            id TEXT PRIMARY KEY, name TEXT, publisher TEXT NULL, version TEXT NULL, install_date_utc TEXT NULL,
            machine_wide INTEGER, first_seen_utc TEXT, last_seen_utc TEXT, removed_utc TEXT NULL);
        """,
        // Marks that a snapshot kind was baselined, so a first snapshot that is legitimately empty still baselines.
        "CREATE TABLE snapshot_meta(kind TEXT PRIMARY KEY, baselined_utc TEXT);",
        "CREATE TABLE os_builds(seen_utc TEXT PRIMARY KEY, build INTEGER, ubr INTEGER, display_version TEXT);",
        """
        CREATE TABLE conditions(
            run_at_utc TEXT PRIMARY KEY, on_ac INTEGER NULL, power_mode TEXT NULL, uptime_seconds INTEGER,
            update_servicing INTEGER, os_build INTEGER, fast_startup_effective INTEGER);
        """,
        "UPDATE schema_version SET version = 2;",
    ];

    // v3 (M3): per-source run status, the "completed" flag (written LAST by the watcher; existing rows default to 0 = not known complete),
    // metric samples and "Keep as is" suppressions. Never edit V2 in place: a dev database may already be v2.
    public static readonly string[] V3 =
    [
        """
        CREATE TABLE run_sources(
            run_at_utc TEXT, source TEXT, status INTEGER, detail TEXT NULL,
            PRIMARY KEY(run_at_utc, source));
        """,
        "ALTER TABLE runs ADD COLUMN completed INTEGER NOT NULL DEFAULT 0;",
        """
        CREATE TABLE metrics(
            id INTEGER PRIMARY KEY, run_at_utc TEXT NULL, name TEXT, value REAL, unit TEXT, measured_at_utc TEXT,
            kind INTEGER, samples INTEGER NULL, spread REAL NULL);
        """,
        "CREATE INDEX idx_metrics_name_time ON metrics(name, measured_at_utc);",
        "CREATE TABLE suppressions(finding_id TEXT PRIMARY KEY, created_utc TEXT);",
        "UPDATE schema_version SET version = 3;",
    ];
}
