namespace Revifox.Storage.Tests;

/// <summary>Verbatim copies of the DDL of shipped schema versions. Old-version databases in tests are created by running these, never by copying a real DB.</summary>
internal static class SchemaFixtures
{
    // Schema v1 as shipped in M1.
    public const string V1Ddl = """
        CREATE TABLE IF NOT EXISTS schema_version(version INTEGER);
        INSERT INTO schema_version(version) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM schema_version);
        CREATE TABLE IF NOT EXISTS boots(
            boot_time_utc TEXT PRIMARY KEY,
            boot_type INTEGER,
            total_ms INTEGER NULL,
            main_path_ms INTEGER NULL,
            post_boot_ms INTEGER NULL,
            startup_apps INTEGER NULL);
        CREATE TABLE IF NOT EXISTS runs(
            run_at_utc TEXT PRIMARY KEY,
            boot_perf_status INTEGER,
            boots_read INTEGER,
            boots_stored INTEGER);
        """;

    // The v2 additions as shipped in M2 (apply on top of V1Ddl).
    public const string V2AddedDdl = """
        CREATE TABLE timeline_events(
            time_utc TEXT, kind INTEGER, title TEXT, detail TEXT NULL,
            PRIMARY KEY(time_utc, kind, title));
        CREATE TABLE startup_snapshot(
            id TEXT PRIMARY KEY, source INTEGER, name TEXT, command_path TEXT NULL, enabled INTEGER NULL,
            first_seen_utc TEXT, last_seen_utc TEXT, removed_utc TEXT NULL);
        CREATE TABLE app_snapshot(
            id TEXT PRIMARY KEY, name TEXT, publisher TEXT NULL, version TEXT NULL, install_date_utc TEXT NULL,
            machine_wide INTEGER, first_seen_utc TEXT, last_seen_utc TEXT, removed_utc TEXT NULL);
        CREATE TABLE snapshot_meta(kind TEXT PRIMARY KEY, baselined_utc TEXT);
        CREATE TABLE os_builds(seen_utc TEXT PRIMARY KEY, build INTEGER, ubr INTEGER, display_version TEXT);
        CREATE TABLE conditions(
            run_at_utc TEXT PRIMARY KEY, on_ac INTEGER NULL, power_mode TEXT NULL, uptime_seconds INTEGER,
            update_servicing INTEGER, os_build INTEGER, fast_startup_effective INTEGER);
        UPDATE schema_version SET version = 2;
        """;
}
