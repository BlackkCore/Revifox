namespace Revifox.Core;

/// <summary>
/// Stable keys of the data sources a watcher run reads; stored as text in <c>run_sources.source</c>, so never rename a value
/// (add new keys instead). The two-log readers have one key per log so "crash log unreadable" is distinguishable from "no crashes".
/// </summary>
public static class RunSourceKeys
{
    public const string BootHistory = "boot-history";
    public const string EventsWindowsUpdate = "events-windows-update";
    public const string EventsMsi = "events-msi";
    public const string EventsDrivers = "events-drivers";
    public const string EventsCrashApp = "events-crash-app";
    public const string EventsCrashSystem = "events-crash-system";
    public const string StartupItems = "startup-items";
    public const string InstalledApps = "installed-apps";
    public const string OsInfo = "os-info";
    public const string PowerState = "power-state";
    public const string Conditions = "conditions";
    /// <summary>The System-log query that tells cold boots from Fast Startup/resume (appended in hygiene, the perf log is <see cref="BootHistory"/>).</summary>
    public const string BootTypeEvents = "boot-type-events";
    /// <summary>Bounded per-target startup observations recorded when enabled.</summary>
    public const string StartupObservations = "startup-observations";

    public static IReadOnlyList<string> All { get; } =
    [
        BootHistory, EventsWindowsUpdate, EventsMsi, EventsDrivers, EventsCrashApp, EventsCrashSystem,
        StartupItems, InstalledApps, OsInfo, PowerState, Conditions, BootTypeEvents,
    ];
}
