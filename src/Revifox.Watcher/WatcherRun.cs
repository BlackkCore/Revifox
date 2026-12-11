using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.Watcher;

/// <summary>
/// The stored <see cref="RunRecord"/> plus numbers that are only printed: event-27 records returned, boots that can reach the chart,
/// sources by outcome (one per reader step), timeline-event rows inserted by the event readers, and snapshot calls that were not skipped.
/// </summary>
public sealed record WatcherSummary(RunRecord Run, int BootTypeEvents, int Comparable,
    int SourcesOk = 0, int SourcesDenied = 0, int SourcesNa = 0, int Events = 0, int Snapshots = 0);

public static class WatcherRun
{
    public const string TimeoutLine = "error=Timeout";

    /// <summary>
    /// The conditions row needs the latest boot's time to match the OS session start (now - uptime) this closely; Fast Startup and
    /// hibernate resume make the kernel session older than the visible boot, and a row from a mismatched pair would attribute the wrong conditions.
    /// </summary>
    // v0 assumption: 15 minutes.
    public static readonly TimeSpan ConditionsBootTolerance = TimeSpan.FromMinutes(15);

    /// <summary>Constant (privacy-safe) detail of the Conditions source when the step was skipped because the boot did not match the session start; tells it apart from a failed read.</summary>
    public const string BootSessionMismatchDetail = "boot-session-mismatch";

    /// <summary>
    /// Boot history first (run recorded, boots upserted), then each extra step on its own: a denied, unavailable or throwing reader
    /// only costs its own data and is counted, never stops the others. Only the boot step and the store opening can fail the whole run.
    /// Each step records its source status(es) into <c>run_sources</c> right after it ran, and the run is marked completed as the LAST store
    /// write: a watchdog kill or crash leaves a run without the flag, which the app reads as interrupted, never as Ok.
    /// </summary>
    public static WatcherSummary Execute(WatcherInputs inputs, MeasurementStore store, TimeProvider clock) =>
        Execute(inputs, store, clock, machineOnly: false, cancellationToken: CancellationToken.None);

    /// <summary>
    /// Runs one watcher pass. When <paramref name="machineOnly"/> is true (service account such as LOCAL SERVICE / SYSTEM,
    /// threat T16 / ), per-user HKCU and per-user Startup folder reads are omitted so another account's or service's
    /// profile is never mixed into the shared machine-wide database.
    /// </summary>
    public static WatcherSummary Execute(WatcherInputs inputs, MeasurementStore store, TimeProvider clock, bool machineOnly) =>
        Execute(inputs, store, clock, machineOnly, CancellationToken.None);

    public static WatcherSummary Execute(WatcherInputs inputs, MeasurementStore store, TimeProvider clock, bool machineOnly, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var now = clock.GetUtcNow();
        var result = BootHistoryReader.Read(inputs.Events);
        var stored = store.UpsertBoots(result.Boots);
        var run = new RunRecord(now, result.PerfLogStatus, result.Boots.Count, stored);
        store.RecordRun(run);
        // Cold with a duration: the chart's predicate without the update-window rule (the app adds that from stored update events).
        var comparable = BootSelector.SelectComparable(result.Boots, []).Count;

        var t = new Tally(store, now);
        t.Record((RunSourceKeys.BootHistory, result.PerfLogStatus));
        // Not counted in the stdout tally (its shape is unchanged); only recorded so "boot types unreadable" shows in the source history.
        t.Record((RunSourceKeys.BootTypeEvents, result.BootTypeStatus));

        IReadOnlyList<TimelineEvent> updates = [];
        var updateStatus = SourceStatus.NotAvailable; // stays so if the reader throws
        t.Step(RunSourceKeys.EventsWindowsUpdate, () => updateStatus = EventStep(WindowsUpdateEventReader.Read(inputs.Events), store, t, out updates));
        t.Step(RunSourceKeys.EventsMsi, () => EventStep(MsiInstallEventReader.Read(inputs.Events), store, t, out _));
        t.Step(RunSourceKeys.EventsDrivers, () => EventStep(DriverInstallEventReader.Read(inputs.Events), store, t, out _));

        // Two logs, two source rows: "app log unreadable" must stay distinguishable from "no app crashes". A reader that throws leaves both NotAvailable.
        SourceStatus appLog = SourceStatus.NotAvailable, systemLog = SourceStatus.NotAvailable;
        t.Step(() =>
        {
            var crash = CrashEventReader.ReadDetailed(inputs.Events);
            var step = EventStep(crash.Result, store, t, out _);
            // Only after the persist returned: a failed persist must not leave the logs recorded as read.
            (appLog, systemLog) = (crash.ApplicationLog, crash.SystemLog);
            return step;
        });
        t.Record((RunSourceKeys.EventsCrashApp, appLog), (RunSourceKeys.EventsCrashSystem, systemLog));

        t.Step(RunSourceKeys.StartupItems, () =>
        {
            var includeUser = !machineOnly;
            var r = StartupItemReader.ReadDetailed(inputs.Registry, inputs.StartupFolders, includeUserSources: includeUser);
            // Unimplemented sources (never any items) cannot hide removals; every expected source must be Ok or nothing is recorded
            // (a partial list would read as mass removals).
            var expectedSources = includeUser ? StartupItemReader.ImplementedSources : StartupItemReader.MachineSources;
            var implemented = expectedSources.Select(src => r.SourceStatuses[src]).ToList();
            var complete = implemented.All(s => s == SourceStatus.Ok);
            var skipped = store.RecordStartupSnapshot(now, r.Items, readComplete: complete).Skipped;
            if (!skipped) t.Snapshots++;
            // A snapshot the store refused (e.g. an empty list over live items) recorded nothing, so the source did not deliver.
            return complete ? (skipped ? SourceStatus.NotAvailable : SourceStatus.Ok) : implemented.Contains(SourceStatus.AccessDenied) ? SourceStatus.AccessDenied : SourceStatus.NotAvailable;
        });

        t.Step(RunSourceKeys.InstalledApps, () =>
        {
            var includeUser = !machineOnly;
            var r = InstalledAppReader.ReadDetailed(inputs.Registry, includeUserView: includeUser);
            // Update entries are never recorded; hidden SystemComponent entries are not user-facing software, so they stay out too
            // (their appearance/removal would only add noise to the timeline).
            var apps = r.Apps.Where(a => !a.IsUpdate && !a.IsSystemComponent).ToList();
            // Every active view must be Ok (an absent key counts as Ok and empty): a denied or unreadable view would make the list partial and the
            // missing apps removals. An app-less list is never legitimate on Windows (and a tiny first baseline would flood "installed" events later).
            var viewsComplete = includeUser ? r.IsComplete : r.IsMachineComplete;
            var complete = viewsComplete && apps.Count > 0;
            var skipped = store.RecordAppSnapshot(now, apps, readComplete: complete).Skipped;
            if (!skipped) t.Snapshots++;
            var relevantStatuses = includeUser
                ? r.ViewStatuses.Values
                : [r.ViewStatuses[InstalledAppView.Hklm64], r.ViewStatuses[InstalledAppView.Hklm32]];
            return complete ? (skipped ? SourceStatus.NotAvailable : SourceStatus.Ok) : relevantStatuses.Contains(SourceStatus.AccessDenied) ? SourceStatus.AccessDenied : SourceStatus.NotAvailable;
        });

        OsInfo? os = null;
        t.Step(RunSourceKeys.OsInfo, () =>
        {
            var r = OsInfoReader.Read(inputs.Registry, inputs.UptimeSeconds);
            if (r.Status != SourceStatus.Ok) return r.Status;
            os = r.Data;
            store.RecordOsBuild(now, r.Data);
            return SourceStatus.Ok;
        });

        var power = new PowerState(null, null, null, null);
        t.Step(RunSourceKeys.PowerState, () =>
        {
            var r = inputs.Power();
            if (r.Status == SourceStatus.Ok) power = r.Data;
            return r.Status;
        });

        // Needs the OS facts; a missing power state only leaves those fields unknown. Recorded ONLY from real data: an unreadable update
        // log would read as "no servicing" and a boot time from uptime is wrong under Fast Startup (kernel session, not the visible boot).
        // The row's UpdateServicingDuringBoot is a non-null bool, so a partial fact cannot be stored honestly: the row is skipped and the
        // app shows "unknown". Follow-up: make UpdateServicingDuringBoot nullable (schema change) to store partial facts.
        MeasurementConditions? recordedConditions = null;
        BootRecord? matchedBoot = null;
        if (os is { } o)
        {
            if (updateStatus == SourceStatus.Ok && result.Boots.Count > 0)
            {
                var boot = result.Boots.MaxBy(b => b.BootTimeUtc)!;
                var matches = false;
                if (!t.Guard(() => matches = BootMatchesSession(boot.BootTimeUtc, now, o.UptimeSeconds)))
                {
                    t.Record((RunSourceKeys.Conditions, SourceStatus.NotAvailable)); // the check itself failed (Guard counted it)
                }
                else if (!matches)
                {
                    t.Count(SourceStatus.NotAvailable);
                    t.RecordWithDetail(RunSourceKeys.Conditions, SourceStatus.NotAvailable, BootSessionMismatchDetail);
                }
                else
                {
                    matchedBoot = boot;
                    var recorded = t.Guard(() =>
                    {
                        var installs = WindowsUpdateEventReader.InstallTimes(updates, WindowsUpdateEventReader.IsServicingRelevant);
                        recordedConditions = ConditionsReader.Read(o, power, installs, boot.BootTimeUtc);
                        store.RecordConditions(now, recordedConditions);
                    });
                    t.Record((RunSourceKeys.Conditions, recorded ? SourceStatus.Ok : SourceStatus.NotAvailable));
                }
            }
            else
            {
                var skipped = updateStatus == SourceStatus.AccessDenied || result.PerfLogStatus == SourceStatus.AccessDenied ? SourceStatus.AccessDenied : SourceStatus.NotAvailable;
                t.Count(skipped);
                t.Record((RunSourceKeys.Conditions, skipped));
            }
        }
        else
        {
            t.Record((RunSourceKeys.Conditions, SourceStatus.NotAvailable)); // no OS facts to build the row from (the OS step already counted)
        }

        cancellationToken.ThrowIfCancellationRequested();

        // bounded startup evidence collection correlated to the verified boot session + 30-day retention pruning.
        if (inputs.StartupEvidenceCollector is { } evidenceCollector)
        {
            if (os is null || matchedBoot is null)
            {
                var detail = os is not null && result.Boots.Count > 0 ? BootSessionMismatchDetail : "boot-context-unavailable";
                t.Count(SourceStatus.NotAvailable);
                t.RecordWithDetail(RunSourceKeys.StartupObservations, SourceStatus.NotAvailable, detail);
            }
            else
            {
                var obsStatus = t.Step(() =>
                {
                    var batch = evidenceCollector(now, matchedBoot, os, recordedConditions, machineOnly, cancellationToken);
                    cancellationToken.ThrowIfCancellationRequested();
                    if (batch.Observations.Count > 0)
                        store.RecordStartupObservations(batch.Observations);
                    if (batch.Evidence.Count > 0)
                        store.RecordEvidence(batch.Evidence);
                    store.PruneRoutineObservations(now);
                    return batch.Status;
                });
                t.Record((RunSourceKeys.StartupObservations, obsStatus));
            }
        }
        else if (inputs.StartupObservations is { } obsCollector)
        {
            if (os is null || matchedBoot is null)
            {
                var detail = os is not null && result.Boots.Count > 0 ? BootSessionMismatchDetail : "boot-context-unavailable";
                t.Count(SourceStatus.NotAvailable);
                t.RecordWithDetail(RunSourceKeys.StartupObservations, SourceStatus.NotAvailable, detail);
            }
            else
            {
                ReaderResult<IReadOnlyList<StartupObservationRecord>> obsResult = ReaderResult<IReadOnlyList<StartupObservationRecord>>.NotAvailable([]);
                var obsStatus = t.Step(() =>
                {
                    obsResult = obsCollector(now, matchedBoot, os, recordedConditions, machineOnly, cancellationToken);
                    cancellationToken.ThrowIfCancellationRequested();
                    if (obsResult.Status != SourceStatus.Ok) return obsResult.Status;
                    if (obsResult.Data.Count > 0)
                        store.RecordStartupObservations(obsResult.Data);
                    store.PruneRoutineObservations(now);
                    return SourceStatus.Ok;
                });
                t.Record((RunSourceKeys.StartupObservations, obsStatus));
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        store.MarkRunCompleted(now); // LAST store write

        return new WatcherSummary(run, result.BootTypeEventCount, comparable, t.Ok, t.Denied, t.Na, t.Events, t.Snapshots);
    }

    private static bool BootMatchesSession(DateTimeOffset bootUtc, DateTimeOffset now, long uptimeSeconds) =>
        (bootUtc - now.AddSeconds(-uptimeSeconds)).Duration() <= ConditionsBootTolerance;

    private static SourceStatus EventStep(ReaderResult<IReadOnlyList<TimelineEvent>> r, MeasurementStore store, Tally t, out IReadOnlyList<TimelineEvent> events)
    {
        events = [];
        if (r.Status != SourceStatus.Ok) return r.Status;
        events = r.Data;
        t.Events += store.UpsertTimelineEvents(r.Data);
        return SourceStatus.Ok;
    }

    /// <summary>
    /// The status tally; an exception inside a step is counted as not available (type and message are dropped on purpose).
    /// Also writes the per-source rows of <c>run_sources</c>; a store failure there is not swallowed (it fails the run, which stays uncompleted).
    /// </summary>
    private sealed class Tally(MeasurementStore store, DateTimeOffset now)
    {
        public int Ok, Denied, Na, Events, Snapshots;

        public SourceStatus Step(Func<SourceStatus> body)
        {
            SourceStatus s;
            try { s = body(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { s = SourceStatus.NotAvailable; }
            Count(s);
            return s;
        }

        /// <summary>A step with one source: counted, then recorded under <paramref name="source"/>.</summary>
        public void Step(string source, Func<SourceStatus> body) => Record((source, Step(body)));

        public void Record(params (string Source, SourceStatus Status)[] sources) =>
            store.RecordRunSources(now, [.. sources.Select(x => new RunSourceStatus(x.Source, x.Status))]);

        public void RecordWithDetail(string source, SourceStatus status, string detail) =>
            store.RecordRunSources(now, [new RunSourceStatus(source, status, detail)]);

        public void Count(SourceStatus s)
        {
            switch (s)
            {
                case SourceStatus.Ok: Ok++; break;
                case SourceStatus.AccessDenied: Denied++; break;
                case SourceStatus.LogMissing or SourceStatus.NotAvailable or SourceStatus.ReadError: Na++; break;
                default: Na++; break; // unknown future value: unavailable
            }
        }

        /// <summary>Derived step with no source of its own: only a failure is counted. Returns whether it succeeded.</summary>
        public bool Guard(Action body)
        {
            try { body(); return true; }
            catch (Exception) { Na++; return false; }
        }
    }

    /// <summary>0 = ok, 2 = access denied (partial run), 1 = log missing, source not available or read error (treated as an error).</summary>
    public static int ExitCodeFor(SourceStatus status) => status switch
    {
        SourceStatus.Ok => 0,
        SourceStatus.AccessDenied => 2,
        SourceStatus.LogMissing or SourceStatus.NotAvailable or SourceStatus.ReadError => 1,
        _ => 1,
    };

    public static string Summary(WatcherSummary s) =>
        $"boot-perf={s.Run.BootPerfStatus} boots-read={s.Run.BootsRead} boots-stored={s.Run.BootsStored} boot-type-events={s.BootTypeEvents} comparable={s.Comparable}"
        + $" sources-ok={s.SourcesOk} sources-denied={s.SourcesDenied} sources-na={s.SourcesNa} events={s.Events} snapshots={s.Snapshots}";

    /// <summary>The watchdog action: print the static timeout line, then exit 1. Both are seams so the order is testable.</summary>
    public static void OnTimeout(Action<string> writeLine, Action<int> exit)
    {
        writeLine(TimeoutLine);
        exit(1);
    }

    /// <summary>Accepts no arguments or exactly <c>--db &lt;path&gt;</c> (portable/dev compatibility overload).</summary>
    public static bool TryParseArgs(string[] args, out string dbPath) =>
        TryParseArgs(args, RuntimeMode.Portable, out dbPath, out _);

    /// <summary>
    /// Parses watcher arguments with path lockdown:
    /// <list type="bullet">
    /// <item>In <see cref="RuntimeMode.Installed"/> (running from Program Files or with <c>--installed</c>), <c>--db</c> is REFUSED so an elevated/scheduled watcher can never be redirected to an arbitrary path; it always writes <see cref="AppPaths.DefaultMeasurementsDbPath"/> in machine-only mode.</item>
    /// <item>In <see cref="RuntimeMode.Portable"/> (dev/test runs), <c>--db &lt;path&gt;</c> is allowed only for validated local paths (refusing UNC/device paths, traversal, and Windows/Program Files system roots).</item>
    /// </list>
    /// </summary>
    public static bool TryParseArgs(string[] args, RuntimeMode mode, out string dbPath, out bool machineOnly)
    {
        machineOnly = mode == RuntimeMode.Installed;
        dbPath = mode == RuntimeMode.Installed ? AppPaths.DefaultMeasurementsDbPath : DevPaths.DefaultDatabasePath;

        if (args.Length == 0) return true;

        if (args is ["--installed"])
        {
            dbPath = AppPaths.DefaultMeasurementsDbPath;
            machineOnly = true;
            return true;
        }

        if (args is ["--machine-only"])
        {
            machineOnly = true;
            return true;
        }

        string? path = null;
        if (args is ["--db", var p1])
        {
            path = p1;
        }
        else if (args is ["--db", var p2, "--machine-only"])
        {
            path = p2;
            machineOnly = true;
        }
        else if (args is ["--machine-only", "--db", var p3])
        {
            path = p3;
            machineOnly = true;
        }

        if (path is not null)
        {
            if (mode == RuntimeMode.Installed)
                return false; // T4/T6: installed/elevated watcher never accepts arbitrary --db overrides

            if (string.IsNullOrWhiteSpace(path))
                return false;

            // Preserve existing relative/plain test compatibility when not targeting unsafe syntax, while blocking UNC/device/traversal/system-root writes.
            if (Path.IsPathFullyQualified(path))
            {
                if (!AppPaths.TryValidateDatabasePath(path, strictAdminOnly: false, out var normalized, out _))
                    return false;
                dbPath = normalized;
                return true;
            }

            if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.Contains("..", StringComparison.Ordinal) || path.Any(char.IsControl))
                return false;

            dbPath = path;
            return true;
        }

        return false;
    }
}
