using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Watcher;

/// <summary>Result of a bounded watcher startup evidence collection pass.</summary>
public sealed record WatcherStartupEvidenceBatch(
    SourceStatus Status,
    IReadOnlyList<StartupObservationRecord> Observations,
    IReadOnlyList<EvidenceRecord> Evidence);

/// <summary>Everything the watcher reads from the machine, as seams so tests run on fakes. Registry, event log, Startup folders, power, uptime, and bounded startup evidence collection.</summary>
public sealed record WatcherInputs(
    IEventSource Events,
    IRegistryReader Registry,
    IDirectoryLister StartupFolders,
    Func<ReaderResult<PowerState>> Power,
    Func<long> UptimeSeconds,
    Func<DateTimeOffset, BootRecord, OsInfo, MeasurementConditions?, bool, CancellationToken, ReaderResult<IReadOnlyList<StartupObservationRecord>>>? StartupObservations = null,
    Func<DateTimeOffset, BootRecord, OsInfo, MeasurementConditions?, bool, CancellationToken, WatcherStartupEvidenceBatch>? StartupEvidenceCollector = null)
{
    public static WatcherInputs Windows()
    {
        var events = new WindowsEventSource();
        var registry = new WindowsRegistryReader();
        var folders = new WindowsDirectoryLister();
        var uptime = static () => Environment.TickCount64 / 1000;
        var session = new WindowsSessionIdentityProvider();
        var procCounters = new WindowsProcessCounterSource();
        var ancestry = new WindowsProcessAncestrySource();
        return new(
            events,
            registry,
            folders,
            PowerStateReader.Read,
            uptime,
            StartupObservations: null,
            StartupEvidenceCollector: CreateStartupEvidenceCollector(registry, folders, events, session, procCounters, TimeProvider.System, uptime, ancestry));
    }

    /// <summary>
    /// Builds the real production startup evidence collector shared by <see cref="Windows"/> and composition tests.
    /// Joins typed startup discovery, trusted boot/logon identity, bounded process counters, and boot readiness without fabricating missing data.
    /// </summary>
    public static Func<DateTimeOffset, BootRecord, OsInfo, MeasurementConditions?, bool, CancellationToken, WatcherStartupEvidenceBatch> CreateStartupEvidenceCollector(
        IRegistryReader registry,
        IDirectoryLister startupFolders,
        IEventSource events,
        ISessionIdentityProvider sessionIdentity,
        IProcessCounterSource processCounters,
        TimeProvider? clock = null,
        Func<long>? uptimeSeconds = null,
        IProcessAncestrySource? ancestrySource = null) =>
        (now, matchedBoot, _, conditions, machineOnly, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            var discovery = StartupDiscoveryCollector.Collect(
                registry,
                startupFolders,
                events,
                sessionProvider: sessionIdentity,
                clock: clock,
                uptimeSeconds: uptimeSeconds,
                options: new StartupDiscoveryOptions { IncludeUserSources = !machineOnly },
                scanId: "watch-" + now.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture),
                cancellationToken: ct);
            if (discovery.Canceled)
                return new WatcherStartupEvidenceBatch(SourceStatus.NotAvailable, [], []);

            var samples = processCounters.ReadBounded(discovery.Context, clock ?? TimeProvider.System, ct);
            if (ancestrySource is not null && samples.Status == SourceStatus.Ok)
                samples = RunLaunchAttributor.Attribute(discovery, samples, ancestrySource.ReadAncestry(ct));
            ReadinessTimingSample? readiness = null;
            if (matchedBoot.BootTimeUtc == discovery.Context.BootTimeUtc && matchedBoot.Type == discovery.Context.BootType
                && matchedBoot.TotalMs is > 0 and var totalMs && !string.IsNullOrWhiteSpace(discovery.Context.BootId))
            {
                readiness = new ReadinessTimingSample(
                    ReadinessMs: totalMs,
                    SourceName: "Diagnostics-Performance/100",
                    BootId: discovery.Context.BootId,
                    BootType: matchedBoot.Type,
                    MeasuredAtUtc: now,
                    Status: SourceStatus.Ok);
            }

            var joined = StartupEvidenceJoinerCore.Join(
                discovery,
                samples,
                readiness: readiness,
                conditions: conditions,
                clock: clock,
                cancellationToken: ct);
            if (joined.Canceled)
                return new WatcherStartupEvidenceBatch(SourceStatus.NotAvailable, [], []);

            var allEvidence = new List<EvidenceRecord>(discovery.Evidence.Count + joined.Evidence.Count);
            allEvidence.AddRange(discovery.Evidence);
            allEvidence.AddRange(joined.Evidence);

            var status = samples.Status == SourceStatus.AccessDenied
                ? SourceStatus.AccessDenied
                : SourceStatus.Ok;
            return new WatcherStartupEvidenceBatch(status, joined.Observations, allEvidence);
        };
}
