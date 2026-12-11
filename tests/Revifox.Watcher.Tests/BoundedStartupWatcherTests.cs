using Microsoft.Win32;
using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;
using Xunit;

namespace Revifox.Watcher.Tests;

/// <summary>
/// Bounded startup observation recording in Revifox.Watcher with boot-session correlation,
/// mismatch isolation, denied-source handling, and clean cancellation leaving the run uncompleted.
/// </summary>
public sealed class BoundedStartupWatcherTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-watcher-scan02s-" + Guid.NewGuid().ToString("N")[..10]);
    private string DbPath => Path.Combine(_dir, "measurements.db");

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); }
        catch { /* best effort */ }
    }

    private static WatcherInputs BuildInputs(
        DateTimeOffset now,
        DateTimeOffset bootTime,
        long uptimeSeconds,
        Func<DateTimeOffset, BootRecord, OsInfo, MeasurementConditions?, bool, CancellationToken, ReaderResult<IReadOnlyList<StartupObservationRecord>>>? obs)
    {
        var reg = new FakeReg();
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "26200");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion", "25H2");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID", "Professional");

        var events = new FakeEvents(bootTime);
        return new WatcherInputs(
            events,
            reg,
            new EmptyDirs(),
            () => ReaderResult<PowerState>.Ok(new PowerState(true, null, false, "Balanced")),
            () => uptimeSeconds,
            obs);
    }

    [Fact]
    public void Records_correlated_startup_observations_and_isolates_mismatched_boot_sessions()
    {
        var now = new DateTimeOffset(2026, 12, 6, 16, 0, 0, TimeSpan.Zero);
        var bootTime = now.AddMinutes(-10);

        using var store = MeasurementStore.Open(DbPath);
        var clock = new FixedClock(now);

        // 1. Matching boot session (uptime = 600s == 10 min): observations are recorded cleanly.
        var inputsOk = BuildInputs(now, bootTime, uptimeSeconds: 600, (runAt, boot, os, cond, machineOnly, ct) =>
            ReaderResult<IReadOnlyList<StartupObservationRecord>>.Ok([
                new StartupObservationRecord(
                    runAt, $"boot:{boot.BootTimeUtc.ToUnixTimeMilliseconds()}:{boot.Type}", "000000000000abcd",
                    boot.Type, "MACHINE", "hklm64.acme.0123456789ab", "fp1", runAt, 60_000,
                    boot.MainPathMs, "Diagnostics-Performance/100", 420.0, 4_000_000, 120_000,
                    true, boot.BootTimeUtc.AddSeconds(5), EvidenceQuality.Measured)
            ]));

        WatcherRun.Execute(inputsOk, store, clock, machineOnly: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(LastRunHealth.Ok, store.GetLastRunHealth());
        Assert.Single(store.GetStartupObservations());
        Assert.Contains(store.GetRunSources(now), s => s.Source == RunSourceKeys.StartupObservations && s.Status == SourceStatus.Ok);

        // 2. Mismatched boot session (e.g., Fast Startup kernel uptime = 72 hours while boot event is 10 min ago):
        // collector MUST NOT run or attribute mismatched observations!
        var collectorCalled = false;
        var later = now.AddMinutes(5);
        var inputsMismatch = BuildInputs(later, bootTime, uptimeSeconds: 72 * 3600, (_, _, _, _, _, _) =>
        {
            collectorCalled = true;
            return ReaderResult<IReadOnlyList<StartupObservationRecord>>.Ok([]);
        });

        WatcherRun.Execute(inputsMismatch, store, new FixedClock(later), machineOnly: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(collectorCalled);
        Assert.Contains(store.GetRunSources(later), s =>
            s.Source == RunSourceKeys.StartupObservations
            && s.Status == SourceStatus.NotAvailable
            && s.Detail == WatcherRun.BootSessionMismatchDetail);
    }

    [Fact]
    public void Cancellation_during_startup_observation_leaves_run_uncompleted_and_writes_zero_partial_observations()
    {
        var now = new DateTimeOffset(2026, 12, 6, 16, 10, 0, TimeSpan.Zero);
        var bootTime = now.AddMinutes(-5);
        using var store = MeasurementStore.Open(DbPath);
        using var cts = new CancellationTokenSource();

        var inputs = BuildInputs(now, bootTime, uptimeSeconds: 300, (_, _, _, _, _, ct) =>
        {
            cts.Cancel();
            ct.ThrowIfCancellationRequested();
            return ReaderResult<IReadOnlyList<StartupObservationRecord>>.Ok([]);
        });

        Assert.Throws<OperationCanceledException>(() => WatcherRun.Execute(inputs, store, new FixedClock(now), machineOnly: true, cancellationToken: cts.Token));
        Assert.Equal(LastRunHealth.Interrupted, store.GetLastRunHealth());
        Assert.Empty(store.GetStartupObservations());
    }

    private sealed class FixedClock(DateTimeOffset utc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utc;
    }

    private sealed class EmptyDirs : IDirectoryLister
    {
        public ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide) => ReaderResult<IReadOnlyList<string>>.Ok([]);
    }

    private sealed class FakeEvents(DateTimeOffset bootTime) : IEventSource
    {
        public EventQueryResult Query(string channel, string xPath, IReadOnlyList<string> fieldNames, int maxEvents)
        {
            if (channel == "System" && xPath.Contains("EventID=27", StringComparison.Ordinal))
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(27, "Microsoft-Windows-Kernel-Boot", bootTime.AddSeconds(-15), ["0"])]);
            if (channel.Contains("Diagnostics-Performance", StringComparison.Ordinal))
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(100, "Microsoft-Windows-Diagnostics-Performance", bootTime, ["18000", "11000", "7000", "5"])]);
            return new EventQueryResult(SourceStatus.Ok, []);
        }
    }

    private sealed class FakeReg : IRegistryReader
    {
        private readonly Dictionary<(RegistryHive, RegistryView, string, string), string> _strings = new();
        public void SetString(RegistryHive h, RegistryView v, string key, string name, string val) =>
            _strings[(h, v, key.ToUpperInvariant(), name.ToUpperInvariant())] = val;
        public ReaderResult<string?> ReadString(RegistryHive h, RegistryView v, string key, string name) =>
            _strings.TryGetValue((h, v, key.ToUpperInvariant(), name.ToUpperInvariant()), out var val)
                ? ReaderResult<string?>.Ok(val) : ReaderResult<string?>.NotAvailable();
        public ReaderResult<long?> ReadNumber(RegistryHive h, RegistryView v, string key, string name) => ReaderResult<long?>.NotAvailable();
        public ReaderResult<byte[]?> ReadBytes(RegistryHive h, RegistryView v, string key, string name) => ReaderResult<byte[]?>.NotAvailable();
        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive h, RegistryView v, string key) => ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive h, RegistryView v, string key) => ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    }
}
