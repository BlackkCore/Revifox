using Microsoft.Win32;
using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;
using Xunit;

namespace Revifox.Watcher.Tests;

/// <summary>
/// Verifies that the default Windows watcher actually wires startup evidence collection,
/// persists both StartupObservationRecords and canonical EvidenceRecords, respects machineOnly isolation,
/// and never fabricates missing logon timing.
/// </summary>
public sealed class WatcherStartupEvidencePipelineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-int03-watch-" + Guid.NewGuid().ToString("N")[..10]);
    private string DbPath => Path.Combine(_dir, "measurements.db");

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    [Fact]
    public void Default_Windows_watcher_wires_startup_evidence_collector_and_persists_real_observations_and_evidence()
    {
        Assert.NotNull(WatcherInputs.Windows().StartupEvidenceCollector);

        Directory.CreateDirectory(_dir);
        var bootTime = new DateTimeOffset(2026, 12, 6, 8, 0, 0, TimeSpan.Zero);
        var logonTime = bootTime.AddSeconds(12);
        var now = bootTime.AddSeconds(45);
        const string sid = "S-1-5-21-3000-3000-3000-1001";
        var ownerKey = EvidenceRecord.PseudonymousOwnerKey(sid, isMachineWide: false);

        var reg = new FakeReg();
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "26200");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion", "25H2");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID", "Professional");
        reg.SetString(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HeavyTray", @"C:\Apps\HeavyTray\heavytray.exe --bg");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "MachineAgent", @"C:\Program Files\Vendor\magent.exe");

        var events = new FakeEvents(bootTime);
        var folders = new EmptyDirs();
        var session = new FakeSession(new SessionIdentityInfo(SourceStatus.Ok, sid, "00000000000a1b2c", logonTime));
        var procs = new FakeProcs(ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([
            new ProcessCounterSample(4100, logonTime.AddSeconds(5), "heavytray.exe", ownerKey, CpuMs: 920.0, ReadBytes: 12L * 1024 * 1024, WriteBytes: 1024, SourceStatus.Ok),
            new ProcessCounterSample(4101, bootTime.AddSeconds(8), "magent.exe", "MACHINE", CpuMs: 410.0, ReadBytes: 6L * 1024 * 1024, WriteBytes: 512, SourceStatus.Ok),
        ]));
        var clock = new FixedClock(now);
        long Uptime() => 45;

        var collector = WatcherInputs.CreateStartupEvidenceCollector(reg, folders, events, session, procs, clock, Uptime);
        var inputs = new WatcherInputs(events, reg, folders, () => ReaderResult<PowerState>.Ok(new PowerState(true, null, false, "Balanced")), Uptime, StartupEvidenceCollector: collector);

        using var store = MeasurementStore.Open(DbPath);
        // 1) Interactive user pass -> persists both user and machine targets + canonical evidence records.
        WatcherRun.Execute(inputs, store, clock, machineOnly: false, TestContext.Current.CancellationToken);
        var obs = store.GetStartupObservations();
        Assert.Equal(2, obs.Count);
        Assert.Contains(obs, o => o.TargetRef.Contains("HeavyTray", StringComparison.OrdinalIgnoreCase) && !o.LaunchMatched && o.CpuMs is null && o.Quality == EvidenceQuality.Unknown);
        Assert.NotEmpty(store.GetEvidence(capability: StartupEvidenceJoinerCore.CapabilityStartupLaunchImpact));

        // 2) Missing logon time -> never fabricated! Observation recorded as Unknown with EligibleForRecommendation=false (LaunchMatched=false).
        var noLogonCollector = WatcherInputs.CreateStartupEvidenceCollector(
            reg, folders, events, new FakeSession(new SessionIdentityInfo(SourceStatus.Ok, sid, "00000000000a1b2c", null)), procs, clock, Uptime);
        using var store2 = MeasurementStore.Open(Path.Combine(_dir, "m2.db"));
        WatcherRun.Execute(inputs with { StartupEvidenceCollector = noLogonCollector }, store2, clock, machineOnly: true, TestContext.Current.CancellationToken);
        var obs2 = store2.GetStartupObservations();
        // machineOnly excluded HKCU HeavyTray, kept MachineAgent, and did NOT fabricate logon time!
        var only = Assert.Single(obs2);
        Assert.Equal(EvidenceQuality.Unknown, only.Quality);
        Assert.False(only.LaunchMatched);
        Assert.Equal("unknown-boot-or-logon-timing", only.Reason);
    }

    private sealed class FixedClock(DateTimeOffset utc) : TimeProvider { public override DateTimeOffset GetUtcNow() => utc; }
    private sealed class FakeSession(SessionIdentityInfo info) : ISessionIdentityProvider { public SessionIdentityInfo Read() => info; }
    private sealed class FakeProcs(ReaderResult<IReadOnlyList<ProcessCounterSample>> res) : IProcessCounterSource { public ReaderResult<IReadOnlyList<ProcessCounterSample>> ReadSnapshot(CancellationToken ct = default) => res; }
    private sealed class EmptyDirs : IDirectoryLister { public ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide) => ReaderResult<IReadOnlyList<string>>.Ok([]); }

    private sealed class FakeEvents(DateTimeOffset bootTime) : IEventSource
    {
        public EventQueryResult Query(string channel, string xPath, IReadOnlyList<string> fieldNames, int maxEvents)
        {
            if (channel == "System" && xPath.Contains("EventID=27", StringComparison.Ordinal))
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(27, "Microsoft-Windows-Kernel-Boot", bootTime.AddSeconds(-15), ["0"])]);
            if (channel.Contains("Diagnostics-Performance", StringComparison.Ordinal))
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(100, "Microsoft-Windows-Diagnostics-Performance", bootTime, ["25000", "14000", "11000", "2"])]);
            return new EventQueryResult(SourceStatus.Ok, []);
        }
    }

    private sealed class FakeReg : IRegistryReader
    {
        private readonly Dictionary<(RegistryHive, RegistryView, string), Dictionary<string, string>> _data = [];
        public void SetString(RegistryHive h, RegistryView v, string key, string name, string val)
        {
            var k = (h, v, key.ToUpperInvariant());
            if (!_data.TryGetValue(k, out var d)) _data[k] = d = new(StringComparer.OrdinalIgnoreCase);
            d[name] = val;
        }
        public ReaderResult<string?> ReadString(RegistryHive h, RegistryView v, string key, string valueName) =>
            _data.TryGetValue((h, v, key.ToUpperInvariant()), out var d) && d.TryGetValue(valueName, out var o) ? ReaderResult<string?>.Ok(o) : ReaderResult<string?>.NotAvailable();
        public ReaderResult<long?> ReadNumber(RegistryHive h, RegistryView v, string key, string valueName) => ReaderResult<long?>.NotAvailable();
        public ReaderResult<byte[]?> ReadBytes(RegistryHive h, RegistryView v, string key, string valueName) => ReaderResult<byte[]?>.NotAvailable();
        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive h, RegistryView v, string key) => ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive h, RegistryView v, string key) =>
            _data.TryGetValue((h, v, key.ToUpperInvariant()), out var d) ? ReaderResult<IReadOnlyList<string>>.Ok(d.Keys.ToList()) : ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    }
}
