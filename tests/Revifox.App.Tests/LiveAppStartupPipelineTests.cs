using System.IO;
using Microsoft.Win32;
using Revifox.App.Data;
using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.App.Tests;

/// <summary>
/// Verifies the complete LiveAppData startup evidence pipeline:
/// Windows startup discovery -> trusted boot/logon identity -> bounded process observation ->
/// MeasurementStore historical retrieval -> StartupRuleEvaluator -> LoadStartup & LoadFindings
/// (without legacy count-only false recommendations and without fabricating missing timing).
/// </summary>
public sealed class LiveAppStartupPipelineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-int03-app-" + Guid.NewGuid().ToString("N")[..10]);
    private string SharedDb => Path.Combine(_dir, "shared.db");
    private string UserDb => Path.Combine(_dir, "user.db");

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    [Fact]
    public void LiveAppData_refuses_legacy_observations_and_same_basename_as_launch_evidence()
    {
        Directory.CreateDirectory(_dir);
        const string sid = "S-1-5-21-4000-4000-4000-1001";
        var ownerKey = EvidenceRecord.PseudonymousOwnerKey(sid, isMachineWide: false);

        var boot1 = new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);
        var boot2 = new DateTimeOffset(2026, 12, 6, 8, 0, 0, TimeSpan.Zero);
        var logon2 = boot2.AddSeconds(10);
        var now2 = boot2.AddSeconds(45);

        var reg = new FakeReg();
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "26200");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion", "25H2");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID", "Professional");
        reg.SetString(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HeavyUpdater", @"C:\Apps\HeavyUpdater\heavy.exe --silent");
        reg.SetString(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "IdleHelper", @"C:\Apps\IdleHelper\idle.exe");

        // Compute the exact discovery targetRef & command fingerprint for boot1 historical record (as persisted by Watcher).
        var events1 = new FakeEvents(boot1);
        var session1 = new FakeSession(new SessionIdentityInfo(SourceStatus.Ok, sid, "00000000000b0001", boot1.AddSeconds(10)));
        var disc1 = StartupDiscoveryCollector.Collect(reg, new EmptyDirs(), events1, session1, new FixedClock(boot1.AddSeconds(45)), () => 45, cancellationToken: TestContext.Current.CancellationToken);
        var heavyTarget = Assert.Single(disc1.Targets, t => t.DisplayName == "HeavyUpdater");
        var idleTarget = Assert.Single(disc1.Targets, t => t.DisplayName == "IdleHelper");

        using (var sharedStore = MeasurementStore.Open(SharedDb))
        {
            sharedStore.UpsertBoots([new BootRecord(boot1, BootType.Cold, 28_000, 15_000, 13_000, 2), new BootRecord(boot2, BootType.Cold, 26_000, 14_000, 12_000, 2)]);
            sharedStore.RecordStartupObservations([
                new StartupObservationRecord(boot1.AddSeconds(45), disc1.Context.BootId!, "00000000000b0001", BootType.Cold, ownerKey,
                    heavyTarget.TargetRef, heavyTarget.CommandFingerprint, boot1.AddSeconds(45), 60_000, 28_000, "Diagnostics-Performance/100",
                    CpuMs: 850.0, ReadBytes: 12L * 1024 * 1024, WriteBytes: 2048, LaunchMatched: true, boot1.AddSeconds(14), EvidenceQuality.Measured, null, boot1.AddMinutes(15)),
                new StartupObservationRecord(boot1.AddSeconds(45), disc1.Context.BootId!, "00000000000b0001", BootType.Cold, ownerKey,
                    idleTarget.TargetRef, idleTarget.CommandFingerprint, boot1.AddSeconds(45), 60_000, 28_000, "Diagnostics-Performance/100",
                    CpuMs: null, ReadBytes: null, WriteBytes: null, LaunchMatched: false, null, EvidenceQuality.Measured, "no-observed-launch-in-window", boot1.AddMinutes(15)),
            ]);
        }

        // Boot 2 live observation: HeavyUpdater launches with 780ms CPU; IdleHelper does NOT launch!
        var events2 = new FakeEvents(boot2);
        var session2 = new FakeSession(new SessionIdentityInfo(SourceStatus.Ok, sid, "00000000000b0002", logon2));
        var procs2 = new FakeProcs(ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([
            new ProcessCounterSample(5010, logon2.AddSeconds(4), "heavy.exe", ownerKey, CpuMs: 780.0, ReadBytes: 10L * 1024 * 1024, WriteBytes: 1024, SourceStatus.Ok),
        ]));

        var appData = new LiveAppData(
            SharedDb,
            userStateDatabasePath: UserDb,
            registry: reg,
            startupFolders: new EmptyDirs(),
            events: events2,
            sessionIdentity: session2,
            processCounters: procs2,
            clock: new FixedClock(now2),
            uptimeSeconds: () => 45);

        // 1) LoadStartup attaches real StartupRuleEvaluator output per target!
        var startup = appData.LoadStartup();
        var heavyRow = Assert.Single(startup.Rows, r => r.Name == "HeavyUpdater");
        var idleRow = Assert.Single(startup.Rows, r => r.Name == "IdleHelper");
        Assert.False(heavyRow.Recommended);
        Assert.NotNull(heavyRow.EvidenceFinding);
        Assert.Equal(EvidenceConfidence.Unknown, heavyRow.EvidenceFinding!.Confidence);
        Assert.False(idleRow.Recommended);
        Assert.NotNull(idleRow.EvidenceFinding);
        Assert.False(idleRow.EvidenceFinding!.HasActionableBenefitEvidence);

        // 2) LoadFindings surfaces evidence-backed BOOT.STARTUP finding and NEVER emits legacy count-only "startup.count.high"!
        var findings = appData.LoadFindings();
        Assert.NotNull(findings.TypedFindings);
        Assert.Contains(findings.TypedFindings!, f => f.TargetRef == heavyTarget.TargetRef && !f.HasActionableBenefitEvidence);
        Assert.DoesNotContain(findings.Findings, f => f.Id == $"boot.startup.{heavyTarget.TargetRef}");
        Assert.DoesNotContain(findings.Findings, f => f.Id == "startup.count.high");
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
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(100, "Microsoft-Windows-Diagnostics-Performance", bootTime, ["26000", "14000", "12000", "2"])]);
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
