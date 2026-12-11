using Microsoft.Win32;
using Revifox.Core;
using Xunit;

namespace Revifox.Windows.Tests;

/// <summary>
/// Typed startup target discovery, boot/logon/account/OS/arch identity,
/// privacy-safe owner keys and command fingerprints, bounds, denied/unknown/stale/canceled paths,
/// and non-label/non-PID identity separation across Run64/Run32/RunUser.
/// </summary>
public sealed class StartupDiscoveryCollectorTests
{
    private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string ApprovedBase = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
    private const string CurrentVersionKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    [Fact]
    public void Collects_typed_targets_with_boot_logon_os_arch_and_distinct_scope_identities_without_leaking_raw_commands()
    {
        var now = new DateTimeOffset(2026, 12, 6, 15, 30, 0, TimeSpan.Zero);
        var bootTime = now.AddMinutes(-12);
        var logonTime = now.AddMinutes(-11);

        var reg = new FakeRegistry();
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, CurrentVersionKey, "CurrentBuildNumber", "26200");
        reg.SetNumber(RegistryHive.LocalMachine, RegistryView.Registry64, CurrentVersionKey, "UBR", 1234);
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, CurrentVersionKey, "DisplayVersion", "25H2");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, CurrentVersionKey, "EditionID", "Professional");

        // Same display name "SharedApp" in all 3 Run scopes -> MUST produce 3 distinct TargetRefs!
        reg.SetRun(RegistryHive.LocalMachine, RegistryView.Registry64, "SharedApp", "\"C:\\Program Files\\Acme\\shared64.exe\" --secret-arg");
        reg.SetRun(RegistryHive.LocalMachine, RegistryView.Registry32, "SharedApp", "\"C:\\Program Files (x86)\\Acme\\shared32.exe\"");
        reg.SetRun(RegistryHive.CurrentUser, RegistryView.Registry64, "SharedApp", "\"C:\\Users\\Alice\\AppData\\Local\\Acme\\sharedUser.exe\"");
        reg.SetBytes(RegistryHive.LocalMachine, RegistryView.Registry64, ApprovedBase + @"\Run", "SharedApp", [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        reg.SetBytes(RegistryHive.CurrentUser, RegistryView.Registry64, ApprovedBase + @"\Run", "SharedApp", [0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        var dirs = new FakeDirs(machineFiles: ["CorpAgent.lnk"], userFiles: ["UserTray.lnk"]);
        var events = new FakeEvents(
            bootTypes: [new EventRecordData(27, "Microsoft-Windows-Kernel-Boot", bootTime.AddSeconds(-20), ["0"])], // Cold boot
            bootPerf: [new EventRecordData(100, "Microsoft-Windows-Diagnostics-Performance", bootTime, ["18400", "11200", "7200", "9"])]);
        var session = new FixedSession(new SessionIdentityInfo(SourceStatus.Ok, "S-1-5-21-1000-2000-3000-1001", "00000000000abcde", logonTime));
        var clock = new FixedClock(now);

        var snap = StartupDiscoveryCollector.Collect(reg, dirs, events, session, clock, () => 720, new StartupDiscoveryOptions
        {
            ProfileDirectoryForRedaction = @"C:\Users\Alice",
            FreshnessWindow = TimeSpan.FromMinutes(10),
        }, scanId: "scan-01", cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(snap.Canceled);
        Assert.Equal("scan-01", snap.ScanId);
        Assert.Equal(BootType.Cold, snap.Context.BootType);
        Assert.Equal(26200, snap.Context.OsBuild);
        Assert.Equal("11-25H2", snap.Context.OsFeatureVersion);
        Assert.Equal("Professional", snap.Context.OsEdition);
        Assert.NotNull(snap.Context.Architecture);
        Assert.True(snap.Context.HasTrustworthyBootAndLogon);
        Assert.StartsWith("user:", snap.Context.OwnerPseudoKey);
        Assert.DoesNotContain("S-1-5-21", snap.Context.OwnerPseudoKey);

        // 5 targets total (3 Run + 2 Folder), all 3 "SharedApp" have distinct TargetRefs!
        Assert.Equal(5, snap.Targets.Count);
        var shared = snap.Targets.Where(t => t.DisplayName == "SharedApp").ToList();
        Assert.Equal(3, shared.Count);
        Assert.Equal(3, shared.Select(t => t.TargetRef).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(StartupTargetToken.For(RunScope.Machine64, "SharedApp"), shared.Single(t => t.RunScope == RunScope.Machine64).TargetRef);
        Assert.Equal(StartupTargetToken.For(RunScope.Machine32, "SharedApp"), shared.Single(t => t.RunScope == RunScope.Machine32).TargetRef);
        Assert.Equal(StartupTargetToken.For(RunScope.CurrentUser, "SharedApp"), shared.Single(t => t.RunScope == RunScope.CurrentUser).TargetRef);
        Assert.Equal("shared64.exe", shared.Single(t => t.RunScope == RunScope.Machine64).ExecutableFileName);
        Assert.True(shared.Single(t => t.RunScope == RunScope.Machine64).ApprovalEnabled);
        Assert.False(shared.Single(t => t.RunScope == RunScope.CurrentUser).ApprovalEnabled);

        // Privacy contract: no raw command lines, usernames, or raw SIDs appear in EvidenceRecord.Value!
        Assert.All(snap.Evidence, e =>
        {
            Assert.Equal(EvidenceRecord.CurrentSchema, e.Schema);
            Assert.DoesNotContain("--secret-arg", e.Value ?? "", StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Alice", e.Value ?? "", StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("S-1-5-21", e.Value ?? "", StringComparison.OrdinalIgnoreCase);
        });

        // Freshness / staleness check.
        Assert.False(snap.IsStaleAt(now.AddMinutes(5)));
        Assert.True(snap.IsStaleAt(now.AddMinutes(11)));
    }

    [Fact]
    public void Denied_unknown_and_canceled_paths_fail_closed_and_keep_denial_scoped_to_field()
    {
        var now = new DateTimeOffset(2026, 12, 6, 15, 30, 0, TimeSpan.Zero);
        var reg = new FakeRegistry();
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, CurrentVersionKey, "CurrentBuildNumber", "26200");
        reg.DenyRun(RegistryHive.CurrentUser, RegistryView.Registry64);
        reg.SetRun(RegistryHive.LocalMachine, RegistryView.Registry64, "MachineTool", "\"C:\\Tools\\mtool.exe\"");

        var dirs = new FakeDirs(machineFiles: [], userFiles: [], denyUser: true);
        var events = new FakeEvents(bootPerfStatus: SourceStatus.AccessDenied);
        var session = new FixedSession(new SessionIdentityInfo(SourceStatus.AccessDenied, null, null, null, "denied"));

        var snap = StartupDiscoveryCollector.Collect(reg, dirs, events, session, new FixedClock(now), () => 600, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(snap.Canceled);
        Assert.Equal(EvidenceQuality.Denied, snap.Context.Quality);
        Assert.False(snap.Context.HasTrustworthyBootAndLogon);
        Assert.Null(snap.Context.BootId);
        Assert.Equal("UNKNOWN", snap.Context.OwnerPseudoKey);

        // Denied user sources do NOT hide the readable machine target!
        var mtool = Assert.Single(snap.Targets);
        Assert.Equal("MachineTool", mtool.DisplayName);
        Assert.Equal("MACHINE", mtool.OwnerPseudoKey);
        Assert.Equal(SourceStatus.AccessDenied, snap.SourceStatuses[StartupSource.RunKeyUser]);
        Assert.Equal(SourceStatus.AccessDenied, snap.SourceStatuses[StartupSource.StartupFolderUser]);
        Assert.Contains(snap.Evidence, e => e.Capability == StartupDiscoveryCollector.CapabilitySourceStatus && e.TargetRef == "source:RunKeyUser" && e.Quality == EvidenceQuality.Denied);
        Assert.Contains(snap.Evidence, e => e.Capability == StartupDiscoveryCollector.CapabilitySourceStatus && e.TargetRef == "source:ScheduledTaskLogon" && e.Quality == EvidenceQuality.Unsupported);

        // Pre-canceled token returns Canceled=true immediately with zero targets.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var canceled = StartupDiscoveryCollector.Collect(reg, dirs, events, session, new FixedClock(now), () => 600, cancellationToken: cts.Token);
        Assert.True(canceled.Canceled);
        Assert.Empty(canceled.Targets);
    }

    [Fact]
    public void Enforces_per_source_target_bound()
    {
        var reg = new FakeRegistry();
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, CurrentVersionKey, "CurrentBuildNumber", "26200");
        for (var i = 0; i < 15; i++)
            reg.SetRun(RegistryHive.LocalMachine, RegistryView.Registry64, $"App{i:D2}", $"\"C:\\Apps\\app{i:D2}.exe\"");

        var snap = StartupDiscoveryCollector.Collect(
            reg,
            new FakeDirs([], []),
            new FakeEvents(),
            new FixedSession(new SessionIdentityInfo(SourceStatus.Ok, "S-1-5-21-1-2-3-1001", "1", DateTimeOffset.UtcNow)),
            new FixedClock(DateTimeOffset.UtcNow),
            () => 100,
            new StartupDiscoveryOptions { MaxTargetsPerSource = 5 },
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(5, snap.Targets.Count);
    }

    private sealed class FixedClock(DateTimeOffset utc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utc;
    }

    private sealed class FixedSession(SessionIdentityInfo info) : ISessionIdentityProvider
    {
        public SessionIdentityInfo Read() => info;
    }

    private sealed class FakeDirs(IReadOnlyList<string> machineFiles, IReadOnlyList<string> userFiles, bool denyUser = false) : IDirectoryLister
    {
        public ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide) =>
            machineWide ? ReaderResult<IReadOnlyList<string>>.Ok(machineFiles)
            : denyUser ? ReaderResult<IReadOnlyList<string>>.Denied([])
            : ReaderResult<IReadOnlyList<string>>.Ok(userFiles);
    }

    private sealed class FakeEvents(
        IReadOnlyList<EventRecordData>? bootTypes = null,
        IReadOnlyList<EventRecordData>? bootPerf = null,
        SourceStatus bootPerfStatus = SourceStatus.Ok) : IEventSource
    {
        public EventQueryResult Query(string channel, string xPath, IReadOnlyList<string> fieldNames, int maxEvents)
        {
            if (channel == "System")
                return new EventQueryResult(SourceStatus.Ok, bootTypes ?? []);
            return bootPerfStatus == SourceStatus.Ok
                ? new EventQueryResult(SourceStatus.Ok, bootPerf ?? [])
                : new EventQueryResult(bootPerfStatus, []);
        }
    }

    private sealed class FakeRegistry : IRegistryReader
    {
        private readonly Dictionary<(RegistryHive, RegistryView, string, string), string> _strings = new();
        private readonly Dictionary<(RegistryHive, RegistryView, string, string), long> _numbers = new();
        private readonly Dictionary<(RegistryHive, RegistryView, string, string), byte[]> _bytes = new();
        private readonly Dictionary<(RegistryHive, RegistryView, string), List<string>> _valueNames = new();
        private readonly HashSet<(RegistryHive, RegistryView, string)> _deniedKeys = new();

        public void SetString(RegistryHive h, RegistryView v, string key, string name, string val) =>
            _strings[(h, v, key.ToUpperInvariant(), name.ToUpperInvariant())] = val;

        public void SetNumber(RegistryHive h, RegistryView v, string key, string name, long val) =>
            _numbers[(h, v, key.ToUpperInvariant(), name.ToUpperInvariant())] = val;

        public void SetBytes(RegistryHive h, RegistryView v, string key, string name, byte[] val) =>
            _bytes[(h, v, key.ToUpperInvariant(), name.ToUpperInvariant())] = val;

        public void SetRun(RegistryHive h, RegistryView v, string name, string cmd)
        {
            var k = (h, v, RunKey.ToUpperInvariant());
            if (!_valueNames.TryGetValue(k, out var list)) _valueNames[k] = list = [];
            list.Add(name);
            SetString(h, v, RunKey, name, cmd);
        }

        public void DenyRun(RegistryHive h, RegistryView v) => _deniedKeys.Add((h, v, RunKey.ToUpperInvariant()));

        public ReaderResult<string?> ReadString(RegistryHive h, RegistryView v, string key, string name) =>
            _strings.TryGetValue((h, v, key.ToUpperInvariant(), name.ToUpperInvariant()), out var val)
                ? ReaderResult<string?>.Ok(val) : ReaderResult<string?>.NotAvailable();

        public ReaderResult<long?> ReadNumber(RegistryHive h, RegistryView v, string key, string name) =>
            _numbers.TryGetValue((h, v, key.ToUpperInvariant(), name.ToUpperInvariant()), out var val)
                ? ReaderResult<long?>.Ok(val) : ReaderResult<long?>.NotAvailable();

        public ReaderResult<byte[]?> ReadBytes(RegistryHive h, RegistryView v, string key, string name) =>
            _bytes.TryGetValue((h, v, key.ToUpperInvariant(), name.ToUpperInvariant()), out var val)
                ? ReaderResult<byte[]?>.Ok(val) : ReaderResult<byte[]?>.NotAvailable();

        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive h, RegistryView v, string key) =>
            ReaderResult<IReadOnlyList<string>>.NotAvailable([]);

        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive h, RegistryView v, string key)
        {
            var k = (h, v, key.ToUpperInvariant());
            if (_deniedKeys.Contains(k)) return ReaderResult<IReadOnlyList<string>>.Denied([]);
            return _valueNames.TryGetValue(k, out var list)
                ? ReaderResult<IReadOnlyList<string>>.Ok(list)
                : ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
        }
    }
}
