using Revifox.Core;
using Revifox.Storage;
using Xunit;

namespace Revifox.Diagnostics.Tests;

/// <summary>
/// T-startup evidence join verification — positive control, unrelated-target negative control,
/// ambiguous target refusal, reused PID refusal, cross-user isolation, unknown boot/logon timing refusal,
/// Fast Startup &amp; servicing invalidation, denied process counters, cancellation, store persistence, and overhead measurement.
/// </summary>
public sealed class StartupEvidenceJoinTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-scan03s-" + Guid.NewGuid().ToString("N")[..10]);
    private string DbPath => Path.Combine(_dir, "measurements.db");

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); }
        catch { /* best effort */ }
    }

    private static readonly string UserAPseudo = EvidenceRecord.PseudonymousOwnerKey("S-1-5-21-1000-2000-3000-1001");
    private static readonly string UserBPseudo = EvidenceRecord.PseudonymousOwnerKey("S-1-5-21-1000-2000-3000-2002");

    private static StartupDiscoverySnapshot BuildDiscovery(
        DateTimeOffset now,
        DateTimeOffset? bootTime,
        DateTimeOffset? logonTime,
        BootType bootType,
        IReadOnlyList<TypedStartupTarget> targets,
        string? logonSessionId = "000000000000abcd",
        EvidenceQuality ctxQuality = EvidenceQuality.Reported)
    {
        var bootId = bootTime.HasValue ? $"boot:{bootTime.Value.ToUnixTimeMilliseconds()}:{bootType}" : null;
        var ctx = new BootLogonIdentity(
            BootId: bootId,
            BootTimeUtc: bootTime,
            BootType: bootType,
            LogonSessionId: logonSessionId,
            LogonTimeUtc: logonTime,
            OwnerPseudoKey: UserAPseudo,
            AccountScopeKnown: true,
            OsBuild: 26200,
            OsUbr: 1000,
            OsFeatureVersion: "11-25H2",
            OsEdition: "Professional",
            Architecture: "X64",
            Quality: ctxQuality);
        return new StartupDiscoverySnapshot(
            "scan-join-1", now, now.AddMinutes(15), TimeSpan.FromMilliseconds(8), false,
            ctx, targets, new Dictionary<StartupSource, SourceStatus>(), []);
    }

    private static TypedStartupTarget UserTarget(string name, string exe) =>
        new(
            TargetRef: StartupTargetToken.For(RunScope.CurrentUser, name),
            Source: StartupSource.RunKeyUser,
            RunScope: RunScope.CurrentUser,
            OwnerPseudoKey: UserAPseudo,
            HiveAndView: $"HKU\\{UserAPseudo}\\64",
            SubKeyOrFolder: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            DisplayName: name,
            NameFingerprint: EvidenceRecord.PrivacySafeFingerprint("name", name),
            CommandFingerprint: EvidenceRecord.PrivacySafeFingerprint("cmd", exe),
            ExecutableFileName: exe,
            ApprovalEnabled: true,
            Quality: EvidenceQuality.Reported);

    private static StartupLaunchIdentity Launch(StartupDiscoverySnapshot discovery, TypedStartupTarget target) =>
        new(target.TargetRef, target.OwnerPseudoKey, target.CommandFingerprint!, discovery.Context.BootId!,
            discovery.Context.LogonSessionId!, "idle-session");

    [Fact]
    public void Positive_and_negative_controls_attribute_exact_cpu_io_readiness_and_persist_with_measured_overhead()
    {
        var now = new DateTimeOffset(2026, 12, 6, 16, 30, 0, TimeSpan.Zero);
        var bootTime = now.AddMinutes(-5);
        var logonTime = now.AddMinutes(-4);
        var bootId = $"boot:{bootTime.ToUnixTimeMilliseconds()}:Cold";

        var launchedTarget = UserTarget("AcmeUpdater", "acmeupdater.exe");
        var unlaunchedTarget = UserTarget("DormantTool", "dormant.exe");
        var discovery = BuildDiscovery(now, bootTime, logonTime, BootType.Cold, [launchedTarget, unlaunchedTarget]);

        var processes = ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([
            // Positive control: AcmeUpdater launched 4s after logon by User A.
            new ProcessCounterSample(4100, logonTime.AddSeconds(4), "acmeupdater.exe", UserAPseudo, CpuMs: 912.5, ReadBytes: 14_500_000, WriteBytes: 320_000,
                Launch: Launch(discovery, launchedTarget), CounterStartUtc: logonTime.AddSeconds(5), CounterEndUtc: logonTime.AddSeconds(6)),
            // Negative control: unrelated background app running in the same window.
            new ProcessCounterSample(4200, logonTime.AddSeconds(5), "unrelatedapp.exe", UserAPseudo, CpuMs: 3_500.0, ReadBytes: 90_000_000, WriteBytes: 5_000_000),
            // Negative control: same exe name as DormantTool but launched by User B (cross-user MUST NOT match User A's HKCU item!).
            new ProcessCounterSample(4300, logonTime.AddSeconds(6), "dormant.exe", UserBPseudo, CpuMs: 700.0, ReadBytes: 5_000_000, WriteBytes: 100_000, Launch: Launch(discovery, unlaunchedTarget)),
            // Negative control: DormantTool launched AFTER the 60s post-logon window (outside window!).
            new ProcessCounterSample(4400, logonTime.AddSeconds(120), "dormant.exe", UserAPseudo, CpuMs: 600.0, ReadBytes: 2_000_000, WriteBytes: 50_000, Launch: Launch(discovery, unlaunchedTarget)),
        ]);

        var readiness = new ReadinessTimingSample(11_200, "Diagnostics-Performance/100", bootId, BootType.Cold, bootTime);
        var conditions = new MeasurementConditions(true, "Balanced", 300, UpdateServicingDuringBoot: false, 26200, FastStartupEffective: false);

        var report = StartupEvidenceJoiner.Join(discovery, processes, readiness, conditions, new FixedClock(now),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(report.Canceled);
        Assert.True(report.CollectorWallDuration < TimeSpan.FromSeconds(2));
        Assert.True(report.CollectorCpuMs >= 0);

        // Positive control verified.
        var acme = report.Targets.Single(t => t.Target.DisplayName == "AcmeUpdater");
        Assert.True(acme.LaunchMatched);
        Assert.Equal(4100, acme.MatchedProcessId);
        Assert.Equal(912.5, acme.CpuMs);
        Assert.Equal(14_500_000, acme.ReadBytes);
        Assert.Equal(320_000, acme.WriteBytes);
        Assert.Equal(11_200, acme.ReadinessMs);
        Assert.Equal(EvidenceQuality.Measured, acme.Quality);
        Assert.True(acme.EligibleForRecommendation);
        Assert.Null(acme.BlockReason);

        // Negative control verified: DormantTool never attributed to User B, unrelatedapp, or post-window launch!
        var dormant = report.Targets.Single(t => t.Target.DisplayName == "DormantTool");
        Assert.False(dormant.LaunchMatched);
        Assert.Null(dormant.CpuMs);
        Assert.Null(dormant.ReadBytes);
        Assert.Null(dormant.WriteBytes);
        Assert.False(dormant.EligibleForRecommendation);
        Assert.Equal("startup-launch-attribution-unavailable", dormant.BlockReason);

        var withoutReadiness = StartupEvidenceJoiner.Join(discovery, processes, conditions: conditions, clock: new FixedClock(now),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(withoutReadiness.Targets[0].EligibleForRecommendation);
        Assert.Equal("startup-comparability-unavailable", withoutReadiness.Targets[0].BlockReason);
        var wrongCommand = processes.Data[0] with { Launch = processes.Data[0].Launch! with { CommandFingerprint = "different-command" } };
        var withoutBinding = StartupEvidenceJoiner.Join(discovery, ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([wrongCommand]),
            readiness, conditions, new FixedClock(now), cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(withoutBinding.Targets[0].LaunchMatched);

        // Persist into existing MeasurementStore and read back cleanly.
        using var store = MeasurementStore.Open(DbPath);
        var (obsStored, evStored) = StartupEvidenceJoiner.Persist(report, store);
        Assert.Equal(2, obsStored);
        Assert.Equal(3, evStored); // 2 target join records + 1 collector overhead record
        Assert.Equal(2, store.GetStartupObservations(bootId: bootId).Count);
        Assert.Single(store.GetEvidence(capability: StartupEvidenceJoiner.CapabilityCollectorOverhead));
    }

    [Fact]
    public void Ambiguous_targets_reused_pid_denied_counters_unknown_timing_and_non_cold_boot_block_recommendation()
    {
        var now = new DateTimeOffset(2026, 12, 6, 16, 30, 0, TimeSpan.Zero);
        var bootTime = now.AddMinutes(-5);
        var logonTime = now.AddMinutes(-4);

        // 1. Ambiguous targets (two Run items launching same helper.exe) -> Unknown + blocked.
        var ambigDisc = BuildDiscovery(now, bootTime, logonTime, BootType.Cold, [
            UserTarget("AppOne", "helper.exe"),
            UserTarget("AppTwo", "helper.exe"),
        ]);
        var ambigReport = StartupEvidenceJoiner.Join(
            ambigDisc,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([new ProcessCounterSample(5001, logonTime.AddSeconds(2), "helper.exe", UserAPseudo, 200, 1000, 500)]),
            clock: new FixedClock(now),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.All(ambigReport.Targets, t =>
        {
            Assert.Equal(EvidenceQuality.Unknown, t.Quality);
            Assert.False(t.EligibleForRecommendation);
            Assert.Equal("ambiguous-target-association", t.BlockReason);
        });

        // 2. Reused PID (same PID 6001 with two different creation timestamps) -> Unknown + blocked.
        var singleDisc = BuildDiscovery(now, bootTime, logonTime, BootType.Cold, [UserTarget("SingleApp", "single.exe")]);
        var reusedReport = StartupEvidenceJoiner.Join(
            singleDisc,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([
                new ProcessCounterSample(6001, logonTime.AddSeconds(2), "single.exe", UserAPseudo, 100, 1000, 500, Launch: Launch(singleDisc, singleDisc.Targets[0])),
                new ProcessCounterSample(6001, logonTime.AddSeconds(20), "other.exe", UserAPseudo, 50, 500, 100),
            ]),
            clock: new FixedClock(now),
            cancellationToken: TestContext.Current.CancellationToken);
        var reused = Assert.Single(reusedReport.Targets);
        Assert.Equal(EvidenceQuality.Unknown, reused.Quality);
        Assert.False(reused.EligibleForRecommendation);
        Assert.Equal("reused-process-identity", reused.BlockReason);

        // 3. Denied process counters -> Denied + blocked.
        var deniedReport = StartupEvidenceJoiner.Join(
            singleDisc,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Denied([]),
            clock: new FixedClock(now),
            cancellationToken: TestContext.Current.CancellationToken);
        var denied = Assert.Single(deniedReport.Targets);
        Assert.Equal(EvidenceQuality.Denied, denied.Quality);
        Assert.False(denied.EligibleForRecommendation);
        Assert.Equal("process-counters-denied", denied.BlockReason);

        // 4. Unknown boot/logon timing (missing logonTime) -> Unknown + blocked.
        var unknownTimingDisc = BuildDiscovery(now, bootTime, logonTime: null, BootType.Cold, [UserTarget("SingleApp", "single.exe")]);
        var unknownTimingReport = StartupEvidenceJoiner.Join(
            unknownTimingDisc,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([new ProcessCounterSample(7001, bootTime.AddSeconds(10), "single.exe", UserAPseudo, 300, 1000, 500)]),
            clock: new FixedClock(now),
            cancellationToken: TestContext.Current.CancellationToken);
        var unk = Assert.Single(unknownTimingReport.Targets);
        Assert.Equal(EvidenceQuality.Unknown, unk.Quality);
        Assert.False(unk.EligibleForRecommendation);
        Assert.Equal("unknown-boot-or-logon-timing", unk.BlockReason);

        // 5. Non-cold boot (FastStartup) and servicing overlap both block recommendation.
        var fastDisc = BuildDiscovery(now, bootTime, logonTime, BootType.FastStartup, [UserTarget("SingleApp", "single.exe")]);
        var fastReport = StartupEvidenceJoiner.Join(
            fastDisc,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([new ProcessCounterSample(8001, logonTime.AddSeconds(3), "single.exe", UserAPseudo, 300, 1000, 500)]),
            clock: new FixedClock(now),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(Assert.Single(fastReport.Targets).EligibleForRecommendation);
        Assert.Equal("non-cold-boot-type", Assert.Single(fastReport.Targets).BlockReason);

        var servicingReport = StartupEvidenceJoiner.Join(
            singleDisc,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([new ProcessCounterSample(8002, logonTime.AddSeconds(3), "single.exe", UserAPseudo, 300, 1000, 500)]),
            conditions: new MeasurementConditions(true, "Balanced", 300, UpdateServicingDuringBoot: true, 26200, false),
            clock: new FixedClock(now),
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(Assert.Single(servicingReport.Targets).EligibleForRecommendation);
        Assert.Equal("update-servicing-overlap", Assert.Single(servicingReport.Targets).BlockReason);

        // 6. Cancellation returns Canceled=true with zero persisted observations.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var canceledReport = StartupEvidenceJoiner.Join(singleDisc, ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([]), cancellationToken: cts.Token);
        Assert.True(canceledReport.Canceled);
        Assert.Empty(canceledReport.Observations);
    }

    private sealed class FixedClock(DateTimeOffset utc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utc;
    }
}
