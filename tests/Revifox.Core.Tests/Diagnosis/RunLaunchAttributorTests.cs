using Revifox.Core;
using Xunit;

namespace Revifox.Core.Tests.Diagnosis;

public sealed class RunLaunchAttributorTests
{
    private static readonly DateTimeOffset Boot = new(2026, 12, 7, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Logon = Boot.AddSeconds(15);
    private const string OwnerKey = "owner-abc";
    private const string BootId = "boot-001";
    private const string LogonId = "0x00000000000a1b2c";
    private const string TargetRef = "hkcu-run:benignlabapp";
    private const string CmdFp = "cmd-fp-benign";
    private const string ExePathFp = "path-fp-benign";
    private const string RunCommand = @"""C:\Program Files\Benign\benignlabapp.exe"" --autostart --minimized";
    private static readonly string ExpectedCmdLineFp = RunLaunchAttributor.ComputeCommandLineFingerprint(RunCommand)!;

    [Fact]
    public void PositiveControl_explorer_launched_Run_target_with_verified_command_line_attributes_end_to_end()
    {
        var discovery = MakeDiscovery([MakeTarget(TargetRef, "benignlabapp.exe", CmdFp)]);
        var procCreated = Logon.AddSeconds(4);
        var samples = ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok(
        [
            new ProcessCounterSample(
                ProcessId: 4200,
                ProcessCreationTimeUtc: procCreated,
                ExecutableFileName: "benignlabapp.exe",
                OwnerPseudoKey: OwnerKey,
                CpuMs: 650.0,
                ReadBytes: 8_000_000,
                WriteBytes: 120_000,
                CounterStatus: SourceStatus.Ok,
                Launch: null,
                CounterStartUtc: Logon.AddSeconds(6),
                CounterEndUtc: Logon.AddSeconds(7),
                SampledAtUtc: Logon.AddSeconds(7)),
        ]);

        var ancestry = new[]
        {
            new ObservedProcessAncestry(
                ProcessId: 4200,
                ProcessCreationTimeUtc: procCreated,
                ExecutableFileName: "benignlabapp.exe",
                ImagePathFingerprint: ExePathFp,
                ParentProcessId: 1800,
                ParentCreationTimeUtc: Logon.AddSeconds(1),
                ParentExecutableFileName: "explorer.exe",
                OwnerPseudoKey: OwnerKey,
                LogonSessionId: LogonId,
                CommandLineFingerprint: ExpectedCmdLineFp,
                OriginSource: StartupLaunchOriginSource.WindowsEtwRunLoaderVerified,
                VerifiedRunTargetRef: TargetRef),
        };

        var attributed = RunLaunchAttributor.Attribute(
            discovery, samples, ancestry,
            targetImagePathFingerprints: new Dictionary<string, string> { [TargetRef] = ExePathFp },
            targetCommandLineFingerprints: new Dictionary<string, string> { [TargetRef] = ExpectedCmdLineFp });

        var sample = Assert.Single(attributed.Data);
        Assert.NotNull(sample.Launch);
        Assert.Equal(TargetRef, sample.Launch!.TargetRef);

        var readiness = new ReadinessTimingSample(18_500, "Diagnostics-Performance/100", BootId, BootType.Cold, Logon.AddSeconds(10), SourceStatus.Ok);
        var conditions = new MeasurementConditions(true, "Balanced", 120, false, 26100, false);
        var join = StartupEvidenceJoinerCore.Join(discovery, attributed, readiness, conditions, new FixedClock(Logon.AddSeconds(12)), cancellationToken: TestContext.Current.CancellationToken);

        var targetEv = Assert.Single(join.Targets);
        Assert.True(targetEv.LaunchMatched);
        Assert.True(targetEv.EligibleForRecommendation);
        Assert.Equal(EvidenceQuality.Measured, targetEv.Quality);
    }

    [Fact]
    public void NegativeControls_reject_manual_explorer_launch_arg_mismatch_parent_only_pid_reuse_delayed_and_multi_registration()
    {
        var discovery = MakeDiscovery([MakeTarget(TargetRef, "benignlabapp.exe", CmdFp)]);
        var baseCreated = Logon.AddSeconds(4);
        var manualNoArgsFp = RunLaunchAttributor.ComputeCommandLineFingerprint(@"""C:\Program Files\Benign\benignlabapp.exe""")!;
        var diffArgsFp = RunLaunchAttributor.ComputeCommandLineFingerprint(@"""C:\Program Files\Benign\benignlabapp.exe"" --manual")!;

        var singleCases = new[]
        {
            // 1. Manual double-click from explorer.exe (identical exe path, no --autostart args)
            new ObservedProcessAncestry(4201, baseCreated, "benignlabapp.exe", ExePathFp, 1800, Logon.AddSeconds(1), "explorer.exe", OwnerKey, LogonId, manualNoArgsFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, TargetRef),
            // 2. Identical executable path with different arguments
            new ObservedProcessAncestry(4202, baseCreated, "benignlabapp.exe", ExePathFp, 1800, Logon.AddSeconds(1), "explorer.exe", OwnerKey, LogonId, diffArgsFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, TargetRef),
            // 3. Parent ancestry alone with insufficient launch-origin evidence (CommandLineFingerprint == null)
            new ObservedProcessAncestry(4203, baseCreated, "benignlabapp.exe", ExePathFp, 1800, Logon.AddSeconds(1), "explorer.exe", OwnerKey, LogonId, CommandLineFingerprint: null, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, TargetRef),
            // 4. Manual launch from explorer.exe with IDENTICAL exe path AND IDENTICAL arguments inside initial logon window (correlation only, no verified Run-loader origin!)
            new ObservedProcessAncestry(4209, baseCreated, "benignlabapp.exe", ExePathFp, 1800, Logon.AddSeconds(1), "explorer.exe", OwnerKey, LogonId, ExpectedCmdLineFp, StartupLaunchOriginSource.CorrelationOnlyUnverified),
            // 5. Delayed launch outside 60s logon window
            new ObservedProcessAncestry(4204, Logon.AddSeconds(95), "benignlabapp.exe", ExePathFp, 1800, Logon.AddSeconds(1), "explorer.exe", OwnerKey, LogonId, ExpectedCmdLineFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, TargetRef),
            // 6. Parent PID reuse (parent created AFTER child)
            new ObservedProcessAncestry(4205, baseCreated, "benignlabapp.exe", ExePathFp, 1800, baseCreated.AddSeconds(2), "explorer.exe", OwnerKey, LogonId, ExpectedCmdLineFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, TargetRef),
            // 7. Secondary explorer.exe opened >30s after logon
            new ObservedProcessAncestry(4206, Logon.AddSeconds(45), "benignlabapp.exe", ExePathFp, 1801, Logon.AddSeconds(40), "explorer.exe", OwnerKey, LogonId, ExpectedCmdLineFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, TargetRef),
            // 8. Non-shell parent (powershell.exe) even with matching command line
            new ObservedProcessAncestry(4207, baseCreated, "benignlabapp.exe", ExePathFp, 2000, Logon.AddSeconds(1), "powershell.exe", OwnerKey, LogonId, ExpectedCmdLineFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, TargetRef),
            new ObservedProcessAncestry(4210, baseCreated, "benignlabapp.exe", ExePathFp, 1800, Logon.AddSeconds(1), "explorer.exe", OwnerKey, LogonId, ExpectedCmdLineFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified),
            new ObservedProcessAncestry(4211, baseCreated, "benignlabapp.exe", ExePathFp, 1800, Logon.AddSeconds(1), "explorer.exe", OwnerKey, LogonId, ExpectedCmdLineFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, "other-registration"),
        };

        foreach (var neg in singleCases)
        {
            var sample = new ProcessCounterSample(neg.ProcessId, neg.ProcessCreationTimeUtc, neg.ExecutableFileName, neg.OwnerPseudoKey, 500, 1000, 100, SourceStatus.Ok);
            var attributed = RunLaunchAttributor.Attribute(
                discovery,
                ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([sample]),
                [neg],
                targetImagePathFingerprints: new Dictionary<string, string> { [TargetRef] = ExePathFp },
                targetCommandLineFingerprints: new Dictionary<string, string> { [TargetRef] = ExpectedCmdLineFp });

            Assert.Null(Assert.Single(attributed.Data).Launch);
        }

        // 9. Missing targetCommandLineFingerprints map altogether (parent ancestry alone MUST fail closed).
        var validAnc = new ObservedProcessAncestry(4208, baseCreated, "benignlabapp.exe", ExePathFp, 1800, Logon.AddSeconds(1), "explorer.exe", OwnerKey, LogonId, ExpectedCmdLineFp, StartupLaunchOriginSource.WindowsEtwRunLoaderVerified, TargetRef);
        var noMap = RunLaunchAttributor.Attribute(
            discovery,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([new ProcessCounterSample(4208, baseCreated, "benignlabapp.exe", OwnerKey, 500, 1000, 100, SourceStatus.Ok)]),
            [validAnc],
            targetImagePathFingerprints: new Dictionary<string, string> { [TargetRef] = ExePathFp },
            targetCommandLineFingerprints: null);
        Assert.Null(Assert.Single(noMap.Data).Launch);

        // 9. Child PID reuse (two distinct creation times observed for PID 4208).
        var pidReused = RunLaunchAttributor.Attribute(
            discovery,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([new ProcessCounterSample(4208, baseCreated, "benignlabapp.exe", OwnerKey, 500, 1000, 100, SourceStatus.Ok)]),
            [validAnc, validAnc with { ProcessCreationTimeUtc = baseCreated.AddSeconds(10) }],
            targetImagePathFingerprints: new Dictionary<string, string> { [TargetRef] = ExePathFp },
            targetCommandLineFingerprints: new Dictionary<string, string> { [TargetRef] = ExpectedCmdLineFp });
        Assert.Null(Assert.Single(pidReused.Data).Launch);

        // 10. Multiple Run registrations pointing to the same executable MUST fail closed.
        var multiDiscovery = MakeDiscovery([MakeTarget("hkcu-run:app1", "benignlabapp.exe", "fp1"), MakeTarget("hkcu-run:app2", "benignlabapp.exe", "fp2")]);
        var multiAttr = RunLaunchAttributor.Attribute(
            multiDiscovery,
            ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([new ProcessCounterSample(4208, baseCreated, "benignlabapp.exe", OwnerKey, 500, 1000, 100, SourceStatus.Ok)]),
            [validAnc],
            targetCommandLineFingerprints: new Dictionary<string, string> { ["hkcu-run:app1"] = ExpectedCmdLineFp, ["hkcu-run:app2"] = ExpectedCmdLineFp });
        Assert.Null(Assert.Single(multiAttr.Data).Launch);
    }

    private static TypedStartupTarget MakeTarget(string targetRef, string exe, string cmdFp) =>
        new(
            TargetRef: targetRef,
            Source: StartupSource.RunKeyUser,
            RunScope: RunScope.CurrentUser,
            OwnerPseudoKey: OwnerKey,
            HiveAndView: "HKCU/Registry64",
            SubKeyOrFolder: @"Software\Microsoft\Windows\CurrentVersion\Run",
            DisplayName: "BenignLabApp",
            NameFingerprint: "name-fp-benign",
            CommandFingerprint: cmdFp,
            ExecutableFileName: exe,
            ApprovalEnabled: true,
            Quality: EvidenceQuality.Measured);

    private static StartupDiscoverySnapshot MakeDiscovery(IReadOnlyList<TypedStartupTarget> targets) =>
        new(
            ScanId: "scan-attr",
            ObservedAtUtc: Logon.AddSeconds(10),
            ExpiresAtUtc: Logon.AddMinutes(15),
            Duration: TimeSpan.FromMilliseconds(20),
            Canceled: false,
            Context: new BootLogonIdentity(
                BootId, Boot, BootType.Cold, LogonId, Logon, OwnerKey, true, 26100, 9457, "Pro", "11-24H2", "X64", EvidenceQuality.Measured),
            Targets: targets,
            SourceStatuses: new Dictionary<StartupSource, SourceStatus> { [StartupSource.RunKeyUser] = SourceStatus.Ok },
            Evidence: []);

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
