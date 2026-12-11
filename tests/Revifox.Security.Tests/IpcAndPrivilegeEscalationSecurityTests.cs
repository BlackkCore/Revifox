using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Security.Tests;

/// <summary>
/// Spec — Privilege escalation / UAC boundaries, IPC authentication &amp; authorization, DoS rejection cap,
/// unauthorized engine operations, catalog security lint, and two-user account isolation.
/// </summary>
public sealed class IpcAndPrivilegeEscalationSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-sec-ipc-" + Guid.NewGuid().ToString("N"));

    public IpcAndPrivilegeEscalationSecurityTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private sealed class TempDir(string root) : IEngineDataDirectory
    {
        public string GetFilePath(string fileName)
        {
            Directory.CreateDirectory(root);
            return Path.Combine(root, fileName);
        }
    }

    private sealed class StubHandler : IRequestHandler
    {
        public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct) => throw new NotImplementedException();
        public UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct) => throw new NotImplementedException();
        public StatusReply GetStatus(GetStatusBody body) => new() { ProtocolVersion = IpcLimits.ProtocolVersion, DryRun = true, Changes = [], Truncated = false };
        public CancelReply Cancel(CancelBody body) => new() { Outcome = CancelOutcome.NothingToCancel };
        public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct) => throw new NotImplementedException();
    }

    private sealed class FixedIdentity(CallerIdentity? id) : ICallerIdentityProvider
    {
        public CallerIdentity? Identify(NamedPipeServerStream connected) => id;
    }

    [Fact]
    public async Task Pipe_server_enforces_consecutive_rejection_cap_against_same_user_flood_dos()
    {
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var pipeName = "revifox-sec-cap-" + Guid.NewGuid().ToString("N");
        var options = new PipeServerOptions
        {
            PipeName = pipeName,
            LaunchingUserSid = me,
            LaunchingSessionId = Process.GetCurrentProcess().SessionId,
            AllowedImageRoots = [@"C:\Program Files\Revifox"],
            ServerIdleTimeout = TimeSpan.FromSeconds(10),
            MaxConsecutiveRejections = 3,
        };

        var rejections = 0;
        var server = new NamedPipeIpcServer(
            options,
            new StubHandler(),
            new FixedIdentity(new CallerIdentity(1234, me, options.LaunchingSessionId, @"C:\Users\attacker\evil.exe")),
            new FailClosedSignatureVerifier());
        server.Rejected += _ => Interlocked.Increment(ref rejections);

        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverTask = Task.Run(async () =>
        {
            ready.SetResult();
            return await server.RunAsync(CancellationToken.None);
        });
        await ready.Task;

        var buf = new byte[16];
        for (var i = 0; i < 3; i++)
        {
            using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(5000, TestContext.Current.CancellationToken);
            // Wait for server to disconnect the rejected client before issuing the next probe.
            try { _ = await client.ReadAsync(buf, TestContext.Current.CancellationToken); }
            catch (IOException) { }
        }

        var ended = await serverTask.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Equal(ServerEnd.TooManyRejections, ended);
        Assert.Equal(3, rejections);
    }

    [Fact]
    public void Two_users_on_same_pc_cannot_cross_authenticate_ipc()
    {
        const string aliceSid = "S-1-5-21-100-200-300-1001";
        const string bobSid = "S-1-5-21-100-200-300-1002";
        const string installRoot = @"C:\Program Files\Revifox";

        var policy = new CallerPolicy(aliceSid, expectedSessionId: 1, [installRoot], new AlwaysSignedForPolicyTest());

        // Bob in same session from real install path -> WrongUser.
        Assert.Equal(CallerVerdict.WrongUser, policy.Check(new CallerIdentity(100, bobSid, 1, Path.Combine(installRoot, "Revifox.App.exe"))));

        // Alice in a different terminal session -> WrongSession.
        Assert.Equal(CallerVerdict.WrongSession, policy.Check(new CallerIdentity(101, aliceSid, 2, Path.Combine(installRoot, "Revifox.App.exe"))));

        // Alice in same session from real install path -> Allowed.
        Assert.Equal(CallerVerdict.Allowed, policy.Check(new CallerIdentity(102, aliceSid, 1, Path.Combine(installRoot, "Revifox.App.exe"))));
    }

    [Fact]
    public void Security_weakening_operations_and_unknown_ids_are_rejected_at_lint_and_ipc_boundaries()
    {
        // Security-weakening service target (WinDefend) rejected by linter and deny list.
        Assert.True(SecurityDenyList.IsProtected("WinDefend"));
        Assert.True(SecurityDenyList.IsProtected("mpssvc"));
        Assert.True(SecurityDenyList.IsProtected("wscsvc"));
        Assert.True(SecurityDenyList.IsProtected("Sense"));

        var evilOp = new SetServiceStartType { Service = new EngineTargetId("WinDefend"), StartType = ServiceStartType.Disabled };
        var evilEntry = new CatalogEntry
        {
            Id = "disable-defender",
            Title = "Disable Defender",
            Explanation = "Attempt to weaken security.",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft,
            OemRole = OemRole.None,
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
            Operations = [evilOp],
            Detect = [evilOp],
            Apply = [evilOp],
            Verify = [evilOp],
            Undo = [new SetServiceStartType { Service = new EngineTargetId("WinDefend"), StartType = ServiceStartType.Automatic }],
            Compatibility = new Compatibility
            {
                FeatureVersions = ["11-26H2"],
                Editions = [WindowsEdition.Pro],
                Architectures = [CpuArchitecture.X64],
            },
            Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Pro] }],
        };

        var findings = CatalogLinter.Lint(new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 1,
            Entries = [evilEntry],
        });
        Assert.Contains(findings, f => f.Severity == LintSeverity.Error);

        // InMemoryEngineCatalog refuses to load the security-weakening entry at all.
        var catalog = new InMemoryEngineCatalog([evilEntry]);
        Assert.Null(catalog.Find("disable-defender"));

        // IPC RequestHandler refuses unknown entry IDs.
        using var journal = ChangeJournal.Open(new TempDir(Path.Combine(_tempRoot, "ipc-reject")));
        var adapter = new FakeSystemAdapter();
        var preflight = new Preflight(new FixedSpace(100L * 1024 * 1024 * 1024), new FixedBattery());
        var handler = new RequestHandler(
            journal,
            adapter,
            adapter,
            preflight,
            catalog,
            new EngineIpcSettings
            {
                FeatureVersion = "11-26H2",
                Pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
                DryRun = true,
                ExplicitOptIn = false,
            });

        var ex = Assert.Throws<RequestRejectedException>(() => handler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "b-evil",
            EntryIds = ["disable-defender"],
            ApprovedEntryIds = ["disable-defender"],
            Parameters = [],
        }, CancellationToken.None));
        // Its only entry was refused, so there is no fix list at all.
        Assert.Equal(ErrorCode.CatalogRejected, ex.Code);
    }

    [Fact]
    public void Engine_has_no_cli_entry_point_and_defaults_strictly_to_dry_run()
    {
        // T18: no Program.Main / executable entry point in Revifox.Engine or Revifox.Engine.Windows.
        Assert.Null(typeof(Executor).Assembly.EntryPoint);
        Assert.Null(typeof(Revifox.Engine.Windows.WindowsSystemAdapter).Assembly.EntryPoint);

        // Default ExecutionOptions and EngineIpcSettings stay DryRun=true, ExplicitOptIn=false.
        var execOpts = new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
        };
        Assert.True(execOpts.DryRun);
        Assert.False(execOpts.ExplicitOptIn);

        var ipcSettings = new EngineIpcSettings
        {
            FeatureVersion = "11-26H2",
            Pc = execOpts.Pc,
        };
        Assert.True(ipcSettings.DryRun);
        Assert.False(ipcSettings.ExplicitOptIn);
        Assert.False(ipcSettings.LeavesDryRun);
    }

    private sealed class AlwaysSignedForPolicyTest : ISignatureVerifier
    {
        public bool IsSignedByUs(string imagePath) => true;
    }

    private sealed class FixedSpace(long bytes) : IFreeSpaceProbe
    {
        public long FreeBytes() => bytes;
    }

    private sealed class FixedBattery : IBatteryProbe
    {
        public BatteryStatus Read() => new(false, 100, true);
    }
}
