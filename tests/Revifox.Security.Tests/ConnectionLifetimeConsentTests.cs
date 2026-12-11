using System.IO.Pipes;
using System.Runtime.Versioning;
using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Framing;
using Revifox.Ipc.Server;

namespace Revifox.Security.Tests;

/// <summary>
/// the request is bound to the connection. A client that disappears (real pipe close, not a hand-fired token) or
/// explicitly cancels while protected approval is pending must dismiss the approval and consume no receipt; work that has already
/// crossed the commit boundary still runs to its journalled end.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ConnectionLifetimeConsentTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "revifox-i4-" + Guid.NewGuid().ToString("N"));
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
    private const string Setting = "visual-effects.transparency";

    public ConnectionLifetimeConsentTests() => Directory.CreateDirectory(_root);
    public void Dispose() { try { Directory.Delete(_root, true); } catch { /* best effort */ } }

    private sealed class Gate(Func<AuthorizedPlanV1, CancellationToken, ProtectedConsentReceipt> approve) : IProtectedConsentGate
    {
        public readonly ManualResetEventSlim Entered = new(false);
        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct) { Entered.Set(); return approve(plan, ct); }
    }

    private sealed class Clear : IPreflight { public PreflightResult Check(PreflightRequest r) => new(true, true, true, true, []); }

    private static CatalogEntry Entry() => new()
    {
        Id = "disable-transparency", Title = "Disable transparency", Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible,
        TargetPublisher = TargetPublisher.Microsoft, OemRole = OemRole.None, Explanation = "Test",
        Compatibility = new Compatibility { FeatureVersions = ["11-25H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
        Validation = [new ValidationRecord { FeatureVersion = "11-25H2", Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
        DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = "11-25H2", Build = 26200 }],
        Operations = [new SetRegistryValue { Setting = new EngineTargetId(Setting), Value = 0 }, new SetRegistryValue { Setting = new EngineTargetId(Setting), Value = 1 }],
        Detect = [new SetRegistryValue { Setting = new EngineTargetId(Setting), Value = 0 }],
        Apply = [new SetRegistryValue { Setting = new EngineTargetId(Setting), Value = 0 }],
        Verify = [new SetRegistryValue { Setting = new EngineTargetId(Setting), Value = 0 }],
        Undo = [new SetRegistryValue { Setting = new EngineTargetId(Setting), Value = 1 }],
    };

    private sealed record Rig(RequestHandler Handler, ChangeJournal Journal, FakeSystemAdapter Adapter, string Digest);

    private Rig NewRig(Gate gate)
    {
        var dir = new AdminDataDirectory(Path.Combine(_root, Guid.NewGuid().ToString("N")), enforceAdminAcl: false);
        var journal = dir.OpenAuthenticatedJournal();
        var adapter = new FakeSystemAdapter();
        adapter.SeedRegistry(Setting, 1);
        var catalog = new InMemoryEngineCatalog([Entry()]);
        EngineIpcSettings Settings(IProtectedConsentGate? g) => new()
        {
            FeatureVersion = "11-25H2",
            Pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new Revifox.Core.ManagedPcAssessment(Revifox.Core.ManagedPcState.Unmanaged, [])),
            DryRun = false, ExplicitOptIn = true, RequireProtectedConsent = true, ConsentGate = g,
            ConnectionNonce = "nonce-conn-1234", RequesterSid = "S-1-5-21-1000-1001", RequesterLogonId = "00000000000abcde", RequesterSessionId = 2,
            TargetAccountSid = "MACHINE", ElevatedActorSid = "S-1-5-21-1000-500", ReleaseEpoch = 3, CatalogEpoch = 2, PolicyEpoch = 1,
            Clock = () => Now, NextTransactionId = () => "tx-lifetime-001",
        };
        var preview = new RequestHandler(journal, adapter, adapter, new Clear(), catalog, Settings(null));
        var digest = Assert.Single(preview.PlanBatch(new ApplyBatchBody { BatchId = "plan-1", EntryIds = ["disable-transparency"], ApprovedEntryIds = [], Parameters = [] }, CancellationToken.None).Entries).Digest!;
        return new Rig(new RequestHandler(journal, adapter, adapter, new Clear(), catalog, Settings(gate)), journal, adapter, digest);
    }

    private static IpcRequest Req(long seq, string nonce, RequestKind kind, Func<IpcRequest, IpcRequest> fill) => fill(new IpcRequest { Kind = kind, Seq = seq, Nonce = nonce });

    private static async Task<IpcReply> ReadAsync(Stream s)
    {
        var frame = await FrameCodec.ReadAsync(s, IpcLimits.MaxReplyBytes, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10), CancellationToken.None) ?? throw new EndOfStreamException();
        Assert.True(IpcJson.TryParseReply(frame, out var reply));
        return reply!;
    }

    private static Task Send(Stream s, IpcRequest r) => FrameCodec.WriteAsync(s, IpcJson.Serialize(r), IpcLimits.MaxRequestBytes, CancellationToken.None);

    /// <summary>A real named-pipe connection: handshake done, ApplyBatch sent, not yet answered.</summary>
    private static async Task<(NamedPipeClientStream Client, Task<SessionEnd> Server, string Nonce)> ConnectAndApplyAsync(Rig rig, CancellationToken stop)
    {
        var name = "revifox-i4-" + Guid.NewGuid().ToString("N");
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var run = Task.Run(async () => { await server.WaitForConnectionAsync(stop); return await IpcSession.RunAsync(server, rig.Handler, null, stop); }, stop);
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(5000, stop);
        var nonce = (await ReadAsync(client)).Challenge!.Nonce;
        await Send(client, Req(1, nonce, RequestKind.Hello, r => r with { Hello = new HelloBody { ProtocolVersion = IpcLimits.ProtocolVersion } }));
        Assert.Equal(ReplyKind.HelloAck, (await ReadAsync(client)).Kind);
        await Send(client, Req(2, nonce, RequestKind.ApplyBatch, r => r with
        {
            ApplyBatch = new ApplyBatchBody
            {
                BatchId = "apply-1", EntryIds = ["disable-transparency"], ApprovedEntryIds = ["disable-transparency"], Parameters = [],
                PreviewDigests = [new EntryDigest { EntryId = "disable-transparency", Digest = rig.Digest }],
            },
        }));
        return (client, run, nonce);
    }

    [Fact]
    public async Task Closing_the_pipe_while_consent_is_pending_dismisses_it_and_a_late_Approve_consumes_nothing()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var dismissed = false;
        var gate = new Gate((plan, ct) =>
        {
            // The dialog polls this token; a human who clicks Approve in the instant before it is dismissed still gets here.
            dismissed = ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(10));
            return ProtectedConsentReceipt.Approve(plan, Now);
        });
        var rig = NewRig(gate);
        var (client, server, _) = await ConnectAndApplyAsync(rig, stop.Token);

        Assert.True(gate.Entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        client.Dispose();   // the actual transport goes away

        Assert.Equal(SessionEnd.ClientClosed, await server);
        Assert.True(dismissed, "the pending approval must be dismissed when the connection drops");
        Assert.False(rig.Journal.IsTransactionConsumed("tx-lifetime-001", out _));
        Assert.Equal(0, rig.Adapter.CallCount(AdapterCall.Apply));
        Assert.Empty(rig.Journal.Changes());
        Assert.Equal(Vocabulary.Dword(1), rig.Adapter.Detect(Entry().Apply[0]).Value);
    }

    [Fact]
    public async Task An_explicit_Cancel_before_the_write_dismisses_consent_and_consumes_nothing()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var dismissed = false;
        var gate = new Gate((plan, ct) => { dismissed = ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(10)); return ProtectedConsentReceipt.Approve(plan, Now); });
        var rig = NewRig(gate);
        var (client, server, nonce) = await ConnectAndApplyAsync(rig, stop.Token);
        Assert.True(gate.Entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        await Send(client, Req(3, nonce, RequestKind.Cancel, r => r with { Cancel = new CancelBody { BatchId = "apply-1" } }));
        var replies = new List<IpcReply> { await ReadAsync(client), await ReadAsync(client) };

        Assert.Contains(replies, r => r is { Kind: ReplyKind.Cancel, Cancel.Outcome: CancelOutcome.Cancelled });
        Assert.Contains(replies, r => r is { Kind: ReplyKind.Error, Error: ErrorCode.Cancelled });
        Assert.True(dismissed);
        Assert.False(rig.Journal.IsTransactionConsumed("tx-lifetime-001", out _));
        Assert.Equal(0, rig.Adapter.CallCount(AdapterCall.Apply));
        client.Dispose();
        await server;
    }

    [Fact]
    public async Task A_connection_lost_after_the_write_started_still_ends_with_a_journalled_verified_change()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var gate = new Gate((plan, _) => ProtectedConsentReceipt.Approve(plan, Now));
        var rig = NewRig(gate);
        var (client, server, _) = await ConnectAndApplyAsync(rig, stop.Token);
        // The first adapter Apply is the commit boundary: the client leaves exactly here, and the session sees EOF before the write returns.
        rig.Adapter.ChangeBefore(AdapterCall.Apply, 1, _ => { client.Dispose(); Thread.Sleep(750); });

        Assert.Equal(SessionEnd.ClientClosed, await server);
        Assert.True(rig.Journal.IsTransactionConsumed("tx-lifetime-001", out _));
        Assert.Equal(1, rig.Adapter.CallCount(AdapterCall.Apply));
        Assert.Equal(ChangeState.Verified, Assert.Single(rig.Journal.Changes()).State);
        Assert.Equal(Vocabulary.Dword(0), rig.Adapter.Detect(Entry().Apply[0]).Value);
    }
}
