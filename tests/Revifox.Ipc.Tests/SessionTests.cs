using System.Buffers.Binary;
using System.Text;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Framing;
using Revifox.Ipc.Server;

namespace Revifox.Ipc.Tests;

public class SessionTests
{
    private static readonly SessionOptions Fast = new() { IdleTimeout = TimeSpan.FromMilliseconds(250), HandshakeTimeout = TimeSpan.FromMilliseconds(250), FrameTimeout = TimeSpan.FromMilliseconds(250) };

    private static async Task<ErrorCode?> ErrorOf(Harness h) => (await h.ReadAsync()).Error;

    [Fact]
    public async Task Handshake_then_every_request_kind_is_served()
    {
        var handler = new FakeHandler();
        await using var h = await Harness.StartAsync(handler);

        await h.SendAsync(h.Status());
        var status = await h.ReadAsync();
        Assert.Equal(ReplyKind.Status, status.Kind);
        Assert.Equal(h.Seq, status.Seq);

        await h.SendAsync(h.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch() }));
        Assert.Equal(ReplyKind.ApplyBatch, (await h.ReadAsync()).Kind);

        await h.SendAsync(h.Req(RequestKind.UndoChange, r => r with { UndoChange = new UndoChangeBody { ChangeId = "b1:0", RestoreAnyway = false } }));
        Assert.Equal(ReplyKind.UndoChange, (await h.ReadAsync()).Kind);

        await h.SendAsync(h.Req(RequestKind.Cancel, r => r with { Cancel = new CancelBody { BatchId = "b1" } }));
        Assert.Equal(CancelOutcome.NothingToCancel, (await h.ReadAsync()).Cancel!.Outcome);

        Assert.Equal(SessionEnd.ClientClosed, await h.EndAsync());
        Assert.Equal((1, 1, 1, 1), (handler.Applies, handler.Undos, handler.Statuses, handler.Cancels));
    }

    [Fact]
    public async Task PlanBatch_is_dispatched_to_the_plan_handler_never_to_apply()
    {
        var handler = new FakeHandler();
        await using var h = await Harness.StartAsync(handler);
        await h.SendAsync(h.Req(RequestKind.PlanBatch, r => r with { PlanBatch = Harness.Batch("p1") }));
        var reply = await h.ReadAsync();
        Assert.Equal(ReplyKind.PlanBatch, reply.Kind);
        Assert.Equal("p1", reply.PlanBatch!.BatchId);
        Assert.Null(reply.ApplyBatch);
        Assert.Equal((1, 0), (handler.Plans, handler.Applies));

        // A PlanBatch with an ApplyBatch body (or vice versa) is malformed and closes the connection.
        await h.SendAsync(h.Req(RequestKind.PlanBatch, r => r with { ApplyBatch = Harness.Batch("p2") }));
        Assert.Equal(ErrorCode.Malformed, (await h.ReadAsync()).Error);
        Assert.Equal(SessionEnd.Malformed, await h.Server);
        Assert.Equal((1, 0), (handler.Plans, handler.Applies));
    }

    [Fact]
    public async Task A_handler_that_does_not_implement_PlanBatch_fails_closed()
    {
        await using var h = await Harness.StartAsync(new ApplyOnlyHandler());
        await h.SendAsync(h.Req(RequestKind.PlanBatch, r => r with { PlanBatch = Harness.Batch("p1") }));
        Assert.Equal(ErrorCode.Malformed, (await h.ReadAsync()).Error);
    }

    private sealed class ApplyOnlyHandler : IRequestHandler
    {
        public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct) => throw new InvalidOperationException("must not be called");
        public UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct) => throw new InvalidOperationException();
        public StatusReply GetStatus(GetStatusBody body) => throw new InvalidOperationException();
        public CancelReply Cancel(CancelBody body) => throw new InvalidOperationException();
        public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct) => throw new InvalidOperationException();
    }

    [Fact]
    public async Task The_server_speaks_first_with_a_fresh_random_nonce_per_connection()
    {
        await using var a = await Harness.StartAsync(new FakeHandler(), hello: false);
        await using var b = await Harness.StartAsync(new FakeHandler(), hello: false);
        Assert.True(RequestValidator.IsNonce(a.Nonce));
        Assert.NotEqual(a.Nonce, b.Nonce);
    }

    [Fact]
    public async Task A_wrong_nonce_is_refused_and_closes_the_connection()
    {
        var handler = new FakeHandler();
        await using var h = await Harness.StartAsync(handler);
        await h.SendAsync(h.Status() with { Nonce = Convert.ToBase64String(new byte[32]) });
        Assert.Equal(ErrorCode.Unauthenticated, await ErrorOf(h));
        Assert.Equal(SessionEnd.Unauthenticated, await h.Server);
        Assert.Equal(0, handler.Statuses);
    }

    [Fact]
    public async Task A_recorded_session_replayed_on_a_new_connection_fails_on_the_nonce()
    {
        // Record a complete, valid Hello + request from connection A ...
        var handler = new FakeHandler();
        await using var a = await Harness.StartAsync(handler);
        var recordedHello = IpcJson.Serialize(new IpcRequest { Kind = RequestKind.Hello, Seq = 1, Nonce = a.Nonce, Hello = new HelloBody { ProtocolVersion = IpcLimits.ProtocolVersion } });
        var recordedApply = IpcJson.Serialize(a.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch("batch-a") }));
        await FrameCodec.WriteAsync(a.Client, recordedApply, IpcLimits.MaxRequestBytes, CancellationToken.None);
        await a.ReadAsync();
        Assert.Equal(1, handler.Applies);

        // ... and replay it byte for byte on connection B.
        var replayHandler = new FakeHandler();
        await using var b = await Harness.StartAsync(replayHandler, hello: false);
        await FrameCodec.WriteAsync(b.Client, recordedHello, IpcLimits.MaxRequestBytes, CancellationToken.None);
        Assert.Equal(ErrorCode.Unauthenticated, await ErrorOf(b));
        Assert.Equal(SessionEnd.Unauthenticated, await b.Server);
        Assert.Equal(0, replayHandler.Applies);
    }

    [Fact]
    public async Task Replaying_a_request_inside_one_connection_fails_on_the_sequence_number()
    {
        var handler = new FakeHandler();
        await using var h = await Harness.StartAsync(handler);
        var apply = h.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch() });
        await h.SendAsync(apply);
        Assert.Equal(ReplyKind.ApplyBatch, (await h.ReadAsync()).Kind);
        await h.SendAsync(apply);   // identical frame again
        Assert.Equal(ErrorCode.Replay, await ErrorOf(h));
        Assert.Equal(SessionEnd.Replay, await h.Server);
        Assert.Equal(1, handler.Applies);
    }

    [Fact]
    public async Task A_skipped_sequence_number_is_refused()
    {
        await using var h = await Harness.StartAsync(new FakeHandler());
        h.Seq += 5;
        await h.SendAsync(h.Status());
        Assert.Equal(ErrorCode.Replay, await ErrorOf(h));
        Assert.Equal(SessionEnd.Replay, await h.Server);
    }

    [Fact]
    public async Task A_request_before_the_hello_is_refused()
    {
        var handler = new FakeHandler();
        await using var h = await Harness.StartAsync(handler, hello: false);
        await h.SendAsync(h.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch() }));
        Assert.Equal(ErrorCode.Unauthenticated, await ErrorOf(h));
        Assert.Equal(SessionEnd.Unauthenticated, await h.Server);
        Assert.Equal(0, handler.Applies);
    }

    [Fact]
    public async Task A_second_hello_and_a_wrong_protocol_version_are_refused()
    {
        await using (var h = await Harness.StartAsync(new FakeHandler()))
        {
            await h.SendAsync(h.Req(RequestKind.Hello, r => r with { Hello = new HelloBody { ProtocolVersion = IpcLimits.ProtocolVersion } }));
            Assert.Equal(ErrorCode.Malformed, await ErrorOf(h));
            Assert.Equal(SessionEnd.Malformed, await h.Server);
        }
        await using (var h = await Harness.StartAsync(new FakeHandler(), hello: false))
        {
            await h.SendAsync(h.Req(RequestKind.Hello, r => r with { Hello = new HelloBody { ProtocolVersion = 99 } }));
            Assert.Equal(ErrorCode.Malformed, await ErrorOf(h));
            Assert.Equal(SessionEnd.Malformed, await h.Server);
        }
    }

    [Fact]
    public async Task Garbage_json_unknown_members_and_bad_enums_close_the_connection_without_reaching_the_handler()
    {
        var handler = new FakeHandler();
        foreach (var junk in new[] { "not json", "{}", "[]", """{"kind":"Format","seq":2,"nonce":"x"}""", """{"kind":"GetStatus","seq":2,"nonce":"x","extra":1}""" })
        {
            await using var h = await Harness.StartAsync(handler);
            await h.SendJsonAsync(junk);
            Assert.Equal(ErrorCode.Malformed, await ErrorOf(h));
            Assert.Equal(SessionEnd.Malformed, await h.Server);
        }
        Assert.Equal(0, handler.Statuses + handler.Applies + handler.Undos + handler.Cancels);
    }

    [Fact]
    public async Task An_oversized_frame_is_refused_without_reading_it()
    {
        await using var h = await Harness.StartAsync(new FakeHandler());
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)IpcLimits.MaxRequestBytes + 1);
        await h.Client.WriteAsync(header, TestContext.Current.CancellationToken);   // header only; the payload never follows
        Assert.Equal(ErrorCode.Malformed, await ErrorOf(h));
        Assert.Equal(SessionEnd.BadFrame, await h.Server);
    }

    [Fact]
    public async Task A_truncated_frame_ends_the_session_cleanly()
    {
        var handler = new FakeHandler();
        await using var h = await Harness.StartAsync(handler);
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, 500);
        await h.Client.WriteAsync(header, TestContext.Current.CancellationToken);
        await h.Client.WriteAsync(new byte[10], TestContext.Current.CancellationToken);
        Assert.Equal(SessionEnd.BadFrame, await h.EndAsync());
        Assert.Equal(0, handler.Statuses);
    }

    [Fact]
    public async Task An_idle_connection_is_closed_after_the_idle_timeout()
    {
        await using var h = await Harness.StartAsync(new FakeHandler(), Fast);
        Assert.Equal(SessionEnd.Idle, await h.Server);
    }

    [Fact]
    public async Task A_client_that_never_says_hello_is_dropped_after_the_handshake_timeout()
    {
        await using var h = await Harness.StartAsync(new FakeHandler(), Fast, hello: false);
        Assert.Equal(SessionEnd.HandshakeTimeout, await h.Server);
    }

    [Fact]
    public async Task A_frame_that_stalls_mid_way_is_dropped_after_the_frame_timeout()
    {
        await using var h = await Harness.StartAsync(new FakeHandler(), Fast);
        await h.Client.WriteAsync(new byte[] { 40, 0 }, TestContext.Current.CancellationToken);
        Assert.Equal(SessionEnd.BadFrame, await h.Server);
    }

    [Fact]
    public async Task The_per_connection_request_cap_closes_the_connection()
    {
        var handler = new FakeHandler();
        await using var h = await Harness.StartAsync(handler, new SessionOptions { MaxRequests = 5 });   // the hello was request 1
        for (var i = 0; i < 4; i++)
        {
            await h.SendAsync(h.Status());
            Assert.Equal(ReplyKind.Status, (await h.ReadAsync()).Kind);
        }
        await h.SendAsync(h.Status());
        Assert.Equal(ErrorCode.RateLimited, await ErrorOf(h));
        Assert.Equal(SessionEnd.RequestCap, await h.Server);
        Assert.Equal(4, handler.Statuses);
    }

    [Fact]
    public async Task Only_one_request_runs_at_a_time_and_cancel_is_still_accepted()
    {
        using var release = new ManualResetEventSlim();
        using var started = new ManualResetEventSlim();
        var handler = new FakeHandler
        {
            OnApply = (b, _) => { started.Set(); release.Wait(Harness.Wait); return FakeHandler.EmptyReply(b.BatchId); },
            OnCancel = _ => new CancelReply { Outcome = CancelOutcome.TooLate },
        };
        await using var h = await Harness.StartAsync(handler);
        await h.SendAsync(h.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch("slow") }));
        Assert.True(started.Wait(Harness.Wait, TestContext.Current.CancellationToken));

        await h.SendAsync(h.Status());                                  // second request while the first runs
        Assert.Equal(ErrorCode.Busy, await ErrorOf(h));
        await h.SendAsync(h.Req(RequestKind.Cancel, r => r with { Cancel = new CancelBody { BatchId = "slow" } }));
        Assert.Equal(CancelOutcome.TooLate, (await h.ReadAsync()).Cancel!.Outcome);

        release.Set();
        Assert.Equal(ReplyKind.ApplyBatch, (await h.ReadAsync()).Kind);
        await h.SendAsync(h.Status());                                  // free again, no stale "busy"
        Assert.Equal(ReplyKind.Status, (await h.ReadAsync()).Kind);
        Assert.Equal(1, handler.Applies);
        Assert.Equal(0, handler.Statuses - 1);
    }

    [Fact]
    public async Task A_long_running_request_is_not_an_idle_connection()
    {
        using var release = new ManualResetEventSlim();
        var handler = new FakeHandler { OnApply = (b, _) => { release.Wait(Harness.Wait); return FakeHandler.EmptyReply(b.BatchId); } };
        await using var h = await Harness.StartAsync(handler, Fast);
        await h.SendAsync(h.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch() }));
        await Task.Delay(700, TestContext.Current.CancellationToken);   // well past the 250 ms idle timeout
        Assert.False(h.Server.IsCompleted);
        release.Set();
        Assert.Equal(ReplyKind.ApplyBatch, (await h.ReadAsync()).Kind);
    }

    [Fact]
    public async Task A_handler_rejection_is_a_closed_code_and_keeps_the_connection()
    {
        var handler = new FakeHandler { OnApply = (_, _) => throw new RequestRejectedException(ErrorCode.UnknownEntry) };
        await using var h = await Harness.StartAsync(handler);
        await h.SendAsync(h.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch() }));
        Assert.Equal(ErrorCode.UnknownEntry, await ErrorOf(h));
        await h.SendAsync(h.Status());
        Assert.Equal(ReplyKind.Status, (await h.ReadAsync()).Kind);
    }

    [Fact]
    public async Task A_handler_crash_becomes_Internal_and_its_message_never_reaches_the_wire()
    {
        const string secret = "SECRET-PATH-C:\\Windows\\System32\\config";
        var handler = new FakeHandler { OnApply = (_, _) => throw new InvalidOperationException(secret) };
        await using var h = await Harness.StartAsync(handler);
        await h.SendAsync(h.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch() }));
        var frame = await FrameCodec.ReadAsync(h.Client, IpcLimits.MaxReplyBytes, Harness.Wait, Harness.Wait, CancellationToken.None);
        var text = Encoding.UTF8.GetString(frame!);
        Assert.DoesNotContain("SECRET", text, StringComparison.Ordinal);
        Assert.True(IpcJson.TryParseReply(frame!, out var reply));
        Assert.Equal(ErrorCode.Internal, reply!.Error);
    }

    [Fact]
    public async Task Rejections_never_echo_attacker_controlled_text()
    {
        var evil = "evil-id-" + Guid.NewGuid().ToString("N");
        var handler = new FakeHandler();
        await using var h = await Harness.StartAsync(handler);
        // an invalid id inside an otherwise well-formed batch (shape rejection)
        await h.SendAsync(h.Req(RequestKind.ApplyBatch, r => r with
        {
            ApplyBatch = new ApplyBatchBody { BatchId = "ok", EntryIds = [evil + " ; calc.exe"], ApprovedEntryIds = [], Parameters = [] },
        }));
        var frame = await FrameCodec.ReadAsync(h.Client, IpcLimits.MaxReplyBytes, Harness.Wait, Harness.Wait, CancellationToken.None);
        Assert.DoesNotContain(evil, Encoding.UTF8.GetString(frame!), StringComparison.Ordinal);
        Assert.DoesNotContain("calc", Encoding.UTF8.GetString(frame!), StringComparison.Ordinal);
        Assert.Equal(0, handler.Applies);
    }

    [Fact]
    public async Task A_reply_larger_than_the_maximum_is_replaced_by_a_generic_error()
    {
        var handler = new FakeHandler { OnApply = (b, _) => FakeHandler.EmptyReply(b.BatchId) with { ModeReason = new string('x', 3000) } };
        await using var h = await Harness.StartAsync(handler, new SessionOptions { MaxReplyBytes = 2048 });
        await h.SendAsync(h.Req(RequestKind.ApplyBatch, r => r with { ApplyBatch = Harness.Batch() }));
        var frame = await FrameCodec.ReadAsync(h.Client, 2048, Harness.Wait, Harness.Wait, CancellationToken.None);
        Assert.True(IpcJson.TryParseReply(frame!, out var reply));
        Assert.Equal(ErrorCode.Internal, reply!.Error);
    }

    [Fact]
    public async Task Server_shutdown_ends_the_session_as_aborted()
    {
        var (server, client) = MemoryEnd.Pair();
        using var cts = new CancellationTokenSource();
        var run = Task.Run(() => IpcSession.RunAsync(server, new FakeHandler(), null, cts.Token));
        await cts.CancelAsync();
        Assert.Equal(SessionEnd.Aborted, await run);
        client.Dispose();
    }
}
