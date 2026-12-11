using System.Threading.Channels;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Framing;
using Revifox.Ipc.Server;

namespace Revifox.Ipc.Tests;

/// <summary>One end of an in-memory duplex stream with real async reads and cancellation (anonymous pipes cannot cancel a blocked read).</summary>
internal sealed class MemoryEnd : Stream
{
    private readonly Channel<byte[]> _in;
    private readonly Channel<byte[]> _out;
    private byte[] _current = [];
    private int _pos;

    private MemoryEnd(Channel<byte[]> input, Channel<byte[]> output) { _in = input; _out = output; }

    public static (MemoryEnd Server, MemoryEnd Client) Pair()
    {
        var a = Channel.CreateUnbounded<byte[]>();
        var b = Channel.CreateUnbounded<byte[]>();
        return (new MemoryEnd(a, b), new MemoryEnd(b, a));
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        while (_pos >= _current.Length)
        {
            if (!await _in.Reader.WaitToReadAsync(ct).ConfigureAwait(false)) return 0;
            if (_in.Reader.TryRead(out var next)) { _current = next; _pos = 0; }
        }
        var n = Math.Min(buffer.Length, _current.Length - _pos);
        _current.AsMemory(_pos, n).CopyTo(buffer);
        _pos += n;
        return n;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
    {
        if (!_out.Writer.TryWrite(buffer.ToArray())) throw new IOException("closed");
        return ValueTask.CompletedTask;
    }

    /// <summary>Half-close: the other side reads EOF after the buffered bytes.</summary>
    public void CloseWrite() => _out.Writer.TryComplete();

    protected override void Dispose(bool disposing) { if (disposing) _out.Writer.TryComplete(); base.Dispose(disposing); }

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Flush() { }
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>A handler that records every call and lets a test script the behaviour. It also checks the session never hands it an unvalidated request.</summary>
internal sealed class FakeHandler : IRequestHandler
{
    public int Applies, Undos, Statuses, Cancels, Plans;
    public int ShapeViolations;
    public Func<ApplyBatchBody, CancellationToken, ApplyBatchReply>? OnApply;
    public Func<CancelBody, CancelReply>? OnCancel;

    public static ApplyBatchReply EmptyReply(string batchId) => new()
    {
        BatchId = batchId, DryRun = true, ModeReason = "dry-run", Entries = [], PreflightIssues = [], Halted = false,
    };

    public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct)
    {
        Interlocked.Increment(ref Applies);
        if (RequestValidator.ValidateApply(body) is not null) Interlocked.Increment(ref ShapeViolations);
        return OnApply is null ? EmptyReply(body.BatchId) : OnApply(body, ct);
    }

    public ApplyBatchReply PlanBatch(ApplyBatchBody body, CancellationToken ct)
    {
        Interlocked.Increment(ref Plans);
        if (RequestValidator.ValidateApply(body) is not null) Interlocked.Increment(ref ShapeViolations);
        return EmptyReply(body.BatchId);
    }

    public UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct)
    {
        Interlocked.Increment(ref Undos);
        if (!RequestValidator.IsChangeId(body.ChangeId)) Interlocked.Increment(ref ShapeViolations);
        return new UndoChangeReply { ChangeId = body.ChangeId, Verdict = WireUndoVerdict.NotUndoable, DryRun = true, WorldChanged = false, State = WireChangeState.Planned, Explanation = "fake" };
    }

    public StatusReply GetStatus(GetStatusBody body)
    {
        Interlocked.Increment(ref Statuses);
        if (body.BatchId is not null && !RequestValidator.IsBatchId(body.BatchId)) Interlocked.Increment(ref ShapeViolations);
        return new StatusReply { ProtocolVersion = 1, DryRun = true, Changes = [], Truncated = false };
    }

    public CancelReply Cancel(CancelBody body)
    {
        Interlocked.Increment(ref Cancels);
        if (!RequestValidator.IsBatchId(body.BatchId)) Interlocked.Increment(ref ShapeViolations);
        return OnCancel is null ? new CancelReply { Outcome = CancelOutcome.NothingToCancel } : OnCancel(body);
    }

    public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct)
    {
        if (RequestValidator.ValidatePlanSafeFixes(body) is not null) Interlocked.Increment(ref ShapeViolations);
        return new PlanSafeFixesReply
        {
            BatchId = body.BatchId,
            DryRun = true,
            ModeReason = "dry-run",
            ManagedPcBanner = false,
            HealthyPcRuleApplied = body.ActionableMetrics.Count == 0,
            Summary = body.ActionableMetrics.Count == 0 ? "healthy" : "safe plan",
            Recommended = [],
            Plan = null,
        };
    }
}

/// <summary>Runs a server session over a memory stream and speaks the protocol (or deliberately violates it) from the client side.</summary>
internal sealed class Harness : IAsyncDisposable
{
    public static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    private readonly CancellationTokenSource _cts = new();
    public MemoryEnd Client { get; private init; } = null!;
    public Task<SessionEnd> Server { get; private init; } = null!;
    public string Nonce { get; private set; } = "";
    public long Seq;

    public static async Task<Harness> StartAsync(IRequestHandler handler, SessionOptions? options = null, bool hello = true)
    {
        var (server, client) = MemoryEnd.Pair();
        var h = new Harness { Client = client, Server = Task.Run(() => IpcSession.RunAsync(server, handler, options, CancellationToken.None)) };
        var challenge = await h.ReadAsync();
        Assert.Equal(ReplyKind.Challenge, challenge.Kind);
        h.Nonce = challenge.Challenge!.Nonce;
        if (hello)
        {
            await h.SendAsync(h.Req(RequestKind.Hello, r => r with { Hello = new HelloBody { ProtocolVersion = IpcLimits.ProtocolVersion } }));
            Assert.Equal(ReplyKind.HelloAck, (await h.ReadAsync()).Kind);
        }
        return h;
    }

    public IpcRequest Req(RequestKind kind, Func<IpcRequest, IpcRequest> fill) => fill(new IpcRequest { Kind = kind, Seq = ++Seq, Nonce = Nonce });

    public IpcRequest Status() => Req(RequestKind.GetStatus, r => r with { GetStatus = new GetStatusBody() });

    public static ApplyBatchBody Batch(string id = "b1", params string[] entries) =>
        new() { BatchId = id, EntryIds = entries.Length == 0 ? ["entry-a"] : entries, ApprovedEntryIds = [], Parameters = [] };

    public Task SendAsync(IpcRequest r) => FrameCodec.WriteAsync(Client, IpcJson.Serialize(r), IpcLimits.MaxRequestBytes, CancellationToken.None);

    public Task SendJsonAsync(string json) => FrameCodec.WriteAsync(Client, System.Text.Encoding.UTF8.GetBytes(json), IpcLimits.MaxRequestBytes, CancellationToken.None);

    public async Task<IpcReply> ReadAsync()
    {
        var frame = await FrameCodec.ReadAsync(Client, IpcLimits.MaxReplyBytes, Wait, Wait, CancellationToken.None) ?? throw new EndOfStreamException("server closed");
        Assert.True(IpcJson.TryParseReply(frame, out var reply));
        return reply!;
    }

    /// <summary>The next frame, or null when the server closed the connection.</summary>
    public async Task<IpcReply?> TryReadAsync()
    {
        var frame = await FrameCodec.ReadAsync(Client, IpcLimits.MaxReplyBytes, Wait, Wait, CancellationToken.None);
        return frame is not null && IpcJson.TryParseReply(frame, out var reply) ? reply : null;
    }

    public async Task<SessionEnd> EndAsync()
    {
        Client.CloseWrite();
        var done = await Task.WhenAny(Server, Task.Delay(Wait));
        Assert.Same(Server, done);
        return await Server;
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Dispose();
        Client.Dispose();
        await Task.WhenAny(Server, Task.Delay(Wait));
    }
}
