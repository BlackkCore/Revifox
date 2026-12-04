using Revifox.Ipc.Contracts;
using Revifox.Ipc.Framing;

namespace Revifox.Ipc.Client;

/// <summary>
/// Client side of the protocol, over any duplex stream (a NamedPipeClientStream in the app). Only the contracts and framing are used,
/// so the app can reference this namespace without any server code being in play.
/// </summary>
public sealed class IpcClientSession : IDisposable
{
    private readonly Stream _stream;
    private readonly string _nonce;
    private long _seq;

    private IpcClientSession(Stream stream, string nonce) { _stream = stream; _nonce = nonce; }

    /// <summary>Reads the server's challenge and answers it with the Hello. Throws <see cref="IpcClientException"/> if the engine refuses.</summary>
    public static async Task<IpcClientSession> ConnectAsync(Stream stream, CancellationToken ct)
    {
        var challenge = await ReadReplyAsync(stream, ct).ConfigureAwait(false);
        if (challenge.Kind != ReplyKind.Challenge || challenge.Challenge is null || !RequestValidator.IsNonce(challenge.Challenge.Nonce)
            || challenge.Challenge.ProtocolVersion != IpcLimits.ProtocolVersion)
            throw new IpcClientException(null);
        var session = new IpcClientSession(stream, challenge.Challenge.Nonce);
        var ack = await session.SendAsync(RequestKind.Hello, r => r with { Hello = new HelloBody { ProtocolVersion = IpcLimits.ProtocolVersion } }, ct).ConfigureAwait(false);
        if (ack.Kind != ReplyKind.HelloAck) throw new IpcClientException(ack.Error);
        return session;
    }

    public async Task<ApplyBatchReply> ApplyBatchAsync(ApplyBatchBody body, CancellationToken ct) =>
        (await SendAsync(RequestKind.ApplyBatch, r => r with { ApplyBatch = body }, ct).ConfigureAwait(false)).ApplyBatch ?? throw new IpcClientException(null);

    public async Task<UndoChangeReply> UndoChangeAsync(UndoChangeBody body, CancellationToken ct) =>
        (await SendAsync(RequestKind.UndoChange, r => r with { UndoChange = body }, ct).ConfigureAwait(false)).UndoChange ?? throw new IpcClientException(null);

    public async Task<StatusReply> GetStatusAsync(string? batchId, CancellationToken ct) =>
        (await SendAsync(RequestKind.GetStatus, r => r with { GetStatus = new GetStatusBody { BatchId = batchId } }, ct).ConfigureAwait(false)).Status ?? throw new IpcClientException(null);

    public async Task<CancelReply> CancelAsync(string batchId, CancellationToken ct) =>
        (await SendAsync(RequestKind.Cancel, r => r with { Cancel = new CancelBody { BatchId = batchId } }, ct).ConfigureAwait(false)).Cancel ?? throw new IpcClientException(null);

    public async Task<PlanSafeFixesReply> PlanSafeFixesAsync(PlanSafeFixesBody body, CancellationToken ct) =>
        (await SendAsync(RequestKind.PlanSafeFixes, r => r with { PlanSafeFixes = body }, ct).ConfigureAwait(false)).PlanSafeFixes ?? throw new IpcClientException(null);

    /// <summary>Preview of an apply batch: the engine always plans it in dry-run, even in a live session.</summary>
    public async Task<ApplyBatchReply> PlanBatchAsync(ApplyBatchBody body, CancellationToken ct) =>
        (await SendAsync(RequestKind.PlanBatch, r => r with { PlanBatch = body }, ct).ConfigureAwait(false)).PlanBatch ?? throw new IpcClientException(null);

    /// <summary>Dry-run preview of reverting every eligible applied change.</summary>
    public async Task<RevertAllReply> PlanRevertAllAsync(RevertAllBody body, CancellationToken ct) =>
        (await SendAsync(RequestKind.PlanRevertAll, r => r with { PlanRevertAll = body }, ct).ConfigureAwait(false)).PlanRevertAll ?? throw new IpcClientException(null);

    /// <summary>Reverts every eligible applied change (live only when the engine is live).</summary>
    public async Task<RevertAllReply> RevertAllAsync(RevertAllBody body, CancellationToken ct) =>
        (await SendAsync(RequestKind.RevertAll, r => r with { RevertAll = body }, ct).ConfigureAwait(false)).RevertAll ?? throw new IpcClientException(null);

    /// <summary>Marks a conflicted change as kept (live only when the engine is live).</summary>
    public async Task<UndoChangeReply> KeepCurrentAsync(KeepCurrentBody body, CancellationToken ct) =>
        (await SendAsync(RequestKind.KeepCurrent, r => r with { KeepCurrent = body }, ct).ConfigureAwait(false)).KeepCurrent ?? throw new IpcClientException(null);

    /// <summary>Sends a raw request frame and returns the raw reply; used by tests to speak out of protocol.</summary>
    internal async Task<IpcReply> SendAsync(RequestKind kind, Func<IpcRequest, IpcRequest> fill, CancellationToken ct)
    {
        var request = fill(new IpcRequest { Kind = kind, Seq = ++_seq, Nonce = _nonce });
        await FrameCodec.WriteAsync(_stream, IpcJson.Serialize(request), IpcLimits.MaxRequestBytes, ct).ConfigureAwait(false);
        var reply = await ReadReplyAsync(_stream, ct).ConfigureAwait(false);
        if (reply.Kind == ReplyKind.Error) throw new IpcClientException(reply.Error);
        return reply;
    }

    private static async Task<IpcReply> ReadReplyAsync(Stream stream, CancellationToken ct)
    {
        var frame = await FrameCodec.ReadAsync(stream, IpcLimits.MaxReplyBytes, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30), ct).ConfigureAwait(false)
            ?? throw new IpcClientException(null);
        return IpcJson.TryParseReply(frame, out var reply) ? reply : throw new IpcClientException(null);
    }

    public void Dispose() => _stream.Dispose();
}

/// <summary>The engine said no (or the connection was closed: <see cref="Code"/> is null).</summary>
public sealed class IpcClientException(ErrorCode? code) : Exception("The engine refused the request or closed the connection.")
{
    public ErrorCode? Code { get; } = code;
}
