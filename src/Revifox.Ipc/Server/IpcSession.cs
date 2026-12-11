using System.Security.Cryptography;
using System.Text;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Framing;

namespace Revifox.Ipc.Server;

/// <summary>
/// What the engine does for each request kind. Implemented by the engine (RequestHandler). A handler rejects with
/// <see cref="RequestRejectedException"/>; any other exception becomes a generic Internal error (its message never reaches the wire).
/// </summary>
public interface IRequestHandler
{
    ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct);
    UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct);
    StatusReply GetStatus(GetStatusBody body);
    CancelReply Cancel(CancelBody body);
    PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct);

    /// <summary>Plans an <see cref="ApplyBatchBody"/> in forced dry-run; never executes. Fails closed for handlers that do not implement it.</summary>
    ApplyBatchReply PlanBatch(ApplyBatchBody body, CancellationToken ct) => throw new RequestRejectedException(ErrorCode.Malformed);

    /// <summary>Previews reverting all eligible journaled changes in forced dry-run.</summary>
    RevertAllReply PlanRevertAll(RevertAllBody body, CancellationToken ct) => throw new RequestRejectedException(ErrorCode.Malformed);

    /// <summary>Reverts all eligible journaled changes (live only when the engine is live).</summary>
    RevertAllReply RevertAll(RevertAllBody body, CancellationToken ct) => throw new RequestRejectedException(ErrorCode.Malformed);

    /// <summary>Marks a conflicted change as kept (live only when the engine is live).</summary>
    UndoChangeReply KeepCurrent(KeepCurrentBody body, CancellationToken ct) => throw new RequestRejectedException(ErrorCode.Malformed);

    /// <summary>Previews undoing one run.</summary>
    RevertAllReply PlanUndoRun(UndoRunBody body, CancellationToken ct) => throw new RequestRejectedException(ErrorCode.Malformed);

    /// <summary>Undoes one run as previewed (live only when the engine is live).</summary>
    RevertAllReply UndoRun(UndoRunBody body, CancellationToken ct) => throw new RequestRejectedException(ErrorCode.Malformed);

    /// <summary>Hands newly signed catalog freshness metadata to the engine, which verifies it against its pinned root and stored high-water marks.</summary>
    RefreshCatalogReply RefreshCatalog(RefreshCatalogBody body, CancellationToken ct) => throw new RequestRejectedException(ErrorCode.Malformed);
}

public sealed class RequestRejectedException(ErrorCode code) : Exception("Request rejected: " + code)
{
    public ErrorCode Code { get; } = code;
}

public sealed record SessionOptions
{
    /// <summary>Wait for the next request while nothing is running; the connection closes after this.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromMinutes(2);
    /// <summary>Time the client has to send its Hello after connecting.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Time a frame has to arrive in full once its first byte is in (slow-loris bound).</summary>
    public TimeSpan FrameTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Every received frame counts, valid or not.</summary>
    public int MaxRequests { get; init; } = 64;
    public int MaxRequestBytes { get; init; } = IpcLimits.MaxRequestBytes;
    public int MaxReplyBytes { get; init; } = IpcLimits.MaxReplyBytes;
}

public enum SessionEnd { ClientClosed, Idle, HandshakeTimeout, BadFrame, Malformed, Unauthenticated, Replay, RequestCap, Aborted }

/// <summary>
/// One authenticated connection. The caller (pipe user, session, image, signature) was verified before this runs; this adds the
/// protocol-level defences:
/// <list type="bullet">
/// <item>the server speaks first with a random 256-bit challenge nonce; every frame must echo it (a recorded session replayed on a new connection fails),
/// and carries a strictly increasing sequence number (a replay inside a connection fails);</item>
/// <item>the first request must be Hello with the right protocol version;</item>
/// <item>one request in flight: a second Apply/Undo/Status while one runs gets Busy (only Cancel is accepted meanwhile);</item>
/// <item>per-connection cap on received frames, an idle timeout, a handshake timeout and a per-frame timeout;</item>
/// <item>frame size is bounded before allocation, JSON is strict (see <see cref="IpcJson"/>), then <see cref="RequestValidator"/> checks every id;</item>
/// <item>every refusal is a closed <see cref="ErrorCode"/>; nothing the client sent is echoed, protocol violations close the connection.</item>
/// </list>
/// </summary>
/// <summary>Authenticated per-connection context bound by <see cref="IpcSession"/> before dispatching any requests.</summary>
public sealed record IpcConnectionContext(string ConnectionNonce, CallerIdentity? Caller);

/// <summary>Optional connection-context receiver implemented by privileged request handlers so plans bind the real connection nonce and OS-authenticated caller.</summary>
public interface IConnectionSessionBinder
{
    void BindConnection(IpcConnectionContext context);
    void ClearConnection();
}

public static class IpcSession
{
    public static async Task<SessionEnd> RunAsync(Stream stream, IRequestHandler handler, SessionOptions? options, CancellationToken ct, CallerIdentity? caller = null)
    {
        options ??= new SessionOptions();
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(IpcLimits.NonceBytes));
        var nonceUtf8 = Encoding.UTF8.GetBytes(nonce);
        var writeLock = new SemaphoreSlim(1, 1);
        var busy = 0;
        Task? inflight = null;
        // Request cancellation follows the connection, not just the host: a lost client must not leave consent pending.
        using var connection = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var sessionBinder = handler as IConnectionSessionBinder;
        sessionBinder?.BindConnection(new IpcConnectionContext(nonce, caller));

        async Task SendAsync(IpcReply reply)
        {
            var bytes = IpcJson.Serialize(reply);
            if (bytes.Length > options.MaxReplyBytes) bytes = IpcJson.Serialize(Error(ErrorCode.Internal, reply.Seq));
            await writeLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try { await FrameCodec.WriteAsync(stream, bytes, options.MaxReplyBytes, ct).ConfigureAwait(false); }
            finally { writeLock.Release(); }
        }

        async Task TrySendAsync(IpcReply reply)
        {
            try { await SendAsync(reply).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or FrameException or InvalidOperationException) { /* peer is gone */ }
        }

        async Task HandleAsync(IpcRequest req)
        {
            var ct = connection.Token;
            IpcReply reply;
            try
            {
                reply = req.Kind switch
                {
                    RequestKind.ApplyBatch => new IpcReply { Kind = ReplyKind.ApplyBatch, Seq = req.Seq, ApplyBatch = handler.ApplyBatch(req.ApplyBatch!, ct) },
                    RequestKind.UndoChange => new IpcReply { Kind = ReplyKind.UndoChange, Seq = req.Seq, UndoChange = handler.UndoChange(req.UndoChange!, ct) },
                    RequestKind.GetStatus => new IpcReply { Kind = ReplyKind.Status, Seq = req.Seq, Status = handler.GetStatus(req.GetStatus!) },
                    RequestKind.PlanSafeFixes => new IpcReply { Kind = ReplyKind.PlanSafeFixes, Seq = req.Seq, PlanSafeFixes = handler.PlanSafeFixes(req.PlanSafeFixes!, ct) },
                    RequestKind.PlanBatch => new IpcReply { Kind = ReplyKind.PlanBatch, Seq = req.Seq, PlanBatch = handler.PlanBatch(req.PlanBatch!, ct) },
                    RequestKind.PlanRevertAll => new IpcReply { Kind = ReplyKind.PlanRevertAll, Seq = req.Seq, PlanRevertAll = handler.PlanRevertAll(req.PlanRevertAll!, ct) },
                    RequestKind.RevertAll => new IpcReply { Kind = ReplyKind.RevertAll, Seq = req.Seq, RevertAll = handler.RevertAll(req.RevertAll!, ct) },
                    RequestKind.KeepCurrent => new IpcReply { Kind = ReplyKind.KeepCurrent, Seq = req.Seq, KeepCurrent = handler.KeepCurrent(req.KeepCurrent!, ct) },
                    RequestKind.PlanUndoRun => new IpcReply { Kind = ReplyKind.PlanUndoRun, Seq = req.Seq, PlanUndoRun = handler.PlanUndoRun(req.PlanUndoRun!, ct) },
                    RequestKind.UndoRun => new IpcReply { Kind = ReplyKind.UndoRun, Seq = req.Seq, UndoRun = handler.UndoRun(req.UndoRun!, ct) },
                    RequestKind.RefreshCatalog => new IpcReply { Kind = ReplyKind.RefreshCatalog, Seq = req.Seq, RefreshCatalog = handler.RefreshCatalog(req.RefreshCatalog!, ct) },
                    _ => Error(ErrorCode.Malformed, req.Seq),
                };
            }
            catch (RequestRejectedException r) { reply = Error(r.Code, req.Seq); }
            catch (OperationCanceledException) { reply = Error(ErrorCode.Cancelled, req.Seq); }
            catch (Exception) { reply = Error(ErrorCode.Internal, req.Seq); }   // details stay in the engine; the message is never sent
            Volatile.Write(ref busy, 0);   // before the reply: the client's next request must not see a stale "busy"
            await TrySendAsync(reply).ConfigureAwait(false);
        }

        try
        {
            await TrySendAsync(new IpcReply
            {
                Kind = ReplyKind.Challenge, Seq = 0,
                Challenge = new ChallengeBody { ProtocolVersion = IpcLimits.ProtocolVersion, Nonce = nonce, MaxRequestBytes = options.MaxRequestBytes },
            }).ConfigureAwait(false);

            long expectedSeq = 1;
            var received = 0;
            var helloDone = false;
            while (true)
            {
                byte[]? frame;
                try
                {
                    frame = await FrameCodec.ReadAsync(stream, options.MaxRequestBytes, helloDone ? options.IdleTimeout : options.HandshakeTimeout, options.FrameTimeout, ct).ConfigureAwait(false);
                }
                catch (FrameException fe) when (fe.Error == FrameError.Idle && Volatile.Read(ref busy) == 1) { continue; }   // the client is waiting for us, not idle
                catch (FrameException fe)
                {
                    if (fe.Error == FrameError.Idle) return helloDone ? SessionEnd.Idle : SessionEnd.HandshakeTimeout;
                    await TrySendAsync(Error(ErrorCode.Malformed, 0)).ConfigureAwait(false);
                    return SessionEnd.BadFrame;
                }

                if (frame is null) return SessionEnd.ClientClosed;
                if (++received > options.MaxRequests) { await TrySendAsync(Error(ErrorCode.RateLimited, 0)).ConfigureAwait(false); return SessionEnd.RequestCap; }
                if (!IpcJson.TryParseRequest(frame, out var req)) { await TrySendAsync(Error(ErrorCode.Malformed, 0)).ConfigureAwait(false); return SessionEnd.Malformed; }

                // Authenticate first: nothing else about the frame is looked at until the nonce matches.
                if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(req.Nonce), nonceUtf8))
                { await TrySendAsync(Error(ErrorCode.Unauthenticated, 0)).ConfigureAwait(false); return SessionEnd.Unauthenticated; }
                if (req.Seq != expectedSeq) { await TrySendAsync(Error(ErrorCode.Replay, 0)).ConfigureAwait(false); return SessionEnd.Replay; }
                expectedSeq++;

                var invalid = RequestValidator.Validate(req);
                if (invalid == ErrorCode.Malformed) { await TrySendAsync(Error(ErrorCode.Malformed, req.Seq)).ConfigureAwait(false); return SessionEnd.Malformed; }
                if (!helloDone)
                {
                    if (req.Kind != RequestKind.Hello) { await TrySendAsync(Error(ErrorCode.Unauthenticated, req.Seq)).ConfigureAwait(false); return SessionEnd.Unauthenticated; }
                    helloDone = true;
                    await TrySendAsync(new IpcReply { Kind = ReplyKind.HelloAck, Seq = req.Seq }).ConfigureAwait(false);
                    continue;
                }
                if (req.Kind == RequestKind.Hello) { await TrySendAsync(Error(ErrorCode.Malformed, req.Seq)).ConfigureAwait(false); return SessionEnd.Malformed; }
                if (invalid is { } code) { await TrySendAsync(Error(code, req.Seq)).ConfigureAwait(false); continue; }

                if (req.Kind == RequestKind.Cancel)
                {
                    IpcReply reply;
                    try { reply = new IpcReply { Kind = ReplyKind.Cancel, Seq = req.Seq, Cancel = handler.Cancel(req.Cancel!) }; }
                    catch (RequestRejectedException r) { reply = Error(r.Code, req.Seq); }
                    catch (Exception) { reply = Error(ErrorCode.Internal, req.Seq); }
                    await TrySendAsync(reply).ConfigureAwait(false);
                    continue;
                }

                if (Interlocked.CompareExchange(ref busy, 1, 0) != 0) { await TrySendAsync(Error(ErrorCode.Busy, req.Seq)).ConfigureAwait(false); continue; }
                inflight = Task.Run(() => HandleAsync(req), CancellationToken.None);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { return SessionEnd.Aborted; }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { return SessionEnd.ClientClosed; }
        finally
        {
            // Signal first, then wait: work that has not crossed its commit boundary stops; work that has runs to its journalled end.
            try { connection.Cancel(); } catch (ObjectDisposedException) { }
            if (inflight is not null) { try { await inflight.ConfigureAwait(false); } catch (Exception) { /* HandleAsync never throws; belt and braces */ } }
            sessionBinder?.ClearConnection();
        }
    }

    private static IpcReply Error(ErrorCode code, long seq) => new() { Kind = ReplyKind.Error, Seq = seq, Error = code };
}
