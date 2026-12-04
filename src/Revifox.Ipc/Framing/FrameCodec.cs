using System.Buffers.Binary;

namespace Revifox.Ipc.Framing;

public enum FrameError { Empty, TooLarge, Truncated, Idle, SlowFrame }

/// <summary>A frame that cannot be read or written. Carries a closed <see cref="FrameError"/>, never wire content.</summary>
public sealed class FrameException(FrameError error) : Exception("Frame error: " + error)
{
    public FrameError Error { get; } = error;
}

/// <summary>
/// Length-prefixed framing: a 4-byte little-endian length, then exactly that many bytes. The length is checked against the hard maximum
/// BEFORE the payload buffer is allocated (a 4 GiB claim costs 4 bytes of reading, not 4 GiB of memory); zero is invalid; a stream that
/// ends inside the header or the payload is "truncated".
/// </summary>
public static class FrameCodec
{
    public const int HeaderBytes = 4;

    /// <summary>
    /// Reads one frame, or returns null on a clean end of stream before the first header byte.
    /// <paramref name="idle"/> bounds the wait for the first byte; <paramref name="frameTimeout"/> bounds the rest of the frame.
    /// </summary>
    public static async Task<byte[]?> ReadAsync(Stream stream, int maxBytes, TimeSpan idle, TimeSpan frameTimeout, CancellationToken ct)
    {
        var header = new byte[HeaderBytes];
        using (var idleCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            idleCts.CancelAfter(idle);
            int first;
            try { first = await stream.ReadAsync(header.AsMemory(0, 1), idleCts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new FrameException(FrameError.Idle); }
            if (first == 0) return null;
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(frameTimeout);
        try
        {
            await ReadExactAsync(stream, header.AsMemory(1), cts.Token).ConfigureAwait(false);
            var length = BinaryPrimitives.ReadUInt32LittleEndian(header);
            if (length == 0) throw new FrameException(FrameError.Empty);
            if (length > (uint)maxBytes) throw new FrameException(FrameError.TooLarge);   // rejected before any allocation
            var payload = new byte[length];
            await ReadExactAsync(stream, payload, cts.Token).ConfigureAwait(false);
            return payload;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new FrameException(FrameError.SlowFrame); }
    }

    private static async Task ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        while (!buffer.IsEmpty)
        {
            var n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (n == 0) throw new FrameException(FrameError.Truncated);
            buffer = buffer[n..];
        }
    }

    public static async Task WriteAsync(Stream stream, ReadOnlyMemory<byte> payload, int maxBytes, CancellationToken ct)
    {
        if (payload.Length == 0) throw new FrameException(FrameError.Empty);
        if (payload.Length > maxBytes) throw new FrameException(FrameError.TooLarge);
        var frame = new byte[HeaderBytes + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)payload.Length);
        payload.CopyTo(frame.AsMemory(HeaderBytes));
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);   // one write: header and payload never interleave
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }
}
