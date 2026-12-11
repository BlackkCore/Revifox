using System.Buffers.Binary;
using Revifox.Ipc.Framing;

namespace Revifox.Ipc.Tests;

public class FramingTests
{
    private static readonly TimeSpan T = TimeSpan.FromSeconds(5);

    private static Stream Bytes(params byte[] b) => new MemoryStream(b);

    private static byte[] WithHeader(uint length, byte[] payload)
    {
        var all = new byte[4 + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(all, length);
        payload.CopyTo(all, 4);
        return all;
    }

    private static Task<byte[]?> Read(Stream s, int max = 1024) => FrameCodec.ReadAsync(s, max, T, T, CancellationToken.None);

    /// <summary>Counts bytes handed out so a test can prove how much was read.</summary>
    private sealed class CountingStream(byte[] data) : MemoryStream(data)
    {
        public long Served;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            var t = base.ReadAsync(buffer, ct);
            Served += t.Result;
            return t;
        }
    }

    [Fact]
    public async Task A_frame_round_trips_and_clean_eof_is_null()
    {
        var ms = new MemoryStream();
        await FrameCodec.WriteAsync(ms, new byte[] { 1, 2, 3 }, 1024, CancellationToken.None);
        await FrameCodec.WriteAsync(ms, new byte[] { 9 }, 1024, CancellationToken.None);
        ms.Position = 0;
        Assert.Equal(new byte[] { 1, 2, 3 }, await Read(ms));
        Assert.Equal(new byte[] { 9 }, await Read(ms));
        Assert.Null(await Read(ms));
    }

    [Fact]
    public async Task An_oversized_length_is_rejected_before_anything_is_allocated_or_read()
    {
        // The header claims 2 GiB; the stream holds only a few bytes. A reader that allocated first would throw OutOfMemory or wait for 2 GiB.
        var s = new CountingStream(WithHeader(int.MaxValue, [1, 2, 3]));
        var e = await Assert.ThrowsAsync<FrameException>(() => Read(s, max: 1024));
        Assert.Equal(FrameError.TooLarge, e.Error);
        Assert.Equal(4, s.Served);   // exactly the header, none of the "payload"
    }

    [Theory]
    [InlineData(1025u)]
    [InlineData(0xFFFFFFFFu)]
    [InlineData(0x80000000u)]
    public async Task Lengths_over_the_maximum_including_negative_looking_ones_are_rejected(uint length)
    {
        var e = await Assert.ThrowsAsync<FrameException>(() => Read(Bytes(WithHeader(length, [])), 1024));
        Assert.Equal(FrameError.TooLarge, e.Error);
    }

    [Fact]
    public async Task The_maximum_itself_is_accepted_and_zero_is_not()
    {
        Assert.Equal(1024, (await Read(Bytes(WithHeader(1024, new byte[1024]))))!.Length);
        var e = await Assert.ThrowsAsync<FrameException>(() => Read(Bytes(WithHeader(0, []))));
        Assert.Equal(FrameError.Empty, e.Error);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task A_stream_that_ends_inside_the_header_is_truncated(int headerBytes)
    {
        var e = await Assert.ThrowsAsync<FrameException>(() => Read(Bytes(new byte[headerBytes])));
        Assert.Equal(FrameError.Truncated, e.Error);
    }

    [Fact]
    public async Task A_stream_that_ends_inside_the_payload_is_truncated()
    {
        var e = await Assert.ThrowsAsync<FrameException>(() => Read(Bytes(WithHeader(10, [1, 2, 3]))));
        Assert.Equal(FrameError.Truncated, e.Error);
    }

    [Fact]
    public async Task The_writer_refuses_empty_and_oversized_payloads()
    {
        var ms = new MemoryStream();
        Assert.Equal(FrameError.Empty, (await Assert.ThrowsAsync<FrameException>(() => FrameCodec.WriteAsync(ms, ReadOnlyMemory<byte>.Empty, 10, CancellationToken.None))).Error);
        Assert.Equal(FrameError.TooLarge, (await Assert.ThrowsAsync<FrameException>(() => FrameCodec.WriteAsync(ms, new byte[11], 10, CancellationToken.None))).Error);
        Assert.Equal(0, ms.Length);
    }

    [Fact]
    public async Task Waiting_for_a_first_byte_times_out_as_idle()
    {
        var (server, client) = MemoryEnd.Pair();
        using (server) using (client)
        {
            var e = await Assert.ThrowsAsync<FrameException>(() => FrameCodec.ReadAsync(server, 1024, TimeSpan.FromMilliseconds(150), T, CancellationToken.None));
            Assert.Equal(FrameError.Idle, e.Error);
        }
    }

    [Fact]
    public async Task A_frame_that_stalls_after_its_first_byte_times_out_as_slow()
    {
        var (server, client) = MemoryEnd.Pair();
        using (server) using (client)
        {
            await client.WriteAsync(new byte[] { 5, 0 }, TestContext.Current.CancellationToken);   // two of four header bytes, then nothing
            var e = await Assert.ThrowsAsync<FrameException>(() => FrameCodec.ReadAsync(server, 1024, T, TimeSpan.FromMilliseconds(200), CancellationToken.None));
            Assert.Equal(FrameError.SlowFrame, e.Error);
        }
    }

    [Fact]
    public async Task Caller_cancellation_is_not_mistaken_for_a_timeout()
    {
        var (server, client) = MemoryEnd.Pair();
        using (server) using (client)
        {
            using var cts = new CancellationTokenSource(100);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => FrameCodec.ReadAsync(server, 1024, T, T, cts.Token));
        }
    }
}
