using System.Buffers.Binary;
using System.Text;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Ipc.Tests;

/// <summary>
/// Seeded, randomised hostile input against the whole server session (spec section 21: "malformed/oversized messages fuzzed").
/// Every case must end the session, within a deadline, without an unhandled exception, and the handler must only ever see requests that
/// pass the shape validator. The seed is fixed so a failure reproduces; the case number is in the assertion message.
/// </summary>
public class FuzzTests
{
    private const int Cases = 1200;
    private static readonly SessionOptions Options = new() { IdleTimeout = TimeSpan.FromSeconds(3), HandshakeTimeout = TimeSpan.FromSeconds(3), FrameTimeout = TimeSpan.FromSeconds(3) };

    private static string[] Corpus(string nonce, int seq) =>
    [
        """{"kind":"GetStatus","seq":@S,"nonce":"@N","getStatus":{"batchId":"b1"}}""".Replace("@N", nonce).Replace("@S", seq.ToString()),
        """{"kind":"ApplyBatch","seq":@S,"nonce":"@N","applyBatch":{"batchId":"b1","entryIds":["entry-a","entry-b"],"approvedEntryIds":["entry-a"],"parameters":[{"entryId":"entry-a","opIndex":0,"value":1}],"startupTargets":[{"entryId":"entry-a","token":"hkcu.foo-updater.0123456789ab"}]}}""".Replace("@N", nonce).Replace("@S", seq.ToString()),
        """{"kind":"UndoChange","seq":@S,"nonce":"@N","undoChange":{"changeId":"b1:0","restoreAnyway":false}}""".Replace("@N", nonce).Replace("@S", seq.ToString()),
        """{"kind":"Cancel","seq":@S,"nonce":"@N","cancel":{"batchId":"b1"}}""".Replace("@N", nonce).Replace("@S", seq.ToString()),
        """{"kind":"Hello","seq":@S,"nonce":"@N","hello":{"protocolVersion":1}}""".Replace("@N", nonce).Replace("@S", seq.ToString()),
    ];

    private static byte[] Frame(byte[] payload)
    {
        var f = new byte[4 + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(f, (uint)payload.Length);
        payload.CopyTo(f, 4);
        return f;
    }

    private static readonly string[] Junk =
    [
        "\"kind\":\"Format\"", "\"kind\":99", "\"seq\":-1", "\"seq\":1e999", "\"nonce\":\"\"", "\"x\":null", "\"extra\":{}", "\"applyBatch\":null,\"applyBatch\":{}",
        "\"entryIds\":[null]", "\"entryIds\":[\"../../windows\"]", "\"batchId\":\"C:\\\\x\"", "\"batchId\":\"a\\u0000b\"", "\"value\":4294967296", "\"opIndex\":-5",
        "\"restoreAnyway\":\"yes\"", "\"changeId\":\"x\"", "\"command\":\"powershell -enc AAAA\"",
        "\"token\":\"HKCU.FOO.0123456789AB\"", "\"token\":\"C:\\\\x\"", "\"token\":\"hkcu." + new string('a', 150) + ".0123456789ab\"",
        "\"startupTargets\":[{\"entryId\":\"entry-a\",\"token\":\"hkcu.x.0123456789ab\",\"name\":\"Foo\"}]", "\"startupTargets\":[null]",
"\"path\":\"\\\\\\\\server\\\\share\"",
    ];

    private static byte[] Mutate(Random rng, string nonce, int seq, out bool closeAfter)
    {
        closeAfter = true;
        var good = Encoding.UTF8.GetBytes(Corpus(nonce, seq)[rng.Next(5)]);
        switch (rng.Next(11))
        {
            case 0: { var b = new byte[rng.Next(1, 2000)]; rng.NextBytes(b); return Frame(b); }
            case 1: { var b = (byte[])good.Clone(); for (var i = rng.Next(1, 9); i > 0; i--) b[rng.Next(b.Length)] ^= (byte)(1 << rng.Next(8)); return Frame(b); }
            case 2: return Frame(good[..rng.Next(1, good.Length)]);                                                  // valid prefix as a complete (invalid) frame
            case 3: { var f = Frame(good); return f[..rng.Next(1, f.Length)]; }                                        // frame cut short, then EOF
            case 4: { var h = new byte[4]; rng.NextBytes(h); return h; }                                              // random length header, nothing else
            case 5: { var d = rng.Next(20, 4000); return Frame(Encoding.UTF8.GetBytes(rng.Next(2) == 0 ? new string('[', d) : string.Concat(Enumerable.Repeat("{\"a\":", d)))); }
            case 6: { var s = Encoding.UTF8.GetString(good); var at = s.LastIndexOf('}'); return Frame(Encoding.UTF8.GetBytes(s[..at] + "," + Junk[rng.Next(Junk.Length)] + s[at..])); }
            case 7: { var s = Encoding.UTF8.GetString(good); var at = s.IndexOf('{') + 1; return Frame(Encoding.UTF8.GetBytes(s[..at] + Junk[rng.Next(Junk.Length)] + "," + s[at..])); }
            case 8: { var f = Frame(good); var all = new List<byte>(); for (var i = rng.Next(2, 6); i > 0; i--) all.AddRange(f); return [.. all]; }   // back-to-back, repeated seq
            case 9: { var s = Encoding.UTF8.GetString(good).Replace("\"b1\"", "\"" + new string('a', rng.Next(60, 70)) + "\"").Replace("entry-a", new string('z', rng.Next(1, 90))); return Frame(Encoding.UTF8.GetBytes(s)); }
            default: { var b = new byte[rng.Next(0, 40)]; rng.NextBytes(b); var h = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(h, (uint)rng.Next(IpcLimits.MaxRequestBytes + 1, int.MaxValue)); return [.. h, .. b]; }   // oversized claim
        }
    }

    [Fact]
    public async Task Seeded_hostile_input_never_crashes_hangs_or_reaches_the_handler_unvalidated()
    {
        var rng = new Random(20261129);
        var handler = new FakeHandler();
        var ends = new Dictionary<SessionEnd, int>();
        for (var i = 0; i < Cases; i++)
        {
            var helloFirst = rng.Next(3) != 0;   // two thirds reach the post-handshake code paths
            var (server, client) = MemoryEnd.Pair();
            var run = Task.Run(() => IpcSession.RunAsync(server, handler, Options, CancellationToken.None));
            var challenge = await Read(client);
            var nonce = challenge.Challenge!.Nonce;
            long seq = 1;
            if (helloFirst)
            {
                await client.WriteAsync(Frame(Encoding.UTF8.GetBytes(Corpus(nonce, 1)[4])), TestContext.Current.CancellationToken);
                Assert.Equal(ReplyKind.HelloAck, (await Read(client)).Kind);
                seq = 2;
            }

            var bytes = Mutate(rng, nonce, (int)seq, out _);
            await client.WriteAsync(bytes, TestContext.Current.CancellationToken);
            client.CloseWrite();

            var done = await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(8), TestContext.Current.CancellationToken));
            Assert.True(ReferenceEquals(done, run), $"case {i}: session hung");
            var end = await run;                       // an unhandled exception would surface here
            ends[end] = ends.GetValueOrDefault(end) + 1;
            client.Dispose();
        }
        Assert.Equal(0, handler.ShapeViolations);
        Assert.True(ends.Count >= 3, "the fuzz corpus should exercise several different endings: " + string.Join(", ", ends));
    }

    private static async Task<IpcReply> Read(MemoryEnd client)
    {
        var frame = await Revifox.Ipc.Framing.FrameCodec.ReadAsync(client, IpcLimits.MaxReplyBytes, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.True(IpcJson.TryParseReply(frame!, out var reply));
        return reply!;
    }

    [Fact]
    public void Seeded_random_documents_never_make_the_parser_or_validator_throw()
    {
        var rng = new Random(7);
        var nonce = Convert.ToBase64String(new byte[32]);
        for (var i = 0; i < 3000; i++)
        {
            var good = Encoding.UTF8.GetBytes(Corpus(nonce, 1)[rng.Next(5)]);
            var doc = rng.Next(3) switch
            {
                0 => RandomBytes(rng, rng.Next(0, 300)),
                1 => Flip(rng, good),
                _ => good[..rng.Next(0, good.Length)],
            };
            if (IpcJson.TryParseRequest(doc, out var req)) _ = RequestValidator.Validate(req);   // may be true or false, must not throw
        }
    }

    private static byte[] RandomBytes(Random rng, int n) { var b = new byte[n]; rng.NextBytes(b); return b; }

    private static byte[] Flip(Random rng, byte[] src)
    {
        var b = (byte[])src.Clone();
        for (var i = rng.Next(1, 6); i > 0; i--) b[rng.Next(b.Length)] = (byte)rng.Next(256);
        return b;
    }
}
