using System.Buffers.Binary;
using System.IO.Compression;
using System.Text.Json;

namespace Revifox.Setup;

/// <summary>What the setup file carries: [program][five release files][five 64-bit lengths][magic]. Written by tools\packaging\pack-setup.ps1.</summary>
internal static class Package
{
    public static readonly string[] Names = ["Revifox.NativeInstall.exe", "checkpoint.json", "release.json", "inner-manifest.json", "payload.rvfx"];

    private static ReadOnlySpan<byte> Magic => "RVFXSET1"u8;

    /// <summary>Where each carried file sits, or null for a program that carries none (the copy kept for uninstalling).</summary>
    public static (long Offset, long Length)[]? Read(Stream image)
    {
        var trailer = new byte[Names.Length * 8 + 8];
        if (image.Length < trailer.Length) return null;
        image.Position = image.Length - trailer.Length;
        image.ReadExactly(trailer);
        if (!trailer.AsSpan(Names.Length * 8).SequenceEqual(Magic)) return null;
        var parts = new (long Offset, long Length)[Names.Length];
        var end = image.Length - trailer.Length;
        for (var i = Names.Length - 1; i >= 0; i--)
        {
            var length = BinaryPrimitives.ReadInt64LittleEndian(trailer.AsSpan(i * 8));
            if (length <= 0 || length >= end) throw new InvalidDataException("The setup file is damaged. Download it again.");
            end -= length;
            parts[i] = (end, length);
        }
        return parts;
    }

    public static void Copy(Stream image, (long Offset, long Length) part, Stream output)
    {
        var buffer = new byte[64 * 1024];
        image.Position = part.Offset;
        for (var left = part.Length; left > 0;)
        {
            var chunk = buffer.AsSpan(0, (int)Math.Min(left, buffer.Length));
            image.ReadExactly(chunk);
            output.Write(chunk);
            left -= chunk.Length;
        }
    }

    /// <summary>The payload is carried gzipped.</summary>
    public static void Expand(Stream image, (long Offset, long Length) part, Stream output)
    {
        var packed = new MemoryStream();
        Copy(image, part, packed);
        packed.Position = 0;
        using var gzip = new GZipStream(packed, CompressionMode.Decompress);
        gzip.CopyTo(output);
    }

    /// <summary>A string or number inside a signed document's payload, only to choose between two copies or to name a version: the verifier checks the signature.</summary>
    public static string PayloadValue(byte[] document, string name)
    {
        try
        {
            using var json = JsonDocument.Parse(document);
            return json.RootElement.GetProperty("payload").GetProperty(name).ToString();
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException) { return ""; }
    }

    /// <summary>The carried checkpoint expires after at most 30 days, so a newer downloaded one wins.</summary>
    public static byte[] Newest(byte[] carried, byte[]? downloaded) =>
        downloaded is not null && Sequence(downloaded) > Sequence(carried) ? downloaded : carried;

    private static long Sequence(byte[] checkpoint) => long.TryParse(PayloadValue(checkpoint, "sequence"), out var value) ? value : -1;
}
