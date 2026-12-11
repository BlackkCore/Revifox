using System.Text.Json.Nodes;
using static Revifox.Catalog.Tests.Spec;

namespace Revifox.Catalog.Tests;

/// <summary>Canonicalisation: a signed document that is not byte-for-byte what the serializer would write is rejected, never normalised.</summary>
public sealed class CanonicalTests : IDisposable
{
    private readonly Pki _k = new();

    public void Dispose() => _k.Dispose();

    private CatalogBundle Good() => new Spec(_k) { Rev = Revoke(1, ("disable-print-spooler", RevocationAction.StopOffering)) }.Build();

    private VerificationResult V(CatalogBundle b) =>
        CatalogVerifier.Verify(b, VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(T0), Engine, _k.RootPub);

    /// <summary>0 key list, 1 manifest, 2 timestamp, 3 revocations.</summary>
    private static byte[] Doc(CatalogBundle b, int i) => i switch { 0 => b.KeyList, 1 => b.Manifest, 2 => b.Timestamp!, _ => b.Revocations! };

    private static CatalogBundle With(CatalogBundle b, int i, byte[] bytes) => i switch
    {
        0 => b with { KeyList = bytes },
        1 => b with { Manifest = bytes },
        2 => b with { Timestamp = bytes },
        _ => b with { Revocations = bytes },
    };

    private static string Text(byte[] b) => System.Text.Encoding.UTF8.GetString(b);

    private void AssertRejected(CatalogBundle b, params VerificationReason[] allowed)
    {
        var r = V(b);
        Assert.Equal(VerificationStatus.Rejected, r.Status);
        Assert.Contains(r.Reason, allowed);
    }

    [Fact]
    public void The_untouched_bundle_is_accepted() => Assert.True(V(Good()).IsAccepted);

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Trailing_whitespace_is_non_canonical(int doc) =>
        AssertRejected(With(Good(), doc, [.. Doc(Good(), doc), (byte)'\n']), VerificationReason.NonCanonical);

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Pretty_printing_is_non_canonical(int doc)
    {
        var b = Good();
        var pretty = JsonNode.Parse(Doc(b, doc))!.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
        AssertRejected(With(b, doc, Utf8(pretty)), VerificationReason.NonCanonical);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void A_utf8_bom_is_rejected(int doc) =>
        AssertRejected(With(Good(), doc, [0xEF, 0xBB, 0xBF, .. Doc(Good(), doc)]), VerificationReason.NonCanonical, VerificationReason.Malformed);

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void A_duplicate_member_is_malformed(int doc)
    {
        var b = Good();
        var text = Text(Doc(b, doc));
        var dup = text.Replace("{\"keyId\"", "{\"keyId\":\"x\",\"keyId\"", StringComparison.Ordinal);
        Assert.NotEqual(text, dup);
        AssertRejected(With(b, doc, Utf8(dup)), VerificationReason.Malformed);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void An_unknown_member_is_malformed(int doc)
    {
        var b = Good();
        var text = Text(Doc(b, doc));
        var extra = text.Replace("{\"keyId\"", "{\"zzz\":1,\"keyId\"", StringComparison.Ordinal);
        Assert.NotEqual(text, extra);
        AssertRejected(With(b, doc, Utf8(extra)), VerificationReason.Malformed);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void An_unknown_member_inside_the_payload_is_malformed(int doc)
    {
        var b = Good();
        var text = Text(Doc(b, doc));
        var extra = text.Replace("\"payload\":{", "\"payload\":{\"zzz\":1,", StringComparison.Ordinal);
        Assert.NotEqual(text, extra);
        AssertRejected(With(b, doc, Utf8(extra)), VerificationReason.Malformed);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Reordered_members_are_non_canonical(int doc)
    {
        var b = Good();
        var obj = JsonNode.Parse(Doc(b, doc))!.AsObject();
        var id = obj["keyId"]!.DeepClone();
        obj.Remove("keyId");
        obj["keyId"] = id;
        AssertRejected(With(b, doc, Utf8(obj.ToJsonString())), VerificationReason.NonCanonical);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Upper_case_hex_is_rejected(int doc)
    {
        var b = Good();
        var obj = JsonNode.Parse(Doc(b, doc))!.AsObject();
        obj["signature"] = obj["signature"]!.GetValue<string>().ToUpperInvariant();
        AssertRejected(With(b, doc, Utf8(obj.ToJsonString())),
            VerificationReason.KeyListNotSignedByRoot, VerificationReason.BadSignature, VerificationReason.NonCanonical);
    }

    [Theory]
    [InlineData(0, "")]
    [InlineData(1, "")]
    [InlineData(2, "")]
    [InlineData(3, "")]
    [InlineData(0, "null")]
    [InlineData(1, "null")]
    [InlineData(2, "{}")]
    [InlineData(3, "[]")]
    [InlineData(0, "\"text\"")]
    [InlineData(1, "42")]
    public void Empty_null_and_wrong_shaped_documents_are_malformed(int doc, string content) =>
        AssertRejected(With(Good(), doc, Utf8(content)), VerificationReason.Malformed);

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Truncated_and_trailing_garbage_documents_are_malformed(int doc)
    {
        var b = Good();
        var bytes = Doc(b, doc);
        AssertRejected(With(b, doc, bytes[..(bytes.Length / 2)]), VerificationReason.Malformed);
        AssertRejected(With(b, doc, [.. bytes, (byte)'x']), VerificationReason.Malformed);
    }

    [Fact]
    public void Integer_enum_values_in_a_revocation_list_are_rejected()
    {
        var b = Good();
        var text = Text(b.Revocations!).Replace("\"Unsafe\"", "0", StringComparison.Ordinal);
        AssertRejected(With(b, 3, Utf8(text)), VerificationReason.Malformed);
    }

    [Fact]
    public void The_canonical_form_is_compact_utf8_without_bom_in_declaration_order()
    {
        var kl = new KeyList { Version = 1, CatalogKeyId = "ab", CatalogPublicKey = "cd", NotBefore = 5, Expires = 9 };
        Assert.Equal("{\"version\":1,\"catalogKeyId\":\"ab\",\"catalogPublicKey\":\"cd\",\"notBefore\":5,\"expires\":9}", Text(CatalogCodec.PayloadBytes(kl)));
        var env = CatalogCodec.Envelope(kl, "id", [1, 2]);
        Assert.NotEqual(0xEF, env[0]);
        Assert.StartsWith("{\"keyId\":\"id\",\"signature\":\"0102\",\"payload\":{", Text(env), StringComparison.Ordinal);
    }

    [Fact]
    public void Content_hash_is_stable_across_re_signing()
    {
        var a = new Spec(_k).Build();
        var b = new Spec(_k).Build();
        Assert.NotEqual(a.Manifest, b.Manifest); // ECDSA is randomised
        var m = new Manifest { Version = 1, SchemaVersion = 1, MinEngineVersion = "1.0.0", Artifacts = [new ManifestArtifact { Name = "catalog.json", Sha256 = new string('a', 64) }] };
        Assert.Equal(CatalogCodec.ContentHash(m), CatalogCodec.ContentHash(m with { }));
    }
}
