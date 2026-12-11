using System.Numerics;
using System.Security.Cryptography;
using static Revifox.Catalog.Tests.Spec;

namespace Revifox.Catalog.Tests;

/// <summary>Cryptographic corner cases: signature malleability, algorithm and key-type confusion, signature encodings, trailing-newline regex anchors.</summary>
public sealed class AdversarialTests : IDisposable
{
    private readonly Pki _k = new();

    public void Dispose() => _k.Dispose();

    private VerificationResult V(CatalogBundle b, VerifierState? s = null) =>
        CatalogVerifier.Verify(b, s ?? VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(T0), Engine, _k.RootPub);

    private static readonly BigInteger N = BigInteger.Parse("0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", System.Globalization.NumberStyles.HexNumber);

    private static byte[] SigOf(byte[] manifestFile)
    {
        Assert.True(CatalogCodec.TryDecodeManifest(manifestFile, out var d));
        return Convert.FromHexString(d!.Signature);
    }

    private static byte[] WithSignature(byte[] manifestFile, byte[] sig)
    {
        Assert.True(CatalogCodec.TryDecodeManifest(manifestFile, out var d));
        return CatalogCodec.Envelope(d!.Payload, d.KeyId, sig);
    }

    private static CatalogBundle WithManifest(CatalogBundle b, byte[] m) => b with { Manifest = m };

    [Fact]
    public void A_malleated_high_s_signature_still_verifies_and_changes_nothing_that_matters()
    {
        var b = new Spec(_k).Build();
        var sig = SigOf(b.Manifest);
        var s = new BigInteger(sig.AsSpan(32), isUnsigned: true, isBigEndian: true);
        var flipped = new byte[64];
        sig.AsSpan(0, 32).CopyTo(flipped);
        ((N - s) % N).ToByteArray(isUnsigned: true, isBigEndian: true).CopyTo(flipped.AsSpan(64 - (N - s).GetByteCount(isUnsigned: true)));
        Assert.NotEqual(sig, flipped);
        var malleated = WithManifest(b, WithSignature(b.Manifest, flipped));
        var r1 = V(b);
        var r2 = V(malleated);
        Assert.True(r1.IsAccepted);
        Assert.True(r2.IsAccepted); // ECDSA malleability is real; the design never keys anything on a signature,
        Assert.Equal(r1.NewState, r2.NewState); // so the replay/downgrade identity (canonical payload hash) is identical
        Assert.Equal(VerificationStatus.Accepted, V(malleated, r1.NewState).Status);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(63)]
    [InlineData(65)]
    [InlineData(72)] // a DER-sized signature
    public void Signatures_of_the_wrong_length_are_bad_signatures(int len)
    {
        var b = new Spec(_k).Build();
        var good = SigOf(b.Manifest);
        var sig = new byte[len];
        good.AsSpan(0, Math.Min(len, 64)).CopyTo(sig);
        Assert.Equal(VerificationReason.BadSignature, V(WithManifest(b, WithSignature(b.Manifest, sig))).Reason);
    }

    [Fact]
    public void A_der_encoded_signature_is_rejected_even_when_cryptographically_valid()
    {
        var b = new Spec(_k).Build();
        Assert.True(CatalogCodec.TryDecodeManifest(b.Manifest, out var d));
        var der = _k.Cat.SignData(CatalogCodec.PayloadBytes(d!.Payload), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        Assert.Equal(VerificationReason.BadSignature, V(WithManifest(b, WithSignature(b.Manifest, der))).Reason);
    }

    [Fact]
    public void All_zero_and_all_ff_signatures_are_rejected()
    {
        var b = new Spec(_k).Build();
        foreach (var fill in new byte[] { 0x00, 0xFF })
            Assert.Equal(VerificationReason.BadSignature, V(WithManifest(b, WithSignature(b.Manifest, Enumerable.Repeat(fill, 64).ToArray()))).Reason);
    }

    [Fact]
    public void A_signature_over_a_different_document_type_with_the_same_key_does_not_transfer()
    {
        // a timestamp signature pasted onto the manifest envelope (same key, valid signature, wrong payload)
        var b = new Spec(_k).Build();
        Assert.True(CatalogCodec.TryDecodeManifest(b.Manifest, out var m));
        var ts = new Timestamp { ManifestVersion = 1, ManifestSha256 = new string('a', 64), RevocationsVersion = 0, IssuedAt = 1, Expires = 2 };
        var tsSig = Sign(_k.Cat, CatalogCodec.PayloadBytes(ts));
        Assert.Equal(VerificationReason.BadSignature, V(WithManifest(b, CatalogCodec.Envelope(m!.Payload, m.KeyId, tsSig))).Reason);
    }

    [Fact]
    public void An_rsa_key_named_as_the_catalog_key_is_malformed_not_a_crash()
    {
        using var rsa = RSA.Create(2048);
        var spki = rsa.ExportSubjectPublicKeyInfo();
        var s = new Spec(_k) { EditKeyList = kl => kl with { CatalogKeyId = CatalogCodec.KeyId(spki), CatalogPublicKey = Convert.ToHexStringLower(spki) } };
        Assert.Equal(VerificationReason.Malformed, V(s.Build()).Reason);
    }

    [Fact]
    public void A_pinned_root_that_is_not_p256_is_a_programmer_error()
    {
        using var rsa = RSA.Create(2048);
        var b = new Spec(_k).Build();
        Assert.Throws<ArgumentException>(() => CatalogVerifier.Verify(b, VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(T0), Engine, rsa.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void A_public_key_with_trailing_bytes_is_malformed()
    {
        var spki = _k.CatPub;
        var padded = Convert.ToHexStringLower([.. spki, 0x00]);
        var s = new Spec(_k) { EditKeyList = kl => kl with { CatalogPublicKey = padded, CatalogKeyId = CatalogCodec.KeyId([.. spki, 0x00]) } };
        Assert.Equal(VerificationReason.Malformed, V(s.Build()).Reason);
    }

    [Fact]
    public void An_artifact_name_with_a_trailing_newline_is_rejected()
    {
        var s = new Spec(_k);
        s.EditManifest = m => m with { Artifacts = [.. m.Artifacts, new ManifestArtifact { Name = "notes.txt\n", Sha256 = new string('0', 64) }] };
        s.ExtraArtifacts["notes.txt\n"] = [];
        Assert.Equal(VerificationReason.Malformed, V(s.Build()).Reason);
    }

    [Theory]
    [InlineData("con")]
    [InlineData("nul.txt")]
    [InlineData("a b")]
    [InlineData("a:b")]
    [InlineData("a*")]
    [InlineData("é")]
    [InlineData("a.")]
    public void Names_windows_would_alias_or_reinterpret_are_rejected_or_harmless(string name)
    {
        // device names pass the name check on purpose (the store prefixes every artifact file, so "artifact.con" is an ordinary file);
        // everything with a separator, stream colon, wildcard, space, non-ASCII or trailing dot must be rejected.
        var s = new Spec(_k);
        s.ExtraArtifacts[name] = [1];
        var r = V(s.Build());
        if (name is "con" or "nul.txt") Assert.True(r.IsAccepted);
        else Assert.Equal(VerificationReason.Malformed, r.Reason);
    }

    [Fact]
    public void An_engine_version_with_a_trailing_newline_is_a_programmer_error()
    {
        var b = new Spec(_k).Build();
        Assert.Throws<ArgumentException>(() => CatalogVerifier.Verify(b, VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(T0), "1.2.0\n", _k.RootPub));
    }

    [Fact]
    public void A_manifest_min_engine_version_with_a_trailing_newline_is_malformed()
    {
        var s = new Spec(_k);
        s.Cat = s.Cat with { MinEngineVersion = "1.0.0\n" };
        Assert.Equal(VerificationReason.Malformed, V(s.Build()).Reason);
    }

    [Fact]
    public void A_revocation_id_with_a_trailing_newline_is_rejected()
    {
        var s = new Spec(_k) { Rev = Revoke(1, ("some-entry\n", RevocationAction.StopOffering)) };
        Assert.Equal(VerificationReason.Malformed, V(s.Build()).Reason);
    }
}
