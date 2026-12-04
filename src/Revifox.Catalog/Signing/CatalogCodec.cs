using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace Revifox.Catalog;

/// <summary>
/// Canonical byte form of the signed documents, shared by the verifier (this assembly) and the offline signing tool.
/// Canonical = exactly what the source-generated serializer writes: UTF-8, no BOM, compact, members in declaration order, enums by
/// name, lowercase hex. The verifier parses a file and re-serializes it; a file that differs by even one byte (whitespace, BOM, member
/// order, duplicate or unknown members, upper-case hex, integer enums) is rejected, never normalised.
///
/// CRYPTO DECISION: ECDSA P-256 with SHA-256, signatures in IEEE P1363 form (fixed 64 bytes), public keys as DER SubjectPublicKeyInfo.
/// .NET 10 has no Ed25519 in System.Security.Cryptography (checked: only ML-DSA / ECDSA / RSA families exist), and ML-DSA needs a very
/// recent OS crypto provider. ECDSA P-256 is in-box on every supported Windows (CNG), needs no package, and is Native-AOT safe.
/// ECDSA signatures are randomised and malleable ((r,s) and (r,n-s) both verify), so nothing here uses a signature as an identity:
/// replay detection hashes the canonical payload instead.
/// </summary>
public static class CatalogCodec
{
    public static byte[] PayloadBytes(KeyList p) => JsonSerializer.SerializeToUtf8Bytes(p, SignedJsonContext.Default.KeyList);
    public static byte[] PayloadBytes(Manifest p) => JsonSerializer.SerializeToUtf8Bytes(p, SignedJsonContext.Default.Manifest);
    public static byte[] PayloadBytes(Timestamp p) => JsonSerializer.SerializeToUtf8Bytes(p, SignedJsonContext.Default.Timestamp);
    public static byte[] PayloadBytes(RevocationList p) => JsonSerializer.SerializeToUtf8Bytes(p, SignedJsonContext.Default.RevocationList);

    /// <summary>The signed file: the payload plus the signing key id and the signature over <c>PayloadBytes(payload)</c>.</summary>
    public static byte[] Envelope(KeyList p, string keyId, byte[] signature) =>
        JsonSerializer.SerializeToUtf8Bytes(new Signed<KeyList> { KeyId = keyId, Signature = Hex.Encode(signature), Payload = p }, SignedJsonContext.Default.SignedKeyList);

    public static byte[] Envelope(Manifest p, string keyId, byte[] signature) =>
        JsonSerializer.SerializeToUtf8Bytes(new Signed<Manifest> { KeyId = keyId, Signature = Hex.Encode(signature), Payload = p }, SignedJsonContext.Default.SignedManifest);

    public static byte[] Envelope(Timestamp p, string keyId, byte[] signature) =>
        JsonSerializer.SerializeToUtf8Bytes(new Signed<Timestamp> { KeyId = keyId, Signature = Hex.Encode(signature), Payload = p }, SignedJsonContext.Default.SignedTimestamp);

    public static byte[] Envelope(RevocationList p, string keyId, byte[] signature) =>
        JsonSerializer.SerializeToUtf8Bytes(new Signed<RevocationList> { KeyId = keyId, Signature = Hex.Encode(signature), Payload = p }, SignedJsonContext.Default.SignedRevocationList);

    /// <summary>Lowercase hex SHA-256 of a DER SubjectPublicKeyInfo: the id every document uses for a key.</summary>
    public static string KeyId(ReadOnlySpan<byte> publicKeySpki) => Hex.Encode(SHA256.HashData(publicKeySpki));

    /// <summary>Lowercase hex SHA-256 of the canonical manifest payload; stable across re-signing (signatures are randomised).</summary>
    public static string ContentHash(Manifest manifest) => Hex.Encode(SHA256.HashData(PayloadBytes(manifest)));

    public static string ContentHash(RevocationList list) => Hex.Encode(SHA256.HashData(PayloadBytes(list)));

    /// <summary>Strictly decodes a signed revocation file (no signature check). For tooling that needs the version.</summary>
    public static bool TryDecodeRevocations(byte[] document, out Signed<RevocationList>? doc) =>
        TryOpen(document, SignedJsonContext.Default.SignedRevocationList, SignedJsonContext.Default.RevocationList, out doc, out _, out _);

    /// <summary>Strictly decodes a signed key-list file (no signature check). For verifiers sharing the pinned-root trust chain.</summary>
    public static bool TryDecodeKeyList(byte[] document, out Signed<KeyList>? doc) =>
        TryOpen(document, SignedJsonContext.Default.SignedKeyList, SignedJsonContext.Default.KeyList, out doc, out _, out _);

    /// <summary>Strictly decodes a signed manifest file (no signature check). For tooling that needs the payload, e.g. to sign a timestamp.</summary>
    public static bool TryDecodeManifest(byte[] document, out Signed<Manifest>? doc) =>
        TryOpen(document, SignedJsonContext.Default.SignedManifest, SignedJsonContext.Default.Manifest, out doc, out _, out _);

    /// <summary>Parse, require canonical bytes, and return the canonical payload bytes the signature covers.</summary>
    internal static bool TryOpen<T>(byte[] file, JsonTypeInfo<Signed<T>> envelopeInfo, JsonTypeInfo<T> payloadInfo,
        out Signed<T>? doc, out byte[] payloadBytes, out VerificationReason reason)
    {
        doc = null;
        payloadBytes = [];
        try
        {
            doc = JsonSerializer.Deserialize(file, envelopeInfo);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            reason = VerificationReason.Malformed;
            return false;
        }
        if (doc is null || doc.Payload is null)
        {
            reason = VerificationReason.Malformed;
            return false;
        }
        if (!JsonSerializer.SerializeToUtf8Bytes(doc, envelopeInfo).AsSpan().SequenceEqual(file))
        {
            reason = VerificationReason.NonCanonical;
            return false;
        }
        payloadBytes = JsonSerializer.SerializeToUtf8Bytes(doc.Payload, payloadInfo);
        reason = VerificationReason.None;
        return true;
    }
}

internal static class Hex
{
    public static string Encode(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    /// <summary>Strict: even length, lowercase hex digits only (so a decoded value has exactly one text form).</summary>
    public static bool TryDecode(string s, out byte[] bytes)
    {
        bytes = [];
        if (s.Length == 0 || s.Length % 2 != 0) return false;
        foreach (var c in s)
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f'))) return false;
        bytes = Convert.FromHexString(s);
        return true;
    }
}
