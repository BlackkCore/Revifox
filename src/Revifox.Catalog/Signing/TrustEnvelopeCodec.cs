using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;
using Revifox.Core;

namespace Revifox.Catalog;

public enum TrustVerificationError
{
    None,
    TooLarge,
    Malformed,
    NonCanonical,
    SchemaVersionMismatch,
    DocumentTypeMismatch,
    RoleMismatch,
    EnvironmentMismatch,
    ChannelMismatch,
    InvalidEpoch,
    InvalidKeyId,
    KeyNotAuthorized,
    KeyRevoked,
    BadSignature,
    NotYetValid,
    Expired,
    ClockSkewOrRollback,
    SequenceRollback,
    ReplayDifferentContent,
    InvalidPayload,
    DigestMismatch,
}

/// <summary>
/// Strict canonical JSON codec, domain-separated envelope wrapper and structural validator for v1.1.0 trust contracts.
/// Purely verification-side (zero signing or private-key APIs, zero reflection, Native AOT clean).
/// </summary>
public static partial class TrustEnvelopeCodec
{
    public const int MaxEnvelopeBytes = 512 * 1024;
    public const int MaxClosureMembers = 2048;
    public const int MaxApprovedVerifiers = 64;
    public const int MaxRevocationListEntries = 2048;
    public const long MaxArtifactBytes = 256L * 1024 * 1024;
    private const string DomainPrefix = "revifox-trust-v1";
    private const string RotationDomainPrefix = "revifox-trust-rotation-v1";
    private const string P256Oid = "1.2.840.10045.3.1.7";

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    [GeneratedRegex(@"^[a-f0-9]{64}\z")]
    private static partial Regex Sha256HexRegex();

    [GeneratedRegex(@"^[a-f0-9]{128}\z")]
    private static partial Regex SignatureHexRegex();

    [GeneratedRegex(@"^[a-f0-9]{7,64}\z")]
    private static partial Regex SourceRevisionRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z")]
    private static partial Regex SafeArtifactNameRegex();

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_-]{0,47}\z")]
    private static partial Regex FeatureNameRegex();

    public static byte[] PayloadBytes(TrustCheckpointV1 payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, TrustJsonContext.Default.TrustCheckpointV1);

    public static byte[] PayloadBytes(InnerPayloadManifestV1 payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, TrustJsonContext.Default.InnerPayloadManifestV1);

    public static byte[] PayloadBytes(OuterReleaseRecordV1 payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, TrustJsonContext.Default.OuterReleaseRecordV1);

    public static byte[] PayloadBytes(KeyList payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, SignedJsonContext.Default.KeyList);

    public static byte[] PayloadBytes(Manifest payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, SignedJsonContext.Default.Manifest);

    public static byte[] PayloadBytes(Timestamp payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, SignedJsonContext.Default.Timestamp);

    public static byte[] PayloadBytes(RevocationList payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, SignedJsonContext.Default.RevocationList);

    public static byte[] SerializeVerifierIdentity(VerifierIdentityV1 identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return JsonSerializer.SerializeToUtf8Bytes(identity, TrustJsonContext.Default.VerifierIdentityV1);
    }

    public static bool TryDecodeVerifierIdentity(byte[] bytes, out VerifierIdentityV1? identity, out TrustVerificationError error)
    {
        identity = null;
        if (bytes is null || bytes.Length == 0) { error = TrustVerificationError.Malformed; return false; }
        if (bytes.Length > MaxEnvelopeBytes) { error = TrustVerificationError.TooLarge; return false; }
        if (bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble)) { error = TrustVerificationError.NonCanonical; return false; }

        try
        {
            _ = StrictUtf8.GetString(bytes);
            identity = JsonSerializer.Deserialize(bytes, TrustJsonContext.Default.VerifierIdentityV1);
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException or NotSupportedException)
        {
            error = TrustVerificationError.Malformed;
            return false;
        }

        if (identity is null) { error = TrustVerificationError.Malformed; return false; }
        if (!JsonSerializer.SerializeToUtf8Bytes(identity, TrustJsonContext.Default.VerifierIdentityV1).AsSpan().SequenceEqual(bytes))
        {
            identity = null;
            error = TrustVerificationError.NonCanonical;
            return false;
        }
        if (!ValidateVerifierIdentity(identity, out _))
        {
            identity = null;
            error = TrustVerificationError.InvalidPayload;
            return false;
        }

        error = TrustVerificationError.None;
        return true;
    }

    /// <summary>Computes the canonical domain-separated bytes signed for a <see cref="SignedTrustEnvelopeV1{T}"/>.</summary>
    public static byte[] SigningInputBytes(
        TrustDocumentType documentType,
        TrustRole role,
        TrustEnvironment environment,
        string channel,
        long epoch,
        string keyId,
        ReadOnlySpan<byte> canonicalPayloadBytes)
    {
        var header = string.Create(
            CultureInfo.InvariantCulture,
            $"{DomainPrefix}\n{documentType}\n{role}\n{environment}\n{channel}\n{epoch}\n{keyId}\n");
        var headerBytes = StrictUtf8.GetBytes(header);
        var combined = new byte[headerBytes.Length + canonicalPayloadBytes.Length];
        Buffer.BlockCopy(headerBytes, 0, combined, 0, headerBytes.Length);
        canonicalPayloadBytes.CopyTo(combined.AsSpan(headerBytes.Length));
        return combined;
    }

    public static byte[] EnvelopeCheckpoint(TrustEnvironment environment, string channel, long epoch, string keyId, byte[] signature, TrustCheckpointV1 payload) =>
        BuildEnvelope(TrustDocumentType.CheckpointV1, TrustRole.Release, environment, channel, epoch, keyId, signature, payload, TrustJsonContext.Default.SignedTrustEnvelopeV1TrustCheckpointV1);

    public static byte[] EnvelopeInnerManifest(TrustEnvironment environment, string channel, long epoch, string keyId, byte[] signature, InnerPayloadManifestV1 payload) =>
        BuildEnvelope(TrustDocumentType.InnerPayloadManifestV1, TrustRole.Release, environment, channel, epoch, keyId, signature, payload, TrustJsonContext.Default.SignedTrustEnvelopeV1InnerPayloadManifestV1);

    public static byte[] EnvelopeOuterRecord(TrustEnvironment environment, string channel, long epoch, string keyId, byte[] signature, OuterReleaseRecordV1 payload) =>
        BuildEnvelope(TrustDocumentType.OuterReleaseRecordV1, TrustRole.Release, environment, channel, epoch, keyId, signature, payload, TrustJsonContext.Default.SignedTrustEnvelopeV1OuterReleaseRecordV1);

    public static byte[] EnvelopeCatalogKeyList(TrustEnvironment environment, string channel, long epoch, string keyId, byte[] signature, KeyList payload) =>
        BuildEnvelope(TrustDocumentType.CatalogKeyListV1, TrustRole.Catalog, environment, channel, epoch, keyId, signature, payload, TrustJsonContext.Default.SignedTrustEnvelopeV1KeyList);

    public static byte[] EnvelopeCatalogManifest(TrustEnvironment environment, string channel, long epoch, string keyId, byte[] signature, Manifest payload) =>
        BuildEnvelope(TrustDocumentType.CatalogManifestV1, TrustRole.Catalog, environment, channel, epoch, keyId, signature, payload, TrustJsonContext.Default.SignedTrustEnvelopeV1Manifest);

    public static byte[] EnvelopeCatalogTimestamp(TrustEnvironment environment, string channel, long epoch, string keyId, byte[] signature, Timestamp payload) =>
        BuildEnvelope(TrustDocumentType.CatalogTimestampV1, TrustRole.Catalog, environment, channel, epoch, keyId, signature, payload, TrustJsonContext.Default.SignedTrustEnvelopeV1Timestamp);

    public static byte[] EnvelopeCatalogRevocations(TrustEnvironment environment, string channel, long epoch, string keyId, byte[] signature, RevocationList payload) =>
        BuildEnvelope(TrustDocumentType.CatalogRevocationsV1, TrustRole.Catalog, environment, channel, epoch, keyId, signature, payload, TrustJsonContext.Default.SignedTrustEnvelopeV1RevocationList);

    public static bool TryOpenCheckpoint(
        byte[] document, TrustEnvironment expectedEnvironment, string expectedChannel,
        out SignedTrustEnvelopeV1<TrustCheckpointV1>? envelope, out byte[] signingInput, out TrustVerificationError error) =>
        TryOpenCore(document, TrustDocumentType.CheckpointV1, TrustRole.Release, expectedEnvironment, expectedChannel,
            TrustJsonContext.Default.SignedTrustEnvelopeV1TrustCheckpointV1, TrustJsonContext.Default.TrustCheckpointV1,
            out envelope, out signingInput, out error);

    public static bool TryOpenInnerManifest(
        byte[] document, TrustEnvironment expectedEnvironment, string expectedChannel,
        out SignedTrustEnvelopeV1<InnerPayloadManifestV1>? envelope, out byte[] signingInput, out TrustVerificationError error) =>
        TryOpenCore(document, TrustDocumentType.InnerPayloadManifestV1, TrustRole.Release, expectedEnvironment, expectedChannel,
            TrustJsonContext.Default.SignedTrustEnvelopeV1InnerPayloadManifestV1, TrustJsonContext.Default.InnerPayloadManifestV1,
            out envelope, out signingInput, out error);

    public static bool TryOpenOuterRecord(
        byte[] document, TrustEnvironment expectedEnvironment, string expectedChannel,
        out SignedTrustEnvelopeV1<OuterReleaseRecordV1>? envelope, out byte[] signingInput, out TrustVerificationError error) =>
        TryOpenCore(document, TrustDocumentType.OuterReleaseRecordV1, TrustRole.Release, expectedEnvironment, expectedChannel,
            TrustJsonContext.Default.SignedTrustEnvelopeV1OuterReleaseRecordV1, TrustJsonContext.Default.OuterReleaseRecordV1,
            out envelope, out signingInput, out error);

    public static bool TryOpenCatalogKeyList(
        byte[] document, TrustEnvironment expectedEnvironment, string expectedChannel,
        out SignedTrustEnvelopeV1<KeyList>? envelope, out byte[] signingInput, out TrustVerificationError error) =>
        TryOpenCore(document, TrustDocumentType.CatalogKeyListV1, TrustRole.Catalog, expectedEnvironment, expectedChannel,
            TrustJsonContext.Default.SignedTrustEnvelopeV1KeyList, SignedJsonContext.Default.KeyList,
            out envelope, out signingInput, out error);

    public static bool TryOpenCatalogManifest(
        byte[] document, TrustEnvironment expectedEnvironment, string expectedChannel,
        out SignedTrustEnvelopeV1<Manifest>? envelope, out byte[] signingInput, out TrustVerificationError error) =>
        TryOpenCore(document, TrustDocumentType.CatalogManifestV1, TrustRole.Catalog, expectedEnvironment, expectedChannel,
            TrustJsonContext.Default.SignedTrustEnvelopeV1Manifest, SignedJsonContext.Default.Manifest,
            out envelope, out signingInput, out error);

    public static bool TryOpenCatalogTimestamp(
        byte[] document, TrustEnvironment expectedEnvironment, string expectedChannel,
        out SignedTrustEnvelopeV1<Timestamp>? envelope, out byte[] signingInput, out TrustVerificationError error) =>
        TryOpenCore(document, TrustDocumentType.CatalogTimestampV1, TrustRole.Catalog, expectedEnvironment, expectedChannel,
            TrustJsonContext.Default.SignedTrustEnvelopeV1Timestamp, SignedJsonContext.Default.Timestamp,
            out envelope, out signingInput, out error);

    public static bool TryOpenCatalogRevocations(
        byte[] document, TrustEnvironment expectedEnvironment, string expectedChannel,
        out SignedTrustEnvelopeV1<RevocationList>? envelope, out byte[] signingInput, out TrustVerificationError error) =>
        TryOpenCore(document, TrustDocumentType.CatalogRevocationsV1, TrustRole.Catalog, expectedEnvironment, expectedChannel,
            TrustJsonContext.Default.SignedTrustEnvelopeV1RevocationList, SignedJsonContext.Default.RevocationList,
            out envelope, out signingInput, out error);

    private static byte[] BuildEnvelope<T>(
        TrustDocumentType documentType,
        TrustRole role,
        TrustEnvironment environment,
        string channel,
        long epoch,
        string keyId,
        byte[] signature,
        T payload,
        JsonTypeInfo<SignedTrustEnvelopeV1<T>> envelopeInfo)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(payload);
        if (!IsExpectedDocumentRole(documentType, role))
            throw new ArgumentException($"Document type {documentType} is not permitted for role {role}.", nameof(role));
        if (!TrustChannels.IsValidForEnvironment(channel, environment))
            throw new ArgumentException($"Channel '{channel}' is not valid for environment {environment}.", nameof(channel));
        if (epoch < 1)
            throw new ArgumentOutOfRangeException(nameof(epoch), "Epoch must be >= 1.");
        if (!IsSha256Hex(keyId))
            throw new ArgumentException("KeyId must be 64 lowercase hex characters.", nameof(keyId));
        if (signature.Length != 64)
            throw new ArgumentException("ECDSA P-256 IEEE P1363 signature must be 64 bytes.", nameof(signature));

        var envelope = new SignedTrustEnvelopeV1<T>
        {
            SchemaVersion = SignedTrustEnvelopeV1<T>.CurrentSchemaVersion,
            DocumentType = documentType,
            Role = role,
            Environment = environment,
            Channel = channel,
            KeyId = keyId,
            Epoch = epoch,
            Signature = Hex.Encode(signature),
            Payload = payload,
        };
        return JsonSerializer.SerializeToUtf8Bytes(envelope, envelopeInfo);
    }

    private static bool TryOpenCore<T>(
        byte[] document,
        TrustDocumentType expectedType,
        TrustRole expectedRole,
        TrustEnvironment expectedEnvironment,
        string expectedChannel,
        JsonTypeInfo<SignedTrustEnvelopeV1<T>> envelopeInfo,
        JsonTypeInfo<T> payloadInfo,
        out SignedTrustEnvelopeV1<T>? envelope,
        out byte[] signingInput,
        out TrustVerificationError error)
    {
        envelope = null;
        signingInput = [];

        if (!IsExpectedDocumentRole(expectedType, expectedRole))
        {
            error = TrustVerificationError.RoleMismatch;
            return false;
        }
        if (!TrustChannels.IsValidForEnvironment(expectedChannel, expectedEnvironment))
        {
            error = TrustVerificationError.ChannelMismatch;
            return false;
        }
        if (document is null || document.Length == 0)
        {
            error = TrustVerificationError.Malformed;
            return false;
        }
        if (document.Length > MaxEnvelopeBytes)
        {
            error = TrustVerificationError.TooLarge;
            return false;
        }
        if (document.AsSpan().StartsWith(Encoding.UTF8.Preamble))
        {
            error = TrustVerificationError.NonCanonical;
            return false;
        }

        try
        {
            _ = StrictUtf8.GetString(document);
            envelope = JsonSerializer.Deserialize(document, envelopeInfo);
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException or NotSupportedException)
        {
            error = TrustVerificationError.Malformed;
            return false;
        }

        if (envelope is null || envelope.Payload is null)
        {
            envelope = null;
            error = TrustVerificationError.Malformed;
            return false;
        }

        if (!JsonSerializer.SerializeToUtf8Bytes(envelope, envelopeInfo).AsSpan().SequenceEqual(document))
        {
            envelope = null;
            error = TrustVerificationError.NonCanonical;
            return false;
        }

        if (envelope.SchemaVersion != SignedTrustEnvelopeV1<T>.CurrentSchemaVersion)
        {
            envelope = null;
            error = TrustVerificationError.SchemaVersionMismatch;
            return false;
        }
        if (envelope.DocumentType != expectedType)
        {
            envelope = null;
            error = TrustVerificationError.DocumentTypeMismatch;
            return false;
        }
        if (envelope.Role != expectedRole)
        {
            envelope = null;
            error = TrustVerificationError.RoleMismatch;
            return false;
        }
        if (envelope.Environment != expectedEnvironment)
        {
            envelope = null;
            error = TrustVerificationError.EnvironmentMismatch;
            return false;
        }
        if (!string.Equals(envelope.Channel, expectedChannel, StringComparison.Ordinal)
            || !TrustChannels.IsValidForEnvironment(envelope.Channel, expectedEnvironment))
        {
            envelope = null;
            error = TrustVerificationError.ChannelMismatch;
            return false;
        }
        if (envelope.Epoch < 1)
        {
            envelope = null;
            error = TrustVerificationError.InvalidEpoch;
            return false;
        }
        if (!IsSha256Hex(envelope.KeyId) || !SignatureHexRegex().IsMatch(envelope.Signature))
        {
            envelope = null;
            error = TrustVerificationError.InvalidKeyId;
            return false;
        }

        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(envelope.Payload, payloadInfo);
        signingInput = SigningInputBytes(
            envelope.DocumentType,
            envelope.Role,
            envelope.Environment,
            envelope.Channel,
            envelope.Epoch,
            envelope.KeyId,
            payloadBytes);
        error = TrustVerificationError.None;
        return true;
    }

    /// <summary>Verifies an ECDSA P-256 IEEE P1363 signature against a DER SPKI public key.</summary>
    public static bool VerifySignature(ReadOnlySpan<byte> publicKeySpki, ReadOnlySpan<byte> signingInput, string signatureHex)
    {
        if (publicKeySpki.IsEmpty || !SignatureHexRegex().IsMatch(signatureHex)) return false;
        if (!Hex.TryDecode(signatureHex, out var sig) || sig.Length != 64) return false;

        using var key = ImportP256(publicKeySpki);
        if (key is null) return false;
        try
        {
            return key.VerifyData(signingInput, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Wraps a key rotation record with precomputed outgoing and incoming ECDSA P-256 signatures.</summary>
    public static byte[] EnvelopeKeyRotation(KeyRotationRecordV1 record, byte[] previousKeySignature, byte[] newKeySignature)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(previousKeySignature);
        ArgumentNullException.ThrowIfNull(newKeySignature);

        if (!ValidateKeyRotationRecord(record, out var reason))
            throw new ArgumentException("Invalid key rotation record: " + reason, nameof(record));
        if (previousKeySignature.Length != 64 || newKeySignature.Length != 64)
            throw new ArgumentException("ECDSA P-256 IEEE P1363 signatures must be 64 bytes.");

        var envelope = new DualSignedKeyRotationV1
        {
            SchemaVersion = DualSignedKeyRotationV1.CurrentSchemaVersion,
            PreviousKeySignature = Hex.Encode(previousKeySignature),
            NewKeySignature = Hex.Encode(newKeySignature),
            Record = record,
        };
        return JsonSerializer.SerializeToUtf8Bytes(envelope, TrustJsonContext.Default.DualSignedKeyRotationV1);
    }

    /// <summary>Verifies a dual-signed key rotation transition against the currently trusted outgoing role public key.</summary>
    public static bool TryVerifyDualSignedKeyRotation(
        byte[] document,
        ReadOnlySpan<byte> trustedPreviousPublicKeySpki,
        TrustRole expectedRole,
        TrustEnvironment expectedEnvironment,
        string expectedChannel,
        DateTimeOffset nowUtc,
        out KeyRotationRecordV1? record,
        out byte[] newPublicKeySpki,
        out TrustVerificationError error)
    {
        record = null;
        newPublicKeySpki = [];

        if (document is null || document.Length == 0) { error = TrustVerificationError.Malformed; return false; }
        if (document.Length > MaxEnvelopeBytes) { error = TrustVerificationError.TooLarge; return false; }
        if (document.AsSpan().StartsWith(Encoding.UTF8.Preamble)) { error = TrustVerificationError.NonCanonical; return false; }

        DualSignedKeyRotationV1? doc;
        try
        {
            _ = StrictUtf8.GetString(document);
            doc = JsonSerializer.Deserialize(document, TrustJsonContext.Default.DualSignedKeyRotationV1);
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException or NotSupportedException)
        {
            error = TrustVerificationError.Malformed;
            return false;
        }

        if (doc is null || doc.Record is null) { error = TrustVerificationError.Malformed; return false; }
        if (!JsonSerializer.SerializeToUtf8Bytes(doc, TrustJsonContext.Default.DualSignedKeyRotationV1).AsSpan().SequenceEqual(document))
        {
            error = TrustVerificationError.NonCanonical;
            return false;
        }
        if (doc.SchemaVersion != DualSignedKeyRotationV1.CurrentSchemaVersion || doc.Record.SchemaVersion != KeyRotationRecordV1.CurrentSchemaVersion)
        {
            error = TrustVerificationError.SchemaVersionMismatch;
            return false;
        }
        if (doc.Record.Role != expectedRole) { error = TrustVerificationError.RoleMismatch; return false; }
        if (doc.Record.Environment != expectedEnvironment) { error = TrustVerificationError.EnvironmentMismatch; return false; }
        if (!string.Equals(doc.Record.Channel, expectedChannel, StringComparison.Ordinal)) { error = TrustVerificationError.ChannelMismatch; return false; }

        if (!ValidateKeyRotationRecord(doc.Record, out _)) { error = TrustVerificationError.InvalidPayload; return false; }

        var expectedPrevId = CatalogCodec.KeyId(trustedPreviousPublicKeySpki);
        if (!string.Equals(doc.Record.PreviousKeyId, expectedPrevId, StringComparison.Ordinal))
        {
            error = TrustVerificationError.KeyNotAuthorized;
            return false;
        }

        var now = nowUtc.ToUnixTimeSeconds();
        if (now < doc.Record.NotBeforeUnix) { error = TrustVerificationError.NotYetValid; return false; }
        if (now >= doc.Record.ExpiresAtUnix) { error = TrustVerificationError.Expired; return false; }

        if (!Hex.TryDecode(doc.Record.NewPublicKeySpkiHex, out var candidateNewSpki))
        {
            error = TrustVerificationError.InvalidPayload;
            return false;
        }

        var signingInput = RotationSigningInputBytes(doc.Record);
        if (!VerifySignature(trustedPreviousPublicKeySpki, signingInput, doc.PreviousKeySignature)
            || !VerifySignature(candidateNewSpki, signingInput, doc.NewKeySignature))
        {
            error = TrustVerificationError.BadSignature;
            return false;
        }

        record = doc.Record;
        newPublicKeySpki = candidateNewSpki;
        error = TrustVerificationError.None;
        return true;
    }

    public static string ContentHash(TrustCheckpointV1 payload) => DigestHex(PayloadBytes(payload));
    public static string ContentHash(InnerPayloadManifestV1 payload) => DigestHex(PayloadBytes(payload));
    public static string ContentHash(OuterReleaseRecordV1 payload) => DigestHex(PayloadBytes(payload));
    public static string DigestHex(ReadOnlySpan<byte> bytes) => Hex.Encode(SHA256.HashData(bytes));

    public static bool IsExpectedDocumentRole(TrustDocumentType documentType, TrustRole role) => documentType switch
    {
        TrustDocumentType.CheckpointV1
            or TrustDocumentType.InnerPayloadManifestV1
            or TrustDocumentType.OuterReleaseRecordV1
            or TrustDocumentType.KeyRotationV1 => role == TrustRole.Release,
        TrustDocumentType.CatalogKeyListV1
            or TrustDocumentType.CatalogManifestV1
            or TrustDocumentType.CatalogTimestampV1
            or TrustDocumentType.CatalogRevocationsV1 => role == TrustRole.Catalog,
        _ => false,
    };

    public static bool ValidateVerifierIdentity(VerifierIdentityV1 identity, out string error)
    {
        error = "";
        if (identity is null) { error = "Verifier identity is null."; return false; }
        if (identity.SchemaVersion != VerifierIdentityV1.CurrentSchemaVersion) { error = "Unsupported verifier identity schema version."; return false; }
        if (!string.Equals(identity.Product, VerifierIdentityV1.ExpectedProduct, StringComparison.Ordinal)) { error = "Unexpected product identifier."; return false; }
        if (!TrustChannels.IsValidForEnvironment(identity.Channel, identity.Environment)) { error = "Channel does not match trust environment."; return false; }
        if (!SemanticVersion.TryParse(identity.VerifierVersion, out _)) { error = "Invalid verifier SemVer."; return false; }
        if (!Enum.IsDefined(identity.Architecture)) { error = "Unknown architecture."; return false; }
        if (identity.ByteLength is <= 0 or > 64L * 1024 * 1024) { error = "Verifier byte length is out of bounds."; return false; }
        if (!IsSha256Hex(identity.VerifierSha256)) { error = "Invalid verifier SHA-256."; return false; }
        if (!SourceRevisionRegex().IsMatch(identity.SourceRevision ?? "")) { error = "Invalid source revision."; return false; }
        if (!IsSha256Hex(identity.ReleaseRootKeyId) || !IsSha256Hex(identity.CatalogRootKeyId)) { error = "Invalid root key ID."; return false; }
        if (string.Equals(identity.ReleaseRootKeyId, identity.CatalogRootKeyId, StringComparison.Ordinal))
        {
            error = "Release root key and catalog root key must be distinct.";
            return false;
        }
        if (!ValidateCheckpointOrigin(identity.CheckpointOrigin, identity.Environment, out error)) return false;
        return true;
    }

    public static bool ValidateCheckpointOrigin(string? origin, TrustEnvironment environment, out string error)
    {
        error = "";
        if (string.IsNullOrWhiteSpace(origin) || !Uri.TryCreate(origin, UriKind.Absolute, out var parsed))
        {
            error = "Checkpoint origin must be a valid absolute origin.";
            return false;
        }
        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            error = "Checkpoint origin must use HTTPS.";
            return false;
        }
        if (string.IsNullOrWhiteSpace(parsed.Host) || !string.IsNullOrEmpty(parsed.UserInfo) || !string.IsNullOrEmpty(parsed.Query) || !string.IsNullOrEmpty(parsed.Fragment))
        {
            error = "Checkpoint origin must be a clean origin without credentials, query or fragment.";
            return false;
        }
        if (environment == TrustEnvironment.Production)
        {
            var host = parsed.Host.ToLowerInvariant();
            if (host == "localhost" || host == "127.0.0.1" || host == "::1"
                || host.EndsWith(".localhost", StringComparison.Ordinal)
                || host.EndsWith(".test", StringComparison.Ordinal)
                || host.EndsWith(".invalid", StringComparison.Ordinal)
                || host == "github.com" || host.EndsWith(".github.com", StringComparison.Ordinal)
                || host == "githubusercontent.com" || host.EndsWith(".githubusercontent.com", StringComparison.Ordinal)
                || host.EndsWith(".github.io", StringComparison.Ordinal))
            {
                error = "Production checkpoint origin must be an independent non-GitHub HTTPS host.";
                return false;
            }
        }
        return true;
    }

    public static bool ValidateCheckpoint(TrustCheckpointV1 cp, out string error)
    {
        error = "";
        if (cp is null) { error = "Checkpoint is null."; return false; }
        if (cp.SchemaVersion != TrustCheckpointV1.CurrentSchemaVersion) { error = "Unsupported checkpoint schema version."; return false; }
        if (cp.Sequence < 1) { error = "Checkpoint sequence must be >= 1."; return false; }
        if (cp.IssuedAtUnix <= 0 || cp.ExpiresAtUnix <= cp.IssuedAtUnix) { error = "Checkpoint validity window is invalid."; return false; }
        if (cp.ExpiresAtUnix - cp.IssuedAtUnix > TrustCheckpointV1.MaxLifetimeSeconds)
        {
            error = "Checkpoint lifetime exceeds the 30-day maximum.";
            return false;
        }
        if (!SemanticVersion.TryParse(cp.MinReleaseVersion, out _)) { error = "Invalid MinReleaseVersion."; return false; }
        if (cp.MinReleaseEpoch < 1 || cp.MinCatalogEpoch < 1 || cp.MinCatalogVersion < 1) { error = "Minimum epochs and catalog version must be >= 1."; return false; }
        if (cp.ApprovedVerifiers is null || cp.ApprovedVerifiers.Count is 0 or > MaxApprovedVerifiers)
        {
            error = "Checkpoint must list between 1 and 64 approved verifiers.";
            return false;
        }
        var seenVerifiers = new HashSet<string>(StringComparer.Ordinal);
        foreach (var v in cp.ApprovedVerifiers)
        {
            if (v is null || !SemanticVersion.TryParse(v.Version, out _) || !Enum.IsDefined(v.Architecture)
                || v.ByteLength is <= 0 or > 64L * 1024 * 1024 || !IsSha256Hex(v.Sha256) || !seenVerifiers.Add(v.Sha256))
            {
                error = "Checkpoint contains an invalid or duplicate approved verifier record.";
                return false;
            }
        }
        if (cp.RevokedKeyIds is null || cp.RevokedReleaseVersions is null || cp.RevokedVerifierSha256s is null || cp.RevokedInterpreterVersions is null)
        {
            error = "Revocation arrays must not be null.";
            return false;
        }
        if (cp.RevokedKeyIds.Count > MaxRevocationListEntries || cp.RevokedReleaseVersions.Count > MaxRevocationListEntries
            || cp.RevokedVerifierSha256s.Count > MaxRevocationListEntries || cp.RevokedInterpreterVersions.Count > MaxRevocationListEntries)
        {
            error = "Revocation list exceeds maximum entry count.";
            return false;
        }
        if (cp.RevokedKeyIds.Any(k => !IsSha256Hex(k)) || cp.RevokedVerifierSha256s.Any(h => !IsSha256Hex(h)))
        {
            error = "Revoked key or verifier SHA-256 entry is malformed.";
            return false;
        }
        if (cp.RevokedReleaseVersions.Any(v => !SemanticVersion.TryParse(v, out _))
            || cp.RevokedInterpreterVersions.Any(v => !SemanticVersion.TryParse(v, out _)))
        {
            error = "Revoked version entry is not a valid SemVer.";
            return false;
        }
        return true;
    }

    public static bool ValidateInnerManifest(InnerPayloadManifestV1 m, out string error)
    {
        error = "";
        if (m is null) { error = "Inner payload manifest is null."; return false; }
        if (m.SchemaVersion != InnerPayloadManifestV1.CurrentSchemaVersion) { error = "Unsupported inner manifest schema version."; return false; }
        if (!string.Equals(m.Product, InnerPayloadManifestV1.ExpectedProduct, StringComparison.Ordinal)) { error = "Unexpected product identifier."; return false; }
        if (!SemanticVersion.TryParse(m.Version, out _)) { error = "Invalid inner manifest SemVer."; return false; }
        if (m.MonotonicVersion < 1) { error = "MonotonicVersion must be >= 1."; return false; }
        if (!Enum.IsDefined(m.Architecture)) { error = "Unknown architecture."; return false; }
        if (!Guid.TryParse(m.UpgradeCode, out _)) { error = "Invalid UpgradeCode GUID."; return false; }
        if (!SourceRevisionRegex().IsMatch(m.SourceRevision ?? "")) { error = "Invalid source revision."; return false; }
        if (!IsSha256Hex(m.RequiredCatalogKeyId)) { error = "Invalid RequiredCatalogKeyId."; return false; }
        if (m.MinCatalogVersion < 1 || m.MinPolicyEpoch < 1) { error = "MinCatalogVersion and MinPolicyEpoch must be >= 1."; return false; }
        if (!SemanticVersion.TryParse(m.InterpreterVersion, out _)) { error = "Invalid InterpreterVersion."; return false; }
        if (m.ClosureMembers is null || m.ClosureMembers.Count is 0 or > MaxClosureMembers)
        {
            error = "ClosureMembers must contain between 1 and 2048 members.";
            return false;
        }

        var seenMembers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? prevMember = null;
        foreach (var member in m.ClosureMembers)
        {
            if (member is null || !IsSafeClosureRelativeMember(member.RelativeMember)
                || member.ByteLength < 0 || member.ByteLength > MaxArtifactBytes
                || !IsSha256Hex(member.Sha256) || !Enum.IsDefined(member.Role))
            {
                error = "Closure member is malformed.";
                return false;
            }
            if (!seenMembers.Add(member.RelativeMember))
            {
                error = $"Duplicate closure member '{member.RelativeMember}'.";
                return false;
            }
            if (prevMember is not null && string.CompareOrdinal(prevMember, member.RelativeMember) >= 0)
            {
                error = "ClosureMembers must be strictly sorted in ordinal ascending order.";
                return false;
            }
            prevMember = member.RelativeMember;
        }

        if (m.FeatureSets is null || m.FeatureSets.Count is 0 or > 16)
        {
            error = "FeatureSets must declare at least one feature.";
            return false;
        }
        var seenFeatures = new HashSet<string>(StringComparer.Ordinal);
        foreach (var f in m.FeatureSets)
        {
            if (f is null || !FeatureNameRegex().IsMatch(f.FeatureName ?? "") || !seenFeatures.Add(f.FeatureName!))
            {
                error = "Feature set name is invalid or duplicated.";
                return false;
            }
            if (f.MemberNames is null || f.MemberNames.Count == 0)
            {
                error = $"Feature '{f.FeatureName}' declares no closure members.";
                return false;
            }
            var seenInFeature = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in f.MemberNames)
            {
                if (!seenMembers.Contains(p) || !seenInFeature.Add(p))
                {
                    error = $"Feature '{f.FeatureName}' references unknown or duplicate closure member '{p}'.";
                    return false;
                }
            }
        }

        return true;
    }

    public static bool ValidateOuterRecord(OuterReleaseRecordV1 r, out string error)
    {
        error = "";
        if (r is null) { error = "Outer release record is null."; return false; }
        if (r.SchemaVersion != OuterReleaseRecordV1.CurrentSchemaVersion) { error = "Unsupported outer release record schema version."; return false; }
        if (!string.Equals(r.Product, OuterReleaseRecordV1.ExpectedProduct, StringComparison.Ordinal)) { error = "Unexpected product identifier."; return false; }
        if (!Enum.IsDefined(r.ArtifactKind)) { error = "Unknown artifact kind."; return false; }
        if (!SemanticVersion.TryParse(r.Version, out _)) { error = "Invalid outer release SemVer."; return false; }
        if (r.MonotonicVersion < 1) { error = "MonotonicVersion must be >= 1."; return false; }
        if (!Enum.IsDefined(r.Architecture)) { error = "Unknown architecture."; return false; }
        if (!Guid.TryParse(r.UpgradeCode, out _)) { error = "Invalid UpgradeCode GUID."; return false; }
        if (!SourceRevisionRegex().IsMatch(r.SourceRevision ?? "")) { error = "Invalid source revision."; return false; }
        if (string.IsNullOrEmpty(r.ArtifactName) || !SafeArtifactNameRegex().IsMatch(r.ArtifactName)) { error = "ArtifactName is invalid."; return false; }
        var expectedExt = r.ArtifactKind switch
        {
            ReleaseArtifactKind.MsiInstaller => ".msi",
            ReleaseArtifactKind.NativeInstallPayload => ".rvfx",
            _ => ".zip",
        };
        if (!r.ArtifactName.EndsWith(expectedExt, StringComparison.OrdinalIgnoreCase))
        {
            error = $"ArtifactName must end with '{expectedExt}' for {r.ArtifactKind}.";
            return false;
        }
        if (r.ArtifactByteLength is <= 0 or > MaxArtifactBytes) { error = "ArtifactByteLength is out of bounds."; return false; }
        if (!IsSha256Hex(r.ArtifactSha256) || !IsSha256Hex(r.InnerManifestSha256)) { error = "Artifact or inner manifest SHA-256 is malformed."; return false; }
        if (r.MinCheckpointSequence < 1) { error = "MinCheckpointSequence must be >= 1."; return false; }
        if (r.MinOsBuild < OuterReleaseRecordV1.MinWindows11Build)
        {
            error = $"MinOsBuild {r.MinOsBuild} violates Windows 11 minimum build {OuterReleaseRecordV1.MinWindows11Build}.";
            return false;
        }
        if (r.SupportedFeatures is null || r.SupportedFeatures.Count is 0 or > 16)
        {
            error = "SupportedFeatures must declare at least one feature.";
            return false;
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var f in r.SupportedFeatures)
        {
            if (!FeatureNameRegex().IsMatch(f ?? "") || !seen.Add(f!))
            {
                error = "SupportedFeatures contains an invalid or duplicate feature name.";
                return false;
            }
        }
        return true;
    }

    public static bool ValidateKeyRotationRecord(KeyRotationRecordV1 record, out string error)
    {
        error = "";
        if (record is null) { error = "Key rotation record is null."; return false; }
        if (record.SchemaVersion != KeyRotationRecordV1.CurrentSchemaVersion) { error = "Unsupported key rotation schema version."; return false; }
        if (!Enum.IsDefined(record.Role) || !Enum.IsDefined(record.Environment)) { error = "Unknown role or environment."; return false; }
        if (!TrustChannels.IsValidForEnvironment(record.Channel, record.Environment)) { error = "Channel invalid for environment."; return false; }
        if (!IsSha256Hex(record.PreviousKeyId) || !IsSha256Hex(record.NewKeyId)) { error = "Invalid key ID."; return false; }
        if (string.Equals(record.PreviousKeyId, record.NewKeyId, StringComparison.Ordinal)) { error = "NewKeyId must differ from PreviousKeyId."; return false; }
        if (record.PreviousEpoch < 1 || record.NewEpoch <= record.PreviousEpoch) { error = "NewEpoch must strictly exceed PreviousEpoch."; return false; }
        if (record.NotBeforeUnix <= 0 || record.ExpiresAtUnix <= record.NotBeforeUnix) { error = "Invalid rotation validity window."; return false; }
        if (!Hex.TryDecode(record.NewPublicKeySpkiHex, out var spki)) { error = "Malformed new public key hex."; return false; }
        using var parsed = ImportP256(spki);
        if (parsed is null) { error = "New public key is not a valid ECDSA P-256 SPKI."; return false; }
        if (!string.Equals(CatalogCodec.KeyId(spki), record.NewKeyId, StringComparison.Ordinal))
        {
            error = "NewKeyId does not match SHA-256 of NewPublicKeySpkiHex.";
            return false;
        }
        return true;
    }

    public static bool IsSafeClosureRelativeMember(string? relativeMember)
    {
        if (string.IsNullOrWhiteSpace(relativeMember) || relativeMember.Length > 200) return false;
        if (relativeMember.Contains('\\', StringComparison.Ordinal) || relativeMember.Contains(':', StringComparison.Ordinal)) return false;
        if (relativeMember.StartsWith('/') || relativeMember.EndsWith('/')) return false;
        if (relativeMember.Any(char.IsControl)) return false;

        foreach (var seg in relativeMember.Split('/'))
        {
            if (seg.Length == 0 || seg is "." or ".." || seg[^1] is '.' or ' ') return false;
            if (seg.IndexOfAny(['<', '>', '"', '|', '?', '*']) >= 0) return false;
        }
        return true;
    }

    public static bool IsSha256Hex(string? value) => value is not null && Sha256HexRegex().IsMatch(value);

    internal static ECDsa? ImportP256(ReadOnlySpan<byte> spki)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(spki, out var read);
            if (read == spki.Length && key.ExportParameters(false).Curve.Oid.Value == P256Oid)
                return key;
        }
        catch (CryptographicException) { }
        key.Dispose();
        return null;
    }

    public static byte[] RotationSigningInputBytes(KeyRotationRecordV1 record)
    {
        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(record, TrustJsonContext.Default.KeyRotationRecordV1);
        var header = StrictUtf8.GetBytes($"{RotationDomainPrefix}\n{record.Role}\n{record.Environment}\n{record.Channel}\n{record.PreviousEpoch}\n{record.NewEpoch}\n");
        var combined = new byte[header.Length + payloadBytes.Length];
        Buffer.BlockCopy(header, 0, combined, 0, header.Length);
        Buffer.BlockCopy(payloadBytes, 0, combined, header.Length, payloadBytes.Length);
        return combined;
    }
}
