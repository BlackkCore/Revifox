using System.Security.Cryptography;
using Revifox.Catalog;

namespace Revifox.CatalogSign;

/// <summary>
/// Signing helper for v1.1.0 domain-separated trust envelopes and dual-signed key rotations.
/// Kept strictly in the <c>catalog-sign</c> tool assembly so shipped verification assemblies never reference signing APIs.
/// </summary>
public static class TrustSigner
{
    private const string P256Oid = "1.2.840.10045.3.1.7";

    public static byte[] SignCheckpoint(ECDsa releaseKey, TrustEnvironment environment, string channel, long epoch, TrustCheckpointV1 payload) =>
        SignCore(releaseKey, TrustDocumentType.CheckpointV1, TrustRole.Release, environment, channel, epoch,
            TrustEnvelopeCodec.PayloadBytes(payload),
            (keyId, sig) => TrustEnvelopeCodec.EnvelopeCheckpoint(environment, channel, epoch, keyId, sig, payload));

    public static byte[] SignInnerManifest(ECDsa releaseKey, TrustEnvironment environment, string channel, long epoch, InnerPayloadManifestV1 payload) =>
        SignCore(releaseKey, TrustDocumentType.InnerPayloadManifestV1, TrustRole.Release, environment, channel, epoch,
            TrustEnvelopeCodec.PayloadBytes(payload),
            (keyId, sig) => TrustEnvelopeCodec.EnvelopeInnerManifest(environment, channel, epoch, keyId, sig, payload));

    public static byte[] SignOuterRecord(ECDsa releaseKey, TrustEnvironment environment, string channel, long epoch, OuterReleaseRecordV1 payload) =>
        SignCore(releaseKey, TrustDocumentType.OuterReleaseRecordV1, TrustRole.Release, environment, channel, epoch,
            TrustEnvelopeCodec.PayloadBytes(payload),
            (keyId, sig) => TrustEnvelopeCodec.EnvelopeOuterRecord(environment, channel, epoch, keyId, sig, payload));

    public static byte[] SignCatalogKeyList(ECDsa catalogRootKey, TrustEnvironment environment, string channel, long epoch, KeyList payload) =>
        SignCore(catalogRootKey, TrustDocumentType.CatalogKeyListV1, TrustRole.Catalog, environment, channel, epoch,
            TrustEnvelopeCodec.PayloadBytes(payload),
            (keyId, sig) => TrustEnvelopeCodec.EnvelopeCatalogKeyList(environment, channel, epoch, keyId, sig, payload));

    public static byte[] SignCatalogManifest(ECDsa catalogKey, TrustEnvironment environment, string channel, long epoch, Manifest payload) =>
        SignCore(catalogKey, TrustDocumentType.CatalogManifestV1, TrustRole.Catalog, environment, channel, epoch,
            TrustEnvelopeCodec.PayloadBytes(payload),
            (keyId, sig) => TrustEnvelopeCodec.EnvelopeCatalogManifest(environment, channel, epoch, keyId, sig, payload));

    public static byte[] SignCatalogTimestamp(ECDsa catalogKey, TrustEnvironment environment, string channel, long epoch, Timestamp payload) =>
        SignCore(catalogKey, TrustDocumentType.CatalogTimestampV1, TrustRole.Catalog, environment, channel, epoch,
            TrustEnvelopeCodec.PayloadBytes(payload),
            (keyId, sig) => TrustEnvelopeCodec.EnvelopeCatalogTimestamp(environment, channel, epoch, keyId, sig, payload));

    public static byte[] SignCatalogRevocations(ECDsa catalogKey, TrustEnvironment environment, string channel, long epoch, RevocationList payload) =>
        SignCore(catalogKey, TrustDocumentType.CatalogRevocationsV1, TrustRole.Catalog, environment, channel, epoch,
            TrustEnvelopeCodec.PayloadBytes(payload),
            (keyId, sig) => TrustEnvelopeCodec.EnvelopeCatalogRevocations(environment, channel, epoch, keyId, sig, payload));

    private static byte[] SignCore(
        ECDsa privateKey,
        TrustDocumentType documentType,
        TrustRole role,
        TrustEnvironment environment,
        string channel,
        long epoch,
        byte[] payloadBytes,
        Func<string, byte[], byte[]> buildEnvelope)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        if (!TrustEnvelopeCodec.IsExpectedDocumentRole(documentType, role))
            throw new ArgumentException($"Document type {documentType} is not permitted for role {role}.", nameof(role));
        if (!TrustChannels.IsValidForEnvironment(channel, environment))
            throw new ArgumentException($"Channel '{channel}' is not valid for environment {environment}.", nameof(channel));
        if (epoch < 1)
            throw new ArgumentOutOfRangeException(nameof(epoch), "Epoch must be >= 1.");
        if (privateKey.ExportParameters(false).Curve.Oid.Value != P256Oid)
            throw new ArgumentException("Signing key must be ECDSA P-256.", nameof(privateKey));

        var spki = privateKey.ExportSubjectPublicKeyInfo();
        var keyId = CatalogCodec.KeyId(spki);
        var signingInput = TrustEnvelopeCodec.SigningInputBytes(documentType, role, environment, channel, epoch, keyId, payloadBytes);
        var signature = privateKey.SignData(signingInput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return buildEnvelope(keyId, signature);
    }

    public static byte[] DualSignKeyRotation(ECDsa previousPrivateKey, ECDsa newPrivateKey, KeyRotationRecordV1 record)
    {
        ArgumentNullException.ThrowIfNull(previousPrivateKey);
        ArgumentNullException.ThrowIfNull(newPrivateKey);
        ArgumentNullException.ThrowIfNull(record);

        if (!TrustEnvelopeCodec.ValidateKeyRotationRecord(record, out var reason))
            throw new ArgumentException("Invalid key rotation record: " + reason, nameof(record));

        var prevId = CatalogCodec.KeyId(previousPrivateKey.ExportSubjectPublicKeyInfo());
        var newId = CatalogCodec.KeyId(newPrivateKey.ExportSubjectPublicKeyInfo());
        if (!string.Equals(prevId, record.PreviousKeyId, StringComparison.Ordinal))
            throw new ArgumentException("Previous private key does not match record.PreviousKeyId.", nameof(previousPrivateKey));
        if (!string.Equals(newId, record.NewKeyId, StringComparison.Ordinal))
            throw new ArgumentException("New private key does not match record.NewKeyId.", nameof(newPrivateKey));

        var signingInput = TrustEnvelopeCodec.RotationSigningInputBytes(record);
        var prevSig = previousPrivateKey.SignData(signingInput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var newSig = newPrivateKey.SignData(signingInput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return TrustEnvelopeCodec.EnvelopeKeyRotation(record, prevSig, newSig);
    }
}
