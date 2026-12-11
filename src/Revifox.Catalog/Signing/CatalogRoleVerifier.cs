using System.Security.Cryptography;
using System.Text;

namespace Revifox.Catalog;

/// <summary>
/// Monotonic catalog-role high-water marks for v1.1.0 role-separated catalog envelopes.
/// Kept distinct from release-role floors and never lowered.
/// </summary>
public sealed record CatalogRoleFloorState
{
    public static CatalogRoleFloorState Initial { get; } = new();

    public long HighestKeyListEpoch { get; init; }
    public long HighestKeyListVersion { get; init; }
    public string HighestKeyListDigest { get; init; } = "";
    public string ActiveCatalogKeyId { get; init; } = "";
    public long HighestManifestVersion { get; init; }
    public string HighestManifestDigest { get; init; } = "";
    public long HighestRevocationVersion { get; init; }
    public string HighestRevocationDigest { get; init; } = "";
    public long LastSeenUtcUnix { get; init; }
}

/// <summary>
/// One v1.1.0 role-separated catalog bundle using <see cref="SignedTrustEnvelopeV1{T}"/> with <see cref="TrustRole.Catalog"/>.
/// </summary>
public sealed record RoleSeparatedCatalogBundle(
    byte[] KeyListEnvelope,
    byte[] ManifestEnvelope,
    byte[]? TimestampEnvelope,
    byte[]? RevocationsEnvelope,
    IReadOnlyDictionary<string, byte[]> Artifacts);

public sealed record CatalogRoleVerificationResult(
    bool Accepted,
    TrustVerificationError Error,
    string Reason,
    Catalog? Catalog,
    IReadOnlyList<RevocationEntry> Revocations,
    CatalogRoleFloorState? NextFloor,
    long KeyListEpoch,
    long ManifestEpoch)
{
    internal static CatalogRoleVerificationResult Fail(TrustVerificationError error, string reason) =>
        new(false, error, reason, null, [], null, 0, 0);
}

/// <summary>
/// Pure offline verifier for v1.1.0 role-separated <see cref="TrustRole.Catalog"/> envelopes.
/// Enforces strict role/environment/channel separation, distinct release vs catalog roots, revocations,
/// clock-rollback checks, minimum checkpoint epochs, and same-version/same-epoch different-bytes replay rejection.
/// </summary>
public static class CatalogRoleVerifier
{
    public const long MaxClockRollbackToleranceSeconds = 300;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static CatalogRoleVerificationResult Verify(
        RoleSeparatedCatalogBundle bundle,
        CatalogRoleFloorState floor,
        DateTimeOffset nowUtc,
        string engineVersion,
        TrustEnvironment expectedEnvironment,
        string expectedChannel,
        byte[] pinnedCatalogRootPublicKey,
        string? releaseRootKeyId = null,
        long minCatalogEpoch = 1,
        long minCatalogVersion = 1,
        IReadOnlySet<string>? revokedKeyIds = null)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentNullException.ThrowIfNull(floor);
        ArgumentNullException.ThrowIfNull(engineVersion);
        ArgumentNullException.ThrowIfNull(pinnedCatalogRootPublicKey);

        if (pinnedCatalogRootPublicKey.Length == 0)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.KeyNotAuthorized, "Catalog root public key is empty.");
        using var rootKey = TrustEnvelopeCodec.ImportP256(pinnedCatalogRootPublicKey);
        if (rootKey is null)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.InvalidKeyId, "Catalog root public key is not ECDSA P-256.");

        var catalogRootKeyId = CatalogCodec.KeyId(pinnedCatalogRootPublicKey);
        if (!string.IsNullOrEmpty(releaseRootKeyId) && string.Equals(catalogRootKeyId, releaseRootKeyId, StringComparison.Ordinal))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.RoleMismatch, "Catalog root key must be distinct from release root key.");
        if (revokedKeyIds?.Contains(catalogRootKeyId) == true)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.KeyRevoked, "Catalog root key is revoked.");

        var nowUnix = nowUtc.ToUnixTimeSeconds();
        if (nowUnix <= 0 || (floor.LastSeenUtcUnix > 0 && nowUnix + MaxClockRollbackToleranceSeconds < floor.LastSeenUtcUnix))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.ClockSkewOrRollback, "Clock moved backward below protected last-seen UTC time.");

        // 1. Open and verify CatalogKeyListV1 envelope signed by the pinned Catalog root key.
        if (!TrustEnvelopeCodec.TryOpenCatalogKeyList(bundle.KeyListEnvelope, expectedEnvironment, expectedChannel, out var klEnv, out var klInput, out var klErr)
            || klEnv is null)
            return CatalogRoleVerificationResult.Fail(klErr, $"Catalog key list failed envelope verification ({klErr}).");

        if (!string.Equals(klEnv.KeyId, catalogRootKeyId, StringComparison.Ordinal))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.KeyNotAuthorized, "Catalog key list is not signed by the pinned catalog root.");
        if (!TrustEnvelopeCodec.VerifySignature(pinnedCatalogRootPublicKey, klInput, klEnv.Signature))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.BadSignature, "Catalog key list signature is invalid.");
        if (klEnv.Epoch < minCatalogEpoch || klEnv.Epoch < floor.HighestKeyListEpoch)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Catalog key list epoch is rolled back.");

        var kl = klEnv.Payload;
        if (kl.Version <= 0 || kl.NotBefore >= kl.Expires || !Hex.TryDecode(kl.CatalogPublicKey, out var delegatedKeySpki))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.InvalidPayload, "Catalog key list payload is malformed.");
        using var delegatedKey = TrustEnvelopeCodec.ImportP256(delegatedKeySpki);
        if (delegatedKey is null
            || !string.Equals(kl.CatalogKeyId, CatalogCodec.KeyId(delegatedKeySpki), StringComparison.Ordinal)
            || string.Equals(kl.CatalogKeyId, catalogRootKeyId, StringComparison.Ordinal)
            || (!string.IsNullOrEmpty(releaseRootKeyId) && string.Equals(kl.CatalogKeyId, releaseRootKeyId, StringComparison.Ordinal)))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.KeyNotAuthorized, "Delegated catalog key is invalid or collides with root keys.");
        if (revokedKeyIds?.Contains(kl.CatalogKeyId) == true)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.KeyRevoked, "Delegated catalog key is revoked.");
        if (nowUnix < kl.NotBefore)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.NotYetValid, "Catalog key list is not yet valid.");
        if (nowUnix >= kl.Expires)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.Expired, "Catalog key list has expired.");

        var klDigest = TrustEnvelopeCodec.DigestHex(TrustEnvelopeCodec.PayloadBytes(kl));
        if (kl.Version < floor.HighestKeyListVersion)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Catalog key list version rolled back.");
        if (kl.Version == floor.HighestKeyListVersion && floor.HighestKeyListDigest.Length > 0 && !string.Equals(floor.HighestKeyListDigest, klDigest, StringComparison.Ordinal))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.ReplayDifferentContent, "Catalog key list version matches floor with different content.");
        if (klEnv.Epoch == floor.HighestKeyListEpoch && floor.HighestKeyListDigest.Length > 0 && kl.Version == floor.HighestKeyListVersion && !string.Equals(floor.HighestKeyListDigest, klDigest, StringComparison.Ordinal))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.ReplayDifferentContent, "Catalog key list epoch matches floor with different content.");

        // 2. Open and verify CatalogManifestV1 envelope signed by the delegated catalog key.
        if (!TrustEnvelopeCodec.TryOpenCatalogManifest(bundle.ManifestEnvelope, expectedEnvironment, expectedChannel, out var mEnv, out var mInput, out var mErr)
            || mEnv is null)
            return CatalogRoleVerificationResult.Fail(mErr, $"Catalog manifest failed envelope verification ({mErr}).");

        if (!string.Equals(mEnv.KeyId, kl.CatalogKeyId, StringComparison.Ordinal))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.KeyNotAuthorized, "Catalog manifest is not signed by the active delegated catalog key.");
        if (!TrustEnvelopeCodec.VerifySignature(delegatedKeySpki, mInput, mEnv.Signature))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.BadSignature, "Catalog manifest signature is invalid.");
        if (mEnv.Epoch < minCatalogEpoch || mEnv.Epoch < klEnv.Epoch)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Catalog manifest epoch is below required minimum.");

        var manifest = mEnv.Payload;
        if (manifest.Version < minCatalogVersion || manifest.Version < floor.HighestManifestVersion)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Catalog manifest version is rolled back below floor.");

        var manifestDigest = CatalogCodec.ContentHash(manifest);
        if (manifest.Version == floor.HighestManifestVersion && floor.HighestManifestDigest.Length > 0 && !string.Equals(floor.HighestManifestDigest, manifestDigest, StringComparison.Ordinal))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.ReplayDifferentContent, "Catalog manifest version matches floor with different bytes.");

        // 3. Verify artifacts match manifest hashes exactly.
        if (bundle.Artifacts is null || bundle.Artifacts.Count != manifest.Artifacts.Count)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.DigestMismatch, "Catalog artifact count mismatch.");
        foreach (var art in manifest.Artifacts)
        {
            if (!bundle.Artifacts.TryGetValue(art.Name, out var artBytes) || artBytes is null
                || !Hex.TryDecode(art.Sha256, out var want)
                || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(artBytes), want))
            {
                return CatalogRoleVerificationResult.Fail(TrustVerificationError.DigestMismatch, $"Artifact '{art.Name}' hash mismatch.");
            }
        }
        if (!bundle.Artifacts.TryGetValue(Manifest.CatalogArtifactName, out var catalogBytes))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.InvalidPayload, "Catalog manifest does not include catalog.json.");

        Catalog catalog;
        try
        {
            if (catalogBytes.AsSpan().StartsWith(Encoding.UTF8.Preamble))
                return CatalogRoleVerificationResult.Fail(TrustVerificationError.NonCanonical, "Catalog JSON must not contain a UTF-8 BOM.");
            catalog = CatalogJson.Deserialize(StrictUtf8.GetString(catalogBytes));
        }
        catch (Exception ex) when (ex is CatalogFormatException or ArgumentException)
        {
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.Malformed, "Catalog payload failed strict decoding.");
        }
        if (catalog.Version != manifest.Version || catalog.SchemaVersion != manifest.SchemaVersion || catalog.MinEngineVersion != manifest.MinEngineVersion)
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.InvalidPayload, "Catalog header disagrees with signed manifest.");
        if (CatalogLinter.Lint(catalog).Any(f => f.Severity == LintSeverity.Error))
            return CatalogRoleVerificationResult.Fail(TrustVerificationError.InvalidPayload, "Catalog payload failed lint rules.");

        // 4. Optional Revocations envelope (cannot disappear once seen, never rolled back).
        IReadOnlyList<RevocationEntry> revocations = [];
        long nextRevVersion = floor.HighestRevocationVersion;
        string nextRevDigest = floor.HighestRevocationDigest;
        if (bundle.RevocationsEnvelope is null)
        {
            if (floor.HighestRevocationVersion > 0)
                return CatalogRoleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Revocation list cannot disappear once seen.");
        }
        else
        {
            if (!TrustEnvelopeCodec.TryOpenCatalogRevocations(bundle.RevocationsEnvelope, expectedEnvironment, expectedChannel, out var rEnv, out var rInput, out var rErr)
                || rEnv is null)
                return CatalogRoleVerificationResult.Fail(rErr, $"Revocation list failed envelope verification ({rErr}).");
            if (!string.Equals(rEnv.KeyId, kl.CatalogKeyId, StringComparison.Ordinal) || !TrustEnvelopeCodec.VerifySignature(delegatedKeySpki, rInput, rEnv.Signature))
                return CatalogRoleVerificationResult.Fail(TrustVerificationError.BadSignature, "Revocation list signature is invalid.");
            var rev = rEnv.Payload;
            var revDigest = CatalogCodec.ContentHash(rev);
            if (rev.Version < floor.HighestRevocationVersion)
                return CatalogRoleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Revocation list version rolled back.");
            if (rev.Version == floor.HighestRevocationVersion && floor.HighestRevocationDigest.Length > 0 && !string.Equals(floor.HighestRevocationDigest, revDigest, StringComparison.Ordinal))
                return CatalogRoleVerificationResult.Fail(TrustVerificationError.ReplayDifferentContent, "Revocation list version matches floor with different bytes.");
            revocations = rev.Entries;
            nextRevVersion = rev.Version;
            nextRevDigest = revDigest;
        }

        // 5. Optional Timestamp envelope: if present, must be authentically signed by delegated catalog key and agree with manifest digest.
        if (bundle.TimestampEnvelope is not null)
        {
            if (!TrustEnvelopeCodec.TryOpenCatalogTimestamp(bundle.TimestampEnvelope, expectedEnvironment, expectedChannel, out var tEnv, out var tInput, out var tErr)
                || tEnv is null)
                return CatalogRoleVerificationResult.Fail(tErr, $"Timestamp failed envelope verification ({tErr}).");
            if (!string.Equals(tEnv.KeyId, kl.CatalogKeyId, StringComparison.Ordinal) || !TrustEnvelopeCodec.VerifySignature(delegatedKeySpki, tInput, tEnv.Signature))
                return CatalogRoleVerificationResult.Fail(TrustVerificationError.BadSignature, "Timestamp signature is invalid.");
            if (tEnv.Payload.ManifestVersion == manifest.Version && !string.Equals(tEnv.Payload.ManifestSha256, manifestDigest, StringComparison.Ordinal))
                return CatalogRoleVerificationResult.Fail(TrustVerificationError.DigestMismatch, "Timestamp manifest digest mismatch.");
        }

        var revokedIds = revocations.Select(r => r.EntryId).ToHashSet(StringComparer.Ordinal);
        var offered = catalog with { Entries = catalog.Entries.Where(e => !revokedIds.Contains(e.Id)).ToList() };

        var nextFloor = new CatalogRoleFloorState
        {
            HighestKeyListEpoch = Math.Max(floor.HighestKeyListEpoch, klEnv.Epoch),
            HighestKeyListVersion = Math.Max(floor.HighestKeyListVersion, kl.Version),
            HighestKeyListDigest = kl.Version >= floor.HighestKeyListVersion ? klDigest : floor.HighestKeyListDigest,
            ActiveCatalogKeyId = kl.CatalogKeyId,
            HighestManifestVersion = Math.Max(floor.HighestManifestVersion, manifest.Version),
            HighestManifestDigest = manifest.Version >= floor.HighestManifestVersion ? manifestDigest : floor.HighestManifestDigest,
            HighestRevocationVersion = nextRevVersion,
            HighestRevocationDigest = nextRevDigest,
            LastSeenUtcUnix = Math.Max(floor.LastSeenUtcUnix, nowUnix),
        };

        return new CatalogRoleVerificationResult(true, TrustVerificationError.None, "", offered, revocations, nextFloor, klEnv.Epoch, mEnv.Epoch);
    }
}
