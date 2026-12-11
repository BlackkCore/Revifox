using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Revifox.Catalog;

namespace Revifox.Updater;

/// <summary>ECDSA P-256 signed envelope for app release metadata, verified against the pinned root via root-signed KeyList.</summary>
public sealed record SignedAppUpdateManifest
{
    public required string KeyId { get; init; }
    public required string Signature { get; init; }
    public required AppUpdateManifest Payload { get; init; }
}

/// <summary>Authenticated release metadata bundle: root-signed keylist + release-key-signed app manifest.</summary>
public sealed record AppUpdateManifestBundle(byte[] KeyListBytes, byte[] SignedManifestBytes);

/// <summary>
/// Canonical codec and verifier for ECDSA P-256 authenticated app release metadata.
/// Shares the exact same pinned-root -> KeyList trust chain used by <see cref="CatalogVerifier"/>.
/// </summary>
public static class AppManifestCodec
{
    private const int MaxMetadataBytes = 128 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static byte[] CanonicalPayloadBytes(AppUpdateManifest payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        return JsonSerializer.SerializeToUtf8Bytes(payload, UpdaterJsonContext.Default.AppUpdateManifest);
    }

    public static byte[] SignManifest(string releasePrivateKeyPem, AppUpdateManifest payload)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(releasePrivateKeyPem);
        ArgumentNullException.ThrowIfNull(payload);

        using var key = ECDsa.Create();
        key.ImportFromPem(releasePrivateKeyPem);
        if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new ArgumentException("Release signing key must be ECDSA P-256.", nameof(releasePrivateKeyPem));

        var canonical = CanonicalPayloadBytes(payload);
        var sig = key.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var keyId = CatalogCodec.KeyId(key.ExportSubjectPublicKeyInfo());
        var envelope = new SignedAppUpdateManifest
        {
            KeyId = keyId,
            Signature = Convert.ToHexStringLower(sig),
            Payload = payload,
        };
        return JsonSerializer.SerializeToUtf8Bytes(envelope, UpdaterJsonContext.Default.SignedAppUpdateManifest);
    }

    /// <summary>
    /// Verifies an <see cref="AppUpdateManifestBundle"/> against <paramref name="pinnedRootPublicKey"/>:
    /// checks root signature on KeyList, keylist validity window and monotonic version, and release-key ECDSA P-256
    /// signature over the canonical <see cref="AppUpdateManifest"/> payload.
    /// </summary>
    public static bool TryVerifyBundle(
        AppUpdateManifestBundle bundle,
        byte[] pinnedRootPublicKey,
        DateTimeOffset nowUtc,
        long minKeyListVersion,
        out AppUpdateManifest? manifest,
        out long keyListVersion,
        out string error)
    {
        manifest = null;
        keyListVersion = 0;
        error = "";

        if (bundle is null || bundle.KeyListBytes is null || bundle.SignedManifestBytes is null)
        {
            error = "Release metadata bundle is incomplete.";
            return false;
        }
        if (bundle.KeyListBytes.Length == 0 || bundle.KeyListBytes.Length > MaxMetadataBytes
            || bundle.SignedManifestBytes.Length == 0 || bundle.SignedManifestBytes.Length > MaxMetadataBytes)
        {
            error = "Release metadata bundle size is out of bounds.";
            return false;
        }
        if (pinnedRootPublicKey is null || pinnedRootPublicKey.Length == 0)
        {
            error = "Pinned root public key is not configured.";
            return false;
        }

        // 1. Verify root-signed KeyList using the same canonical codec as CatalogVerifier.
        if (!CatalogCodec.TryDecodeKeyList(bundle.KeyListBytes, out var signedKeyList) || signedKeyList is null)
        {
            error = "KeyList failed strict canonical decoding.";
            return false;
        }

        var rootKeyId = CatalogCodec.KeyId(pinnedRootPublicKey);
        if (!string.Equals(signedKeyList.KeyId, rootKeyId, StringComparison.Ordinal))
        {
            error = "KeyList is not signed by the pinned root key.";
            return false;
        }

        if (!VerifyEcdsaP256(pinnedRootPublicKey, CatalogCodec.PayloadBytes(signedKeyList.Payload), signedKeyList.Signature))
        {
            error = "KeyList root signature is invalid.";
            return false;
        }

        var kl = signedKeyList.Payload;
        if (kl.Version < minKeyListVersion || kl.Version <= 0)
        {
            error = $"KeyList version {kl.Version} is rolled back below {minKeyListVersion}.";
            return false;
        }

        var nowUnix = nowUtc.ToUnixTimeSeconds();
        if (nowUnix < kl.NotBefore)
        {
            error = "KeyList is not yet valid.";
            return false;
        }
        if (nowUnix >= kl.Expires || kl.NotBefore >= kl.Expires)
        {
            error = "KeyList has expired.";
            return false;
        }

        byte[] releasePublicKey;
        try { releasePublicKey = Convert.FromHexString(kl.CatalogPublicKey); }
        catch (FormatException)
        {
            error = "KeyList contains a malformed public key.";
            return false;
        }

        if (!string.Equals(CatalogCodec.KeyId(releasePublicKey), kl.CatalogKeyId, StringComparison.Ordinal)
            || string.Equals(kl.CatalogKeyId, rootKeyId, StringComparison.Ordinal))
        {
            error = "KeyList key ID is invalid or matches the offline root key.";
            return false;
        }

        // 2. Decode and verify SignedAppUpdateManifest strictly (canonical byte check).
        SignedAppUpdateManifest? envelope;
        try
        {
            _ = StrictUtf8.GetString(bundle.SignedManifestBytes);
            envelope = JsonSerializer.Deserialize(bundle.SignedManifestBytes, UpdaterJsonContext.Default.SignedAppUpdateManifest);
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException or NotSupportedException)
        {
            error = "Signed app release manifest failed strict JSON decoding.";
            return false;
        }

        if (envelope?.Payload is null || string.IsNullOrEmpty(envelope.KeyId) || string.IsNullOrEmpty(envelope.Signature))
        {
            error = "Signed app release manifest is missing required fields.";
            return false;
        }

        if (!JsonSerializer.SerializeToUtf8Bytes(envelope, UpdaterJsonContext.Default.SignedAppUpdateManifest)
                .AsSpan().SequenceEqual(bundle.SignedManifestBytes))
        {
            error = "Signed app release manifest is not in canonical JSON form.";
            return false;
        }

        if (!string.Equals(envelope.KeyId, kl.CatalogKeyId, StringComparison.Ordinal))
        {
            error = "App release manifest was not signed by the key authorized in KeyList.";
            return false;
        }

        var canonical = CanonicalPayloadBytes(envelope.Payload);
        if (!VerifyEcdsaP256(releasePublicKey, canonical, envelope.Signature))
        {
            error = "App release manifest signature is invalid.";
            return false;
        }

        manifest = envelope.Payload;
        keyListVersion = kl.Version;
        return true;
    }

    private static bool VerifyEcdsaP256(byte[] publicKeySpki, byte[] payload, string signatureHex)
    {
        byte[] sig;
        try { sig = Convert.FromHexString(signatureHex); }
        catch (FormatException) { return false; }
        if (sig.Length != 64) return false;

        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(publicKeySpki, out _);
            if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") return false;
            return key.VerifyData(payload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}

/// <summary>
/// Protected monotonic trust floors persisted separately from installed application state.
/// Never resets on reinstall; keeps highest-seen, installed, pending and last-known-good distinct;
/// and preserves authenticated revocations and floors even when a subsequent installation fails.
/// </summary>
public sealed record TrustFloorState
{
    public const int CurrentSchemaVersion = 1;
    public const string FileName = "trust-floors.json";

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;
    public TrustEnvironment Environment { get; init; } = TrustEnvironment.Production;
    public string Channel { get; init; } = TrustChannels.ProductionStable;
    public string ActiveReleaseRootKeyId { get; init; } = "";
    public string ActiveReleaseRootPublicKeyHex { get; init; } = "";
    public string? NativeCatalogRootKeyId { get; init; }
    public long HighestCheckpointSequence { get; init; }
    public string HighestCheckpointDigest { get; init; } = "";
    public string? CheckpointMinReleaseVersion { get; init; }
    public long HighestReleaseEpoch { get; init; }
    public string HighestReleaseVersion { get; init; } = "";
    public long HighestReleaseMonotonic { get; init; }
    public string HighestReleaseOuterDigest { get; init; } = "";
    public long HighestCatalogEpoch { get; init; }
    public long HighestCatalogVersion { get; init; }
    public long LastSeenUtcUnix { get; init; }
    public string InstalledVersion { get; init; } = "";
    public string PendingVersion { get; init; } = "";
    public string LastKnownGoodVersion { get; init; } = "";
    public IReadOnlyList<string> RevokedKeyIds { get; init; } = [];
    public IReadOnlyList<string> RevokedReleaseVersions { get; init; } = [];
    public IReadOnlyList<string> RevokedVerifierSha256s { get; init; } = [];
    public IReadOnlyList<string> RevokedInterpreterVersions { get; init; } = [];
}

public sealed record ReleaseBundleVerificationResult(
    bool Accepted,
    TrustVerificationError Error,
    string Reason,
    TrustCheckpointV1? Checkpoint,
    OuterReleaseRecordV1? OuterRecord,
    InnerPayloadManifestV1? InnerManifest,
    TrustFloorState? UpdatedFloor)
{
    internal static ReleaseBundleVerificationResult Fail(TrustVerificationError error, string reason, TrustFloorState? updatedFloor = null) =>
        new(false, error, reason, null, null, null, updatedFloor);
}

/// <summary>
/// v1.1.0 release-role trust verifier and monotonic floor store.
/// Enforces role separation (Release != Catalog), environment/channel separation, checkpoint freshness,
/// clock-rollback checks, same-epoch/same-sequence different-bytes replay refusal, key rotation, and durable floor persistence.
/// </summary>
public static class ReleaseTrustVerifier
{
    public const long MaxClockRollbackToleranceSeconds = 300;

    public static ReleaseBundleVerificationResult VerifyReleaseBundle(
        byte[] signedCheckpointBytes,
        byte[] signedOuterRecordBytes,
        byte[] signedInnerManifestBytes,
        TrustFloorState floor,
        byte[] pinnedReleaseRootPublicKey,
        string? catalogRootKeyId,
        DateTimeOffset nowUtc,
        TrustEnvironment expectedEnvironment,
        string expectedChannel,
        string? expectedSourceRevision = null)
    {
        ArgumentNullException.ThrowIfNull(floor);
        ArgumentNullException.ThrowIfNull(pinnedReleaseRootPublicKey);

        if (floor.Environment != expectedEnvironment || !string.Equals(floor.Channel, expectedChannel, StringComparison.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.EnvironmentMismatch, "Persisted trust floor environment or channel does not match.");

        var effectiveRootSpki = pinnedReleaseRootPublicKey;
        if (!string.IsNullOrEmpty(floor.ActiveReleaseRootPublicKeyHex))
        {
            try { effectiveRootSpki = Convert.FromHexString(floor.ActiveReleaseRootPublicKeyHex); }
            catch (FormatException)
            {
                return ReleaseBundleVerificationResult.Fail(TrustVerificationError.InvalidKeyId, "Persisted rotated release root public key is malformed.");
            }
        }

        if (effectiveRootSpki.Length == 0)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.KeyNotAuthorized, "Release root public key is empty.");
        var releaseRootKeyId = CatalogCodec.KeyId(effectiveRootSpki);
        if (!string.IsNullOrEmpty(catalogRootKeyId) && string.Equals(releaseRootKeyId, catalogRootKeyId, StringComparison.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.RoleMismatch, "Release root key must be distinct from catalog root key.");
        if (floor.RevokedKeyIds.Contains(releaseRootKeyId, StringComparer.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.KeyRevoked, "Release root key is revoked in persisted trust floor.");

        var nowUnix = nowUtc.ToUnixTimeSeconds();
        if (nowUnix <= 0 || (floor.LastSeenUtcUnix > 0 && nowUnix + MaxClockRollbackToleranceSeconds < floor.LastSeenUtcUnix))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.ClockSkewOrRollback, "Clock rolled back below protected last-seen UTC time.");

        // 1. Verify checkpoint envelope (Release role only).
        if (!TrustEnvelopeCodec.TryOpenCheckpoint(signedCheckpointBytes, expectedEnvironment, expectedChannel, out var cpEnv, out var cpInput, out var cpErr) || cpEnv is null)
            return ReleaseBundleVerificationResult.Fail(cpErr, $"Checkpoint envelope verification failed ({cpErr}).");
        if (!string.Equals(cpEnv.KeyId, releaseRootKeyId, StringComparison.Ordinal)
            || !TrustEnvelopeCodec.VerifySignature(effectiveRootSpki, cpInput, cpEnv.Signature))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.BadSignature, "Checkpoint signature is invalid.");

        var cp = cpEnv.Payload;
        if (!TrustEnvelopeCodec.ValidateCheckpoint(cp, out var cpValErr))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.InvalidPayload, cpValErr);
        if (nowUnix < cp.IssuedAtUnix)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.NotYetValid, "Checkpoint issuedAt is in the future.");
        if (nowUnix >= cp.ExpiresAtUnix)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.Expired, "Checkpoint has expired.");

        var cpDigest = TrustEnvelopeCodec.ContentHash(cp);
        if (cp.Sequence < floor.HighestCheckpointSequence)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.SequenceRollback, $"Checkpoint sequence {cp.Sequence} is below floor {floor.HighestCheckpointSequence}.");
        if (cp.Sequence == floor.HighestCheckpointSequence && floor.HighestCheckpointDigest.Length > 0 && !string.Equals(floor.HighestCheckpointDigest, cpDigest, StringComparison.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.ReplayDifferentContent, "Checkpoint sequence matches floor with different signed bytes.");
        if (cpEnv.Epoch < floor.HighestReleaseEpoch)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Checkpoint epoch is rolled back below floor.");

        _ = Revifox.Core.SemanticVersion.TryParse(cp.MinReleaseVersion, out var minimumRelease);
        var minimumReleaseText = cp.MinReleaseVersion;
        if (floor.CheckpointMinReleaseVersion is { } savedMinimum)
        {
            if (!Revifox.Core.SemanticVersion.TryParse(savedMinimum, out var savedVersion))
                return ReleaseBundleVerificationResult.Fail(TrustVerificationError.InvalidPayload, "Protected checkpoint release minimum is invalid.");
            if (savedVersion!.CompareTo(minimumRelease) > 0)
            {
                minimumRelease = savedVersion;
                minimumReleaseText = savedMinimum;
            }
        }

        // Authenticated checkpoint revocations and sequence floors persist monotonically even if release verification subsequently fails.
        var mergedRevokedKeys = UnionSorted(floor.RevokedKeyIds, cp.RevokedKeyIds);
        var mergedRevokedReleases = UnionSorted(floor.RevokedReleaseVersions, cp.RevokedReleaseVersions);
        var mergedRevokedVerifiers = UnionSorted(floor.RevokedVerifierSha256s, cp.RevokedVerifierSha256s);
        var mergedRevokedInterpreters = UnionSorted(floor.RevokedInterpreterVersions, cp.RevokedInterpreterVersions);

        var floorAfterCheckpoint = floor with
        {
            ActiveReleaseRootKeyId = releaseRootKeyId,
            HighestCheckpointSequence = Math.Max(floor.HighestCheckpointSequence, cp.Sequence),
            HighestCheckpointDigest = cp.Sequence >= floor.HighestCheckpointSequence ? cpDigest : floor.HighestCheckpointDigest,
            CheckpointMinReleaseVersion = minimumReleaseText,
            HighestReleaseEpoch = Math.Max(floor.HighestReleaseEpoch, cp.MinReleaseEpoch),
            HighestCatalogEpoch = Math.Max(floor.HighestCatalogEpoch, cp.MinCatalogEpoch),
            HighestCatalogVersion = Math.Max(floor.HighestCatalogVersion, cp.MinCatalogVersion),
            LastSeenUtcUnix = Math.Max(floor.LastSeenUtcUnix, nowUnix),
            RevokedKeyIds = mergedRevokedKeys,
            RevokedReleaseVersions = mergedRevokedReleases,
            RevokedVerifierSha256s = mergedRevokedVerifiers,
            RevokedInterpreterVersions = mergedRevokedInterpreters,
        };

        if (mergedRevokedKeys.Contains(releaseRootKeyId, StringComparer.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.KeyRevoked, "Release signing key is revoked by checkpoint.", floorAfterCheckpoint);

        // 2. Verify outer release record envelope.
        if (!TrustEnvelopeCodec.TryOpenOuterRecord(signedOuterRecordBytes, expectedEnvironment, expectedChannel, out var outerEnv, out var outerInput, out var outerErr) || outerEnv is null)
            return ReleaseBundleVerificationResult.Fail(outerErr, $"Outer release record failed envelope verification ({outerErr}).", floorAfterCheckpoint);
        if (!string.Equals(outerEnv.KeyId, releaseRootKeyId, StringComparison.Ordinal)
            || !TrustEnvelopeCodec.VerifySignature(effectiveRootSpki, outerInput, outerEnv.Signature))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.BadSignature, "Outer release record signature is invalid.", floorAfterCheckpoint);
        if (outerEnv.Epoch < floorAfterCheckpoint.HighestReleaseEpoch)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Outer release record epoch is rolled back.", floorAfterCheckpoint);

        var outer = outerEnv.Payload;
        if (!TrustEnvelopeCodec.ValidateOuterRecord(outer, out var outerValErr))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.InvalidPayload, outerValErr, floorAfterCheckpoint);
        if (cp.Sequence < outer.MinCheckpointSequence)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Checkpoint sequence is older than outer record minimum.", floorAfterCheckpoint);
        if (!string.IsNullOrEmpty(expectedSourceRevision) && !string.Equals(outer.SourceRevision, expectedSourceRevision, StringComparison.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.InvalidPayload, "Outer release record source revision does not match expected source identity.", floorAfterCheckpoint);
        if (mergedRevokedReleases.Contains(outer.Version, StringComparer.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.KeyRevoked, "Release version is revoked.", floorAfterCheckpoint);

        if (!Revifox.Core.SemanticVersion.TryParse(outer.Version, out var outerVer)
            || outerVer!.CompareTo(minimumRelease) < 0)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Release version is below checkpoint minimum.", floorAfterCheckpoint);
        if (!string.IsNullOrEmpty(floor.HighestReleaseVersion)
            && Revifox.Core.SemanticVersion.TryParse(floor.HighestReleaseVersion, out var floorVer)
            && outerVer.CompareTo(floorVer) < 0)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Release SemVer is below persisted floor.", floorAfterCheckpoint);
        if (outer.MonotonicVersion < floor.HighestReleaseMonotonic)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Release monotonic version is below persisted floor.", floorAfterCheckpoint);

        var outerDigest = TrustEnvelopeCodec.ContentHash(outer);
        if (outer.MonotonicVersion == floor.HighestReleaseMonotonic && floor.HighestReleaseOuterDigest.Length > 0
            && !string.Equals(floor.HighestReleaseOuterDigest, outerDigest, StringComparison.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.ReplayDifferentContent, "Same release monotonic version with different signed bytes.", floorAfterCheckpoint);

        // 3. Verify inner payload manifest envelope and exact digest binding to outer record.
        var actualInnerDigest = TrustEnvelopeCodec.DigestHex(signedInnerManifestBytes);
        if (!string.Equals(actualInnerDigest, outer.InnerManifestSha256, StringComparison.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.DigestMismatch, "Inner payload manifest digest does not match outer release record.", floorAfterCheckpoint);

        if (!TrustEnvelopeCodec.TryOpenInnerManifest(signedInnerManifestBytes, expectedEnvironment, expectedChannel, out var innerEnv, out var innerInput, out var innerErr) || innerEnv is null)
            return ReleaseBundleVerificationResult.Fail(innerErr, $"Inner manifest envelope verification failed ({innerErr}).", floorAfterCheckpoint);
        if (!string.Equals(innerEnv.KeyId, releaseRootKeyId, StringComparison.Ordinal)
            || !TrustEnvelopeCodec.VerifySignature(effectiveRootSpki, innerInput, innerEnv.Signature))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.BadSignature, "Inner payload manifest signature is invalid.", floorAfterCheckpoint);
        if (innerEnv.Epoch < floorAfterCheckpoint.HighestReleaseEpoch)
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.SequenceRollback, "Inner payload manifest epoch is rolled back.", floorAfterCheckpoint);

        var inner = innerEnv.Payload;
        if (!TrustEnvelopeCodec.ValidateInnerManifest(inner, out var innerValErr))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.InvalidPayload, innerValErr, floorAfterCheckpoint);
        if (mergedRevokedInterpreters.Contains(inner.InterpreterVersion, StringComparer.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.KeyRevoked, "Release interpreter version is revoked.", floorAfterCheckpoint);
        if (!string.Equals(inner.Version, outer.Version, StringComparison.Ordinal)
            || inner.MonotonicVersion != outer.MonotonicVersion
            || inner.Architecture != outer.Architecture
            || !string.Equals(inner.SourceRevision, outer.SourceRevision, StringComparison.Ordinal))
            return ReleaseBundleVerificationResult.Fail(TrustVerificationError.InvalidPayload, "Inner manifest identity disagrees with outer release record.", floorAfterCheckpoint);

        var finalFloor = floorAfterCheckpoint with
        {
            HighestReleaseEpoch = Math.Max(floorAfterCheckpoint.HighestReleaseEpoch, Math.Max(outerEnv.Epoch, innerEnv.Epoch)),
            HighestReleaseVersion = outer.Version,
            HighestReleaseMonotonic = Math.Max(floorAfterCheckpoint.HighestReleaseMonotonic, outer.MonotonicVersion),
            HighestReleaseOuterDigest = outer.MonotonicVersion >= floorAfterCheckpoint.HighestReleaseMonotonic ? outerDigest : floorAfterCheckpoint.HighestReleaseOuterDigest,
        };

        return new ReleaseBundleVerificationResult(true, TrustVerificationError.None, "", cp, outer, inner, finalFloor);
    }

    /// <summary>Applies a verified dual-signed release-role key rotation onto <paramref name="floor"/>.</summary>
    public static bool TryApplyReleaseKeyRotation(
        byte[] dualSignedRotationBytes,
        TrustFloorState floor,
        byte[] pinnedReleaseRootPublicKey,
        DateTimeOffset nowUtc,
        out TrustFloorState? updatedFloor,
        out TrustVerificationError error)
    {
        updatedFloor = null;
        var currentSpki = string.IsNullOrEmpty(floor.ActiveReleaseRootPublicKeyHex)
            ? pinnedReleaseRootPublicKey
            : Convert.FromHexString(floor.ActiveReleaseRootPublicKeyHex);

        if (!TrustEnvelopeCodec.TryVerifyDualSignedKeyRotation(
            dualSignedRotationBytes, currentSpki, TrustRole.Release, floor.Environment, floor.Channel, nowUtc,
            out var record, out var newSpki, out error) || record is null)
            return false;

        if (record.NewEpoch <= floor.HighestReleaseEpoch)
        {
            error = TrustVerificationError.SequenceRollback;
            return false;
        }
        if (floor.RevokedKeyIds.Contains(record.NewKeyId, StringComparer.Ordinal))
        {
            error = TrustVerificationError.KeyRevoked;
            return false;
        }

        updatedFloor = floor with
        {
            ActiveReleaseRootKeyId = record.NewKeyId,
            ActiveReleaseRootPublicKeyHex = Convert.ToHexStringLower(newSpki),
            HighestReleaseEpoch = record.NewEpoch,
            LastSeenUtcUnix = Math.Max(floor.LastSeenUtcUnix, nowUtc.ToUnixTimeSeconds()),
        };
        error = TrustVerificationError.None;
        return true;
    }

    public static void SaveFloorAtomic(string protectedDirectory, TrustFloorState floor)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(protectedDirectory);
        ArgumentNullException.ThrowIfNull(floor);
        Directory.CreateDirectory(protectedDirectory);
        var path = Path.Combine(Path.GetFullPath(protectedDirectory), TrustFloorState.FileName);
        var tmp = path + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(floor, UpdaterJsonContext.Default.TrustFloorState);
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, path, overwrite: true);
    }

    public static bool TryLoadFloor(string protectedDirectory, out TrustFloorState? floor, out string error)
    {
        floor = null;
        error = "";
        var path = Path.Combine(Path.GetFullPath(protectedDirectory), TrustFloorState.FileName);
        if (!File.Exists(path)) { error = "Trust floor state is missing."; return false; }
        try
        {
            floor = JsonSerializer.Deserialize(File.ReadAllBytes(path), UpdaterJsonContext.Default.TrustFloorState);
            if (floor is null || floor.SchemaVersion != TrustFloorState.CurrentSchemaVersion)
            {
                floor = null;
                error = "Trust floor state schema version is unsupported.";
                return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is JsonException or IOException or NotSupportedException)
        {
            error = "Trust floor state is corrupt or unreadable.";
            return false;
        }
    }

    private static IReadOnlyList<string> UnionSorted(IReadOnlyList<string> a, IReadOnlyList<string> b)
    {
        var set = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var x in a) set.Add(x);
        foreach (var x in b) set.Add(x);
        return [.. set];
    }
}
