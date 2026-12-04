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
/// Canonical codec and verifier for ECDSA P-256 authenticated app release metadata (spec §18, threat T11).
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
