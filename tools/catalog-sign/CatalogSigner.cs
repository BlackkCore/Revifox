using System.Security.Cryptography;
using System.Text;

namespace Revifox.CatalogSign;

public sealed class SigningException(string message) : Exception(message);

/// <summary>
/// Offline signing half of the TUF-like pipeline (spec section 18). Run only on the release machine, with the root key on removable
/// media or a token; the app never links this. Private keys are PKCS#8 PEM text held by the caller and are never part of the repo
/// (the CLI refuses to write one inside a git working tree). Everything is written in the canonical form of <c>CatalogCodec</c>, and
/// nothing is signed that the verifier would reject on its face: the catalog must pass <c>CatalogLinter</c> (ENGINE-MUST #1).
/// Crypto: ECDSA P-256 / SHA-256, IEEE P1363 signatures (see <c>CatalogCodec</c> for the Ed25519 decision).
/// </summary>
public static class CatalogSigner
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>A fresh P-256 key pair: private key as PKCS#8 PEM, public key as lowercase hex SubjectPublicKeyInfo (what gets pinned or listed).</summary>
    public static (string PrivatePem, string PublicHex) GenerateKeyPair()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key.ExportPkcs8PrivateKeyPem(), Convert.ToHexStringLower(key.ExportSubjectPublicKeyInfo()));
    }

    private static ECDsa LoadPrivate(string pem)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(pem);
            if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new SigningException("The key is not an ECDSA P-256 key.");
            return key;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            key.Dispose();
            throw new SigningException("The private key is not a readable PKCS#8 PEM ECDSA key.");
        }
    }

    private static (byte[] Signature, string KeyId) Sign(string privatePem, byte[] payload)
    {
        using var key = LoadPrivate(privatePem);
        return (key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation), PublicKeyId(key));
    }

    private static string PublicKeyId(ECDsa key) => Revifox.Catalog.CatalogCodec.KeyId(key.ExportSubjectPublicKeyInfo());

    public static string PublicKeyHexOf(string privatePem)
    {
        using var key = LoadPrivate(privatePem);
        return Convert.ToHexStringLower(key.ExportSubjectPublicKeyInfo());
    }

    /// <summary>Root-signed key list naming <paramref name="catalogPublicHex"/> as the catalog key until <paramref name="expires"/>.</summary>
    public static byte[] SignKeyList(string rootPrivatePem, string catalogPublicHex, long version, long notBefore, long expires)
    {
        byte[] spki;
        try { spki = Convert.FromHexString(catalogPublicHex); }
        catch (FormatException) { throw new SigningException("The catalog public key is not hex."); }
        using (var probe = ECDsa.Create())
        {
            try { probe.ImportSubjectPublicKeyInfo(spki, out _); }
            catch (CryptographicException) { throw new SigningException("The catalog public key is not a SubjectPublicKeyInfo."); }
        }
        if (version <= 0 || notBefore >= expires) throw new SigningException("Need version > 0 and notBefore < expires.");
        var kl = new Revifox.Catalog.KeyList
        {
            Version = version,
            CatalogKeyId = Revifox.Catalog.CatalogCodec.KeyId(spki),
            CatalogPublicKey = Convert.ToHexStringLower(spki),
            NotBefore = notBefore,
            Expires = expires,
        };
        var (sig, id) = Sign(rootPrivatePem, Revifox.Catalog.CatalogCodec.PayloadBytes(kl));
        if (id == kl.CatalogKeyId) throw new SigningException("The root key must not also be the catalog key.");
        return Revifox.Catalog.CatalogCodec.Envelope(kl, id, sig);
    }

    /// <summary>The release catalog.json: every <c>*.json</c> in the entries folder (ordinal order) as one catalog, with the given version.</summary>
    public static byte[] Assemble(string entriesDirectory, long version)
    {
        List<Revifox.Catalog.Catalog> parts;
        try
        {
            parts = [.. Directory.EnumerateFiles(entriesDirectory, "*.json").OrderBy(f => f, StringComparer.Ordinal)
                .Select(f => Revifox.Catalog.CatalogJson.Deserialize(File.ReadAllText(f, StrictUtf8)))];
        }
        catch (Exception ex) when (ex is Revifox.Catalog.CatalogFormatException or ArgumentException)
        {
            throw new SigningException("An entry file does not parse: " + ex.Message);
        }
        if (parts.Count == 0 || version <= 0) throw new SigningException("Need at least one entry file and version > 0.");
        if (parts.Select(p => p.MinEngineVersion).Distinct(StringComparer.Ordinal).Count() != 1) throw new SigningException("The entry files disagree on minEngineVersion.");
        return StrictUtf8.GetBytes(Revifox.Catalog.CatalogJson.Serialize(new Revifox.Catalog.Catalog
        {
            SchemaVersion = Revifox.Catalog.CatalogSchema.CurrentVersion,
            MinEngineVersion = parts[0].MinEngineVersion,
            Version = version,
            Entries = [.. parts.SelectMany(p => p.Entries)],
            Profiles = [.. parts.SelectMany(p => p.Profiles ?? [])],
        }));
    }

    /// <summary>
    /// Catalog-key-signed manifest for one release: lists catalog.json plus <paramref name="extraArtifacts"/> by SHA-256, taking version,
    /// schema and minimum engine from the catalog itself. Refuses a catalog that does not parse strictly or fails the linter.
    /// </summary>
    public static byte[] SignManifest(string catalogPrivatePem, byte[] catalogJson, IReadOnlyDictionary<string, byte[]>? extraArtifacts = null)
    {
        Revifox.Catalog.Catalog catalog;
        try
        {
            catalog = Revifox.Catalog.CatalogJson.Deserialize(StrictUtf8.GetString(catalogJson));
        }
        catch (Exception ex) when (ex is Revifox.Catalog.CatalogFormatException or ArgumentException)
        {
            throw new SigningException("catalog.json does not parse: " + ex.Message);
        }
        var errors = Revifox.Catalog.CatalogLinter.Lint(catalog).Where(f => f.Severity == Revifox.Catalog.LintSeverity.Error).Select(f => f.Code).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (errors.Count > 0) throw new SigningException("catalog.json fails lint: " + string.Join(", ", errors));
        var artifacts = new List<Revifox.Catalog.ManifestArtifact> { Artifact(Revifox.Catalog.Manifest.CatalogArtifactName, catalogJson) };
        foreach (var (name, bytes) in (extraArtifacts ?? new Dictionary<string, byte[]>()).OrderBy(a => a.Key, StringComparer.Ordinal))
        {
            if (name == Revifox.Catalog.Manifest.CatalogArtifactName) throw new SigningException("catalog.json is added automatically.");
            artifacts.Add(Artifact(name, bytes));
        }
        var manifest = new Revifox.Catalog.Manifest { Version = catalog.Version, SchemaVersion = catalog.SchemaVersion, MinEngineVersion = catalog.MinEngineVersion, Artifacts = artifacts };
        var (sig, id) = Sign(catalogPrivatePem, Revifox.Catalog.CatalogCodec.PayloadBytes(manifest));
        return Revifox.Catalog.CatalogCodec.Envelope(manifest, id, sig);
    }

    private static Revifox.Catalog.ManifestArtifact Artifact(string name, byte[] bytes) =>
        new() { Name = name, Sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes)) };

    /// <summary>Short-lived freshness statement for a signed manifest (and the current revocation list version, 0 for none).</summary>
    public static byte[] SignTimestamp(string catalogPrivatePem, byte[] signedManifest, long revocationsVersion, long issuedAt, long expires)
    {
        if (!Revifox.Catalog.CatalogCodec.TryDecodeManifest(signedManifest, out var m) || m is null) throw new SigningException("The manifest is not a canonical signed manifest.");
        if (issuedAt >= expires || revocationsVersion < 0) throw new SigningException("Need issuedAt < expires and revocationsVersion >= 0.");
        if (expires - issuedAt > Revifox.Catalog.CatalogVerifier.MaxTimestampLifetimeSeconds) throw new SigningException("A timestamp valid for more than 8 days would be treated as unconfirmed by the verifier.");
        var ts = new Revifox.Catalog.Timestamp
        {
            ManifestVersion = m.Payload.Version,
            ManifestSha256 = Revifox.Catalog.CatalogCodec.ContentHash(m.Payload),
            RevocationsVersion = revocationsVersion,
            IssuedAt = issuedAt,
            Expires = expires,
        };
        var (sig, id) = Sign(catalogPrivatePem, Revifox.Catalog.CatalogCodec.PayloadBytes(ts));
        return Revifox.Catalog.CatalogCodec.Envelope(ts, id, sig);
    }

    /// <summary>Cumulative revocation list: pass every revocation still in force, not just the new ones.</summary>
    public static byte[] SignRevocations(string catalogPrivatePem, long version, IReadOnlyList<Revifox.Catalog.RevocationEntry> entries)
    {
        if (version <= 0) throw new SigningException("Revocation list version must be > 0.");
        var list = new Revifox.Catalog.RevocationList { Version = version, Entries = entries };
        var (sig, id) = Sign(catalogPrivatePem, Revifox.Catalog.CatalogCodec.PayloadBytes(list));
        return Revifox.Catalog.CatalogCodec.Envelope(list, id, sig);
    }
}
