using System.Security.Cryptography;
using System.Text;

namespace Revifox.Catalog.Tests;

/// <summary>Throwaway keys, generated at test time only (nothing is ever written to disk or the repo).</summary>
internal sealed class Pki : IDisposable
{
    public ECDsa Root { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public ECDsa Cat { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public ECDsa Other { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public byte[] RootPub => Root.ExportSubjectPublicKeyInfo();
    public byte[] CatPub => Cat.ExportSubjectPublicKeyInfo();

    public void Dispose()
    {
        Root.Dispose();
        Cat.Dispose();
        Other.Dispose();
    }
}

/// <summary>Builds a correctly signed bundle; every knob a test turns produces exactly one deviation.</summary>
internal sealed class Spec(Pki p)
{
    public const long T0 = 1_800_000_000;
    public const string Engine = "1.2.0";

    public Pki P { get; } = p;
    public Catalog Cat { get; set; } = Fx.ValidCatalog();
    public long KlVersion { get; set; } = 1;
    public long KlNotBefore { get; set; } = T0 - 100;
    public long KlExpires { get; set; } = T0 + 30 * 86_400;
    public ECDsa? KlSigner { get; set; }
    public string? KlSignerId { get; set; }
    public ECDsa? CatalogKeyPrivate { get; set; }
    public byte[]? CatalogKeyPublic { get; set; }
    public ECDsa? CatSigner { get; set; }
    public string? CatSignerId { get; set; }
    public bool WithTimestamp { get; set; } = true;
    public long TsIssued { get; set; } = T0 - 10;
    public long TsExpires { get; set; } = T0 + 7 * 24 * 3600 - 10;
    public RevocationList? Rev { get; set; }
    public byte[]? CatalogBytes { get; set; }
    public Dictionary<string, byte[]> ExtraArtifacts { get; } = new(StringComparer.Ordinal);
    public Func<KeyList, KeyList>? EditKeyList { get; set; }
    public Func<Manifest, Manifest>? EditManifest { get; set; }
    public Func<Timestamp, Timestamp>? EditTimestamp { get; set; }

    public static byte[] Utf8(string s) => new UTF8Encoding(false).GetBytes(s);

    public static byte[] Sign(ECDsa k, byte[] data) => k.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public CatalogBundle Build()
    {
        var catalogBytes = CatalogBytes ?? Utf8(CatalogJson.Serialize(Cat));
        var catPub = CatalogKeyPublic ?? P.CatPub;
        var kl = new KeyList
        {
            Version = KlVersion,
            CatalogKeyId = CatalogCodec.KeyId(catPub),
            CatalogPublicKey = Convert.ToHexStringLower(catPub),
            NotBefore = KlNotBefore,
            Expires = KlExpires,
        };
        kl = EditKeyList?.Invoke(kl) ?? kl;
        var klSigner = KlSigner ?? P.Root;
        var klBytes = CatalogCodec.Envelope(kl, KlSignerId ?? CatalogCodec.KeyId(klSigner.ExportSubjectPublicKeyInfo()), Sign(klSigner, CatalogCodec.PayloadBytes(kl)));

        var catSigner = CatSigner ?? CatalogKeyPrivate ?? P.Cat;
        var catId = CatSignerId ?? CatalogCodec.KeyId(catSigner.ExportSubjectPublicKeyInfo());

        var manifest = new Manifest
        {
            Version = Cat.Version,
            SchemaVersion = Cat.SchemaVersion,
            MinEngineVersion = Cat.MinEngineVersion,
            Artifacts = [new ManifestArtifact { Name = Manifest.CatalogArtifactName, Sha256 = Convert.ToHexStringLower(SHA256.HashData(catalogBytes)) },
                .. ExtraArtifacts.Select(e => new ManifestArtifact { Name = e.Key, Sha256 = Convert.ToHexStringLower(SHA256.HashData(e.Value)) })],
        };
        manifest = EditManifest?.Invoke(manifest) ?? manifest;
        var manifestBytes = CatalogCodec.Envelope(manifest, catId, Sign(catSigner, CatalogCodec.PayloadBytes(manifest)));

        byte[]? tsBytes = null;
        if (WithTimestamp)
        {
            var ts = new Timestamp
            {
                ManifestVersion = manifest.Version,
                ManifestSha256 = CatalogCodec.ContentHash(manifest),
                RevocationsVersion = Rev?.Version ?? 0,
                IssuedAt = TsIssued,
                Expires = TsExpires,
            };
            ts = EditTimestamp?.Invoke(ts) ?? ts;
            tsBytes = CatalogCodec.Envelope(ts, catId, Sign(catSigner, CatalogCodec.PayloadBytes(ts)));
        }

        byte[]? revBytes = Rev is null ? null : CatalogCodec.Envelope(Rev, catId, Sign(catSigner, CatalogCodec.PayloadBytes(Rev)));
        return new CatalogBundle(klBytes, manifestBytes, tsBytes, revBytes, new Dictionary<string, byte[]>(ExtraArtifacts) { [Manifest.CatalogArtifactName] = catalogBytes });
    }

    public static RevocationList Revoke(long version, params (string Id, RevocationAction Action)[] entries) => new()
    {
        Version = version,
        Entries = entries.Select(e => new RevocationEntry { EntryId = e.Id, Reason = RevocationReason.Unsafe, Action = e.Action }).ToList(),
    };
}
