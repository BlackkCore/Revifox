using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Revifox.Catalog;

/// <summary>
/// One downloaded catalog release held in memory: the four signed documents (raw bytes, exactly as downloaded) and the artifacts
/// the manifest lists. <see cref="Timestamp"/> and <see cref="Revocations"/> are optional on the wire.
/// </summary>
public sealed record CatalogBundle(byte[] KeyList, byte[] Manifest, byte[]? Timestamp, byte[]? Revocations, IReadOnlyDictionary<string, byte[]> Artifacts);

/// <summary>
/// What the verifier remembers between runs (kept in the admin-only directory by <see cref="CatalogStore"/>). A plain record.
/// Every field only ever moves forward, and only when a catalog is accepted.
/// </summary>
public sealed record VerifierState
{
    public static VerifierState Initial { get; } = new();

    public long HighestAcceptedVersion { get; init; }

    /// <summary>Hex hash of the canonical manifest payload accepted at <see cref="HighestAcceptedVersion"/>: same version + different hash = replay.</summary>
    public string ContentSha256 { get; init; } = "";

    public long HighestKeyListVersion { get; init; }
    public string CatalogKeyId { get; init; } = "";
    public long HighestRevocationVersion { get; init; }
    public string RevocationContentSha256 { get; init; } = "";

    /// <summary>When the stored catalog was accepted; key-list validity of a stored catalog is judged at this time (see <see cref="CatalogVerifier.Verify"/>).</summary>
    public long AcceptedAtUnix { get; init; }
}

public enum VerificationStatus { Accepted, Rejected, Ignored }

public enum VerificationReason
{
    None,
    TooLarge,
    Malformed,
    NonCanonical,
    KeyListNotSignedByRoot,
    KeyListNotYetValid,
    KeyListExpired,
    KeyListRollback,
    CatalogKeyNotNamed,
    BadSignature,
    ArtifactSetMismatch,
    ArtifactHashMismatch,
    Downgrade,
    Replay,
    ManifestMismatch,
    LintFailed,
    RevocationRollback,
    TimestampMismatch,

    /// <summary>Only with <see cref="VerificationStatus.Ignored"/>: a newer schema or engine requirement. Nothing is wrong; keep the last compatible catalog.</summary>
    Incompatible,
}

public enum VerificationWarning
{
    /// <summary>The timestamp is missing, expired, or does not describe this manifest or revocation list. A warning, never a block (spec sections 7 and 18).</summary>
    CatalogFreshnessUnconfirmed,

    /// <summary>A stored catalog is still being used after its key list expired (it was valid when accepted).</summary>
    CatalogKeyExpiredSinceAcceptance,
}

/// <param name="Catalog">Accepted only: the OFFERED set (revoked entries already removed). Never null when accepted.</param>
/// <param name="Revocations">Accepted only: every revocation in force.</param>
/// <param name="RevokedApplied">Revocations whose entry id the caller said is already applied. Action RecommendUndo means the engine should recommend undo.</param>
/// <param name="LintCodes">Rejected(LintFailed) only: the lint error codes.</param>
/// <param name="NewState">Accepted only: the state to persist.</param>
public sealed record VerificationResult(
    VerificationStatus Status,
    VerificationReason Reason,
    IReadOnlyList<VerificationWarning> Warnings,
    Catalog? Catalog,
    IReadOnlyList<RevocationEntry> Revocations,
    IReadOnlyList<RevocationEntry> RevokedApplied,
    IReadOnlyList<string> LintCodes,
    VerifierState? NewState,
    VerifiedCatalog? VerifiedCatalog = null)
{
    public bool IsAccepted => Status == VerificationStatus.Accepted;

    internal static VerificationResult Rejected(VerificationReason reason, IReadOnlyList<string>? lintCodes = null) =>
        new(VerificationStatus.Rejected, reason, [], null, [], [], lintCodes ?? [], null, null);

    internal static VerificationResult Ignored(VerificationReason reason) => new(VerificationStatus.Ignored, reason, [], null, [], [], [], null, null);
}

/// <summary>
/// Pure, offline verification of a catalog release (spec section 18; ENGINE-MUST #1). A function of the bundle bytes, the remembered
/// <see cref="VerifierState"/>, the supplied time and the pinned root key: no I/O, no clock, no network. Any failure is a
/// <see cref="VerificationStatus.Rejected"/> result (never an exception) and the caller keeps its last good catalog.
/// </summary>
public static partial class CatalogVerifier
{
    public const int MaxBundleBytes = 8 * 1024 * 1024;
    public const int MaxSignedDocumentBytes = 512 * 1024;
    public const int MaxArtifacts = 64;
    public const int MaxCatalogEntries = 2_000;
    public const int MaxRevocationEntries = 5_000;
    public const long MaxTimestampLifetimeSeconds = 8 * 24 * 3600;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private const string P256Oid = "1.2.840.10045.3.1.7";

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?\z")]
    private static partial Regex ArtifactNameRegex();

    [GeneratedRegex(@"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z")]
    private static partial Regex VersionRegex();

    [GeneratedRegex(@"^[a-z0-9]+(-[a-z0-9]+)*\z")]
    private static partial Regex EntryIdRegex();

    /// <param name="engineVersion">"major.minor.patch" of the running engine.</param>
    /// <param name="pinnedRootPublicKey">DER SubjectPublicKeyInfo of the root key compiled into the app.</param>
    /// <param name="appliedIds">Entry ids already applied on this PC, so revoked ones can be reported in <see cref="VerificationResult.RevokedApplied"/>.</param>
    public static VerificationResult Verify(
        CatalogBundle bundle,
        VerifierState state,
        DateTimeOffset now,
        string engineVersion,
        byte[] pinnedRootPublicKey,
        IReadOnlySet<string>? appliedIds = null) =>
        VerifyCore(bundle, state, now, engineVersion, pinnedRootPublicKey, appliedIds, null);

    /// <summary>
    /// Same as <see cref="Verify"/>; <paramref name="keyListValidityAt"/> (internal on purpose: only the store may use it) judges the key
    /// list's validity window at that time instead of <paramref name="now"/>. A stored catalog is judged at acceptance time so an
    /// offline PC keeps its fixes after the key list expires; it gets a warning instead. Freshness always uses <paramref name="now"/>.
    /// </summary>
    internal static VerificationResult VerifyCore(
        CatalogBundle bundle,
        VerifierState state,
        DateTimeOffset now,
        string engineVersion,
        byte[] pinnedRootPublicKey,
        IReadOnlySet<string>? appliedIds,
        DateTimeOffset? keyListValidityAt,
        bool lint = true) // false: only for CatalogStore.VersionOutdatedByLint, which never serves the result
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(engineVersion);
        ArgumentNullException.ThrowIfNull(pinnedRootPublicKey);
        var engine = ParseVersion(engineVersion) ?? throw new ArgumentException("engineVersion must be major.minor.patch.", nameof(engineVersion));
        using var root = ImportP256(pinnedRootPublicKey) ?? throw new ArgumentException("pinnedRootPublicKey is not an ECDSA P-256 SubjectPublicKeyInfo.", nameof(pinnedRootPublicKey));
        var rootId = CatalogCodec.KeyId(pinnedRootPublicKey);
        var t = now.ToUnixTimeSeconds();
        var tKey = (keyListValidityAt ?? now).ToUnixTimeSeconds();
        var warnings = new List<VerificationWarning>();

        // 1. resource caps, before anything is parsed
        if (bundle.KeyList is null || bundle.Manifest is null || bundle.Artifacts is null) return VerificationResult.Rejected(VerificationReason.Malformed);
        long total = bundle.KeyList.LongLength + bundle.Manifest.LongLength + (bundle.Timestamp?.LongLength ?? 0) + (bundle.Revocations?.LongLength ?? 0);
        foreach (var a in bundle.Artifacts.Values) total += a?.LongLength ?? 0;
        if (total > MaxBundleBytes || bundle.Artifacts.Count > MaxArtifacts
            || bundle.KeyList.Length > MaxSignedDocumentBytes || bundle.Manifest.Length > MaxSignedDocumentBytes
            || (bundle.Timestamp?.Length ?? 0) > MaxSignedDocumentBytes || (bundle.Revocations?.Length ?? 0) > MaxSignedDocumentBytes)
            return VerificationResult.Rejected(VerificationReason.TooLarge);

        // 2. key list: signed by the pinned root, canonical, valid now, not older than one already accepted
        if (!CatalogCodec.TryOpen(bundle.KeyList, SignedJsonContext.Default.SignedKeyList, SignedJsonContext.Default.KeyList, out var klDoc, out var klBytes, out var why))
            return VerificationResult.Rejected(why);
        if (klDoc!.KeyId != rootId || !SignatureVerifies(root, klBytes, klDoc.Signature))
            return VerificationResult.Rejected(VerificationReason.KeyListNotSignedByRoot);
        var kl = klDoc.Payload;
        if (kl.Version <= 0 || kl.NotBefore >= kl.Expires || !Hex.TryDecode(kl.CatalogPublicKey, out var catalogKeySpki)
            || kl.CatalogKeyId != CatalogCodec.KeyId(catalogKeySpki) || kl.CatalogKeyId == rootId) // the offline root never becomes the online key
            return VerificationResult.Rejected(VerificationReason.Malformed);
        using var catalogKey = ImportP256(catalogKeySpki);
        if (catalogKey is null) return VerificationResult.Rejected(VerificationReason.Malformed);
        if (tKey < kl.NotBefore) return VerificationResult.Rejected(VerificationReason.KeyListNotYetValid);
        if (tKey >= kl.Expires) return VerificationResult.Rejected(VerificationReason.KeyListExpired);
        if (kl.Version < state.HighestKeyListVersion || (kl.Version == state.HighestKeyListVersion && state.CatalogKeyId.Length > 0 && state.CatalogKeyId != kl.CatalogKeyId))
            return VerificationResult.Rejected(VerificationReason.KeyListRollback);
        if (keyListValidityAt is not null && t >= kl.Expires) warnings.Add(VerificationWarning.CatalogKeyExpiredSinceAcceptance);

        // 3. manifest: signed by exactly the key the key list names
        if (!OpenCatalogSigned(bundle.Manifest, SignedJsonContext.Default.SignedManifest, SignedJsonContext.Default.Manifest, kl, catalogKey, out var mDoc, out var mBytes, out var fail))
            return VerificationResult.Rejected(fail);
        var manifest = mDoc!.Payload;
        if (!ManifestIsWellFormed(manifest, out var minEngine)) return VerificationResult.Rejected(VerificationReason.Malformed);

        // 4. compatibility: unknown or newer is ignored (last compatible catalog stays), not an attack
        if (manifest.SchemaVersion != CatalogSchema.CurrentVersion || minEngine! > engine) return VerificationResult.Ignored(VerificationReason.Incompatible);

        // 5. every artifact is exactly the set the manifest lists, with the listed hash
        var listed = manifest.Artifacts.ToDictionary(a => a.Name, a => a.Sha256, StringComparer.Ordinal);
        if (bundle.Artifacts.Count != listed.Count || bundle.Artifacts.Keys.Any(k => !listed.ContainsKey(k)))
            return VerificationResult.Rejected(VerificationReason.ArtifactSetMismatch);
        foreach (var (name, hash) in listed)
        {
            var bytes = bundle.Artifacts[name];
            if (bytes is null || !Hex.TryDecode(hash, out var want) || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), want))
                return VerificationResult.Rejected(VerificationReason.ArtifactHashMismatch);
        }

        // 6. monotonic version: lower = downgrade, equal but different = replay
        var content = CatalogCodec.ContentHash(manifest);
        if (manifest.Version < state.HighestAcceptedVersion) return VerificationResult.Rejected(VerificationReason.Downgrade);
        if (manifest.Version == state.HighestAcceptedVersion && state.ContentSha256 != content) return VerificationResult.Rejected(VerificationReason.Replay);

        // 7. the catalog itself: strict parse, agrees with the manifest, and passes the same lint as the authoring CI (ENGINE-MUST #1)
        var catalogBytes = bundle.Artifacts[Manifest.CatalogArtifactName];
        if (catalogBytes.Length > CatalogJson.MaxJsonChars) return VerificationResult.Rejected(VerificationReason.TooLarge);
        Catalog catalog;
        try
        {
            if (catalogBytes.AsSpan().StartsWith(Encoding.UTF8.Preamble)) return VerificationResult.Rejected(VerificationReason.Malformed);
            catalog = CatalogJson.Deserialize(StrictUtf8.GetString(catalogBytes));
        }
        catch (CatalogFormatException ex)
        {
            return ex.Code == "CAT-JSON-INVALID" ? VerificationResult.Rejected(VerificationReason.Malformed) : VerificationResult.Rejected(VerificationReason.LintFailed, [ex.Code]);
        }
        catch (ArgumentException) // invalid UTF-8
        {
            return VerificationResult.Rejected(VerificationReason.Malformed);
        }
        if (catalog.Entries.Count > MaxCatalogEntries) return VerificationResult.Rejected(VerificationReason.TooLarge);
        if (catalog.Version != manifest.Version || catalog.SchemaVersion != manifest.SchemaVersion || catalog.MinEngineVersion != manifest.MinEngineVersion)
            return VerificationResult.Rejected(VerificationReason.ManifestMismatch);
        var lintErrors = CatalogLinter.Lint(catalog).Where(f => f.Severity == LintSeverity.Error).Select(f => f.Code).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (lint && lintErrors.Count > 0) return VerificationResult.Rejected(VerificationReason.LintFailed, lintErrors);

        // 8. revocation list: same signing rules, never rolled back (that would un-revoke), may not disappear once seen
        RevocationList revocations = new() { Version = 0, Entries = [] };
        var revocationHash = "";
        if (bundle.Revocations is null)
        {
            if (state.HighestRevocationVersion > 0) return VerificationResult.Rejected(VerificationReason.RevocationRollback);
        }
        else
        {
            if (!OpenCatalogSigned(bundle.Revocations, SignedJsonContext.Default.SignedRevocationList, SignedJsonContext.Default.RevocationList, kl, catalogKey, out var rDoc, out _, out fail))
                return VerificationResult.Rejected(fail);
            revocations = rDoc!.Payload;
            if (revocations.Entries.Count > MaxRevocationEntries) return VerificationResult.Rejected(VerificationReason.TooLarge);
            if (!RevocationsAreWellFormed(revocations)) return VerificationResult.Rejected(VerificationReason.Malformed);
            revocationHash = CatalogCodec.ContentHash(revocations);
            if (revocations.Version < state.HighestRevocationVersion
                || (revocations.Version == state.HighestRevocationVersion && state.RevocationContentSha256 != revocationHash))
                return VerificationResult.Rejected(VerificationReason.RevocationRollback);
        }

        // 9. timestamp: a bad one is an attack; a stale or missing one is only a warning
        if (bundle.Timestamp is null)
            warnings.Add(VerificationWarning.CatalogFreshnessUnconfirmed);
        else
        {
            if (!OpenCatalogSigned(bundle.Timestamp, SignedJsonContext.Default.SignedTimestamp, SignedJsonContext.Default.Timestamp, kl, catalogKey, out var tsDoc, out _, out fail))
                return VerificationResult.Rejected(fail);
            var ts = tsDoc!.Payload;
            if (ts.IssuedAt >= ts.Expires || ts.ManifestVersion <= 0 || ts.RevocationsVersion < 0 || !Hex.TryDecode(ts.ManifestSha256, out _))
                return VerificationResult.Rejected(VerificationReason.Malformed);
            if (ts.ManifestVersion == manifest.Version && ts.ManifestSha256 != content) return VerificationResult.Rejected(VerificationReason.TimestampMismatch);
            // a timestamp that never goes stale defeats its purpose: an over-long lifetime counts as unconfirmed
            if (t >= ts.Expires || ts.Expires - ts.IssuedAt > MaxTimestampLifetimeSeconds || ts.ManifestVersion != manifest.Version || ts.RevocationsVersion != revocations.Version)
                warnings.Add(VerificationWarning.CatalogFreshnessUnconfirmed);
        }

        // 10. revoked entries leave the offered set; already-applied ones are reported so the engine can recommend undo
        var revokedIds = revocations.Entries.Select(e => e.EntryId).ToHashSet(StringComparer.Ordinal);
        var offered = catalog with { Entries = catalog.Entries.Where(e => !revokedIds.Contains(e.Id)).ToList() };
        var applied = revocations.Entries.Where(e => appliedIds?.Contains(e.EntryId) == true).ToList();
        var newState = new VerifierState
        {
            HighestAcceptedVersion = manifest.Version,
            ContentSha256 = content,
            HighestKeyListVersion = kl.Version,
            CatalogKeyId = kl.CatalogKeyId,
            HighestRevocationVersion = Math.Max(state.HighestRevocationVersion, revocations.Version),
            RevocationContentSha256 = bundle.Revocations is null ? state.RevocationContentSha256 : revocationHash,
            AcceptedAtUnix = t,
        };
        var verified = new VerifiedCatalog(offered, revocations.Entries, warnings, newState, pinnedRootPublicKey, engineVersion);
        return new VerificationResult(VerificationStatus.Accepted, VerificationReason.None, warnings, offered, revocations.Entries, applied, [], newState, verified);
    }

    private static bool OpenCatalogSigned<T>(byte[] file, System.Text.Json.Serialization.Metadata.JsonTypeInfo<Signed<T>> envelope,
        System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> payload, KeyList kl, ECDsa catalogKey,
        out Signed<T>? doc, out byte[] payloadBytes, out VerificationReason reason)
    {
        if (!CatalogCodec.TryOpen(file, envelope, payload, out doc, out payloadBytes, out reason)) return false;
        if (doc!.KeyId != kl.CatalogKeyId) { reason = VerificationReason.CatalogKeyNotNamed; return false; }
        if (!SignatureVerifies(catalogKey, payloadBytes, doc.Signature)) { reason = VerificationReason.BadSignature; return false; }
        return true;
    }

    private static bool SignatureVerifies(ECDsa key, byte[] data, string signatureHex)
    {
        if (!Hex.TryDecode(signatureHex, out var sig) || sig.Length != 64) return false;
        try { return key.VerifyData(data, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation); }
        catch (CryptographicException) { return false; }
    }

    private static ECDsa? ImportP256(ReadOnlySpan<byte> spki)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(spki, out var read);
            if (read == spki.Length && key.ExportParameters(false).Curve.Oid.Value == P256Oid) return key;
        }
        catch (CryptographicException) { /* not a usable key */ }
        key.Dispose();
        return null;
    }

    private static Version? ParseVersion(string s) => VersionRegex().IsMatch(s) ? Version.Parse(s) : null;

    private static bool ManifestIsWellFormed(Manifest m, out Version? minEngine)
    {
        minEngine = ParseVersion(m.MinEngineVersion);
        if (m.Version <= 0 || m.SchemaVersion <= 0 || minEngine is null || m.Artifacts.Count is 0 or > MaxArtifacts) return false;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var a in m.Artifacts)
            if (a is null || !ArtifactNameRegex().IsMatch(a.Name) || !seen.Add(a.Name) || a.Sha256.Length != 64 || !Hex.TryDecode(a.Sha256, out _)) return false;
        return seen.Contains(Manifest.CatalogArtifactName);
    }

    private static bool RevocationsAreWellFormed(RevocationList r)
    {
        if (r.Version <= 0) return false;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return r.Entries.All(e => e is not null && e.EntryId.Length <= 100 && EntryIdRegex().IsMatch(e.EntryId) && seen.Add(e.EntryId));
    }
}
