using System.Security.Cryptography;
using System.Text.Json;

namespace Revifox.Catalog;

/// <summary>
/// Unforgeable provenance proof produced ONLY by <see cref="CatalogVerifier"/> (and <see cref="CatalogStore.Load"/>)
/// after full cryptographic verification against the pinned root public key (ECDSA P-256 chain, manifest artifact hashes,
/// schema/engine compatibility, linter, monotonic version/replay checks, and signed revocation list).
/// <para>
/// External callers cannot construct, subclass, or mutate a <see cref="VerifiedCatalog"/>. Every retrieved entry is
/// materialized as a fresh deep copy from its verified canonical JSON representation.
/// </para>
/// </summary>
public sealed class VerifiedCatalog
{
    private readonly Dictionary<string, string> _offeredEntryJson;
    private readonly Dictionary<string, RevocationEntry> _revocations;
    private readonly byte[] _pinnedRootPublicKey;
    private readonly VerificationWarning[] _warnings;

    internal VerifiedCatalog(
        Catalog offeredCatalog,
        IReadOnlyList<RevocationEntry> revocations,
        IReadOnlyList<VerificationWarning> warnings,
        VerifierState state,
        byte[] pinnedRootPublicKey,
        string engineVersion)
    {
        Version = offeredCatalog.Version;
        SchemaVersion = offeredCatalog.SchemaVersion;
        MinEngineVersion = offeredCatalog.MinEngineVersion;
        EngineVersion = engineVersion;
        ContentSha256 = state.ContentSha256;
        KeyListVersion = state.HighestKeyListVersion;
        CatalogKeyId = state.CatalogKeyId;
        RevocationVersion = state.HighestRevocationVersion;
        AcceptedAtUtc = DateTimeOffset.FromUnixTimeSeconds(state.AcceptedAtUnix);
        _pinnedRootPublicKey = (byte[])pinnedRootPublicKey.Clone();
        _warnings = warnings.ToArray();

        _revocations = new Dictionary<string, RevocationEntry>(revocations.Count, StringComparer.Ordinal);
        foreach (var r in revocations)
            _revocations[r.EntryId] = r;

        _offeredEntryJson = new Dictionary<string, string>(offeredCatalog.Entries.Count, StringComparer.Ordinal);
        foreach (var e in offeredCatalog.Entries)
        {
            if (_revocations.ContainsKey(e.Id)) continue;
            _offeredEntryJson[e.Id] = JsonSerializer.Serialize(e, CatalogJsonContext.Default.CatalogEntry);
        }
    }

    public long Version { get; }
    public int SchemaVersion { get; }
    public string MinEngineVersion { get; }
    public string EngineVersion { get; }
    public string ContentSha256 { get; }
    public long KeyListVersion { get; }
    public string CatalogKeyId { get; }
    public long RevocationVersion { get; }
    public DateTimeOffset AcceptedAtUtc { get; }
    public IReadOnlyList<VerificationWarning> Warnings => _warnings;

    /// <summary>True when the signed timestamp confirmed freshness at verification time.</summary>
    public bool IsFresh => !_warnings.Contains(VerificationWarning.CatalogFreshnessUnconfirmed);

    /// <summary>True when the stored catalog's signing key list has expired since acceptance.</summary>
    public bool HasExpiredKey => _warnings.Contains(VerificationWarning.CatalogKeyExpiredSinceAcceptance);

    /// <summary>Constant-time check that this verified catalog was verified against the exact expected pinned root public key.</summary>
    public bool MatchesPinnedRoot(ReadOnlySpan<byte> expectedRootPublicKey) =>
        expectedRootPublicKey.Length > 0
        && CryptographicOperations.FixedTimeEquals(_pinnedRootPublicKey, expectedRootPublicKey);

    /// <summary>True if <paramref name="entryId"/> appears in the signed revocation list of this verified catalog.</summary>
    public bool IsRevoked(string entryId) =>
        !string.IsNullOrEmpty(entryId) && _revocations.ContainsKey(entryId);

    /// <summary>
    /// Returns a <see cref="VerifiedCatalogEntry"/> for <paramref name="entryId"/> ONLY if it is in the cryptographically
    /// verified offered catalog and NOT revoked; returns null otherwise.
    /// </summary>
    public VerifiedCatalogEntry? TryGetEntry(string entryId)
    {
        if (string.IsNullOrEmpty(entryId) || _revocations.ContainsKey(entryId)) return null;
        return _offeredEntryJson.TryGetValue(entryId, out var canonicalJson)
            ? new VerifiedCatalogEntry(this, entryId, canonicalJson)
            : null;
    }

    internal VerifiedCatalog WithState(VerifierState state)
    {
        // Preserves all verified entries and revocations while syncing stored acceptance metadata.
        var entries = _offeredEntryJson.Values
            .Select(j => JsonSerializer.Deserialize(j, CatalogJsonContext.Default.CatalogEntry)!)
            .ToList();
        var cat = new Catalog
        {
            SchemaVersion = SchemaVersion,
            MinEngineVersion = MinEngineVersion,
            Version = Version,
            Entries = entries,
        };
        return new VerifiedCatalog(cat, _revocations.Values.ToList(), _warnings, state, _pinnedRootPublicKey, EngineVersion);
    }
}

/// <summary>
/// A single catalog entry cryptographically bound to the <see cref="VerifiedCatalog"/> that verified it.
/// Sealed class with an internal constructor: cannot be constructed or forged outside <c>Revifox.Catalog</c>.
/// </summary>
public sealed class VerifiedCatalogEntry
{
    private readonly string _canonicalJson;

    internal VerifiedCatalogEntry(VerifiedCatalog catalog, string entryId, string canonicalJson)
    {
        Catalog = catalog;
        EntryId = entryId;
        _canonicalJson = canonicalJson;
    }

    public VerifiedCatalog Catalog { get; }
    public string EntryId { get; }

    /// <summary>Returns a fresh copy of the verified <see cref="CatalogEntry"/> deserialized from canonical JSON.</summary>
    public CatalogEntry Materialize() =>
        JsonSerializer.Deserialize(_canonicalJson, CatalogJsonContext.Default.CatalogEntry)
        ?? throw new InvalidOperationException("Failed to materialize verified catalog entry.");
}
