using System.Text.Json.Serialization;

namespace Revifox.Catalog;

// Signed documents of the TUF-like pipeline (spec section 18). All integers are Unix seconds / plain numbers and all binary values are
// lowercase hex, so the canonical byte form (see CatalogCodec) never depends on date formatting or character escaping.

/// <summary>Root-signed. Names the one catalog key that may sign catalogs and revocation lists until <see cref="Expires"/>.</summary>
public sealed record KeyList
{
    /// <summary>Monotonic; the verifier remembers the highest it accepted so an old list (naming a retired key) cannot be replayed.</summary>
    public required long Version { get; init; }

    /// <summary>Lowercase hex SHA-256 of <see cref="CatalogPublicKey"/>.</summary>
    public required string CatalogKeyId { get; init; }

    /// <summary>Lowercase hex of the DER SubjectPublicKeyInfo of an ECDSA P-256 key.</summary>
    public required string CatalogPublicKey { get; init; }

    public required long NotBefore { get; init; }

    /// <summary>First second at which the list is no longer valid.</summary>
    public required long Expires { get; init; }
}

public sealed record ManifestArtifact
{
    /// <summary>A plain name (lowercase letters, digits, '.', '-', '_'); never a path.</summary>
    public required string Name { get; init; }

    /// <summary>Lowercase hex SHA-256 of the artifact bytes.</summary>
    public required string Sha256 { get; init; }
}

/// <summary>Catalog-key-signed. Lists every artifact of one catalog release by hash; one of them must be "catalog.json".</summary>
public sealed record Manifest
{
    public const string CatalogArtifactName = "catalog.json";

    /// <summary>Must equal the catalog document's own version.</summary>
    public required long Version { get; init; }

    public required int SchemaVersion { get; init; }
    public required string MinEngineVersion { get; init; }
    public required IReadOnlyList<ManifestArtifact> Artifacts { get; init; }
}

/// <summary>Catalog-key-signed, short-lived: says which manifest (and revocation list) is the current one.</summary>
public sealed record Timestamp
{
    public required long ManifestVersion { get; init; }

    /// <summary>Lowercase hex SHA-256 of the canonical manifest payload (<see cref="CatalogCodec.ContentHash"/>).</summary>
    public required string ManifestSha256 { get; init; }

    /// <summary>Version of the current revocation list, 0 when there is none.</summary>
    public required long RevocationsVersion { get; init; }

    public required long IssuedAt { get; init; }
    public required long Expires { get; init; }
}

[JsonConverter(typeof(StrictEnumConverter<RevocationReason>))]
public enum RevocationReason { Unsafe, Broken, Superseded, Incompatible }

/// <summary>StopOffering: never offer again. RecommendUndo: also tell the user, and offer conflict-aware undo, when it is already applied.</summary>
[JsonConverter(typeof(StrictEnumConverter<RevocationAction>))]
public enum RevocationAction { StopOffering, RecommendUndo }

public sealed record RevocationEntry
{
    public required string EntryId { get; init; }
    public required RevocationReason Reason { get; init; }
    public required RevocationAction Action { get; init; }
}

/// <summary>Catalog-key-signed and cumulative: each list contains every revocation still in force.</summary>
public sealed record RevocationList
{
    public required long Version { get; init; }
    public required IReadOnlyList<RevocationEntry> Entries { get; init; }
}

/// <summary>Embedded-signature envelope. <see cref="Signature"/> is hex ECDSA P-256 (IEEE P1363, 64 bytes) over the canonical payload bytes.</summary>
public sealed record Signed<T>
{
    /// <summary>Id of the signing key; must be the pinned root's id (key list) or the key list's catalog key id (everything else).</summary>
    public required string KeyId { get; init; }

    public required string Signature { get; init; }
    public required T Payload { get; init; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false)]
[JsonSerializable(typeof(VerifierState))]
[JsonSerializable(typeof(KeyList))]
[JsonSerializable(typeof(Manifest))]
[JsonSerializable(typeof(Timestamp))]
[JsonSerializable(typeof(RevocationList))]
[JsonSerializable(typeof(Signed<KeyList>))]
[JsonSerializable(typeof(Signed<Manifest>))]
[JsonSerializable(typeof(Signed<Timestamp>))]
[JsonSerializable(typeof(Signed<RevocationList>))]
internal sealed partial class SignedJsonContext : JsonSerializerContext;
