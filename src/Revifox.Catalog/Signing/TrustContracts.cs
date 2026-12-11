using System.Text.Json.Serialization;

namespace Revifox.Catalog;

/// <summary>
/// Strict trust environment separation. Development trust anchors, channels and fixtures
/// must never authenticate or admit production artifacts, and production anchors are never used in dev fixtures.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<TrustEnvironment>))]
public enum TrustEnvironment
{
    Production,
    Development,
}

/// <summary>Distinct offline cryptographic signing roles. Neither role may substitute for the other.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<TrustRole>))]
public enum TrustRole
{
    Release,
    Catalog,
}

/// <summary>Explicit signed document discriminators bound into the canonical domain-separated signing input.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<TrustDocumentType>))]
public enum TrustDocumentType
{
    CheckpointV1,
    InnerPayloadManifestV1,
    OuterReleaseRecordV1,
    KeyRotationV1,
    CatalogKeyListV1,
    CatalogManifestV1,
    CatalogTimestampV1,
    CatalogRevocationsV1,
}

[JsonConverter(typeof(JsonStringEnumConverter<TrustArchitecture>))]
public enum TrustArchitecture
{
    X64,
    Arm64,
}

[JsonConverter(typeof(JsonStringEnumConverter<ReleaseArtifactKind>))]
public enum ReleaseArtifactKind
{
    MsiInstaller,
    PortableZip,
    NativeInstallPayload,
}

[JsonConverter(typeof(JsonStringEnumConverter<ClosureMemberRole>))]
public enum ClosureMemberRole
{
    ProgramBinary,
    ManagedAssembly,
    NativeLibrary,
    RuntimeConfig,
    Resource,
    SetupAction,
    CatalogAsset,
    TaskDefinition,
    RecoveryDecoder,
}

/// <summary>Canonical channel identifiers separating production release channels from isolated development fixtures.</summary>
public static class TrustChannels
{
    public const string ProductionStable = "stable";
    public const string DevelopmentFixture = "dev-fixture";

    public static bool IsValidForEnvironment(string? channel, TrustEnvironment environment)
    {
        if (string.IsNullOrWhiteSpace(channel) || channel.Length > 32) return false;
        foreach (var ch in channel)
        {
            if (ch is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '-'))
                return false;
        }
        if (channel[0] == '-' || channel[^1] == '-') return false;

        var isDevChannel = channel.StartsWith("dev-", StringComparison.Ordinal) || string.Equals(channel, "dev", StringComparison.Ordinal);
        return environment == TrustEnvironment.Development ? isDevChannel : !isDevChannel;
    }
}

/// <summary>
/// Domain-separated signed trust envelope.
/// The ECDSA P-256 IEEE P1363 signature covers <see cref="TrustEnvelopeCodec.SigningInputBytes{T}"/>,
/// binding schema version, document type, role, environment, channel, epoch, key ID and canonical payload bytes.
/// </summary>
public sealed record SignedTrustEnvelopeV1<T>
{
    public const int CurrentSchemaVersion = 1;

    public required int SchemaVersion { get; init; }
    public required TrustDocumentType DocumentType { get; init; }
    public required TrustRole Role { get; init; }
    public required TrustEnvironment Environment { get; init; }
    public required string Channel { get; init; }
    public required string KeyId { get; init; }
    public required long Epoch { get; init; }
    public required string Signature { get; init; }
    public required T Payload { get; init; }
}

/// <summary>
/// Static identity of the protected native verifier used by the legacy installer handoff.
/// Carries no circular dependency on any installed Revifox host or downloaded installer.
/// </summary>
public sealed record VerifierIdentityV1
{
    public const int CurrentSchemaVersion = 1;
    public const string ExpectedProduct = "revifox";

    public required int SchemaVersion { get; init; }
    public required string Product { get; init; }
    public required TrustEnvironment Environment { get; init; }
    public required string Channel { get; init; }
    public required string VerifierVersion { get; init; }
    public required TrustArchitecture Architecture { get; init; }
    public required long ByteLength { get; init; }
    public required string VerifierSha256 { get; init; }
    public required string SourceRevision { get; init; }
    public required string ReleaseRootKeyId { get; init; }
    public required string CatalogRootKeyId { get; init; }
    public required string CheckpointOrigin { get; init; }
}

/// <summary>Approved verifier build pinned inside a signed checkpoint.</summary>
public sealed record ApprovedVerifierRecord
{
    public required string Version { get; init; }
    public required TrustArchitecture Architecture { get; init; }
    public required long ByteLength { get; init; }
    public required string Sha256 { get; init; }
}

/// <summary>
/// Release-role-signed freshness and revocation checkpoint.
/// Maximum validity is 30 days (recommended refresh by day 21).
/// </summary>
public sealed record TrustCheckpointV1
{
    public const int CurrentSchemaVersion = 1;
    public const long MaxLifetimeSeconds = 30L * 24 * 3600;
    public const long RecommendedRefreshSeconds = 21L * 24 * 3600;

    public required int SchemaVersion { get; init; }
    public required long Sequence { get; init; }
    public required long IssuedAtUnix { get; init; }
    public required long ExpiresAtUnix { get; init; }
    public required string MinReleaseVersion { get; init; }
    public required long MinReleaseEpoch { get; init; }
    public required long MinCatalogEpoch { get; init; }
    public required long MinCatalogVersion { get; init; }
    public required IReadOnlyList<ApprovedVerifierRecord> ApprovedVerifiers { get; init; }
    public required IReadOnlyList<string> RevokedKeyIds { get; init; }
    public required IReadOnlyList<string> RevokedReleaseVersions { get; init; }
    public required IReadOnlyList<string> RevokedVerifierSha256s { get; init; }
    public required IReadOnlyList<string> RevokedInterpreterVersions { get; init; }
}

/// <summary>One file inside the complete installed privilege-sensitive closure.</summary>
public sealed record ClosureMemberV1
{
    public required string RelativeMember { get; init; }
    public required long ByteLength { get; init; }
    public required string Sha256 { get; init; }
    public required ClosureMemberRole Role { get; init; }
}

/// <summary>Feature-to-member closure mapping inside an <see cref="InnerPayloadManifestV1"/>.</summary>
public sealed record FeatureClosureV1
{
    public required string FeatureName { get; init; }
    public required IReadOnlyList<string> MemberNames { get; init; }
}

/// <summary>
/// Release-role-signed inner payload manifest embedded inside an MSI package.
/// Enumerates the complete privilege-sensitive installed file closure, catalog binding and interpreter version.
/// </summary>
public sealed record InnerPayloadManifestV1
{
    public const int CurrentSchemaVersion = 1;
    public const string ExpectedProduct = "revifox";
    public const string FullFeatureName = "MainFeature";
    public const string MinimalHelperFeatureName = "MinimalHelperFeature";

    public required int SchemaVersion { get; init; }
    public required string Product { get; init; }
    public required string Version { get; init; }
    public required long MonotonicVersion { get; init; }
    public required TrustArchitecture Architecture { get; init; }
    public required string UpgradeCode { get; init; }
    public required string SourceRevision { get; init; }
    public required string RequiredCatalogKeyId { get; init; }
    public required long MinCatalogVersion { get; init; }
    public required long MinPolicyEpoch { get; init; }
    public required string InterpreterVersion { get; init; }

    /// <summary>The newest journal format the engine host in this payload reads (it also reads every older one). The signer states it, so an update may replace the host while recovery data exists.</summary>
    public const int CurrentJournalDecoderVersion = 3;

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? JournalDecoderVersion { get; init; }

    public required IReadOnlyList<ClosureMemberV1> ClosureMembers { get; init; }
    public required IReadOnlyList<FeatureClosureV1> FeatureSets { get; init; }
}

/// <summary>
/// Release-role-signed outer release record over the final packaged MSI or portable ZIP bytes AFTER
/// <see cref="InnerPayloadManifestV1"/> is embedded.
/// </summary>
public sealed record OuterReleaseRecordV1
{
    public const int CurrentSchemaVersion = 1;
    public const string ExpectedProduct = "revifox";
    public const string ExpectedUpgradeCode = "{E47B5B84-9F1C-4B8F-A76D-32D9B84A7101}";
    public const int MinWindows11Build = 22000;

    public required int SchemaVersion { get; init; }
    public required string Product { get; init; }
    public required ReleaseArtifactKind ArtifactKind { get; init; }
    public required string Version { get; init; }
    public required long MonotonicVersion { get; init; }
    public required TrustArchitecture Architecture { get; init; }
    public required string UpgradeCode { get; init; }
    public required string SourceRevision { get; init; }
    public required string ArtifactName { get; init; }
    public required long ArtifactByteLength { get; init; }
    public required string ArtifactSha256 { get; init; }
    public required string InnerManifestSha256 { get; init; }
    public required long MinCheckpointSequence { get; init; }
    public required int MinOsBuild { get; init; }
    public required IReadOnlyList<string> SupportedFeatures { get; init; }
}

/// <summary>
/// Dual-signed key rotation transition record.
/// Both the outgoing role key and the incoming role key must sign the exact same canonical payload.
/// </summary>
public sealed record KeyRotationRecordV1
{
    public const int CurrentSchemaVersion = 1;

    public required int SchemaVersion { get; init; }
    public required TrustRole Role { get; init; }
    public required TrustEnvironment Environment { get; init; }
    public required string Channel { get; init; }
    public required string PreviousKeyId { get; init; }
    public required string NewKeyId { get; init; }
    public required string NewPublicKeySpkiHex { get; init; }
    public required long PreviousEpoch { get; init; }
    public required long NewEpoch { get; init; }
    public required long NotBeforeUnix { get; init; }
    public required long ExpiresAtUnix { get; init; }
}

public sealed record DualSignedKeyRotationV1
{
    public const int CurrentSchemaVersion = 1;

    public required int SchemaVersion { get; init; }
    public required string PreviousKeySignature { get; init; }
    public required string NewKeySignature { get; init; }
    public required KeyRotationRecordV1 Record { get; init; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false)]
[JsonSerializable(typeof(VerifierIdentityV1))]
[JsonSerializable(typeof(TrustCheckpointV1))]
[JsonSerializable(typeof(InnerPayloadManifestV1))]
[JsonSerializable(typeof(OuterReleaseRecordV1))]
[JsonSerializable(typeof(KeyRotationRecordV1))]
[JsonSerializable(typeof(DualSignedKeyRotationV1))]
[JsonSerializable(typeof(SignedTrustEnvelopeV1<TrustCheckpointV1>))]
[JsonSerializable(typeof(SignedTrustEnvelopeV1<InnerPayloadManifestV1>))]
[JsonSerializable(typeof(SignedTrustEnvelopeV1<OuterReleaseRecordV1>))]
[JsonSerializable(typeof(SignedTrustEnvelopeV1<KeyList>))]
[JsonSerializable(typeof(SignedTrustEnvelopeV1<Manifest>))]
[JsonSerializable(typeof(SignedTrustEnvelopeV1<Timestamp>))]
[JsonSerializable(typeof(SignedTrustEnvelopeV1<RevocationList>))]
internal sealed partial class TrustJsonContext : JsonSerializerContext;
