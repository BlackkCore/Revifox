using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Serialization;
using Revifox.Catalog;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Host;

/// <summary>
/// Trust anchors read strictly from compiled pins in production; development overrides from disk are only permitted
/// in isolated non-production test fixtures and can never open production privileged admission.
/// Never accepted from CLI flags or user folders.
/// </summary>
public sealed record EngineHostTrustConfig
{
    public const string FileName = "trust-config.json";

    /// <summary>
    /// The owner's explicit acceptance of the first-trust model in SECURITY.md ("First trust"): a new user's trust starts at the project's GitHub
    /// releases over TLS. There is NO independent verification channel, so a compromised GitHub account can mislead a first installation.
    /// Accepted in the same commit that pinned the production roots below. Production privileged admission fails closed while false.
    /// </summary>
#if REVIFOX_CANDIDATE_PINS
    // A production-shaped CANDIDATE build only: it pins disposable roots it was built with, so it can never admit a real release (and a real release never admits it).
    public const bool ProductionFirstTrustAccepted = true;
#else
    public const bool ProductionFirstTrustAccepted = true;
#endif

#if REVIFOX_PUBLIC_RELEASE
    // A public release with production trust off does not compile (CS0031): the compiler reads the value that would ship, whichever branch set it.
    private const uint PublicReleaseNeedsOpenProductionTrust = ProductionFirstTrustAccepted ? 0 : -1;
#endif

    /// <summary>
    /// SHA-256 thumbprints of the Authenticode certificates this build trusts as "ours". This is the PRIVATE release certificate (self-signed,
    /// expires 2029-12-02); native 1.1.0 installation does not depend on it. A fork or its own build pins its own certificate; with an empty list
    /// the engine fails closed.
    /// </summary>
    public static readonly IReadOnlyList<string> ProductionPublisherThumbprints = ["19A7BB9C5782788CF60655CC4849EBD9E14D424AADFB0D7745291C87D95DC28C"];

    /// <summary>
    /// ECDSA P-256 catalog root public key (SPKI DER hex) the shipped fix list must chain to. Public data; the private key never enters this repository.
    /// Empty fails closed.
    /// </summary>
    public const string ProductionRootPublicKeyHex = "3059301306072a8648ce3d020106082a8648ce3d03010703420004e737ab1f352875616e9703e47012cfbeb539525c8d5c2a06e1587f751934fc1f992f0674defe7f5172f064ae46647450369c75391cddf98062db2a160fccea3e";

    /// <summary>
    /// Production release-role root public key (SPKI DER hex). Public data. Empty fails closed.
    /// </summary>
    public const string ProductionReleaseRootPublicKeyHex = "3059301306072a8648ce3d020106082a8648ce3d0301070342000467f15ab5a74dcdc77fc739a644181c098027e20d39ec8741136c34b706a9f79c4d5938e161dc051eab2050820525d8309b9e07fd54180ae57b821ec554baf7c2";

    public TrustEnvironment Environment { get; init; } = TrustEnvironment.Production;
    public string Channel { get; init; } = TrustChannels.ProductionStable;
    public IReadOnlyList<string> PublisherSha256Thumbprints { get; init; } = [];
    public string RootPublicKeyHex { get; init; } = "";
    public string ReleaseRootPublicKeyHex { get; init; } = "";
    public string ExpectedUpgradeCode { get; init; } = Revifox.Updater.AppUpdateManager.DefaultUpgradeCode;

    [JsonIgnore]
    public bool HasDistinctRoleRoots
    {
        get
        {
            var cat = GetRootPublicKeyBytes();
            var rel = GetReleaseRootPublicKeyBytes();
            return cat.Length > 0 && rel.Length > 0
                && !string.Equals(CatalogCodec.KeyId(cat), CatalogCodec.KeyId(rel), StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// Production privileged First Trust admission is strictly blocked unless running with compiled production
    /// anchors, distinct role roots, a valid production channel, and the owner's accepted first-trust model.
    /// </summary>
    [JsonIgnore]
    public bool IsProductionPrivilegedAdmissionOpen =>
        ProductionFirstTrustAccepted
        && Environment == TrustEnvironment.Production
        && TrustChannels.IsValidForEnvironment(Channel, TrustEnvironment.Production)
        && HasDistinctRoleRoots;

    public byte[] GetRootPublicKeyBytes() => DecodeHexBytes(RootPublicKeyHex);

    public byte[] GetReleaseRootPublicKeyBytes() => DecodeHexBytes(ReleaseRootPublicKeyHex);

    private static byte[] DecodeHexBytes(string hex)
    {
        if (string.IsNullOrWhiteSpace(hex)) return [];
        try { return Convert.FromHexString(hex.Trim()); }
        catch (FormatException) { return []; }
    }

    public static EngineHostTrustConfig CompiledProduction() => new()
    {
        Environment = TrustEnvironment.Production,
        Channel = TrustChannels.ProductionStable,
        PublisherSha256Thumbprints = ProductionPublisherThumbprints,
#if REVIFOX_CANDIDATE_PINS
        RootPublicKeyHex = EmbeddedPin("Revifox.Candidate.Catalog.spki"),
        ReleaseRootPublicKeyHex = EmbeddedPin("Revifox.Candidate.Release.spki"),
#else
        RootPublicKeyHex = ProductionRootPublicKeyHex,
        ReleaseRootPublicKeyHex = ProductionReleaseRootPublicKeyHex,
#endif
    };

#if REVIFOX_CANDIDATE_PINS
    private static string EmbeddedPin(string name)
    {
        using var stream = typeof(EngineHostTrustConfig).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException("This candidate build has no embedded pin " + name + ".");
        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        return Convert.ToHexStringLower(bytes);
    }
#endif

    [SupportedOSPlatform("windows")]
    public static EngineHostTrustConfig LoadFromAdminDirectory(AdminDataDirectory adminDir, bool? allowDevelopmentOverride = null)
    {
        ArgumentNullException.ThrowIfNull(adminDir);
        var production = CompiledProduction();

        // Production runs (EnforcesAdminAcl == true) NEVER accept arbitrary trust-config.json overrides from disk.
        var permitOverride = allowDevelopmentOverride ?? !adminDir.EnforcesAdminAcl;
        if (!permitOverride)
            return production;

        var path = adminDir.GetFilePath(FileName);
        if (!File.Exists(path))
            return production;

        var bytes = NativeHostLoader.Enabled && adminDir.EnforcesAdminAcl
            ? new Revifox.Updater.NativeInstallStorage(true).ReadBytes(path, TrustEnvelopeCodec.MaxEnvelopeBytes)
            : File.ReadAllBytes(path);
        var loaded = JsonSerializer.Deserialize(bytes, EngineHostJsonContext.Default.EngineHostTrustConfig);
        if (loaded is null)
            return production;

        // Disk-loaded overrides are strictly isolated to Development trust and can never claim Production environment or channel.
        var devChannel = TrustChannels.IsValidForEnvironment(loaded.Channel, TrustEnvironment.Development)
            ? loaded.Channel
            : TrustChannels.DevelopmentFixture;
        return loaded with
        {
            Environment = TrustEnvironment.Development,
            Channel = devChannel,
        };
    }
}

public sealed record UninstallRevertAuditRecord
{
    public required bool ExecutedLive { get; init; }
    public required bool AllRevertedCleanly { get; init; }
    public required int TotalJournaledChanges { get; init; }
    public required int RevertedOrAlreadyCleanCount { get; init; }
    public required IReadOnlyList<string> LeftUnchangedReasons { get; init; }
    public required string StatusMessage { get; init; }
}

/// <summary>Contents of the admin-only <c>apply-optin.json</c> flag. Absent file = off.</summary>
public sealed record ApplyOptInRecord
{
    public required bool Enabled { get; init; }
    public required string SetUtc { get; init; }
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(EngineHostTrustConfig))]
[JsonSerializable(typeof(UninstallRevertAuditRecord))]
[JsonSerializable(typeof(ApplyOptInRecord))]
internal sealed partial class EngineHostJsonContext : JsonSerializerContext;
