using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Serialization;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Host;

/// <summary>
/// Trust anchors read strictly from compiled production pins (pending D4) or an admin-only ACL-verified
/// <c>%ProgramData%\Revifox\engine\trust-config.json</c> file. Never accepted from CLI flags or user folders.
/// </summary>
public sealed record EngineHostTrustConfig
{
    public const string FileName = "trust-config.json";

    /// <summary>
    /// SHA-256 thumbprints of the Authenticode certificates this build trusts as "ours". This is the PRIVATE release certificate (self-signed,
    /// expires 2029-12-02): Windows must also trust it, see docs/INSTALL.md. A fork or its own build pins its own certificate; with an empty list
    /// the engine fails closed.
    /// </summary>
    public static readonly IReadOnlyList<string> ProductionPublisherThumbprints = ["19A7BB9C5782788CF60655CC4849EBD9E14D424AADFB0D7745291C87D95DC28C"];

    /// <summary>
    /// ECDSA P-256 root public key (SPKI DER hex) the shipped fix list must chain to. Public data; the private key never enters this repository.
    /// Empty fails closed.
    /// </summary>
    public const string ProductionRootPublicKeyHex = "3059301306072a8648ce3d020106082a8648ce3d03010703420004900b06b27c013d6fa346a28f985c4647f41837b07685ea9fb4445171e3713374489b138bdae11759ec2560384c736fea897e0d87492022abf1ef27e41d8a19c9";

    public IReadOnlyList<string> PublisherSha256Thumbprints { get; init; } = [];
    public string RootPublicKeyHex { get; init; } = "";
    public string ExpectedUpgradeCode { get; init; } = Revifox.Updater.AppUpdateManager.DefaultUpgradeCode;

    public byte[] GetRootPublicKeyBytes()
    {
        if (string.IsNullOrWhiteSpace(RootPublicKeyHex)) return [];
        try { return Convert.FromHexString(RootPublicKeyHex.Trim()); }
        catch (FormatException) { return []; }
    }

    [SupportedOSPlatform("windows")]
    public static EngineHostTrustConfig LoadFromAdminDirectory(AdminDataDirectory adminDir)
    {
        ArgumentNullException.ThrowIfNull(adminDir);
        var defaultConfig = new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = ProductionPublisherThumbprints,
            RootPublicKeyHex = ProductionRootPublicKeyHex,
        };

        var path = adminDir.GetFilePath(FileName);
        if (!File.Exists(path))
            return defaultConfig;

        var bytes = File.ReadAllBytes(path);
        var loaded = JsonSerializer.Deserialize(bytes, EngineHostJsonContext.Default.EngineHostTrustConfig);
        return loaded ?? defaultConfig;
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
