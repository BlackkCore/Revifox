using System.Text.Json.Serialization;

namespace Revifox.Updater;

[JsonConverter(typeof(JsonStringEnumConverter<UpdateStage>))]
public enum UpdateStage
{
    Idle,
    Downloading,
    VerifiedStaged,
    Applying,
    Completed,
    RolledBack,
}

public enum UpdateOutcome
{
    UpToDate,
    StagedAndVerified,
    Applied,
    DryRunVerified,
    RejectedInsecureUrl,
    RejectedInvalidManifest,
    RejectedUntrustedMetadata,
    RejectedDowngrade,
    RejectedReplayMismatch,
    RejectedHashMismatch,
    RejectedBadSignature,
    RejectedVersionBindingMismatch,
    RejectedUntrustedLocation,
    RejectedDisabled,
    DownloadFailed,
    InterruptedRecovered,
    ApplyFailed,
    /// <summary>The durable update state could not be read: no update is accepted until a verified setup repairs it.</summary>
    RejectedUnreadableState,
}

/// <summary>The persisted update floors are unreadable or corrupt. Never replaced by a guess: a lost floor could re-admit an older release.</summary>
public sealed class UpdateStateUnreadableException(string message, Exception? inner = null) : InvalidOperationException(message, inner);

/// <summary>Declarative app update metadata.</summary>
public sealed record AppUpdateManifest
{
    public required string Version { get; init; }
    public required long MonotonicVersion { get; init; }
    public required string DownloadUrl { get; init; }
    public required string InstallerFileName { get; init; }
    public required string InstallerSha256 { get; init; }
    public required long InstallerSizeBytes { get; init; }
    public string UpgradeCode { get; init; } = "{E47B5B84-9F1C-4B8F-A76D-32D9B84A7101}";
    public int MinOsBuild { get; init; } = 19045;
}

/// <summary>Durable state persisted atomically in the admin-only <c>updates\update-state.json</c> file.</summary>
public sealed record AppUpdateState
{
    public long HighestAcceptedVersion { get; init; }
    public long HighestKeyListVersion { get; init; }
    public string? HighestAcceptedSemVer { get; init; }
    public string? HighestAcceptedSha256 { get; init; }
    public string InstalledVersion { get; init; } = "1.0.0";
    public long InstalledMonotonicVersion { get; init; } = 1;
    public UpdateStage Stage { get; init; } = UpdateStage.Idle;
    public long? PendingMonotonicVersion { get; init; }
    public string? PendingVersion { get; init; }
    public string? PendingInstallerFileName { get; init; }
    public string? PendingSha256 { get; init; }
    public string? LastNote { get; init; }
}

public sealed record AppUpdateResult(
    UpdateOutcome Outcome,
    string Reason,
    string? StagedInstallerPath = null,
    AppUpdateState? State = null);

public sealed record UpdateRecoveryReport(
    bool NeededRecovery,
    bool OldVersionPreserved,
    UpdateStage ResultingStage,
    string Summary);

public interface IAppUpdateTransport
{
    Task<byte[]> DownloadAsync(Uri httpsUri, long maxBytes, CancellationToken ct);
}

public interface IInstallerRunner
{
    /// <summary>Executes an already-verified MSI from the admin-only directory. Returns exit code (0 = success, 3010 = reboot required).</summary>
    int RunMsi(string verifiedAdminInstallerPath);
}

public interface ICatalogUpdateTransport
{
    Task<Revifox.Catalog.CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct);
}

public enum CatalogUpdateOutcome
{
    Updated,
    OfflineKeptLastGood,
    DisabledKeptLastGood,
    RejectedKeptLastGood,
    IoFailedKeptLastGood,
    NoCatalogAvailable,
}

public sealed record CatalogUpdateReport(
    CatalogUpdateOutcome Outcome,
    bool FreshnessUnconfirmedWarning,
    long? ActiveCatalogVersion,
    string Message,
    Revifox.Catalog.VerificationResult? ActiveCatalog = null);

[JsonSourceGenerationOptions(WriteIndented = false, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(AppUpdateManifest))]
[JsonSerializable(typeof(SignedAppUpdateManifest))]
[JsonSerializable(typeof(AppUpdateState))]
[JsonSerializable(typeof(InstallAdmissionRecord))]
[JsonSerializable(typeof(TrustFloorState))]
internal sealed partial class UpdaterJsonContext : JsonSerializerContext;

internal static class UpdateValidation
{
    public const long MaxInstallerBytes = 256L * 1024 * 1024; // 256 MiB ceiling

    public static bool TryValidateHttpsUri(string? url, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var parsed)) return false;
        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
        if (string.IsNullOrWhiteSpace(parsed.Host) || parsed.IsUnc || parsed.IsFile) return false;
        if (!string.IsNullOrEmpty(parsed.UserInfo)) return false;
        uri = parsed;
        return true;
    }

    public static bool IsSafeMsiFileName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 100) return false;
        if (name is "." or ".." || name[^1] is '.' or ' ') return false;
        if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name.IndexOfAny(['\\', '/', ':']) >= 0) return false;
        return name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsValidSha256Hex(string? hex)
    {
        if (string.IsNullOrEmpty(hex) || hex.Length != 64) return false;
        foreach (var ch in hex)
        {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))
                return false;
        }
        return true;
    }
}
