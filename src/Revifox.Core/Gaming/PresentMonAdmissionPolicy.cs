using System.Security.Cryptography;

namespace Revifox.Core;

/// <summary>Admission channel separating lab evaluation from production release (resolves).</summary>
public enum PresentMonAdmissionChannel
{
    /// <summary>Production release channel — hard-blocked until G6 physical capture proof + G9 release sign-off.</summary>
    ProductionRelease = 0,

    /// <summary>Independently authorized lab evaluation channel used to gather evidence before production release.</summary>
    AuthorizedLabEvaluation = 1,
}

/// <summary>Verdict of evaluating a PresentMon console binary against the RES-PRESENT / admission policy.</summary>
public enum PresentMonAdmissionStatus
{
    BlockedPendingProductionGate = 0,
    BlockedPendingLabAuthorization = 1,
    RejectedUnsupportedArchitecture = 2,
    RejectedMissingBinary = 3,
    RejectedSizeMismatch = 4,
    RejectedHashMismatch = 5,
    AdmittedForLabOnly = 6,
    AdmittedForProduction = 7,
}

/// <summary>Explicit, auditable lab authorization record required before executing a pinned PresentMon binary in lab evaluation.</summary>
public sealed record PresentMonLabApprovalRecord(
    string AuthorizedBy,
    DateTimeOffset AuthorizedAtUtc,
    string DependencyAuditId,
    string ApprovedSha256Hex);

/// <summary>Result of evaluating a PresentMon binary candidate.</summary>
public sealed record PresentMonAdmissionResult(
    PresentMonAdmissionStatus Status,
    PresentMonAdmissionChannel Channel,
    string ExpectedVersion,
    string ExpectedSha256Hex,
    string? ObservedSha256Hex,
    string Reason)
{
    public bool AllowedToExecute => Status is PresentMonAdmissionStatus.AdmittedForLabOnly or PresentMonAdmissionStatus.AdmittedForProduction;
}

/// <summary>
/// Pinned PresentMon v2.6.1 standalone console admission policy.
/// Separates <see cref="PresentMonAdmissionChannel.AuthorizedLabEvaluation"/> (requiring an explicit
/// <see cref="PresentMonLabApprovalRecord"/> + exact SHA-256 verification so lab evidence can be gathered
/// prior to G6) from <see cref="PresentMonAdmissionChannel.ProductionRelease"/> (hard-blocked by
/// <see cref="ProductionCaptureAdmitted"/> == <c>false</c> until G6 + G9). Neither channel is authorized by default.
/// </summary>
public static class PresentMonAdmissionPolicy
{
    public const string PinnedVersion = "2.6.1";
    public const string PinnedCommit = "9f01bdf5dc85bd2a5594dd92c64c0a85a17097a3";
    public const string PinnedFileName = "PresentMon-2.6.1-x64.exe";
    public const long PinnedSizeBytes = 980_320;
    public const string PinnedSha256Hex = "809c339627136cb618b1c702a330045614d90bed42a9a4c74f0d817d8142845a";

    /// <summary>Production release gate: remains <c>false</c> until G6 + G9 independent sign-off.</summary>
    public const bool ProductionCaptureAdmitted = false;

    /// <summary>Default lab gate: remains <c>false</c> unless an explicit <see cref="PresentMonLabApprovalRecord"/> is supplied.</summary>
    public const bool LiveCaptureAdmitted = false;

    public static PresentMonAdmissionResult Evaluate(
        string? binaryPath,
        string architecture,
        PresentMonAdmissionChannel channel = PresentMonAdmissionChannel.ProductionRelease,
        PresentMonLabApprovalRecord? labApproval = null)
    {
        if (channel == PresentMonAdmissionChannel.ProductionRelease)
        {
            if (!ProductionCaptureAdmitted)
            {
                return new PresentMonAdmissionResult(
                    PresentMonAdmissionStatus.BlockedPendingProductionGate, channel,
                    PinnedVersion, PinnedSha256Hex, null,
                    "PresentMon production execution is hard-blocked pending G6 physical proof and G9 release sign-off.");
            }
        }
        else
        {
            if (labApproval is null
                || string.IsNullOrWhiteSpace(labApproval.AuthorizedBy)
                || string.IsNullOrWhiteSpace(labApproval.DependencyAuditId)
                || !string.Equals(labApproval.ApprovedSha256Hex?.Trim(), PinnedSha256Hex, StringComparison.OrdinalIgnoreCase))
            {
                return new PresentMonAdmissionResult(
                    PresentMonAdmissionStatus.BlockedPendingLabAuthorization, channel,
                    PinnedVersion, PinnedSha256Hex, null,
                    "PresentMon lab execution requires an explicit PresentMonLabApprovalRecord matching the pinned SHA-256 and T-RES-PRESENT audit.");
            }
        }

        if (!string.Equals(architecture?.Trim(), "X64", StringComparison.OrdinalIgnoreCase))
        {
            return new PresentMonAdmissionResult(
                PresentMonAdmissionStatus.RejectedUnsupportedArchitecture, channel,
                PinnedVersion, PinnedSha256Hex, null,
                $"PresentMon v{PinnedVersion} official standalone release supports X64 only (observed '{architecture}').");
        }

        if (string.IsNullOrWhiteSpace(binaryPath) || !File.Exists(binaryPath))
        {
            return new PresentMonAdmissionResult(
                PresentMonAdmissionStatus.RejectedMissingBinary, channel,
                PinnedVersion, PinnedSha256Hex, null,
                "Pinned PresentMon binary not found.");
        }

        var info = new FileInfo(binaryPath);
        if (info.Length != PinnedSizeBytes)
        {
            return new PresentMonAdmissionResult(
                PresentMonAdmissionStatus.RejectedSizeMismatch, channel,
                PinnedVersion, PinnedSha256Hex, null,
                $"Binary size mismatch: expected {PinnedSizeBytes} bytes, observed {info.Length} bytes.");
        }

        using var fs = new FileStream(binaryPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var hashHex = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        if (!string.Equals(hashHex, PinnedSha256Hex, StringComparison.Ordinal))
        {
            return new PresentMonAdmissionResult(
                PresentMonAdmissionStatus.RejectedHashMismatch, channel,
                PinnedVersion, PinnedSha256Hex, hashHex,
                "Binary SHA-256 does not match pinned PresentMon v2.6.1 standalone console digest.");
        }

        var admittedStatus = channel == PresentMonAdmissionChannel.AuthorizedLabEvaluation
            ? PresentMonAdmissionStatus.AdmittedForLabOnly
            : PresentMonAdmissionStatus.AdmittedForProduction;
        return new PresentMonAdmissionResult(
            admittedStatus, channel, PinnedVersion, PinnedSha256Hex, hashHex,
            $"Verified pinned PresentMon v{PinnedVersion} x64 standalone console binary ({channel}).");
    }
}
