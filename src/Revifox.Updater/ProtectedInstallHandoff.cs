using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Windows.Security;

namespace Revifox.Updater;

[JsonConverter(typeof(JsonStringEnumConverter<InstallAdmissionStage>))]
public enum InstallAdmissionStage
{
    Pending,
    Committed,
    Refused,
    Removing,
    Removed,
}

/// <summary>
/// Protected admission record persisted in the admin-only engine data directory (<c>install-admission.json</c>).
/// Written as <see cref="InstallAdmissionStage.Pending"/> BEFORE installer execution and promoted to
/// <see cref="InstallAdmissionStage.Committed"/> ONLY AFTER exact consumption proof and full installed closure verification.
/// Direct unverified MSI installation leaves this record absent or uncommitted, denying privileged host admission.
/// </summary>
public sealed record InstallAdmissionRecord
{
    public const int CurrentSchemaVersion = 1;
    public const string FileName = "install-admission.json";

    public required int SchemaVersion { get; init; }
    public required InstallAdmissionStage Stage { get; init; }
    public required TrustEnvironment Environment { get; init; }
    public required string Channel { get; init; }
    public required string ReleaseVersion { get; init; }
    public required long MonotonicVersion { get; init; }
    public long? ReleaseEpoch { get; init; }
    public required TrustArchitecture Architecture { get; init; }
    public required string FeatureName { get; init; }
    public required string InstallDirectory { get; init; }
    public required string PackageSha256 { get; init; }
    public required long PackageByteLength { get; init; }
    public required string InnerManifestSha256 { get; init; }
    public required uint StagedVolumeSerial { get; init; }
    public required uint StagedFileIndexHigh { get; init; }
    public required uint StagedFileIndexLow { get; init; }
    public required string InterpreterVersion { get; init; }
    public required string RequiredCatalogKeyId { get; init; }
    public required long MinCatalogVersion { get; init; }
    public required long MinPolicyEpoch { get; init; }
    public required long UpdatedAtUnix { get; init; }
    public ReleaseArtifactKind? ArtifactKind { get; init; }
}

/// <summary>
/// Correlation proof returned by a protected MSI launcher demonstrating the exact OS file object and digest
/// consumed across the Windows Installer client/service boundary.
/// </summary>
public sealed record MsiConsumptionProof(
    uint VolumeSerialNumber,
    uint FileIndexHigh,
    uint FileIndexLow,
    long ByteLength,
    string Sha256,
    int ExitCode,
    bool ConfirmedByServiceBoundary);

/// <summary>Validated allowlisted launch request passed from <see cref="ProtectedInstallHandoff"/> to the MSI launcher.</summary>
public sealed record ProtectedMsiLaunchRequest(
    string StagedMsiPath,
    string DestinationDirectory,
    string FeatureName,
    FileObjectIdentity ExpectedIdentity,
    string ExpectedSha256,
    IReadOnlyList<string> AllowlistedArguments);

public interface IProtectedMsiLauncher
{
    MsiConsumptionProof LaunchAndCorrelate(ProtectedMsiLaunchRequest request);
}

public enum HandoffOutcome
{
    Committed,
    RefusedUnsafeActivation,
    RefusedUntrustedVerifier,
    RefusedCheckpoint,
    RefusedOuterRecord,
    RefusedInnerManifest,
    RefusedUnsafeStaging,
    RefusedUnsafeDestination,
    RefusedUnapprovedInputs,
    RefusedPackageMismatch,
    RefusedSubstitutionOrUnprovenConsumption,
    RefusedInstallerFailed,
    RefusedClosureVerification,
    PendingRestart,
}

public sealed record ProtectedHandoffResult(
    HandoffOutcome Outcome,
    string Reason,
    InstallAdmissionRecord? Admission = null);

public sealed record ClosureAuditResult(bool IsValid, IReadOnlyList<string> Violations)
{
    public static ClosureAuditResult Valid { get; } = new(true, []);
}

/// <summary>
/// clean protected MSI install fixture and First Trust handoff coordinator.
/// Performs inert staging, hardlink/reparse/ancestor exclusion, signed checkpoint + outer + inner binding,
/// allowlisted MSI invocation with exact consumption correlation, and post-install closure verification before committing admission.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ProtectedInstallHandoff
{
    /// <summary>File extensions whose unexpected presence inside an installed privilege-sensitive directory fails closure verification.</summary>
    private static readonly HashSet<string> PrivilegeSensitiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".ocx", ".msi", ".msp", ".mst",
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".js", ".wsf",
        ".config",
    };

    private static readonly string[] PrivilegeSensitiveSuffixes =
    [
        ".runtimeconfig.json",
        ".deps.json",
    ];

    private readonly VerifierIdentityV1 _verifierIdentity;
    private readonly byte[] _pinnedReleaseRootPublicKey;
    private readonly IMsiPackageInspector _msiInspector;
    private readonly IInstallPathProbe? _pathProbe;
    private readonly bool _enforceAdminAcl;

    /// <summary>Test seam called right before launching the installer (e.g., to simulate a substitution attempt).</summary>
    internal Action<string>? BeforeInstallerLaunch { get; set; }

    /// <summary>Test seam called right after installer execution and before post-launch closure check.</summary>
    internal Action<string>? AfterInstallerLaunch { get; set; }

    public ProtectedInstallHandoff(
        VerifierIdentityV1 verifierIdentity,
        byte[] pinnedReleaseRootPublicKey,
        IMsiPackageInspector? msiInspector = null,
        IInstallPathProbe? pathProbe = null,
        bool enforceAdminAcl = true)
    {
        _verifierIdentity = verifierIdentity ?? throw new ArgumentNullException(nameof(verifierIdentity));
        _pinnedReleaseRootPublicKey = pinnedReleaseRootPublicKey is { Length: > 0 }
            ? (byte[])pinnedReleaseRootPublicKey.Clone()
            : throw new ArgumentException("Pinned release root public key is required.", nameof(pinnedReleaseRootPublicKey));
        _msiInspector = msiInspector ?? new WindowsMsiPackageInspector();
        _pathProbe = pathProbe;
        _enforceAdminAcl = enforceAdminAcl;
    }

    public ProtectedHandoffResult ExecuteCleanInstall(
        string untrustedSourceMsiPath,
        byte[] signedCheckpointBytes,
        byte[] signedOuterRecordBytes,
        byte[] signedInnerManifestBytes,
        string stagingDirectory,
        string admissionDirectory,
        string destinationDirectory,
        string featureName,
        IProtectedMsiLauncher launcher,
        DateTimeOffset nowUtc,
        IReadOnlyDictionary<string, string?>? environmentOverride = null,
        string? transforms = null,
        string? patch = null,
        string? sourceList = null)
    {
        ArgumentNullException.ThrowIfNull(launcher);

        // 1. Refuse hostile pre-Main runtime activation environment before doing any work.
        var envAudit = PreMainActivationGuard.AuditEnvironment(environmentOverride);
        if (!envAudit.IsSafe)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUnsafeActivation, string.Join(" ", envAudit.Violations));

        // 2. Validate allowlisted MSI inputs upfront.
        var inputErr = SetupInputPolicy.ValidateMsiInputs(
            transforms: transforms,
            patch: patch,
            msiPatchRemove: null,
            sourceList: sourceList,
            advertise: null,
            adminProperties: null,
            addLocal: featureName);
        if (inputErr is not null)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUnapprovedInputs, inputErr);

        // 3. Validate verifier identity (environment/channel/origin/distinct roots).
        if (!TrustEnvelopeCodec.ValidateVerifierIdentity(_verifierIdentity, out var verErr))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUntrustedVerifier, "Verifier identity invalid: " + verErr);

        var releaseRootKeyId = CatalogCodec.KeyId(_pinnedReleaseRootPublicKey);
        if (!string.Equals(_verifierIdentity.ReleaseRootKeyId, releaseRootKeyId, StringComparison.Ordinal))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUntrustedVerifier, "Pinned release root key does not match verifier identity.");

        // 4. Authenticate signed checkpoint against pinned Release root key.
        if (!TrustEnvelopeCodec.TryOpenCheckpoint(signedCheckpointBytes, _verifierIdentity.Environment, _verifierIdentity.Channel,
            out var cpEnv, out var cpInput, out var cpErr) || cpEnv is null)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedCheckpoint, $"Checkpoint decode failed: {cpErr}.");

        if (!string.Equals(cpEnv.KeyId, releaseRootKeyId, StringComparison.Ordinal)
            || !TrustEnvelopeCodec.VerifySignature(_pinnedReleaseRootPublicKey, cpInput, cpEnv.Signature))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedCheckpoint, "Checkpoint signature is invalid.");

        var checkpoint = cpEnv.Payload;
        if (!TrustEnvelopeCodec.ValidateCheckpoint(checkpoint, out var cpValErr))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedCheckpoint, "Checkpoint invalid: " + cpValErr);

        var nowUnix = nowUtc.ToUnixTimeSeconds();
        if (nowUnix < checkpoint.IssuedAtUnix || nowUnix >= checkpoint.ExpiresAtUnix)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedCheckpoint, "Checkpoint is expired or not yet valid.");
        if (checkpoint.RevokedKeyIds.Contains(releaseRootKeyId, StringComparer.Ordinal))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedCheckpoint, "Release signing key is revoked by checkpoint.");
        if (checkpoint.RevokedVerifierSha256s.Contains(_verifierIdentity.VerifierSha256, StringComparer.Ordinal))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUntrustedVerifier, "This verifier binary is revoked by checkpoint.");

        var verifierApproved = checkpoint.ApprovedVerifiers.Any(v =>
            string.Equals(v.Sha256, _verifierIdentity.VerifierSha256, StringComparison.Ordinal)
            && v.ByteLength == _verifierIdentity.ByteLength
            && v.Architecture == _verifierIdentity.Architecture
            && string.Equals(v.Version, _verifierIdentity.VerifierVersion, StringComparison.Ordinal));
        if (!verifierApproved)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUntrustedVerifier, "Verifier identity is not listed in the signed checkpoint.");

        // 5. Authenticate signed outer release record.
        if (!TrustEnvelopeCodec.TryOpenOuterRecord(signedOuterRecordBytes, _verifierIdentity.Environment, _verifierIdentity.Channel,
            out var outerEnv, out var outerInput, out var outerErr) || outerEnv is null)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedOuterRecord, $"Outer release record decode failed: {outerErr}.");

        if (!string.Equals(outerEnv.KeyId, releaseRootKeyId, StringComparison.Ordinal)
            || !TrustEnvelopeCodec.VerifySignature(_pinnedReleaseRootPublicKey, outerInput, outerEnv.Signature))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedOuterRecord, "Outer release record signature is invalid.");
        if (outerEnv.Epoch < checkpoint.MinReleaseEpoch)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedOuterRecord, "Outer release record epoch is below checkpoint minimum.");

        var outer = outerEnv.Payload;
        if (!TrustEnvelopeCodec.ValidateOuterRecord(outer, out var outerValErr))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedOuterRecord, "Outer release record invalid: " + outerValErr);
        if (outer.ArtifactKind != ReleaseArtifactKind.MsiInstaller)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedOuterRecord, "Outer release record is not an MSI installer.");
        if (outer.Architecture != _verifierIdentity.Architecture)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedOuterRecord, "Outer release architecture does not match verifier.");
        if (checkpoint.Sequence < outer.MinCheckpointSequence)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedCheckpoint, "Checkpoint sequence is older than package minimum.");
        if (!SemanticVersion.TryParse(outer.Version, out var outerVer)
            || !SemanticVersion.TryParse(checkpoint.MinReleaseVersion, out var minVer)
            || outerVer!.CompareTo(minVer) < 0)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedOuterRecord, "Release version is below checkpoint minimum.");
        if (checkpoint.RevokedReleaseVersions.Contains(outer.Version, StringComparer.Ordinal))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedOuterRecord, "Release version is revoked by checkpoint.");
        if (!outer.SupportedFeatures.Contains(featureName, StringComparer.Ordinal))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUnapprovedInputs, $"Feature '{featureName}' is not supported by the signed outer record.");

        // 6. Authenticate signed inner payload manifest and verify exact hash binding to outer record.
        var innerDigest = TrustEnvelopeCodec.DigestHex(signedInnerManifestBytes);
        if (!ConstantTimeHexEquals(innerDigest, outer.InnerManifestSha256))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedInnerManifest, "Inner payload manifest digest does not match outer release record.");

        if (!TrustEnvelopeCodec.TryOpenInnerManifest(signedInnerManifestBytes, _verifierIdentity.Environment, _verifierIdentity.Channel,
            out var innerEnv, out var innerInput, out var innerErr) || innerEnv is null)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedInnerManifest, $"Inner payload manifest decode failed: {innerErr}.");

        if (!string.Equals(innerEnv.KeyId, releaseRootKeyId, StringComparison.Ordinal)
            || !TrustEnvelopeCodec.VerifySignature(_pinnedReleaseRootPublicKey, innerInput, innerEnv.Signature))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedInnerManifest, "Inner payload manifest signature is invalid.");
        if (innerEnv.Epoch < checkpoint.MinReleaseEpoch)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedInnerManifest, "Inner payload manifest epoch is below checkpoint minimum.");

        var inner = innerEnv.Payload;
        if (!TrustEnvelopeCodec.ValidateInnerManifest(inner, out var innerValErr))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedInnerManifest, "Inner payload manifest invalid: " + innerValErr);
        if (checkpoint.RevokedInterpreterVersions.Contains(inner.InterpreterVersion, StringComparer.Ordinal))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedInnerManifest, "Package interpreter version is revoked by checkpoint.");
        if (!string.Equals(inner.Version, outer.Version, StringComparison.Ordinal)
            || inner.MonotonicVersion != outer.MonotonicVersion
            || inner.Architecture != outer.Architecture
            || !string.Equals(WindowsMsiPackageInspector.NormalizeGuid(inner.UpgradeCode), WindowsMsiPackageInspector.NormalizeGuid(outer.UpgradeCode), StringComparison.OrdinalIgnoreCase)
            || !string.Equals(inner.SourceRevision, outer.SourceRevision, StringComparison.Ordinal))
        {
            return new ProtectedHandoffResult(HandoffOutcome.RefusedInnerManifest, "Inner payload manifest identity disagrees with outer release record.");
        }
        if (inner.FeatureSets.All(f => !string.Equals(f.FeatureName, featureName, StringComparison.Ordinal)))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedInnerManifest, $"Inner payload manifest does not define feature '{featureName}'.");

        // 7. Validate destination and staging safety (no reparse points, safe ancestors/ACLs).
        var destErr = InstallDestinationPolicy.CheckForSetup(destinationDirectory, previousInstallDir: null, _pathProbe);
        if (destErr is not null)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUnsafeDestination, destErr);

        if (!ValidateDirectorySafety(stagingDirectory, out var stageDirErr)
            || !ValidateDirectorySafety(admissionDirectory, out stageDirErr))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUnsafeStaging, stageDirErr);

        // 8. Copy untrusted MSI as inert bytes into fresh local staging file and lock with deny-write handle.
        if (string.IsNullOrWhiteSpace(untrustedSourceMsiPath) || !File.Exists(untrustedSourceMsiPath))
            return new ProtectedHandoffResult(HandoffOutcome.RefusedPackageMismatch, "Source MSI package does not exist.");
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(untrustedSourceMsiPath).IsCompliant)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUnsafeStaging, "Source MSI path traverses a reparse point.");

        var stagedRunDir = Path.Combine(Path.GetFullPath(stagingDirectory), "handoff-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stagedRunDir);
        var stagedMsiPath = Path.Combine(stagedRunDir, outer.ArtifactName);
        if (!AppPaths.IsPathUnderRoot(stagedMsiPath, stagedRunDir) || !DirectoryAclGuard.VerifyNoReparsePointsInPath(stagedMsiPath).IsCompliant)
            return new ProtectedHandoffResult(HandoffOutcome.RefusedUnsafeStaging, "Staged MSI path failed boundary/reparse check.");

        try
        {
            using (var src = new FileStream(untrustedSourceMsiPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var dst = new FileStream(stagedMsiPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                if (src.Length != outer.ArtifactByteLength)
                    return new ProtectedHandoffResult(HandoffOutcome.RefusedPackageMismatch, "Source MSI length does not match signed outer record.");
                src.CopyTo(dst);
                dst.Flush(flushToDisk: true);
            }

            // Hold an open read-only deny-write handle across verification and MSI consumption to block in-place writers.
            using var heldStream = new FileStream(stagedMsiPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!PreMainActivationGuard.TryGetFileIdentity(heldStream.SafeFileHandle, out var stagedIdentity, out var idErr))
                return new ProtectedHandoffResult(HandoffOutcome.RefusedUnsafeStaging, "Unable to inspect staged file identity: " + idErr);
            if (stagedIdentity.IsReparsePoint || !stagedIdentity.HasSingleHardLink)
                return new ProtectedHandoffResult(HandoffOutcome.RefusedUnsafeStaging, "Staged MSI is a reparse point or has multiple hardlinks.");
            if (stagedIdentity.FileSize != outer.ArtifactByteLength)
                return new ProtectedHandoffResult(HandoffOutcome.RefusedPackageMismatch, "Staged MSI byte length changed.");

            var actualSha256 = Convert.ToHexStringLower(SHA256.HashData(heldStream));
            if (!ConstantTimeHexEquals(actualSha256, outer.ArtifactSha256))
                return new ProtectedHandoffResult(HandoffOutcome.RefusedPackageMismatch, "Staged MSI SHA-256 does not match signed outer release record.");

            if (!_msiInspector.TryReadMetadata(stagedMsiPath, out var meta, out var msiErr) || meta is null)
                return new ProtectedHandoffResult(HandoffOutcome.RefusedPackageMismatch, "Staged MSI metadata inspection failed: " + msiErr);
            if (!string.Equals(WindowsMsiPackageInspector.NormalizeGuid(meta.UpgradeCode), WindowsMsiPackageInspector.NormalizeGuid(outer.UpgradeCode), StringComparison.OrdinalIgnoreCase)
                || !SemanticVersion.TryParse(meta.SemVer, out var msiSemVer)
                || msiSemVer!.CompareTo(outerVer) != 0)
            {
                return new ProtectedHandoffResult(HandoffOutcome.RefusedPackageMismatch, "Staged MSI UpgradeCode or SemVer disagrees with signed outer record.");
            }

            // 9. Persist Pending admission BEFORE launching installer (MSI registration alone remains inert).
            var pendingRecord = new InstallAdmissionRecord
            {
                SchemaVersion = InstallAdmissionRecord.CurrentSchemaVersion,
                Stage = InstallAdmissionStage.Pending,
                Environment = _verifierIdentity.Environment,
                Channel = _verifierIdentity.Channel,
                ReleaseVersion = outer.Version,
                MonotonicVersion = outer.MonotonicVersion,
                ReleaseEpoch = outerEnv.Epoch,
                Architecture = outer.Architecture,
                FeatureName = featureName,
                InstallDirectory = Path.GetFullPath(destinationDirectory).TrimEnd('\\'),
                PackageSha256 = actualSha256,
                PackageByteLength = outer.ArtifactByteLength,
                InnerManifestSha256 = outer.InnerManifestSha256,
                StagedVolumeSerial = stagedIdentity.VolumeSerialNumber,
                StagedFileIndexHigh = stagedIdentity.FileIndexHigh,
                StagedFileIndexLow = stagedIdentity.FileIndexLow,
                InterpreterVersion = inner.InterpreterVersion,
                RequiredCatalogKeyId = inner.RequiredCatalogKeyId,
                MinCatalogVersion = inner.MinCatalogVersion,
                MinPolicyEpoch = inner.MinPolicyEpoch,
                UpdatedAtUnix = nowUnix,
            };
            SaveAdmissionAtomic(admissionDirectory, pendingRecord);

            BeforeInstallerLaunch?.Invoke(stagedMsiPath);

            // Re-verify path resolves to the exact held object immediately before launching.
            if (!PreMainActivationGuard.TryInspectFileIdentity(stagedMsiPath, out var preLaunchPathId, out _)
                || !preLaunchPathId.SameObjectAs(stagedIdentity)
                || !preLaunchPathId.HasSingleHardLink)
            {
                var refused = pendingRecord with { Stage = InstallAdmissionStage.Refused };
                SaveAdmissionAtomic(admissionDirectory, refused);
                return new ProtectedHandoffResult(HandoffOutcome.RefusedSubstitutionOrUnprovenConsumption, "Staged MSI path was substituted before installer launch.", refused);
            }

            // 10. Invoke protected MSI launcher with strictly allowlisted arguments and correlate exact consumption.
            IReadOnlyList<string> allowlistedArgs =
            [
                "/i",
                stagedMsiPath,
                "/qn",
                "/norestart",
                $"INSTALLFOLDER={pendingRecord.InstallDirectory}",
                $"ADDLOCAL={featureName}",
                "TRANSFORMS=",
                "PATCH=",
            ];
            var launchRequest = new ProtectedMsiLaunchRequest(stagedMsiPath, pendingRecord.InstallDirectory, featureName, stagedIdentity, actualSha256, allowlistedArgs);
            var proof = launcher.LaunchAndCorrelate(launchRequest);

            AfterInstallerLaunch?.Invoke(pendingRecord.InstallDirectory);

            // Verify exact package consumed across the Windows Installer boundary.
            var consumedSameObject = proof.ConfirmedByServiceBoundary
                && proof.VolumeSerialNumber == stagedIdentity.VolumeSerialNumber
                && proof.FileIndexHigh == stagedIdentity.FileIndexHigh
                && proof.FileIndexLow == stagedIdentity.FileIndexLow
                && proof.ByteLength == outer.ArtifactByteLength
                && ConstantTimeHexEquals(proof.Sha256, actualSha256);

            if (!consumedSameObject)
            {
                var refused = pendingRecord with { Stage = InstallAdmissionStage.Refused };
                SaveAdmissionAtomic(admissionDirectory, refused);
                return new ProtectedHandoffResult(HandoffOutcome.RefusedSubstitutionOrUnprovenConsumption, "Exact staged MSI consumption across the installer boundary could not be proven.", refused);
            }

            // ERROR_SUCCESS_REBOOT_REQUIRED can leave privileged files or configuration pending replacement.
            if (proof.ExitCode == 3010)
                return new ProtectedHandoffResult(HandoffOutcome.PendingRestart, "Windows Installer requires a restart. Admission remains pending.", pendingRecord);

            if (proof.ExitCode != 0)
            {
                var refused = pendingRecord with { Stage = InstallAdmissionStage.Refused };
                SaveAdmissionAtomic(admissionDirectory, refused);
                return new ProtectedHandoffResult(HandoffOutcome.RefusedInstallerFailed, $"Windows Installer exited with code {proof.ExitCode}.", refused);
            }

            // 11. Admission commits LAST: verify complete installed closure against the signed inner manifest.
            var closureAudit = VerifyInstalledClosure(pendingRecord.InstallDirectory, inner, featureName, _pathProbe);
            if (!closureAudit.IsValid)
            {
                var refused = pendingRecord with { Stage = InstallAdmissionStage.Refused };
                SaveAdmissionAtomic(admissionDirectory, refused);
                return new ProtectedHandoffResult(
                    HandoffOutcome.RefusedClosureVerification,
                    "Installed closure verification failed: " + string.Join("; ", closureAudit.Violations),
                    refused);
            }

            var committed = pendingRecord with
            {
                Stage = InstallAdmissionStage.Committed,
                UpdatedAtUnix = nowUnix,
            };
            SaveAdmissionAtomic(admissionDirectory, committed);
            return new ProtectedHandoffResult(HandoffOutcome.Committed, "Protected installation verified and admission committed.", committed);
        }
        finally
        {
            try { if (Directory.Exists(stagedRunDir)) Directory.Delete(stagedRunDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>
    /// Verifies that <paramref name="installDirectory"/> matches the exact signed <see cref="InnerPayloadManifestV1"/>
    /// closure for <paramref name="featureName"/>: safe destination/ancestors, no reparse points, single hardlink per file,
    /// exact byte lengths and SHA-256 hashes, and zero unexpected privilege-sensitive binaries or runtime configs.
    /// </summary>
    public static ClosureAuditResult VerifyInstalledClosure(
        string installDirectory,
        InnerPayloadManifestV1 innerManifest,
        string featureName,
        IInstallPathProbe? pathProbe = null)
    {
        ArgumentNullException.ThrowIfNull(innerManifest);
        var violations = new List<string>();

        var destProblem = InstallDestinationPolicy.Check(installDirectory, pathProbe);
        if (destProblem is not null)
        {
            violations.Add(destProblem);
            return new ClosureAuditResult(false, violations);
        }

        var fullInstall = Path.GetFullPath(installDirectory).TrimEnd('\\');
        if (!Directory.Exists(fullInstall))
        {
            violations.Add("Install directory does not exist.");
            return new ClosureAuditResult(false, violations);
        }

        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(fullInstall).IsCompliant)
        {
            violations.Add("Install directory or ancestor contains a reparse point.");
            return new ClosureAuditResult(false, violations);
        }

        var feature = innerManifest.FeatureSets.FirstOrDefault(f => string.Equals(f.FeatureName, featureName, StringComparison.Ordinal));
        if (feature is null)
        {
            violations.Add($"Feature '{featureName}' is absent from the signed inner manifest.");
            return new ClosureAuditResult(false, violations);
        }

        var byMember = innerManifest.ClosureMembers.ToDictionary(m => m.RelativeMember, StringComparer.OrdinalIgnoreCase);
        var expectedMembers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var memberName in feature.MemberNames)
        {
            if (!byMember.TryGetValue(memberName, out var member))
            {
                violations.Add($"Feature '{featureName}' references missing closure member '{memberName}'.");
                continue;
            }
            expectedMembers.Add(member.RelativeMember);

            var diskPath = Path.Combine(fullInstall, member.RelativeMember.Replace('/', Path.DirectorySeparatorChar));
            if (!AppPaths.IsPathUnderRoot(diskPath, fullInstall))
            {
                violations.Add($"Closure member '{member.RelativeMember}' escapes install directory.");
                continue;
            }
            if (!File.Exists(diskPath))
            {
                violations.Add($"Missing closure member '{member.RelativeMember}'.");
                continue;
            }
            if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(diskPath).IsCompliant)
            {
                violations.Add($"Closure member '{member.RelativeMember}' traverses or is a reparse point.");
                continue;
            }
            if (!PreMainActivationGuard.TryInspectFileIdentity(diskPath, out var id, out var idErr))
            {
                violations.Add($"Could not inspect closure member '{member.RelativeMember}': {idErr}");
                continue;
            }
            if (id.IsReparsePoint || !id.HasSingleHardLink)
            {
                violations.Add($"Closure member '{member.RelativeMember}' is a reparse point or hardlink alias (links={id.NumberOfLinks}).");
                continue;
            }
            if (id.FileSize != member.ByteLength)
            {
                violations.Add($"Closure member '{member.RelativeMember}' byte length {id.FileSize} does not match expected {member.ByteLength}.");
                continue;
            }

            string actualHash;
            using (var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                actualHash = Convert.ToHexStringLower(SHA256.HashData(fs));

            if (!ConstantTimeHexEquals(actualHash, member.Sha256))
                violations.Add($"Closure member '{member.RelativeMember}' SHA-256 mismatch.");
        }

        // Reject any unexpected privilege-sensitive binary, script, or runtime configuration file planted inside the install directory.
        foreach (var file in Directory.EnumerateFiles(fullInstall, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(fullInstall, file).Replace('\\', '/');
            if (expectedMembers.Contains(rel)) continue;
            if (IsPrivilegeSensitiveFileName(rel))
                violations.Add($"Unexpected privilege-sensitive file outside signed closure: '{rel}'.");
        }

        return violations.Count == 0 ? ClosureAuditResult.Valid : new ClosureAuditResult(false, violations);
    }

    /// <summary>Reads and validates a persisted <see cref="InstallAdmissionRecord"/> from <paramref name="admissionDirectory"/>.</summary>
    public static bool TryLoadCommittedAdmission(
        string admissionDirectory,
        string expectedInstallDirectory,
        TrustEnvironment expectedEnvironment,
        string expectedChannel,
        out InstallAdmissionRecord? record,
        out string error)
    {
        record = null;
        error = "";

        if (string.IsNullOrWhiteSpace(admissionDirectory))
        {
            error = "Admission directory is empty.";
            return false;
        }
        var path = Path.Combine(Path.GetFullPath(admissionDirectory), InstallAdmissionRecord.FileName);
        if (!File.Exists(path))
        {
            error = "No committed install admission record exists (direct or unverified installation is refused).";
            return false;
        }
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(path).IsCompliant)
        {
            error = "Admission record path contains a reparse point.";
            return false;
        }

        InstallAdmissionRecord? loaded;
        try
        {
            loaded = JsonSerializer.Deserialize(File.ReadAllBytes(path), UpdaterJsonContext.Default.InstallAdmissionRecord);
        }
        catch (Exception ex) when (ex is JsonException or IOException or NotSupportedException)
        {
            error = "Install admission record is corrupt or unreadable.";
            return false;
        }

        if (loaded is null || loaded.SchemaVersion != InstallAdmissionRecord.CurrentSchemaVersion)
        {
            error = "Install admission record schema version is unsupported.";
            return false;
        }
        if (loaded.Stage != InstallAdmissionStage.Committed)
        {
            error = $"Install admission is not committed (stage={loaded.Stage}).";
            return false;
        }
        if (loaded.Environment != expectedEnvironment || !string.Equals(loaded.Channel, expectedChannel, StringComparison.Ordinal))
        {
            error = "Install admission trust environment or channel does not match.";
            return false;
        }
        var normalizedExpected = Path.GetFullPath(expectedInstallDirectory).TrimEnd('\\');
        if (!string.Equals(loaded.InstallDirectory.TrimEnd('\\'), normalizedExpected, StringComparison.OrdinalIgnoreCase))
        {
            error = "Install admission directory does not match the running installation.";
            return false;
        }
        if (!TrustEnvelopeCodec.IsSha256Hex(loaded.PackageSha256) || !TrustEnvelopeCodec.IsSha256Hex(loaded.InnerManifestSha256))
        {
            error = "Install admission digests are malformed.";
            return false;
        }

        record = loaded;
        return true;
    }

    private bool ValidateDirectorySafety(string directory, out string error)
    {
        error = "";
        if (string.IsNullOrWhiteSpace(directory))
        {
            error = "Protected directory path is empty.";
            return false;
        }
        var full = Path.GetFullPath(directory);
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(full).IsCompliant)
        {
            error = $"Protected directory '{full}' traverses a reparse point.";
            return false;
        }
        if (_enforceAdminAcl)
        {
            var refused = DirectoryAclGuard.RequireAdminDirectory(full, AclProfile.AdminOnlyEngine);
            if (refused is not null)
            {
                error = refused;
                return false;
            }
        }
        else
        {
            Directory.CreateDirectory(full);
        }
        return true;
    }

    private static void SaveAdmissionAtomic(string admissionDirectory, InstallAdmissionRecord record)
    {
        Directory.CreateDirectory(admissionDirectory);
        var path = Path.Combine(Path.GetFullPath(admissionDirectory), InstallAdmissionRecord.FileName);
        var tmp = path + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(record, UpdaterJsonContext.Default.InstallAdmissionRecord);
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, path, overwrite: true);
    }

    private static bool IsPrivilegeSensitiveFileName(string relativeMember)
    {
        var ext = Path.GetExtension(relativeMember);
        if (PrivilegeSensitiveExtensions.Contains(ext)) return true;
        foreach (var suffix in PrivilegeSensitiveSuffixes)
        {
            if (relativeMember.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool ConstantTimeHexEquals(string a, string b)
    {
        var ba = Encoding.ASCII.GetBytes(a.ToLowerInvariant());
        var bb = Encoding.ASCII.GetBytes(b.ToLowerInvariant());
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }
}
