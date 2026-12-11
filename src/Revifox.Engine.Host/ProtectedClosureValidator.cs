using System.Runtime.Versioning;
using System.Security.Cryptography;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Ipc.Server;
using Revifox.Updater;
using Revifox.Windows.Security;

namespace Revifox.Engine.Host;

public sealed record AdmittedReleaseClosure(
    InstallAdmissionRecord Admission,
    InnerPayloadManifestV1 InnerManifest,
    TrustFloorState? FloorState,
    long ReleaseEpoch)
{
    internal bool AllowsForwardCatalog(long catalogVersion, string catalogKeyId) =>
        catalogVersion >= Admission.MinCatalogVersion && catalogKeyId == Admission.RequiredCatalogKeyId
        && (Admission.ArtifactKind != ReleaseArtifactKind.NativeInstallPayload || (FloorState is { } floor
            && catalogVersion >= floor.HighestCatalogVersion
            // The legacy signed catalog format cannot prove a role epoch beyond the initial epoch.
            && floor.HighestCatalogEpoch <= 1
            && !floor.RevokedKeyIds.Contains(catalogKeyId, StringComparer.Ordinal)
            && !floor.RevokedKeyIds.Contains(floor.NativeCatalogRootKeyId, StringComparer.Ordinal)));
}

public sealed record ClosureAdmissionCheckResult(
    bool Admitted,
    string Reason,
    AdmittedReleaseClosure? Closure = null);

/// <summary>
/// protected installed release closure verifier for <c>Revifox.Engine.Host</c>.
/// Verifies pre-Main activation hygiene, strict production/development root separation, committed First Trust
/// admission, signed inner payload manifest binding, revocation floors (including revoked interpreters),
/// and complete installed file closure integrity before admitting an on-demand privileged host.
/// </summary>
[SupportedOSPlatform("windows")]
public static class ProtectedClosureValidator
{
    public const string InnerManifestFileName = "inner-manifest.json";

    public static ClosureAdmissionCheckResult VerifyAdmittedReleaseClosure(
        string installDirectory,
        string engineDataDirectory,
        EngineHostTrustConfig trust,
        IInstallPathProbe? pathProbe = null,
        IReadOnlyDictionary<string, string?>? environmentVariables = null) =>
        VerifyAdmittedReleaseClosure(installDirectory, engineDataDirectory, trust, pathProbe, environmentVariables, nativeActivation: false);

    internal static ClosureAdmissionCheckResult VerifyAdmittedReleaseClosure(
        string installDirectory, string engineDataDirectory, EngineHostTrustConfig trust, IInstallPathProbe? pathProbe,
        IReadOnlyDictionary<string, string?>? environmentVariables, bool nativeActivation)
    {
        ArgumentNullException.ThrowIfNull(trust);

        // 1. Refuse hostile pre-Main runtime activation variables immediately.
        var envAudit = PreMainActivationGuard.AuditEnvironment(environmentVariables);
        if (!envAudit.IsSafe)
            return new ClosureAdmissionCheckResult(false, "Refused: " + string.Join(" ", envAudit.Violations));

        // 2. Production First Trust admission stays blocked in a build without pinned release roots.
        if (trust.Environment == TrustEnvironment.Production && !trust.IsProductionPrivilegedAdmissionOpen)
        {
            return new ClosureAdmissionCheckResult(
                false,
                "Refused: production privileged First Trust admission is blocked until the production release roots are pinned and the first-trust model is accepted.");
        }

        if (!trust.HasDistinctRoleRoots)
            return new ClosureAdmissionCheckResult(false, "Refused: release and catalog root keys must both be configured and distinct.");

        // 3. Require a committed protected install admission record matching this exact directory, environment and channel.
        if (!ProtectedInstallHandoff.TryLoadCommittedAdmission(
            engineDataDirectory,
            installDirectory,
            trust.Environment,
            trust.Channel,
            out var admission,
            out var admErr) || admission is null)
        {
            return new ClosureAdmissionCheckResult(false, "Refused: " + admErr);
        }

        if (!nativeActivation && admission.ArtifactKind == ReleaseArtifactKind.NativeInstallPayload)
            return new ClosureAdmissionCheckResult(false, "Refused: native publications run only in the native host.");
        // The native host admits a development publication under the development channel and a production-shaped one under the production channel; step 2 already
        // refused production unless this build's production pins are established. Nothing else matches.
        var nativeChannelOk = (trust.Environment, trust.Channel) is (TrustEnvironment.Development, TrustChannels.DevelopmentFixture) or (TrustEnvironment.Production, TrustChannels.ProductionStable);
        if (nativeActivation && (admission.ArtifactKind != ReleaseArtifactKind.NativeInstallPayload || !nativeChannelOk
            || admission.Architecture != NativeHostLoader.Architecture))
            return new ClosureAdmissionCheckResult(false, "Refused: native host requires a matching publication, trust channel and architecture.");

        var storage = nativeActivation ? new NativeInstallStorage(true) : null;
        if (storage is not null)
        {
            var protectedRecord = System.Text.Json.JsonSerializer.Deserialize(storage.ReadBytes(
                Path.Combine(engineDataDirectory, InstallAdmissionRecord.FileName), TrustEnvelopeCodec.MaxEnvelopeBytes), UpdaterJsonContext.Default.InstallAdmissionRecord);
            if (protectedRecord != admission)
                return new ClosureAdmissionCheckResult(false, "Refused: protected native admission changed.");
        }

        // 4. Load optional persisted TrustFloorState (checking revocations and rotated release root key if present).
        TrustFloorState? floor = null;
        var floorPath = Path.Combine(Path.GetFullPath(engineDataDirectory), TrustFloorState.FileName);
        if (File.Exists(floorPath))
        {
            if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(floorPath).IsCompliant)
                return new ClosureAdmissionCheckResult(false, "Refused: trust floor state path traverses a reparse point.");
            if (storage is not null)
                floor = System.Text.Json.JsonSerializer.Deserialize(storage.ReadBytes(floorPath, TrustEnvelopeCodec.MaxEnvelopeBytes), UpdaterJsonContext.Default.TrustFloorState);
            else if (!ReleaseTrustVerifier.TryLoadFloor(engineDataDirectory, out floor, out var floorErr))
                return new ClosureAdmissionCheckResult(false, "Refused: " + floorErr);
            if (floor is null || floor.SchemaVersion != TrustFloorState.CurrentSchemaVersion)
                return new ClosureAdmissionCheckResult(false, "Refused: trust floor state is invalid.");
            if (floor.Environment != trust.Environment || !string.Equals(floor.Channel, trust.Channel, StringComparison.Ordinal))
                return new ClosureAdmissionCheckResult(false, "Refused: persisted trust floor environment/channel mismatch.");
        }

        // 5. Authenticate the signed inner payload manifest embedded in the installation directory.
        var fullInstall = Path.GetFullPath(installDirectory).TrimEnd('\\');
        var innerManifestPath = Path.Combine(fullInstall, InnerManifestFileName);
        if (!AppPaths.IsPathUnderRoot(innerManifestPath, fullInstall)
            || !File.Exists(innerManifestPath)
            || !DirectoryAclGuard.VerifyNoReparsePointsInPath(innerManifestPath).IsCompliant)
        {
            return new ClosureAdmissionCheckResult(false, "Refused: signed inner payload manifest is missing or unsafe in the install directory.");
        }

        if (!PreMainActivationGuard.TryInspectFileIdentity(innerManifestPath, out var manifestId, out var manifestIdErr)
            || manifestId.IsReparsePoint || !manifestId.HasSingleHardLink)
        {
            return new ClosureAdmissionCheckResult(false, "Refused: inner payload manifest has unsafe link identity: " + manifestIdErr);
        }

        var innerBytes = storage is null ? File.ReadAllBytes(innerManifestPath)
            : storage.ReadBytes(innerManifestPath, TrustEnvelopeCodec.MaxEnvelopeBytes, readableByUsers: true);
        if (!string.Equals(TrustEnvelopeCodec.DigestHex(innerBytes), admission.InnerManifestSha256, StringComparison.Ordinal))
            return new ClosureAdmissionCheckResult(false, "Refused: installed inner manifest digest does not match committed admission (mixed or tampered release).");

        if (!TrustEnvelopeCodec.TryOpenInnerManifest(innerBytes, trust.Environment, trust.Channel, out var innerEnv, out var innerInput, out var openErr)
            || innerEnv is null)
        {
            return new ClosureAdmissionCheckResult(false, $"Refused: installed inner manifest failed envelope decoding ({openErr}).");
        }

        var releaseRootSpki = floor is not null && !string.IsNullOrEmpty(floor.ActiveReleaseRootPublicKeyHex)
            ? Convert.FromHexString(floor.ActiveReleaseRootPublicKeyHex)
            : trust.GetReleaseRootPublicKeyBytes();
        var releaseRootKeyId = CatalogCodec.KeyId(releaseRootSpki);

        if (!string.Equals(innerEnv.KeyId, releaseRootKeyId, StringComparison.Ordinal)
            || !TrustEnvelopeCodec.VerifySignature(releaseRootSpki, innerInput, innerEnv.Signature))
        {
            return new ClosureAdmissionCheckResult(false, "Refused: installed inner manifest signature failed verification against trusted release root.");
        }

        var inner = innerEnv.Payload;
        if (!TrustEnvelopeCodec.ValidateInnerManifest(inner, out var innerValErr))
            return new ClosureAdmissionCheckResult(false, "Refused: installed inner manifest invalid: " + innerValErr);

        // 6. Deny mixed-release invocation and revoked release/interpreter versions.
        if (!string.Equals(inner.Version, admission.ReleaseVersion, StringComparison.Ordinal)
            || inner.MonotonicVersion != admission.MonotonicVersion
            || inner.Architecture != admission.Architecture
            || !string.Equals(inner.InterpreterVersion, admission.InterpreterVersion, StringComparison.Ordinal))
        {
            return new ClosureAdmissionCheckResult(false, "Refused: installed inner manifest version disagrees with committed install admission (mixed release).");
        }

        if (floor is not null)
        {
            if (floor.RevokedKeyIds.Contains(releaseRootKeyId, StringComparer.Ordinal))
                return new ClosureAdmissionCheckResult(false, "Refused: release root key is revoked.");
            if (floor.RevokedReleaseVersions.Contains(inner.Version, StringComparer.Ordinal))
                return new ClosureAdmissionCheckResult(false, $"Refused: installed release version '{inner.Version}' is revoked.");
            if (floor.RevokedInterpreterVersions.Contains(inner.InterpreterVersion, StringComparer.Ordinal))
                return new ClosureAdmissionCheckResult(false, $"Refused: installed interpreter version '{inner.InterpreterVersion}' is revoked and must be replaced before use.");
        }

        // 7. Verify complete installed file closure (ancestors, ACLs, links, exact member hashes, no planted unexpected binaries).
        if (nativeActivation)
        {
            if (floor is null || floor.ActiveReleaseRootPublicKeyHex.Length != 0 || floor.ActiveReleaseRootKeyId != releaseRootKeyId
                || floor.NativeCatalogRootKeyId != CatalogCodec.KeyId(trust.GetRootPublicKeyBytes())
                || floor.HighestReleaseMonotonic != admission.MonotonicVersion || floor.HighestReleaseVersion != admission.ReleaseVersion
                || admission.RequiredCatalogKeyId != inner.RequiredCatalogKeyId || admission.MinCatalogVersion != inner.MinCatalogVersion)
                return new ClosureAdmissionCheckResult(false, "Refused: native publication does not match protected release and catalog floors.");
            ProtectedNativeInstall.VerifyHostTree(fullInstall, innerBytes, admission, inner);
        }
        else
        {
            var closureAudit = ProtectedInstallHandoff.VerifyInstalledClosure(fullInstall, inner, admission.FeatureName, pathProbe);
            if (!closureAudit.IsValid)
                return new ClosureAdmissionCheckResult(false, "Refused: installed release closure verification failed: " + string.Join(" ", closureAudit.Violations));
        }

        var releaseEpoch = admission.ReleaseEpoch ?? innerEnv.Epoch;
        if (releaseEpoch < (floor?.HighestReleaseEpoch ?? 1)
            || admission.MinPolicyEpoch != inner.MinPolicyEpoch)
            return new ClosureAdmissionCheckResult(false, "Refused: installed release or policy epoch does not match protected trust state.");

        return new ClosureAdmissionCheckResult(true, "", new AdmittedReleaseClosure(admission, inner, floor, releaseEpoch));
    }

    /// <summary>
    /// Creates an <see cref="ISignatureVerifier"/> backed by the admitted signed <see cref="InnerPayloadManifestV1"/>
    /// closure so certificate-free distributions authenticate local IPC peers by exact signed member hash + OS file identity.
    /// </summary>
    public static ISignatureVerifier CreateClosurePeerVerifier(string installDirectory, InnerPayloadManifestV1 innerManifest, string featureName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDirectory);
        ArgumentNullException.ThrowIfNull(innerManifest);
        return new AdmittedClosurePeerVerifier(Path.GetFullPath(installDirectory).TrimEnd('\\'), innerManifest, featureName);
    }

    /// <summary>
    /// admits a client running from a portable folder only when that folder is EXACTLY the portable subset of the admitted, release-signed closure:
    /// every required member present with the signed length and SHA-256, nothing extra (file or directory), no link or reparse point anywhere, and the image is the
    /// closure's app executable. The required set is derived from the signed manifest: the main closure minus the privileged members the portable ZIP never ships
    /// (<see cref="IsPrivilegedMember"/>, paired with <c>$privileged</c> in tools/packaging/build-release.ps1).
    /// This is a guarantee about the on-disk snapshot at check time and nothing more: a user-writable folder can change afterwards, and the running client's loaded code
    /// is not attested. The portable process stays OUTSIDE the authorization trust boundary: it never loads in the privileged host, and exact protected consent still
    /// governs every change. If loaded-code attestation is ever required it needs a protected launch design, not a longer check here.
    /// </summary>
    public static IPortableClientVerifier CreatePortableClientVerifier(InnerPayloadManifestV1 innerManifest)
    {
        ArgumentNullException.ThrowIfNull(innerManifest);
        return new PortableClientVerifier(innerManifest);
    }

    /// <summary>What a portable folder never contains: the engine host and its assemblies, the watcher and the task definition.</summary>
    internal static bool IsPrivilegedMember(string relativeMember) =>
        relativeMember.StartsWith("Revifox.Engine.", StringComparison.OrdinalIgnoreCase)
        || relativeMember.StartsWith("Revifox.Watcher.", StringComparison.OrdinalIgnoreCase)
        || relativeMember.StartsWith("task/", StringComparison.OrdinalIgnoreCase);

    private sealed class PortableClientVerifier : IPortableClientVerifier
    {
        private const int MaxDepth = 8;
        private readonly Dictionary<string, ClosureMemberV1> _required;
        private readonly HashSet<string> _requiredDirectories = new(StringComparer.OrdinalIgnoreCase);

        public PortableClientVerifier(InnerPayloadManifestV1 innerManifest)
        {
            var byName = innerManifest.ClosureMembers.ToDictionary(m => m.RelativeMember, StringComparer.OrdinalIgnoreCase);
            var main = innerManifest.FeatureSets.FirstOrDefault(f => f.FeatureName == InnerPayloadManifestV1.FullFeatureName)?.MemberNames
                ?? byName.Keys.ToArray();
            _required = main.Where(n => !IsPrivilegedMember(n) && byName.ContainsKey(n)).ToDictionary(n => n, n => byName[n], StringComparer.OrdinalIgnoreCase);
            foreach (var name in _required.Keys)
                for (var i = name.IndexOf('/'); i >= 0; i = name.IndexOf('/', i + 1)) _requiredDirectories.Add(name[..i]);
        }

        // Directory work is bounded by what the signed set can contain, not by what the folder presents.
        private int EntryLimit => _required.Count + _requiredDirectories.Count + 16;

        public bool IsAdmittedPortableClient(string imagePath)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(imagePath) || !Path.IsPathFullyQualified(imagePath)
                    || imagePath.StartsWith(@"\\", StringComparison.Ordinal)) return false;
                var image = Path.GetFullPath(imagePath);
                if (!string.Equals(Path.GetFileName(image), AppPaths.AppExeName, StringComparison.OrdinalIgnoreCase)
                    || !_required.ContainsKey(AppPaths.AppExeName)) return false;
                var dir = Path.GetDirectoryName(image)!;
                if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(image).IsCompliant) return false;

                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var entries = 0;
                return Walk(dir, "", 0, seen, ref entries) && seen.Count == _required.Count && seen.Contains(AppPaths.AppExeName);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or PathTooLongException)
            {
                return false;
            }
        }

        // Each directory is checked BEFORE it is entered, so a link is never followed.
        private bool Walk(string directory, string prefix, int depth, HashSet<string> seen, ref int entries)
        {
            if (depth > MaxDepth) return false;
            var info = new DirectoryInfo(directory);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            foreach (var entry in info.EnumerateFileSystemInfos("*", new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false }))
            {
                if (++entries > EntryLimit) return false;
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) return false;
                var rel = prefix + entry.Name;
                if (entry is DirectoryInfo)
                {
                    if (!_requiredDirectories.Contains(rel) || !Walk(entry.FullName, rel + "/", depth + 1, seen, ref entries)) return false;   // an extra directory: nothing may be planted
                    continue;
                }
                if (!_required.TryGetValue(rel, out var expected) || !seen.Add(rel) || !FileMatches(entry.FullName, expected)) return false;
            }
            return true;
        }

        // One held handle for identity AND bytes: the bytes hashed are the bytes of the object whose identity was inspected.
        private static bool FileMatches(string path, ClosureMemberV1 expected)
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!PreMainActivationGuard.TryGetFileIdentity(fs.SafeFileHandle, out var id, out _)
                || id.IsReparsePoint || !id.HasSingleHardLink || id.FileSize != expected.ByteLength) return false;
            return string.Equals(Convert.ToHexStringLower(SHA256.HashData(fs)), expected.Sha256, StringComparison.Ordinal);
        }
    }

    private sealed class AdmittedClosurePeerVerifier : ISignatureVerifier
    {
        private readonly string _installDir;
        private readonly Dictionary<string, ClosureMemberV1> _allowedBinaries;

        public AdmittedClosurePeerVerifier(string installDir, InnerPayloadManifestV1 innerManifest, string featureName)
        {
            _installDir = installDir;
            var feature = innerManifest.FeatureSets.FirstOrDefault(f => string.Equals(f.FeatureName, featureName, StringComparison.Ordinal));
            var allowedNames = feature is null
                ? new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                : feature.MemberNames.ToHashSet(StringComparer.OrdinalIgnoreCase);

            _allowedBinaries = innerManifest.ClosureMembers
                .Where(m => m.Role == ClosureMemberRole.ProgramBinary && allowedNames.Contains(m.RelativeMember))
                .ToDictionary(m => m.RelativeMember, StringComparer.OrdinalIgnoreCase);
        }

        public bool IsSignedByUs(string imagePath)
        {
            if (string.IsNullOrWhiteSpace(imagePath)) return false;
            string full;
            try { full = Path.GetFullPath(imagePath); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }

            if (!AppPaths.IsPathUnderRoot(full, _installDir)) return false;
            var rel = Path.GetRelativePath(_installDir, full).Replace('\\', '/');
            if (!_allowedBinaries.TryGetValue(rel, out var expected)) return false;
            if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(full).IsCompliant) return false;
            if (!PreMainActivationGuard.TryInspectFileIdentity(full, out var id, out _)
                || id.IsReparsePoint || !id.HasSingleHardLink || id.FileSize != expected.ByteLength)
                return false;

            try
            {
                using var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read);
                var actualSha = Convert.ToHexStringLower(SHA256.HashData(fs));
                return string.Equals(actualSha, expected.Sha256, StringComparison.Ordinal);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }
    }
}
