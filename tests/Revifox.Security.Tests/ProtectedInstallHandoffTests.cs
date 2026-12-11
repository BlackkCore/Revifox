using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Engine.Windows;
using Revifox.Updater;
using Revifox.Windows.Security;

namespace Revifox.Security.Tests;

/// <summary>
/// acceptance tests: clean protected MSI fixture, inert staging,
/// exact package consumption correlation, substitution refusal, ancestor/link rejection,
/// MSI input allowlist, pre-Main runtime activation guards, closure verification, and direct launch refusal.
/// Uses strictly isolated development test keys and fixtures.
/// </summary>
public sealed class ProtectedInstallHandoffTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-dist01a-" + Guid.NewGuid().ToString("N"));
    private readonly string _downloadsDir;
    private readonly string _stagingDir;
    private readonly string _admissionDir;
    private readonly string _installDir;

    public ProtectedInstallHandoffTests()
    {
        _downloadsDir = Path.Combine(_tempRoot, "downloads");
        _stagingDir = Path.Combine(_tempRoot, "staging");
        _admissionDir = Path.Combine(_tempRoot, "admission");
        _installDir = Path.Combine(_tempRoot, "ProgramFiles", "Revifox");
        Directory.CreateDirectory(_downloadsDir);
        Directory.CreateDirectory(_stagingDir);
        Directory.CreateDirectory(_admissionDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best effort */ }
    }

    private sealed class SafeVirtualInstallProbe(string allowedDestRoot, bool makeAncestorWritable = false, bool makeReparse = false) : IInstallPathProbe
    {
        private static DirectorySecurity AdminOnlyDirSecurity()
        {
            var sd = new DirectorySecurity();
            sd.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            sd.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            return sd;
        }

        private static DirectorySecurity UserWritableDirSecurity()
        {
            var sd = AdminOnlyDirSecurity();
            sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.Modify, AccessControlType.Allow));
            return sd;
        }

        public InstallDrive Drive(string root) => new(IsLocalFixed: true, FileSystem: "NTFS", IsSubstituted: false);
        public bool FileExists(string path) => File.Exists(path);
        public bool DirectoryExists(string path) => Directory.Exists(path);
        public bool IsReparsePoint(string path) => makeReparse && string.Equals(path.TrimEnd('\\'), allowedDestRoot.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        public DirectorySecurity ReadSecurity(string directory) =>
            makeAncestorWritable && !string.Equals(directory.TrimEnd('\\'), allowedDestRoot.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                ? UserWritableDirSecurity()
                : AdminOnlyDirSecurity();
        public bool IsEmptyDirectory(string path) => !Directory.EnumerateFileSystemEntries(path).Any();
    }

    private sealed class FixedMsiInspector(MsiPackageMetadata metadata) : IMsiPackageInspector
    {
        public bool TryReadMetadata(string msiPath, out MsiPackageMetadata? result, out string error)
        {
            result = metadata;
            error = "";
            return true;
        }
    }

    private sealed class FixtureMsiLauncher(
        IReadOnlyDictionary<string, byte[]> payloadFiles,
        Func<ProtectedMsiLaunchRequest, MsiConsumptionProof>? customProof = null,
        Action<string>? afterExtract = null) : IProtectedMsiLauncher
    {
        public ProtectedMsiLaunchRequest? LastRequest { get; private set; }

        public MsiConsumptionProof LaunchAndCorrelate(ProtectedMsiLaunchRequest request)
        {
            LastRequest = request;
            Directory.CreateDirectory(request.DestinationDirectory);
            foreach (var (rel, content) in payloadFiles)
            {
                var dest = Path.Combine(request.DestinationDirectory, rel.Replace('/', Path.DirectorySeparatorChar));
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                File.WriteAllBytes(dest, content);
            }
            afterExtract?.Invoke(request.DestinationDirectory);

            if (customProof is not null)
                return customProof(request);

            // Inspect the exact staged file object and hash consumed.
            Assert.True(PreMainActivationGuard.TryInspectFileIdentity(request.StagedMsiPath, out var id, out var err), err);
            using var fs = new FileStream(request.StagedMsiPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            var sha = Convert.ToHexStringLower(SHA256.HashData(fs));
            return new MsiConsumptionProof(id.VolumeSerialNumber, id.FileIndexHigh, id.FileIndexLow, id.FileSize, sha, ExitCode: 0, ConfirmedByServiceBoundary: true);
        }
    }

    private sealed record FixtureBundle(
        ECDsa ReleaseKey,
        byte[] ReleaseSpki,
        VerifierIdentityV1 Verifier,
        byte[] CheckpointBytes,
        byte[] OuterBytes,
        byte[] InnerBytes,
        string SourceMsiPath,
        MsiPackageMetadata MsiMetadata,
        Dictionary<string, byte[]> PayloadFiles) : IDisposable
    {
        public void Dispose() => ReleaseKey.Dispose();
    }

    private FixtureBundle CreateSignedFixture(DateTimeOffset now, string featureName = InnerPayloadManifestV1.FullFeatureName)
    {
        var relKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var catKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var relSpki = relKey.ExportSubjectPublicKeyInfo();
        var catSpki = catKey.ExportSubjectPublicKeyInfo();
        var relId = CatalogCodec.KeyId(relSpki);
        var catId = CatalogCodec.KeyId(catSpki);

        var payloadFiles = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            ["Revifox.App.exe"] = Encoding.UTF8.GetBytes("FAKE-APP-BINARY-1.1.0"),
            ["Revifox.Engine.Host.exe"] = Encoding.UTF8.GetBytes("FAKE-HOST-BINARY-1.1.0"),
            ["catalog/signed/manifest.json"] = Encoding.UTF8.GetBytes("{\"version\":1}"),
        };
        if (featureName == InnerPayloadManifestV1.MinimalHelperFeatureName)
            payloadFiles.Remove("Revifox.App.exe");

        var members = new List<ClosureMemberV1>
        {
            new() { RelativeMember = "Revifox.App.exe", ByteLength = Encoding.UTF8.GetByteCount("FAKE-APP-BINARY-1.1.0"), Sha256 = TrustEnvelopeCodec.DigestHex(Encoding.UTF8.GetBytes("FAKE-APP-BINARY-1.1.0")), Role = ClosureMemberRole.ProgramBinary },
            new() { RelativeMember = "Revifox.Engine.Host.exe", ByteLength = Encoding.UTF8.GetByteCount("FAKE-HOST-BINARY-1.1.0"), Sha256 = TrustEnvelopeCodec.DigestHex(Encoding.UTF8.GetBytes("FAKE-HOST-BINARY-1.1.0")), Role = ClosureMemberRole.ProgramBinary },
            new() { RelativeMember = "catalog/signed/manifest.json", ByteLength = Encoding.UTF8.GetByteCount("{\"version\":1}"), Sha256 = TrustEnvelopeCodec.DigestHex(Encoding.UTF8.GetBytes("{\"version\":1}")), Role = ClosureMemberRole.CatalogAsset },
        }.OrderBy(m => m.RelativeMember, StringComparer.Ordinal).ToList();

        var inner = new InnerPayloadManifestV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            Version = "1.1.0",
            MonotonicVersion = 1100,
            Architecture = TrustArchitecture.X64,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
            SourceRevision = "044257e",
            RequiredCatalogKeyId = catId,
            MinCatalogVersion = 1,
            MinPolicyEpoch = 1,
            InterpreterVersion = "1.1.0",
            ClosureMembers = members,
            FeatureSets =
            [
                new FeatureClosureV1 { FeatureName = InnerPayloadManifestV1.FullFeatureName, MemberNames = ["Revifox.App.exe", "Revifox.Engine.Host.exe", "catalog/signed/manifest.json"] },
                new FeatureClosureV1 { FeatureName = InnerPayloadManifestV1.MinimalHelperFeatureName, MemberNames = ["Revifox.Engine.Host.exe", "catalog/signed/manifest.json"] },
            ],
        };
        var innerBytes = TrustSigner.SignInnerManifest(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch: 1, inner);

        var msiBytes = Encoding.UTF8.GetBytes("FAKE-SIGNED-FIXTURE-MSI-PAYLOAD-1.1.0");
        var sourceMsi = Path.Combine(_downloadsDir, "Revifox-1.1.0-win-x64.msi");
        File.WriteAllBytes(sourceMsi, msiBytes);

        var outer = new OuterReleaseRecordV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            ArtifactKind = ReleaseArtifactKind.MsiInstaller,
            Version = "1.1.0",
            MonotonicVersion = 1100,
            Architecture = TrustArchitecture.X64,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
            SourceRevision = "044257e",
            ArtifactName = "Revifox-1.1.0-win-x64.msi",
            ArtifactByteLength = msiBytes.Length,
            ArtifactSha256 = TrustEnvelopeCodec.DigestHex(msiBytes),
            InnerManifestSha256 = TrustEnvelopeCodec.DigestHex(innerBytes),
            MinCheckpointSequence = 1,
            MinOsBuild = 22000,
            SupportedFeatures = [InnerPayloadManifestV1.FullFeatureName, InnerPayloadManifestV1.MinimalHelperFeatureName],
        };
        var outerBytes = TrustSigner.SignOuterRecord(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch: 1, outer);

        var verifierSha = new string('7', 64);
        var verifier = new VerifierIdentityV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            VerifierVersion = "1.1.0",
            Architecture = TrustArchitecture.X64,
            ByteLength = 128_000,
            VerifierSha256 = verifierSha,
            SourceRevision = "044257e",
            ReleaseRootKeyId = relId,
            CatalogRootKeyId = catId,
            CheckpointOrigin = "https://dev-fixture.local",
        };

        var checkpoint = new TrustCheckpointV1
        {
            SchemaVersion = 1,
            Sequence = 1,
            IssuedAtUnix = now.AddMinutes(-10).ToUnixTimeSeconds(),
            ExpiresAtUnix = now.AddDays(21).ToUnixTimeSeconds(),
            MinReleaseVersion = "1.1.0",
            MinReleaseEpoch = 1,
            MinCatalogEpoch = 1,
            MinCatalogVersion = 1,
            ApprovedVerifiers = [new ApprovedVerifierRecord { Version = "1.1.0", Architecture = TrustArchitecture.X64, ByteLength = 128_000, Sha256 = verifierSha }],
            RevokedKeyIds = [],
            RevokedReleaseVersions = [],
            RevokedVerifierSha256s = [],
            RevokedInterpreterVersions = [],
        };
        var checkpointBytes = TrustSigner.SignCheckpoint(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, epoch: 1, checkpoint);
        var meta = new MsiPackageMetadata("1.1.0", AppUpdateManager.DefaultUpgradeCode, "Revifox", "1.1.0");
        return new FixtureBundle(relKey, relSpki, verifier, checkpointBytes, outerBytes, innerBytes, sourceMsi, meta, payloadFiles);
    }

    [Theory]
    [InlineData(InnerPayloadManifestV1.FullFeatureName)]
    [InlineData(InnerPayloadManifestV1.MinimalHelperFeatureName)]
    public void Clean_protected_install_fixture_commits_admission_only_after_exact_consumption_and_closure_verification(string featureName)
    {
        var now = DateTimeOffset.UtcNow;
        using var fx = CreateSignedFixture(now, featureName);
        var probe = new SafeVirtualInstallProbe(_installDir);
        var handoff = new ProtectedInstallHandoff(fx.Verifier, fx.ReleaseSpki, new FixedMsiInspector(fx.MsiMetadata), probe, enforceAdminAcl: false);
        var launcher = new FixtureMsiLauncher(fx.PayloadFiles);

        // Before handoff: direct/unverified install has NO committed admission and is refused.
        Assert.False(ProtectedInstallHandoff.TryLoadCommittedAdmission(
            _admissionDir, _installDir, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, out _, out _));

        var result = handoff.ExecuteCleanInstall(
            fx.SourceMsiPath, fx.CheckpointBytes, fx.OuterBytes, fx.InnerBytes,
            _stagingDir, _admissionDir, _installDir, featureName, launcher, now,
            environmentOverride: new Dictionary<string, string?>());

        Assert.Equal(HandoffOutcome.Committed, result.Outcome);
        Assert.NotNull(result.Admission);
        Assert.Equal(InstallAdmissionStage.Committed, result.Admission!.Stage);
        Assert.Equal(featureName, result.Admission.FeatureName);
        Assert.Contains("TRANSFORMS=", launcher.LastRequest!.AllowlistedArguments);
        Assert.Contains("PATCH=", launcher.LastRequest.AllowlistedArguments);

        // Committed admission loads for exact matching environment/channel/install dir only.
        Assert.True(ProtectedInstallHandoff.TryLoadCommittedAdmission(
            _admissionDir, _installDir, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, out var loaded, out var err), err);
        Assert.Equal(result.Admission.PackageSha256, loaded!.PackageSha256);

        // Cross-environment admission lookup (Development admission cannot admit Production) is refused.
        Assert.False(ProtectedInstallHandoff.TryLoadCommittedAdmission(
            _admissionDir, _installDir, TrustEnvironment.Production, TrustChannels.ProductionStable, out _, out _));
    }

    [Fact]
    public void Unproven_or_substituted_consumption_is_refused_and_never_commits_admission()
    {
        var now = DateTimeOffset.UtcNow;
        using var fx = CreateSignedFixture(now);
        var probe = new SafeVirtualInstallProbe(_installDir);
        var handoff = new ProtectedInstallHandoff(fx.Verifier, fx.ReleaseSpki, new FixedMsiInspector(fx.MsiMetadata), probe, enforceAdminAcl: false);

        // Launcher reports a substituted file index across the Installer service boundary.
        var substitutedLauncher = new FixtureMsiLauncher(fx.PayloadFiles, req =>
            new MsiConsumptionProof(
                req.ExpectedIdentity.VolumeSerialNumber,
                req.ExpectedIdentity.FileIndexHigh,
                req.ExpectedIdentity.FileIndexLow ^ 0xFFu,
                req.ExpectedIdentity.FileSize,
                req.ExpectedSha256,
                ExitCode: 0,
                ConfirmedByServiceBoundary: true));

        var res = handoff.ExecuteCleanInstall(
            fx.SourceMsiPath, fx.CheckpointBytes, fx.OuterBytes, fx.InnerBytes,
            _stagingDir, _admissionDir, _installDir, InnerPayloadManifestV1.FullFeatureName, substitutedLauncher, now,
            environmentOverride: new Dictionary<string, string?>());

        Assert.Equal(HandoffOutcome.RefusedSubstitutionOrUnprovenConsumption, res.Outcome);
        Assert.Equal(InstallAdmissionStage.Refused, res.Admission!.Stage);
        Assert.False(ProtectedInstallHandoff.TryLoadCommittedAdmission(
            _admissionDir, _installDir, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, out _, out _));
    }

    [Fact]
    public void Restart_required_leaves_admission_pending_even_when_the_fixture_closure_matches()
    {
        var now = DateTimeOffset.UtcNow;
        using var fx = CreateSignedFixture(now);
        var handoff = new ProtectedInstallHandoff(fx.Verifier, fx.ReleaseSpki, new FixedMsiInspector(fx.MsiMetadata),
            new SafeVirtualInstallProbe(_installDir), enforceAdminAcl: false);
        var launcher = new FixtureMsiLauncher(fx.PayloadFiles, request => new MsiConsumptionProof(
            request.ExpectedIdentity.VolumeSerialNumber, request.ExpectedIdentity.FileIndexHigh, request.ExpectedIdentity.FileIndexLow,
            request.ExpectedIdentity.FileSize, request.ExpectedSha256, ExitCode: 3010, ConfirmedByServiceBoundary: true));

        var result = handoff.ExecuteCleanInstall(
            fx.SourceMsiPath, fx.CheckpointBytes, fx.OuterBytes, fx.InnerBytes,
            _stagingDir, _admissionDir, _installDir, InnerPayloadManifestV1.FullFeatureName, launcher, now,
            environmentOverride: new Dictionary<string, string?>());

        Assert.Equal(HandoffOutcome.PendingRestart, result.Outcome);
        Assert.Equal(InstallAdmissionStage.Pending, result.Admission!.Stage);
        Assert.False(ProtectedInstallHandoff.TryLoadCommittedAdmission(
            _admissionDir, _installDir, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, out _, out var reason));
        Assert.Contains("stage=Pending", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Planted_unexpected_binary_or_tampered_closure_refuses_admission_commit()
    {
        var now = DateTimeOffset.UtcNow;
        using var fx = CreateSignedFixture(now);
        var probe = new SafeVirtualInstallProbe(_installDir);
        var handoff = new ProtectedInstallHandoff(fx.Verifier, fx.ReleaseSpki, new FixedMsiInspector(fx.MsiMetadata), probe, enforceAdminAcl: false);

        // Plant an extra DLL not listed in the signed inner manifest.
        var plantedLauncher = new FixtureMsiLauncher(
            fx.PayloadFiles,
            afterExtract: dest => File.WriteAllBytes(Path.Combine(dest, "evil-planted.dll"), Encoding.UTF8.GetBytes("MZ")));

        var res = handoff.ExecuteCleanInstall(
            fx.SourceMsiPath, fx.CheckpointBytes, fx.OuterBytes, fx.InnerBytes,
            _stagingDir, _admissionDir, _installDir, InnerPayloadManifestV1.FullFeatureName, plantedLauncher, now,
            environmentOverride: new Dictionary<string, string?>());

        Assert.Equal(HandoffOutcome.RefusedClosureVerification, res.Outcome);
        Assert.Contains("evil-planted.dll", res.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.False(ProtectedInstallHandoff.TryLoadCommittedAdmission(
            _admissionDir, _installDir, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, out _, out _));
    }

    [Fact]
    public void Writable_ancestors_links_unapproved_inputs_and_premain_activation_hooks_are_refused()
    {
        var now = DateTimeOffset.UtcNow;
        using var fx = CreateSignedFixture(now);
        var launcher = new FixtureMsiLauncher(fx.PayloadFiles);

        // 1. Hostile pre-Main runtime activation variable refused immediately.
        var safeHandoff = new ProtectedInstallHandoff(fx.Verifier, fx.ReleaseSpki, new FixedMsiInspector(fx.MsiMetadata), new SafeVirtualInstallProbe(_installDir), enforceAdminAcl: false);
        var hookRes = safeHandoff.ExecuteCleanInstall(
            fx.SourceMsiPath, fx.CheckpointBytes, fx.OuterBytes, fx.InnerBytes,
            _stagingDir, _admissionDir, _installDir, InnerPayloadManifestV1.FullFeatureName, launcher, now,
            environmentOverride: new Dictionary<string, string?> { ["DOTNET_STARTUP_HOOKS"] = @"C:\Temp\hook.dll" });
        Assert.Equal(HandoffOutcome.RefusedUnsafeActivation, hookRes.Outcome);
        Assert.Null(launcher.LastRequest);

        // 2. Unapproved MSI TRANSFORMS / PATCH / SOURCELIST / unknown feature refused.
        var transformRes = safeHandoff.ExecuteCleanInstall(
            fx.SourceMsiPath, fx.CheckpointBytes, fx.OuterBytes, fx.InnerBytes,
            _stagingDir, _admissionDir, _installDir, InnerPayloadManifestV1.FullFeatureName, launcher, now,
            environmentOverride: new Dictionary<string, string?>(),
            transforms: @"C:\Temp\evil.mst");
        Assert.Equal(HandoffOutcome.RefusedUnapprovedInputs, transformRes.Outcome);

        Assert.NotNull(SetupInputPolicy.ValidateMsiInputs(transforms: "a.mst", null, null, null, null, null, null));
        Assert.NotNull(SetupInputPolicy.ValidateMsiInputs(null, patch: "a.msp", null, null, null, null, null));
        Assert.NotNull(SetupInputPolicy.ValidateMsiInputs(null, null, null, sourceList: @"\\evil\share", null, null, null));
        Assert.NotNull(SetupInputPolicy.ValidateMsiInputs(null, null, null, null, null, null, addLocal: "EvilFeature"));
        Assert.Null(SetupInputPolicy.ValidateMsiInputs(null, null, null, null, null, null, addLocal: "MainFeature"));
        Assert.Null(SetupInputPolicy.ValidateMsiInputs(null, null, null, null, null, null, addLocal: "MinimalHelperFeature"));

        // 3. Writable ancestor directory refused.
        var writableAncestorHandoff = new ProtectedInstallHandoff(
            fx.Verifier, fx.ReleaseSpki, new FixedMsiInspector(fx.MsiMetadata),
            new SafeVirtualInstallProbe(_installDir, makeAncestorWritable: true), enforceAdminAcl: false);
        var ancRes = writableAncestorHandoff.ExecuteCleanInstall(
            fx.SourceMsiPath, fx.CheckpointBytes, fx.OuterBytes, fx.InnerBytes,
            _stagingDir, _admissionDir, _installDir, InnerPayloadManifestV1.FullFeatureName, launcher, now,
            environmentOverride: new Dictionary<string, string?>());
        Assert.Equal(HandoffOutcome.RefusedUnsafeDestination, ancRes.Outcome);

        // 4. Reparse point destination refused.
        Directory.CreateDirectory(_installDir);
        var reparseHandoff = new ProtectedInstallHandoff(
            fx.Verifier, fx.ReleaseSpki, new FixedMsiInspector(fx.MsiMetadata),
            new SafeVirtualInstallProbe(_installDir, makeReparse: true), enforceAdminAcl: false);
        var linkRes = reparseHandoff.ExecuteCleanInstall(
            fx.SourceMsiPath, fx.CheckpointBytes, fx.OuterBytes, fx.InnerBytes,
            _stagingDir, _admissionDir, _installDir, InnerPayloadManifestV1.FullFeatureName, launcher, now,
            environmentOverride: new Dictionary<string, string?>());
        Assert.Equal(HandoffOutcome.RefusedUnsafeDestination, linkRes.Outcome);

        // 5. Child environment sanitization removes all forbidden activation variables.
        var psi = new ProcessStartInfo("msiexec.exe");
        psi.Environment["DOTNET_STARTUP_HOOKS"] = @"C:\evil.dll";
        psi.Environment["CORECLR_ENABLE_PROFILING"] = "1";
        psi.Environment["DOTNET_ADDITIONAL_DEPS"] = @"C:\evil.deps.json";
        PreMainActivationGuard.SanitizeChildEnvironment(psi);
        Assert.False(psi.Environment.ContainsKey("DOTNET_STARTUP_HOOKS"));
        Assert.False(psi.Environment.ContainsKey("CORECLR_ENABLE_PROFILING"));
        Assert.False(psi.Environment.ContainsKey("DOTNET_ADDITIONAL_DEPS"));
    }
}
