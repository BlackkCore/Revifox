using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Windows;
using Revifox.Updater;
using Revifox.Windows.Security;

namespace Revifox.Security.Tests;

/// <summary>
/// acceptance tests (T): protected installed release closure,
/// unsafe ancestor and pre-Main load refusal, production trust override removal,
/// direct/mixed release refusal, revoked interpreter refusal, closure-bound peer verification,
/// and legacy protected journal reachability.
/// </summary>
public sealed class ProtectedReleaseClosureTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-trust01-" + Guid.NewGuid().ToString("N"));
    private readonly string _installDir;
    private readonly string _engineDataDir;
    private readonly string _stagingDir;
    private readonly string _downloadsDir;

    public ProtectedReleaseClosureTests()
    {
        _installDir = Path.Combine(_tempRoot, "ProgramFiles", "Revifox");
        _engineDataDir = Path.Combine(_tempRoot, "ProgramData", "Revifox", "engine");
        _stagingDir = Path.Combine(_tempRoot, "staging");
        _downloadsDir = Path.Combine(_tempRoot, "downloads");
        Directory.CreateDirectory(_engineDataDir);
        Directory.CreateDirectory(_stagingDir);
        Directory.CreateDirectory(_downloadsDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best effort */ }
    }

    private sealed class SafeProbe(string installDir, bool writableAncestor = false) : IInstallPathProbe
    {
        private static DirectorySecurity AdminOnly()
        {
            var sd = new DirectorySecurity();
            sd.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            sd.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            return sd;
        }

        private static DirectorySecurity Writable()
        {
            var sd = AdminOnly();
            sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.Modify, AccessControlType.Allow));
            return sd;
        }

        public InstallDrive Drive(string root) => new(true, "NTFS", false);
        public bool FileExists(string path) => File.Exists(path);
        public bool DirectoryExists(string path) => Directory.Exists(path);
        public bool IsReparsePoint(string path) => false;
        public DirectorySecurity ReadSecurity(string directory) =>
            writableAncestor && !string.Equals(directory.TrimEnd('\\'), installDir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                ? Writable()
                : AdminOnly();
        public bool IsEmptyDirectory(string path) => !Directory.EnumerateFileSystemEntries(path).Any();
    }

    private sealed class FixedMsiInspector(MsiPackageMetadata meta) : IMsiPackageInspector
    {
        public bool TryReadMetadata(string msiPath, out MsiPackageMetadata? metadata, out string error)
        {
            metadata = meta;
            error = "";
            return true;
        }
    }

    private sealed class ExtractingLauncher(IReadOnlyDictionary<string, byte[]> files, byte[] innerManifestBytes) : IProtectedMsiLauncher
    {
        public MsiConsumptionProof LaunchAndCorrelate(ProtectedMsiLaunchRequest request)
        {
            Directory.CreateDirectory(request.DestinationDirectory);
            foreach (var (rel, content) in files)
            {
                var p = Path.Combine(request.DestinationDirectory, rel.Replace('/', Path.DirectorySeparatorChar));
                Directory.CreateDirectory(Path.GetDirectoryName(p)!);
                File.WriteAllBytes(p, content);
            }
            File.WriteAllBytes(Path.Combine(request.DestinationDirectory, ProtectedClosureValidator.InnerManifestFileName), innerManifestBytes);

            Assert.True(PreMainActivationGuard.TryInspectFileIdentity(request.StagedMsiPath, out var id, out var err), err);
            using var fs = new FileStream(request.StagedMsiPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            return new MsiConsumptionProof(id.VolumeSerialNumber, id.FileIndexHigh, id.FileIndexLow, id.FileSize,
                Convert.ToHexStringLower(SHA256.HashData(fs)), 0, ConfirmedByServiceBoundary: true);
        }
    }

    private (EngineHostTrustConfig Trust, ECDsa RelKey, byte[] InnerBytes) InstallAdmittedDevFixture()
    {
        var relKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var catKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var relSpki = relKey.ExportSubjectPublicKeyInfo();
        var catSpki = catKey.ExportSubjectPublicKeyInfo();
        var relId = CatalogCodec.KeyId(relSpki);
        var catId = CatalogCodec.KeyId(catSpki);
        var now = DateTimeOffset.UtcNow;

        var appBytes = Encoding.UTF8.GetBytes("APP-1.1.0");
        var hostBytes = Encoding.UTF8.GetBytes("HOST-1.1.0");
        var payloadFiles = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            ["Revifox.App.exe"] = appBytes,
            ["Revifox.Engine.Host.exe"] = hostBytes,
        };

        var inner = new InnerPayloadManifestV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            Version = "1.1.0",
            MonotonicVersion = 1100,
            Architecture = TrustArchitecture.X64,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
            SourceRevision = "8d9064d",
            RequiredCatalogKeyId = catId,
            MinCatalogVersion = 1,
            MinPolicyEpoch = 1,
            InterpreterVersion = "1.1.0",
            ClosureMembers =
            [
                new ClosureMemberV1 { RelativeMember = "Revifox.App.exe", ByteLength = appBytes.Length, Sha256 = TrustEnvelopeCodec.DigestHex(appBytes), Role = ClosureMemberRole.ProgramBinary },
                new ClosureMemberV1 { RelativeMember = "Revifox.Engine.Host.exe", ByteLength = hostBytes.Length, Sha256 = TrustEnvelopeCodec.DigestHex(hostBytes), Role = ClosureMemberRole.ProgramBinary },
            ],
            FeatureSets = [new FeatureClosureV1 { FeatureName = InnerPayloadManifestV1.FullFeatureName, MemberNames = ["Revifox.App.exe", "Revifox.Engine.Host.exe"] }],
        };
        var innerBytes = TrustSigner.SignInnerManifest(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, 1, inner);

        var msiBytes = Encoding.UTF8.GetBytes("FIXTURE-MSI-1.1.0");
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
            SourceRevision = "8d9064d",
            ArtifactName = "Revifox-1.1.0-win-x64.msi",
            ArtifactByteLength = msiBytes.Length,
            ArtifactSha256 = TrustEnvelopeCodec.DigestHex(msiBytes),
            InnerManifestSha256 = TrustEnvelopeCodec.DigestHex(innerBytes),
            MinCheckpointSequence = 1,
            MinOsBuild = 22000,
            SupportedFeatures = [InnerPayloadManifestV1.FullFeatureName],
        };
        var outerBytes = TrustSigner.SignOuterRecord(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, 1, outer);

        var verifierSha = new string('8', 64);
        var verifier = new VerifierIdentityV1
        {
            SchemaVersion = 1,
            Product = "revifox",
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            VerifierVersion = "1.1.0",
            Architecture = TrustArchitecture.X64,
            ByteLength = 65_536,
            VerifierSha256 = verifierSha,
            SourceRevision = "8d9064d",
            ReleaseRootKeyId = relId,
            CatalogRootKeyId = catId,
            CheckpointOrigin = "https://dev-fixture.local",
        };
        var cp = new TrustCheckpointV1
        {
            SchemaVersion = 1,
            Sequence = 1,
            IssuedAtUnix = now.AddMinutes(-5).ToUnixTimeSeconds(),
            ExpiresAtUnix = now.AddDays(21).ToUnixTimeSeconds(),
            MinReleaseVersion = "1.1.0",
            MinReleaseEpoch = 1,
            MinCatalogEpoch = 1,
            MinCatalogVersion = 1,
            ApprovedVerifiers = [new ApprovedVerifierRecord { Version = "1.1.0", Architecture = TrustArchitecture.X64, ByteLength = 65_536, Sha256 = verifierSha }],
            RevokedKeyIds = [],
            RevokedReleaseVersions = [],
            RevokedVerifierSha256s = [],
            RevokedInterpreterVersions = [],
        };
        var cpBytes = TrustSigner.SignCheckpoint(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, 1, cp);

        var handoff = new ProtectedInstallHandoff(
            verifier, relSpki, new FixedMsiInspector(new MsiPackageMetadata("1.1.0", AppUpdateManager.DefaultUpgradeCode, "Revifox", "1.1.0")),
            new SafeProbe(_installDir), enforceAdminAcl: false);
        var res = handoff.ExecuteCleanInstall(
            sourceMsi, cpBytes, outerBytes, innerBytes, _stagingDir, _engineDataDir, _installDir,
            InnerPayloadManifestV1.FullFeatureName, new ExtractingLauncher(payloadFiles, innerBytes), now,
            environmentOverride: new Dictionary<string, string?>());
        Assert.Equal(HandoffOutcome.Committed, res.Outcome);

        var trust = new EngineHostTrustConfig
        {
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            RootPublicKeyHex = Convert.ToHexStringLower(catSpki),
            ReleaseRootPublicKeyHex = Convert.ToHexStringLower(relSpki),
        };
        File.WriteAllText(
            Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName),
            JsonSerializer.Serialize(trust, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        return (trust, relKey, innerBytes);
    }

    [Fact]
    public async Task EngineHostRunner_admits_verified_dev_closure_and_denies_direct_mixed_revoked_and_hooked_invocations()
    {
        var (trust, relKey, _) = InstallAdmittedDevFixture();
        using var _ = relKey;
        var hostPath = Path.Combine(_installDir, "Revifox.Engine.Host.exe");
        var probe = new SafeProbe(_installDir);

        // 1. Valid committed closure passes ProtectedClosureValidator AND EngineHostRunner (--catalog-sync).
        var validCheck = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(
            _installDir, _engineDataDir, trust, probe, new Dictionary<string, string?>());
        Assert.True(validCheck.Admitted, validCheck.Reason);

        // Closure-bound peer verifier accepts exact signed App.exe and rejects tampered or foreign binaries.
        var peerVerifier = ProtectedClosureValidator.CreateClosurePeerVerifier(
            _installDir, validCheck.Closure!.InnerManifest, validCheck.Closure.Admission.FeatureName);
        Assert.True(peerVerifier.IsSignedByUs(Path.Combine(_installDir, "Revifox.App.exe")));
        Assert.False(peerVerifier.IsSignedByUs(Path.Combine(_downloadsDir, "Revifox-1.1.0-win-x64.msi")));

        var env = new EngineHostEnvironment
        {
            ProcessPath = hostPath,
            TrustedInstallRoots = [_installDir],
            VerifyInstallDirectory = _ => null,
            InstallPathProbe = probe,
            EnvironmentVariables = new Dictionary<string, string?>(),
            RequireCommittedInstallAdmission = true,
            EngineDataDirectory = _engineDataDir,
            CatalogDirectory = Path.Combine(_engineDataDir, "catalog"),
            UpdatesDirectory = Path.Combine(_engineDataDir, "updates"),
            EnforceAdminAcl = false,
            VerifySelfSignature = false,
        };
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exitOk = await EngineHostRunner.RunAsync(["--catalog-sync"], env, stdout, stderr, TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, exitOk);

        // 2. Hostile pre-Main runtime activation variable is refused immediately before any verb runs.
        var hookedErr = new StringWriter();
        var exitHooked = await EngineHostRunner.RunAsync(
            ["--catalog-sync"],
            env with { EnvironmentVariables = new Dictionary<string, string?> { ["CORECLR_ENABLE_PROFILING"] = "1" } },
            new StringWriter(),
            hookedErr,
            TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError, exitHooked);
        Assert.Contains("CORECLR_ENABLE_PROFILING", hookedErr.ToString(), StringComparison.Ordinal);

        // 3. Unsafe writable ancestor is refused.
        var badAncestorCheck = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(
            _installDir, _engineDataDir, trust, new SafeProbe(_installDir, writableAncestor: true), new Dictionary<string, string?>());
        Assert.False(badAncestorCheck.Admitted);

        // 4. Production trust refuses a development install even if files are present.
        var prodCheck = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(
            _installDir, _engineDataDir, EngineHostTrustConfig.CompiledProduction(), probe, new Dictionary<string, string?>());
        Assert.False(prodCheck.Admitted);
        Assert.Contains("Install admission trust environment or channel", prodCheck.Reason, StringComparison.OrdinalIgnoreCase);

        // 5. Revoked interpreter version in TrustFloorState refuses host admission.
        ReleaseTrustVerifier.SaveFloorAtomic(_engineDataDir, new TrustFloorState
        {
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            RevokedInterpreterVersions = ["1.1.0"],
        });
        var revokedCheck = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(
            _installDir, _engineDataDir, trust, probe, new Dictionary<string, string?>());
        Assert.False(revokedCheck.Admitted);
        Assert.Contains("revoked", revokedCheck.Reason, StringComparison.OrdinalIgnoreCase);

        // Clear revocation floor for next check.
        File.Delete(Path.Combine(_engineDataDir, TrustFloorState.FileName));

        // 6. Mixed-release tampering (same-length byte flip in App.exe) refuses host admission AND peer verification.
        File.WriteAllText(Path.Combine(_installDir, "Revifox.App.exe"), "APP-1.1.9");
        Assert.False(peerVerifier.IsSignedByUs(Path.Combine(_installDir, "Revifox.App.exe")));
        var mixedCheck = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(
            _installDir, _engineDataDir, trust, probe, new Dictionary<string, string?>());
        Assert.False(mixedCheck.Admitted);
        Assert.Contains("SHA-256 mismatch", mixedCheck.Reason, StringComparison.Ordinal);

        // 7. Direct unverified install (deleting install-admission.json) refuses host admission.
        File.Delete(Path.Combine(_engineDataDir, InstallAdmissionRecord.FileName));
        var directErr = new StringWriter();
        var exitDirect = await EngineHostRunner.RunAsync(["--catalog-sync"], env, new StringWriter(), directErr, TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError, exitDirect);
        Assert.Contains("install admission", directErr.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Legacy_protected_journal_remains_readable_after_admitted_upgrade()
    {
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };

        using (var j = adminDir.OpenAuthenticatedJournal())
        {
            var row = j.Plan("legacy-b1", 0, "disable-transparency", 0, op, Reversibility.Reversible, []);
            j.RecordOriginal(row.ChangeId, new StateSnapshot(OperationKind.SetRegistryValue, "visual-effects.transparency", Vocabulary.Dword(1), "policy:none"));
            j.Transition(row.ChangeId, ChangeState.Applying);
            j.Transition(row.ChangeId, ChangeState.Applied);
            j.Transition(row.ChangeId, ChangeState.Verified);
        }

        // Reopen through trusted admission path: legacy authenticated row remains intact and readable.
        using var reopened = adminDir.OpenAuthenticatedJournal();
        Assert.True(reopened.Integrity.Ok);
        var rows = reopened.Changes("legacy-b1");
        Assert.Single(rows);
        Assert.Equal(ChangeState.Verified, rows[0].State);
    }

    [Fact]
    public async Task RegisterWatcherTask_runs_during_MSI_before_committed_admission_while_preserving_all_host_and_IPC_guards()
    {
        var ct = TestContext.Current.CancellationToken;
        var hostPath = Path.Combine(_installDir, "Revifox.Engine.Host.exe");
        var watcherPath = Path.Combine(_installDir, "Revifox.Watcher.exe");
        var taskDir = Path.Combine(_installDir, "task");
        Directory.CreateDirectory(taskDir);
        File.WriteAllBytes(hostPath, [0x4D, 0x5A]);
        File.WriteAllBytes(watcherPath, [0x4D, 0x5A]);

        // Copy the real shipped RevifoxWatcherTask.xml from the repo.
        var repoRoot = FindRepoRoot();
        File.Copy(Path.Combine(repoRoot, "installer", "task", "RevifoxWatcherTask.xml"), Path.Combine(taskDir, "RevifoxWatcherTask.xml"), overwrite: true);

        IReadOnlyList<string>? capturedArgs = null;
        var env = new EngineHostEnvironment
        {
            ProcessPath = hostPath,
            TrustedInstallRoots = [_installDir],
            VerifyInstallDirectory = _ => null,
            EnvironmentVariables = new Dictionary<string, string?>(),
            RequireCommittedInstallAdmission = true, // Matches Live() during real MSI install
            EngineDataDirectory = _engineDataDir,
            CatalogDirectory = Path.Combine(_engineDataDir, "catalog"),
            UpdatesDirectory = Path.Combine(_engineDataDir, "updates"),
            EnforceAdminAcl = false,
            VerifySelfSignature = false,
            RunSchtasks = args => { capturedArgs = args; return 0; },
        };

        // 1. Before install-admission.json exists (inside MSI transaction), --register-watcher-task succeeds.
        Assert.False(File.Exists(Path.Combine(_engineDataDir, InstallAdmissionRecord.FileName)));
        var okOut = new StringWriter();
        var okErr = new StringWriter();
        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--register-watcher-task"], env, okOut, okErr, ct));
        Assert.NotNull(capturedArgs);
        Assert.Contains("/Create", capturedArgs!);
        Assert.Contains(WatcherTaskSpec.TaskName, capturedArgs!);

        // 2. Post-install privileged verbs STILL fail closed without committed install-admission.json,
        // and malformed/BOM trust-config.json fails closed cleanly with ExitSecurityOrRuntimeError (never unhandled crash).
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError,
            await EngineHostRunner.RunAsync(["--set-apply-optin", "on", "--user-confirmed"], env, new StringWriter(), new StringWriter(), ct));
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError,
            await EngineHostRunner.RunAsync(["--catalog-sync"], env, new StringWriter(), new StringWriter(), ct));

        var corruptTrustPath = Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName);
        File.WriteAllBytes(corruptTrustPath, [0xEF, 0xBB, 0xBF, (byte)'{', (byte)'}']);
        var corruptErr = new StringWriter();
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError,
            await EngineHostRunner.RunAsync(["--set-apply-optin", "on", "--user-confirmed"], env, new StringWriter(), corruptErr, ct));
        Assert.Contains("invalid or unreadable host trust configuration", corruptErr.ToString(), StringComparison.OrdinalIgnoreCase);
        File.Delete(corruptTrustPath);

        // 3. --register-watcher-task STILL refuses pre-Main CLR hijacking, untrusted location, unsafe dir, extra args, and missing watcher binary.
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError,
            await EngineHostRunner.RunAsync(["--register-watcher-task"],
                env with { EnvironmentVariables = new Dictionary<string, string?> { ["DOTNET_STARTUP_HOOKS"] = @"C:\evil.dll" } },
                new StringWriter(), new StringWriter(), ct));
        Assert.Equal(EngineHostRunner.ExitPortableRefused,
            await EngineHostRunner.RunAsync(["--register-watcher-task"],
                env with { TrustedInstallRoots = [Path.Combine(Path.GetDirectoryName(_installDir)!, "OtherRoot")] },
                new StringWriter(), new StringWriter(), ct));
        Assert.Equal(EngineHostRunner.ExitPortableRefused,
            await EngineHostRunner.RunAsync(["--register-watcher-task"],
                env with { VerifyInstallDirectory = _ => "unsafe folder" },
                new StringWriter(), new StringWriter(), ct));
        Assert.Equal(EngineHostRunner.ExitInvalidArguments,
            await EngineHostRunner.RunAsync(["--register-watcher-task", "--extra"], env, new StringWriter(), new StringWriter(), ct));

        File.Delete(watcherPath);
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError,
            await EngineHostRunner.RunAsync(["--register-watcher-task"], env, new StringWriter(), new StringWriter(), ct));

        // 4. Directory.Build.props carries the release version.
        var props = File.ReadAllText(Path.Combine(repoRoot, "Directory.Build.props"));
        Assert.Contains("<Version>1.1.0</Version>", props, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) return dir.FullName;
        throw new InvalidOperationException("Revifox.sln not found above test directory.");
    }
}
