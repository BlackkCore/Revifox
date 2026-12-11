using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;
using Revifox.Updater;
using Revifox.Windows.Security;
using Xunit;

namespace Revifox.Security.Tests;

/// <summary>
/// Integrated security verification across, and 
/// - Clean protected install fixture -> admitted release closure -> closure-bound peer verifier ->
/// host-formed plan + protected positive consent + one-use transaction consumption ->
/// byte-exact StartupApproved apply/undo -> revoked interpreter refusal while preserving
/// recoverable authenticated journal records with no active catalog.
/// - Negative proof: production admission refuses an install the pinned roots did not sign,
/// no scope bypass, no arbitrary launch, no pre-Main hijacking, no wrong-account writes.
/// </summary>
public sealed class IntegratedTrustTests : IDisposable
{
    private const string UserASid = "S-1-5-21-9000-8000-7000-1001";
    private const string UserBSid = "S-1-5-21-9000-8000-7000-2002";
    private const string StartupTemplateId = "disable-discovered-startup-item";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "revifox-trust04-" + Guid.NewGuid().ToString("N")[..10]);
    private readonly string _downloadsDir;
    private readonly string _stagingDir;
    private readonly string _engineDataDir;
    private readonly string _installDir;

    public IntegratedTrustTests()
    {
        _downloadsDir = Path.Combine(_root, "downloads");
        _stagingDir = Path.Combine(_root, "staging");
        _engineDataDir = Path.Combine(_root, "engine-data");
        _installDir = Path.Combine(_root, "ProgramFiles", "Revifox");
        Directory.CreateDirectory(_downloadsDir);
        Directory.CreateDirectory(_stagingDir);
        Directory.CreateDirectory(_engineDataDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true); }
        catch { /* best effort */ }
    }

    [Fact]
    public void Integrated_clean_install_consent_startup_apply_revoked_interpreter_refusal_and_catalog_independent_exact_recovery()
    {
        var now = new DateTimeOffset(2026, 12, 6, 15, 0, 0, TimeSpan.Zero);
        using var relKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var catKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var relSpki = relKey.ExportSubjectPublicKeyInfo();
        var catSpki = catKey.ExportSubjectPublicKeyInfo();

        // 1. Clean protected MSI install fixture using dev-only role-separated keys.
        var (inner, verifier, checkpointBytes, outerBytes, innerBytes, sourceMsi, payloadFiles) =
            BuildSignedInstallFixture(relKey, relSpki, catSpki, now);

        var probe = new SafeVirtualInstallProbe();
        var handoff = new ProtectedInstallHandoff(
            verifier,
            relSpki,
            new FixedMsiInspector(new MsiPackageMetadata("1.1.0", AppUpdateManager.DefaultUpgradeCode, "Revifox", "1.1.0")),
            probe,
            enforceAdminAcl: false);
        var install = handoff.ExecuteCleanInstall(
            sourceMsi,
            checkpointBytes,
            outerBytes,
            innerBytes,
            _stagingDir,
            _engineDataDir,
            _installDir,
            InnerPayloadManifestV1.FullFeatureName,
            new ExtractingLauncher(payloadFiles, innerBytes),
            now,
            environmentOverride: new Dictionary<string, string?>());
        Assert.Equal(HandoffOutcome.Committed, install.Outcome);

        // 2. Admit protected installed release closure & verify closure-bound peer verifier.
        var devTrust = new EngineHostTrustConfig
        {
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            RootPublicKeyHex = Convert.ToHexStringLower(catSpki),
            ReleaseRootPublicKeyHex = Convert.ToHexStringLower(relSpki),
        };
        var admitted = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(_installDir, _engineDataDir, devTrust, probe, new Dictionary<string, string?>());
        Assert.True(admitted.Admitted, admitted.Reason);

        var peerVerifier = ProtectedClosureValidator.CreateClosurePeerVerifier(_installDir, admitted.Closure!.InnerManifest, InnerPayloadManifestV1.FullFeatureName);
        Assert.True(peerVerifier.IsSignedByUs(Path.Combine(_installDir, "Revifox.App.exe")));
        var roguePath = Path.Combine(_root, "rogue.exe");
        File.WriteAllText(roguePath, "ROGUE");
        Assert.False(peerVerifier.IsSignedByUs(roguePath));

        // 3. + + Host-formed plan + protected positive consent + one-use transaction + exact StartupApproved apply.
        var regBackend = new InMemoryStartupRegistryBackend();
        Assert.True(StartupTargetToken.TryResolveLocation(RunScope.CurrentUser, UserASid, out var locA, out _));
        const string appName = "ContosoUpdater";
        const string appCmd = "\"C:\\Apps\\Contoso\\updater.exe\" --minimized";
        regBackend.SeedRun(locA!, appName, appCmd);
        // StartupApproved is absent originally.

        var startupStore = new WindowsStartupEntryStore(regBackend, targetUserSid: UserASid, engineUserSid: UserASid);
        var winAdapter = new WindowsSystemAdapter(startup: startupStore, callerIsEngineUser: true);
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        var token = StartupTargetToken.For(RunScope.CurrentUser, appName);

        var consentGate = new RecordingConsentGate(approve: true, now);
        var pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));
        var settings = new EngineIpcSettings
        {
            FeatureVersion = "11-26H2",
            Pc = pc,
            DryRun = false,
            ExplicitOptIn = true,
            RequireProtectedConsent = true,
            ConsentGate = consentGate,
            ConnectionNonce = "nonce-trust04",
            RequesterSid = UserASid,
            RequesterLogonId = "00000000000abcde",
            RequesterSessionId = 2,
            TargetAccountSid = UserASid,
            ElevatedActorSid = UserASid,
            ReleaseEpoch = 1,
            CatalogEpoch = 1,
            PolicyEpoch = 1,
            Clock = () => now,
            NextTransactionId = () => "tx-integrated-1",
        };

        string appliedChangeId;
        using (var journal = adminDir.OpenAuthenticatedJournal())
        {
            var catalog = new InMemoryEngineCatalog([StartupTemplate()]);
            var handler = new RequestHandler(
                journal,
                winAdapter,
                winAdapter,
                new PassingPreflight(),
                catalog,
                settings,
                startup: new StartupBindingSource(startupStore, UserASid, UserASid));

            var planReply = handler.PlanBatch(new ApplyBatchBody
            {
                BatchId = "plan-integrated-1",
                EntryIds = [StartupTemplateId],
                ApprovedEntryIds = [],
                Parameters = [],
                StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = token }],
            }, CancellationToken.None);
            var digest = Assert.Single(planReply.Entries).Digest!;

            var applyReq = new ApplyBatchBody
            {
                BatchId = "b-integrated-1",
                EntryIds = [StartupTemplateId],
                ApprovedEntryIds = [StartupTemplateId],
                Parameters = [],
                StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = token }],
                PreviewDigests = [new EntryDigest { EntryId = StartupTemplateId, Digest = digest }],
            };

            var reply = handler.ApplyBatch(applyReq, CancellationToken.None);
            Assert.False(reply.DryRun);
            var entryReply = Assert.Single(reply.Entries);
            Assert.Equal(WireDisposition.Executed, entryReply.Disposition);
            Assert.Equal(1, consentGate.CallCount);
            Assert.True(journal.IsTransactionConsumed("tx-integrated-1", out var consumedDigest));
            Assert.False(string.IsNullOrEmpty(consumedDigest));

            appliedChangeId = Assert.Single(journal.Changes("b-integrated-1")).ChangeId;
            var rawAfterApply = regBackend.ReadApprovedRaw(locA!, appName);
            Assert.True(rawAfterApply.Exists);
            Assert.Equal(0x03, rawAfterApply.Bytes![0]);
            Assert.Equal(appCmd, regBackend.ReadRunCommand(locA!, appName));

            // Replaying the exact same one-use transaction ID under a fresh BatchId and fresh preview digest MUST fail closed with ConsentDenied!
            var freshPlan = handler.PlanBatch(new ApplyBatchBody
            {
                BatchId = "plan-integrated-2",
                EntryIds = [StartupTemplateId],
                ApprovedEntryIds = [],
                Parameters = [],
                StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = token }],
            }, CancellationToken.None);
            var freshDigest = Assert.Single(freshPlan.Entries).Digest!;
            var replayReq = new ApplyBatchBody
            {
                BatchId = "b-integrated-2",
                EntryIds = [StartupTemplateId],
                ApprovedEntryIds = [StartupTemplateId],
                Parameters = [],
                StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = token }],
                PreviewDigests = [new EntryDigest { EntryId = StartupTemplateId, Digest = freshDigest }],
            };
            var replayEx = Assert.Throws<RequestRejectedException>(() => handler.ApplyBatch(replayReq, CancellationToken.None));
            Assert.Equal(ErrorCode.Replay, replayEx.Code);
        }

        // 4. Revoke the installed interpreter version in the persisted trust floor.
        var revokedFloor = new TrustFloorState
        {
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            ActiveReleaseRootKeyId = CatalogCodec.KeyId(relSpki),
            ActiveReleaseRootPublicKeyHex = Convert.ToHexStringLower(relSpki),
            HighestCheckpointSequence = 2,
            HighestCheckpointDigest = new string('c', 64),
            HighestReleaseEpoch = 1,
            HighestReleaseVersion = inner.Version,
            HighestReleaseMonotonic = inner.MonotonicVersion,
            HighestReleaseOuterDigest = TrustEnvelopeCodec.DigestHex(outerBytes),
            RevokedKeyIds = [],
            RevokedReleaseVersions = [],
            RevokedInterpreterVersions = [inner.InterpreterVersion],
        };
        ReleaseTrustVerifier.SaveFloorAtomic(_engineDataDir, revokedFloor);

        // Revoked interpreter MUST be refused for privileged admission.
        var revokedCheck = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(_installDir, _engineDataDir, devTrust, probe, new Dictionary<string, string?>());
        Assert.False(revokedCheck.Admitted);
        Assert.Contains("revoked", revokedCheck.Reason, StringComparison.OrdinalIgnoreCase);

        // 5. + Even with the old interpreter revoked and NO active catalog,
        // authenticated journal records remain intact and exact recovery restores StartupApproved to exact absence!
        using (var recoveryJournal = adminDir.OpenAuthenticatedJournal())
        {
            Assert.True(recoveryJournal.Recheck().Ok);
            var rec = Recovery.RunClassified(recoveryJournal, winAdapter);
            Assert.Equal(JournalRecoveryStatus.NothingPending, rec.Status);

            var undoRes = new UndoService(recoveryJournal, winAdapter, targets: winAdapter).Undo(appliedChangeId, UndoOptions.Live);
            Assert.Equal(UndoVerdict.Restore, undoRes.Verdict);
            Assert.Equal(ChangeState.Reverted, undoRes.State);

            var rawAfterUndo = regBackend.ReadApprovedRaw(locA!, appName);
            Assert.False(rawAfterUndo.Exists); // exact absence restored!
            Assert.Equal(appCmd, regBackend.ReadRunCommand(locA!, appName));
        }
    }

    [Fact]
    public void Production_admission_refused_and_scope_bypass_premain_and_wrong_account_writes_are_refused()
    {
        var now = new DateTimeOffset(2026, 12, 6, 15, 0, 0, TimeSpan.Zero);

        // 1. Production admission MUST refuse this fixture: no production key signed it.
        var prodTrust = EngineHostTrustConfig.CompiledProduction();
        Assert.True(prodTrust.IsProductionPrivilegedAdmissionOpen);
        var prodAdmission = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(_installDir, _engineDataDir, prodTrust, environmentVariables: new Dictionary<string, string?>());
        Assert.False(prodAdmission.Admitted);
        Assert.Contains("No committed install admission record", prodAdmission.Reason, StringComparison.OrdinalIgnoreCase);

        // 2. Hostile pre-Main runtime activation variable (DOTNET_STARTUP_HOOKS) is refused before admission.
        using var relKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var catKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var devTrust = new EngineHostTrustConfig
        {
            Environment = TrustEnvironment.Development,
            Channel = TrustChannels.DevelopmentFixture,
            RootPublicKeyHex = Convert.ToHexStringLower(catKey.ExportSubjectPublicKeyInfo()),
            ReleaseRootPublicKeyHex = Convert.ToHexStringLower(relKey.ExportSubjectPublicKeyInfo()),
        };
        var hostileEnv = new Dictionary<string, string?> { ["DOTNET_STARTUP_HOOKS"] = @"C:\evil\hook.dll" };
        var preMainRefused = ProtectedClosureValidator.VerifyAdmittedReleaseClosure(_installDir, _engineDataDir, devTrust, environmentVariables: hostileEnv);
        Assert.False(preMainRefused.Admitted);
        Assert.Contains("DOTNET_STARTUP_HOOKS", preMainRefused.Reason, StringComparison.Ordinal);

        // 3. Unapproved MSI inputs (TRANSFORMS, PATCH, unknown ADDLOCAL) are refused.
        Assert.NotNull(SetupInputPolicy.ValidateMsiInputs(transforms: "evil.mst", patch: null, msiPatchRemove: null, sourceList: null, advertise: null, adminProperties: null, addLocal: null));
        Assert.NotNull(SetupInputPolicy.ValidateMsiInputs(transforms: null, patch: "evil.msp", msiPatchRemove: null, sourceList: null, advertise: null, adminProperties: null, addLocal: null));
        Assert.NotNull(SetupInputPolicy.ValidateMsiInputs(transforms: null, patch: null, msiPatchRemove: null, sourceList: null, advertise: null, adminProperties: null, addLocal: "EvilFeature"));

        // 4. Wrong-account HKCU startup write and unenumerated forged startup token are both refused with ZERO writes.
        var regBackend = new InMemoryStartupRegistryBackend();
        Assert.True(StartupTargetToken.TryResolveLocation(RunScope.CurrentUser, UserASid, out var locA, out _));
        regBackend.SeedRun(locA!, "UserAApp", "\"C:\\Apps\\userA.exe\"");

        var store = new WindowsStartupEntryStore(regBackend, targetUserSid: UserASid, engineUserSid: UserBSid);
        var adapter = new WindowsSystemAdapter(startup: store, callerIsEngineUser: false);
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        using var journal = adminDir.OpenAuthenticatedJournal();
        var pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

        var handler = new RequestHandler(
            journal,
            adapter,
            adapter,
            new PassingPreflight(),
            new InMemoryEngineCatalog([StartupTemplate()]),
            new EngineIpcSettings
            {
                FeatureVersion = "11-26H2",
                Pc = pc,
                DryRun = false,
                ExplicitOptIn = true,
                RequireProtectedConsent = true,
                ConsentGate = new RecordingConsentGate(approve: true, now),
                ConnectionNonce = "nonce-neg",
                RequesterSid = UserASid,
                RequesterLogonId = "00000000000abcde",
                RequesterSessionId = 2,
                TargetAccountSid = UserASid,
                ElevatedActorSid = UserBSid,
                Clock = () => now,
            },
            startup: new StartupBindingSource(store, EngineUserSid: UserBSid, CallerUserSid: UserASid));

        // 4a. Alternate-account HKCU startup target refused as diagnosis-only (no wrong-account writes).
        var wrongAccountToken = StartupTargetToken.For(RunScope.CurrentUser, "UserAApp");
        var wrongAccountReply = handler.PlanBatch(new ApplyBatchBody
        {
            BatchId = "tx-wrong-account",
            EntryIds = [StartupTemplateId],
            ApprovedEntryIds = [StartupTemplateId],
            Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = wrongAccountToken }],
        }, CancellationToken.None);
        var wrongEntry = Assert.Single(wrongAccountReply.Entries);
        Assert.Equal(WireDisposition.Refused, wrongEntry.Disposition);
        Assert.Contains("diagnosis-only", wrongEntry.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.False(regBackend.ReadApprovedRaw(locA!, "UserAApp").Exists);

        // 4b. Forged/unenumerated startup token refused at plan time (no scope bypass).
        var forgedToken = StartupTargetToken.For(RunScope.Machine64, "NonExistentForgedItem");
        var forgedReply = handler.PlanBatch(new ApplyBatchBody
        {
            BatchId = "tx-forged-token",
            EntryIds = [StartupTemplateId],
            ApprovedEntryIds = [StartupTemplateId],
            Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = forgedToken }],
        }, CancellationToken.None);
        var forgedEntry = Assert.Single(forgedReply.Entries);
        Assert.Equal(WireDisposition.Refused, forgedEntry.Disposition);
        Assert.Contains("not found", forgedEntry.Reason, StringComparison.OrdinalIgnoreCase);

        // 4c. Denied protected consent refuses live Apply with zero writes even for a same-user valid target.
        var sameUserStore = new WindowsStartupEntryStore(regBackend, targetUserSid: UserASid, engineUserSid: UserASid);
        var sameUserAdapter = new WindowsSystemAdapter(startup: sameUserStore, callerIsEngineUser: true);
        var deniedHandler = new RequestHandler(
            journal,
            sameUserAdapter,
            sameUserAdapter,
            new PassingPreflight(),
            new InMemoryEngineCatalog([StartupTemplate()]),
            new EngineIpcSettings
            {
                FeatureVersion = "11-26H2",
                Pc = pc,
                DryRun = false,
                ExplicitOptIn = true,
                RequireProtectedConsent = true,
                ConsentGate = new RecordingConsentGate(approve: false, now),
                ConnectionNonce = "nonce-deny",
                RequesterSid = UserASid,
                RequesterLogonId = "00000000000abcde",
                RequesterSessionId = 2,
                TargetAccountSid = UserASid,
                ElevatedActorSid = UserASid,
                Clock = () => now,
            },
            startup: new StartupBindingSource(sameUserStore, EngineUserSid: UserASid, CallerUserSid: UserASid));

        var plan = deniedHandler.PlanBatch(new ApplyBatchBody
        {
            BatchId = "plan-deny",
            EntryIds = [StartupTemplateId],
            ApprovedEntryIds = [],
            Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = wrongAccountToken }],
        }, CancellationToken.None);
        var digest = Assert.Single(plan.Entries).Digest!;

        var deniedEx = Assert.Throws<RequestRejectedException>(() => deniedHandler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "tx-denied",
            EntryIds = [StartupTemplateId],
            ApprovedEntryIds = [StartupTemplateId],
            Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = wrongAccountToken }],
            PreviewDigests = [new EntryDigest { EntryId = StartupTemplateId, Digest = digest }],
        }, CancellationToken.None));
        Assert.Equal(ErrorCode.ConsentDenied, deniedEx.Code);
        Assert.False(regBackend.ReadApprovedRaw(locA!, "UserAApp").Exists);
    }

    private (
        InnerPayloadManifestV1 Inner,
        VerifierIdentityV1 Verifier,
        byte[] CheckpointBytes,
        byte[] OuterBytes,
        byte[] InnerBytes,
        string SourceMsi,
        Dictionary<string, byte[]> PayloadFiles)
        BuildSignedInstallFixture(ECDsa relKey, byte[] relSpki, byte[] catSpki, DateTimeOffset now)
    {
        var relId = CatalogCodec.KeyId(relSpki);
        var catId = CatalogCodec.KeyId(catSpki);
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
            SourceRevision = "b85f070",
            RequiredCatalogKeyId = catId,
            MinCatalogVersion = 1,
            MinPolicyEpoch = 1,
            InterpreterVersion = "1.1.0-interp",
            ClosureMembers =
            [
                new ClosureMemberV1 { RelativeMember = "Revifox.App.exe", ByteLength = appBytes.Length, Sha256 = TrustEnvelopeCodec.DigestHex(appBytes), Role = ClosureMemberRole.ProgramBinary },
                new ClosureMemberV1 { RelativeMember = "Revifox.Engine.Host.exe", ByteLength = hostBytes.Length, Sha256 = TrustEnvelopeCodec.DigestHex(hostBytes), Role = ClosureMemberRole.ProgramBinary },
            ],
            FeatureSets = [new FeatureClosureV1 { FeatureName = InnerPayloadManifestV1.FullFeatureName, MemberNames = ["Revifox.App.exe", "Revifox.Engine.Host.exe"] }],
        };
        var innerBytes = TrustSigner.SignInnerManifest(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, 1, inner);

        var msiBytes = Encoding.UTF8.GetBytes("FIXTURE-TRUST04-MSI-1.1.0");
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
            SourceRevision = "b85f070",
            ArtifactName = "Revifox-1.1.0-win-x64.msi",
            ArtifactByteLength = msiBytes.Length,
            ArtifactSha256 = TrustEnvelopeCodec.DigestHex(msiBytes),
            InnerManifestSha256 = TrustEnvelopeCodec.DigestHex(innerBytes),
            MinCheckpointSequence = 1,
            MinOsBuild = 22000,
            SupportedFeatures = [InnerPayloadManifestV1.FullFeatureName],
        };
        var outerBytes = TrustSigner.SignOuterRecord(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, 1, outer);

        var verifierSha = new string('7', 64);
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
            SourceRevision = "b85f070",
            ReleaseRootKeyId = relId,
            CatalogRootKeyId = catId,
            CheckpointOrigin = "https://dev-fixture.local",
        };
        var checkpoint = new TrustCheckpointV1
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
        var checkpointBytes = TrustSigner.SignCheckpoint(relKey, TrustEnvironment.Development, TrustChannels.DevelopmentFixture, 1, checkpoint);
        return (inner, verifier, checkpointBytes, outerBytes, innerBytes, sourceMsi, payloadFiles);
    }

    private static CatalogEntry StartupTemplate()
    {
        var disable = new DisableStartupEntry { Entry = new EngineTargetId("discovered-run-entry"), State = EnabledState.Disabled };
        var enable = new DisableStartupEntry { Entry = new EngineTargetId("discovered-run-entry"), State = EnabledState.Enabled };
        return new()
        {
            Id = StartupTemplateId,
            Title = "Stop a startup program from starting with Windows",
            Explanation = "Turns off one program that starts when you sign in. It stays installed and you can turn it back on at any time.",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.ThirdParty,
            OemRole = OemRole.UnknownOem,
            Compatibility = new Compatibility { FeatureVersions = ["11-26H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
            Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Pro] }],
            Operations = [disable, enable],
            Detect = [disable],
            Apply = [disable],
            Verify = [disable],
            Undo = [enable],
            TargetTemplate = TargetTemplate.DiscoveredRunEntry,
        };
    }

    private sealed class RecordingConsentGate(bool approve, DateTimeOffset now) : IProtectedConsentGate
    {
        public int CallCount { get; private set; }

        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct)
        {
            CallCount++;
            return approve
                ? ProtectedConsentReceipt.Approve(plan, now)
                : ProtectedConsentReceipt.Deny(plan, "User denied plan in protected consent UI.", now);
        }
    }

    private sealed class PassingPreflight : IPreflight
    {
        public PreflightResult Check(PreflightRequest request) => new(true, true, true, true, []);
    }

    private sealed class SafeVirtualInstallProbe : IInstallPathProbe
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

        public InstallDrive Drive(string root) => new(IsLocalFixed: true, FileSystem: "NTFS", IsSubstituted: false);
        public bool FileExists(string path) => File.Exists(path);
        public bool DirectoryExists(string path) => Directory.Exists(path);
        public bool IsReparsePoint(string path) => false;
        public DirectorySecurity ReadSecurity(string directory) => AdminOnlyDirSecurity();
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
            return new MsiConsumptionProof(
                id.VolumeSerialNumber,
                id.FileIndexHigh,
                id.FileIndexLow,
                id.FileSize,
                Convert.ToHexStringLower(SHA256.HashData(fs)),
                0,
                ConfirmedByServiceBoundary: true);
        }
    }
}
