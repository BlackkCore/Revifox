using System.Security.Cryptography;
using System.Text;
using Revifox.Catalog;
using Revifox.Ipc.Server;
using Revifox.Updater;

namespace Revifox.Security.Tests;

/// <summary>
/// Spec — Signed app updater and catalog update client:
/// ECDSA P-256 authenticated release metadata (pinned root -> KeyList -> SignedAppUpdateManifest),
/// signed MSI ProductVersion + UpgradeCode binding, HTTPS-only, signature + pinned publisher,
/// monotonic version &amp; semantic version downgrade/replay/tamper refusal, offline warning-not-block,
/// and interruption recovery leaving the old version working.
/// </summary>
public sealed class UpdaterAndCatalogUpdateSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-sec-upd-" + Guid.NewGuid().ToString("N"));

    public UpdaterAndCatalogUpdateSecurityTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private sealed class FakeAppTransport(Func<Uri, byte[]> fetch) : IAppUpdateTransport
    {
        public int Calls { get; private set; }
        public Task<byte[]> DownloadAsync(Uri httpsUri, long maxBytes, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(fetch(httpsUri));
        }
    }

    private sealed class FakeSig(Func<string, bool> check) : ISignatureVerifier
    {
        public bool IsSignedByUs(string imagePath) => check(imagePath);
    }

    private sealed class FakeMsiInspector(Func<string, MsiPackageMetadata?> inspect) : IMsiPackageInspector
    {
        public bool TryReadMetadata(string msiPath, out MsiPackageMetadata? metadata, out string error)
        {
            metadata = inspect(msiPath);
            error = metadata is null ? "invalid msi" : "";
            return metadata is not null;
        }
    }

    private sealed class FakeRunner(int exitCode = 0) : IInstallerRunner
    {
        public List<string> InvokedPaths { get; } = [];
        public int RunMsi(string verifiedAdminInstallerPath)
        {
            InvokedPaths.Add(verifiedAdminInstallerPath);
            return exitCode;
        }
    }

    private static AppUpdateManifest ManifestFor(byte[] bytes, long monotonic = 2, string version = "1.1.0", string? url = null, string fileName = "Revifox-1.1.0-x64.msi", string? upgradeCode = null) => new()
    {
        Version = version,
        MonotonicVersion = monotonic,
        DownloadUrl = url ?? "https://updates.revifox.example/releases/" + fileName,
        InstallerFileName = fileName,
        InstallerSha256 = Convert.ToHexString(SHA256.HashData(bytes)),
        InstallerSizeBytes = bytes.Length,
        UpgradeCode = upgradeCode ?? AppUpdateManager.DefaultUpgradeCode,
    };

    private static (byte[] RootPub, string RootPem, string RelPem, string RelPubHex, byte[] KeyList) MakeTrustChain(DateTimeOffset now, long keyListVersion = 1, int expiryDays = 30)
    {
        var (rootPem, rootPubHex) = Revifox.CatalogSign.CatalogSigner.GenerateKeyPair();
        var (relPem, relPubHex) = Revifox.CatalogSign.CatalogSigner.GenerateKeyPair();
        var keyList = Revifox.CatalogSign.CatalogSigner.SignKeyList(
            rootPem, relPubHex, keyListVersion,
            notBefore: now.AddDays(-1).ToUnixTimeSeconds(),
            expires: now.AddDays(expiryDays).ToUnixTimeSeconds());
        return (Convert.FromHexString(rootPubHex), rootPem, relPem, relPubHex, keyList);
    }

    private static AppUpdateManifestBundle SignBundle(byte[] keyList, string releasePem, AppUpdateManifest manifest) =>
        new(keyList, AppManifestCodec.SignManifest(releasePem, manifest));

    [Fact]
    public async Task AppUpdater_authenticates_metadata_binds_msi_version_and_rejects_tamper_downgrade_and_replay()
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var (rootPub, _, relPem, _, keyList) = MakeTrustChain(now);
        var (roguePem, _) = Revifox.CatalogSign.CatalogSigner.GenerateKeyPair();

        var root = Path.Combine(_tempRoot, "app-upd-auth");
        var payloadV2 = Encoding.UTF8.GetBytes("signed-msi-payload-v2");
        var payloadV2Alt = Encoding.UTF8.GetBytes("different-payload-v2!");
        var payloadV1 = Encoding.UTF8.GetBytes("older-msi-payload-v1");

        var transport = new FakeAppTransport(_ => payloadV2);
        var msiV2 = new FakeMsiInspector(_ => new MsiPackageMetadata("1.1.0", AppUpdateManager.DefaultUpgradeCode, "Revifox", "1.1.0"));
        var mgr = new AppUpdateManager(root, new FakeSig(_ => true), rootPub, msiV2, enforceAdminAcl: false);

        // 1. Metadata signed by rogue key (not in root-signed KeyList) -> RejectedUntrustedMetadata before any download.
        var rogueBundle = SignBundle(keyList, roguePem, ManifestFor(payloadV2));
        var rogueRes = await mgr.StageVerifiedUpdateAsync(rogueBundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedUntrustedMetadata, rogueRes.Outcome);
        Assert.Equal(0, transport.Calls);

        // 2. Tampered signed manifest bytes -> RejectedUntrustedMetadata.
        var validV2Bundle = SignBundle(keyList, relPem, ManifestFor(payloadV2));
        var tamperedBytes = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(validV2Bundle.SignedManifestBytes).Replace("1.1.0", "1.9.0", StringComparison.Ordinal));
        var tamperedMetaRes = await mgr.StageVerifiedUpdateAsync(new AppUpdateManifestBundle(keyList, tamperedBytes), transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedUntrustedMetadata, tamperedMetaRes.Outcome);
        Assert.Equal(0, transport.Calls);

        // 3. Insecure HTTP URL in signed manifest -> RejectedInsecureUrl before download.
        var httpBundle = SignBundle(keyList, relPem, ManifestFor(payloadV2, url: "http://updates.revifox.example/app.msi"));
        var httpRes = await mgr.StageVerifiedUpdateAsync(httpBundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedInsecureUrl, httpRes.Outcome);
        Assert.Equal(0, transport.Calls);

        // 4. Version-confusion attack: signed v1.2.0 manifest paired with an older signed v1.0.0 MSI -> RejectedVersionBindingMismatch!
        var msiV1Inspector = new FakeMsiInspector(_ => new MsiPackageMetadata("1.0.0", AppUpdateManager.DefaultUpgradeCode, "Revifox", "1.0.0"));
        var versionMismatchMgr = new AppUpdateManager(root, new FakeSig(_ => true), rootPub, msiV1Inspector, enforceAdminAcl: false);
        var confusedBundle = SignBundle(keyList, relPem, ManifestFor(payloadV2, monotonic: 3, version: "1.2.0"));
        var confusedRes = await versionMismatchMgr.StageVerifiedUpdateAsync(confusedBundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedVersionBindingMismatch, confusedRes.Outcome);

        // 5. Wrong UpgradeCode in signed MSI -> RejectedVersionBindingMismatch!
        var wrongUpgradeInspector = new FakeMsiInspector(_ => new MsiPackageMetadata("1.1.0", "{11111111-1111-1111-1111-111111111111}", "Other Product", "1.1.0"));
        var wrongUpgradeMgr = new AppUpdateManager(root, new FakeSig(_ => true), rootPub, wrongUpgradeInspector, enforceAdminAcl: false);
        var wrongUpgradeRes = await wrongUpgradeMgr.StageVerifiedUpdateAsync(validV2Bundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedVersionBindingMismatch, wrongUpgradeRes.Outcome);

        // 6. Unsigned / wrong-publisher MSI -> RejectedBadSignature.
        var failSigMgr = new AppUpdateManager(root, new FailClosedSignatureVerifier(), rootPub, msiV2, enforceAdminAcl: false);
        var sigRes = await failSigMgr.StageVerifiedUpdateAsync(validV2Bundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedBadSignature, sigRes.Outcome);

        // 7. Valid signed metadata + valid signed MSI matching ProductVersion & UpgradeCode stages cleanly.
        var okRes = await mgr.StageVerifiedUpdateAsync(validV2Bundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.StagedAndVerified, okRes.Outcome);
        Assert.NotNull(okRes.StagedInstallerPath);

        // Dry-run default never executes runner.
        var runner = new FakeRunner(0);
        var dryRes = mgr.ApplyStagedUpdate(runner, dryRun: true, explicitOptIn: false);
        Assert.Equal(UpdateOutcome.DryRunVerified, dryRes.Outcome);
        Assert.Empty(runner.InvokedPaths);

        // 8. Downgrade (v1.0.0 < floor v1.1.0) and equal-version different-SHA replay both refused!
        var downBundle = SignBundle(keyList, relPem, ManifestFor(payloadV1, monotonic: 1, version: "1.0.0"));
        var downRes = await mgr.StageVerifiedUpdateAsync(downBundle, new FakeAppTransport(_ => payloadV1), "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedDowngrade, downRes.Outcome);

        var replayBundle = SignBundle(keyList, relPem, ManifestFor(payloadV2Alt, monotonic: 2, version: "1.1.0"));
        var replayRes = await mgr.StageVerifiedUpdateAsync(replayBundle, new FakeAppTransport(_ => payloadV2Alt), "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedReplayMismatch, replayRes.Outcome);

        // 9. Explicit live opt-in applies from admin ready directory.
        var liveRes = mgr.ApplyStagedUpdate(runner, dryRun: false, explicitOptIn: true);
        Assert.Equal(UpdateOutcome.Applied, liveRes.Outcome);
        Assert.Single(runner.InvokedPaths);
    }

    [Fact]
    public async Task AppUpdater_fails_closed_on_an_unreadable_floor_instead_of_falling_back_to_the_installed_version()
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var (rootPub, _, relPem, _, keyList) = MakeTrustChain(now);
        var root = Path.Combine(_tempRoot, "app-upd-unreadable-floor");
        var payload = Encoding.UTF8.GetBytes("signed-msi-payload-v2");
        var transport = new FakeAppTransport(_ => payload);
        var inspector = new FakeMsiInspector(_ => new MsiPackageMetadata("1.1.0", AppUpdateManager.DefaultUpgradeCode, "Revifox", "1.1.0"));
        var mgr = new AppUpdateManager(root, new FakeSig(_ => true), rootPub, inspector, enforceAdminAcl: false);
        var bundle = SignBundle(keyList, relPem, ManifestFor(payload));

        // A floor file that no longer parses: the manager must not guess. A guess at the installed version would let an older signed release back in.
        Directory.CreateDirectory(root);
        var state = Path.Combine(root, AppUpdateManager.StateFileName);
        File.WriteAllText(state, "{ not json");

        var result = await mgr.StageVerifiedUpdateAsync(bundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.RejectedUnreadableState, result.Outcome);
        Assert.Equal(0, transport.Calls);
        Assert.Throws<UpdateStateUnreadableException>(() => mgr.LoadState("1.0.0", 1));
        Assert.Throws<UpdateStateUnreadableException>(() => mgr.RecoverFromInterruption("1.0.0", 1));
        Assert.Equal("{ not json", File.ReadAllText(state));   // never silently replaced
        Assert.Equal(UpdateOutcome.RejectedUnreadableState, mgr.ApplyStagedUpdate(new FakeRunner(), dryRun: true, explicitOptIn: true).Outcome);
    }

    [Fact]
    public async Task AppUpdater_recovers_cleanly_from_every_interruption_point_leaving_old_version_working()
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var (rootPub, _, relPem, _, keyList) = MakeTrustChain(now);
        var payload = Encoding.UTF8.GetBytes("verified-msi-v2-payload");
        var bundle = SignBundle(keyList, relPem, ManifestFor(payload));
        var transport = new FakeAppTransport(_ => payload);
        var msiV2 = new FakeMsiInspector(_ => new MsiPackageMetadata("1.1.0", AppUpdateManager.DefaultUpgradeCode, "Revifox", "1.1.0"));

        // Interruption A: crash immediately after marking Downloading.
        var dirA = Path.Combine(_tempRoot, "int-download");
        var mgrA = new AppUpdateManager(dirA, new FakeSig(_ => true), rootPub, msiV2, enforceAdminAcl: false)
        {
            KillPoint = kp => { if (kp == "AfterMarkDownloading") throw new IOException("simulated power loss"); },
        };
        await Assert.ThrowsAsync<IOException>(() =>
            mgrA.StageVerifiedUpdateAsync(bundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken));

        var recA = new AppUpdateManager(dirA, new FakeSig(_ => true), rootPub, msiV2, enforceAdminAcl: false).RecoverFromInterruption("1.0.0", 1);
        Assert.True(recA.NeededRecovery);
        Assert.True(recA.OldVersionPreserved);
        Assert.Equal(UpdateStage.Idle, recA.ResultingStage);

        // Interruption B: crash mid-install (BeforeInstallerRun -> old version still 1.0.0 on restart).
        var dirB = Path.Combine(_tempRoot, "int-apply");
        var mgrB = new AppUpdateManager(dirB, new FakeSig(_ => true), rootPub, msiV2, enforceAdminAcl: false);
        var staged = await mgrB.StageVerifiedUpdateAsync(bundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.StagedAndVerified, staged.Outcome);

        mgrB.KillPoint = kp => { if (kp == "BeforeInstallerRun") throw new IOException("simulated crash mid-install"); };
        Assert.Throws<IOException>(() => mgrB.ApplyStagedUpdate(new FakeRunner(0), dryRun: false, explicitOptIn: true));

        var recB = new AppUpdateManager(dirB, new FakeSig(_ => true), rootPub, msiV2, enforceAdminAcl: false).RecoverFromInterruption("1.0.0", 1);
        Assert.True(recB.NeededRecovery);
        Assert.True(recB.OldVersionPreserved);
        Assert.Equal(UpdateStage.RolledBack, recB.ResultingStage);

        // Interruption C: staged file tampered on disk before ApplyStagedUpdate -> refused fail-closed!
        var dirC = Path.Combine(_tempRoot, "int-tamper-ready");
        var mgrC = new AppUpdateManager(dirC, new FakeSig(_ => true), rootPub, msiV2, enforceAdminAcl: false);
        var stagedC = await mgrC.StageVerifiedUpdateAsync(bundle, transport, "1.0.0", 1, now, ct: TestContext.Current.CancellationToken);
        File.WriteAllText(stagedC.StagedInstallerPath!, "tampered-on-disk");

        var runnerC = new FakeRunner(0);
        var applyC = mgrC.ApplyStagedUpdate(runnerC, dryRun: false, explicitOptIn: true);
        Assert.Equal(UpdateOutcome.RejectedHashMismatch, applyC.Outcome);
        Assert.Empty(runnerC.InvokedPaths);
    }

    [Theory]
    [InlineData("1.1.0-rc.1", "1.1.0", UpdateOutcome.StagedAndVerified)]       // a pre-release is older than its release
    [InlineData("1.1.0-rc.2", "1.1.0-rc.10", UpdateOutcome.StagedAndVerified)] // numeric identifiers compare as numbers
    [InlineData("1.1.0", "1.1.0-rc.1", UpdateOutcome.RejectedDowngrade)]
    [InlineData("1.1.0", "1.1.0", UpdateOutcome.UpToDate)]
    public async Task AppUpdater_orders_versions_by_semantic_precedence(string installed, string offered, UpdateOutcome expected)
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var (rootPub, _, relPem, _, keyList) = MakeTrustChain(now);
        var payload = Encoding.UTF8.GetBytes("msi-" + offered);
        var msi = new FakeMsiInspector(_ => new MsiPackageMetadata("1.1.0", AppUpdateManager.DefaultUpgradeCode, "Revifox", offered));
        var mgr = new AppUpdateManager(Path.Combine(_tempRoot, "semver", installed + "_" + offered), new FakeSig(_ => true), rootPub, msi, enforceAdminAcl: false);

        var result = await mgr.StageVerifiedUpdateAsync(SignBundle(keyList, relPem, ManifestFor(payload, version: offered)), new FakeAppTransport(_ => payload), installed, 1, now,
            ct: TestContext.Current.CancellationToken);

        Assert.Equal(expected, result.Outcome);
    }

    [Fact]
    public async Task CatalogUpdateClient_verifies_monotonic_updates_rejects_downgrades_and_keeps_offline_working()
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var (rootPem, rootPubHex) = Revifox.CatalogSign.CatalogSigner.GenerateKeyPair();
        var (catPem, catPubHex) = Revifox.CatalogSign.CatalogSigner.GenerateKeyPair();
        var (roguePem, _) = Revifox.CatalogSign.CatalogSigner.GenerateKeyPair();
        var rootPub = Convert.FromHexString(rootPubHex);

        CatalogBundle MakeSignedBundle(long version, DateTimeOffset tsExpiry, string? signingPem = null)
        {
            var applyOp = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
            var undoOp = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 };
            var entry = new CatalogEntry
            {
                Id = "disable-transparency",
                Title = "Turn off transparency effects",
                Explanation = "Reduces DWM composition work.",
                Tier = Tier.NeedsOk,
                Reversibility = Reversibility.Reversible,
                TargetPublisher = TargetPublisher.Microsoft,
                OemRole = OemRole.None,
                DependencyChecks = [],
                TestedOn = [],
                Operations = [applyOp, undoOp],
                Detect = [applyOp],
                Apply = [applyOp],
                Verify = [applyOp],
                Undo = [undoOp],
                Compatibility = new Compatibility
                {
                    FeatureVersions = ["11-26H2"],
                    Editions = [WindowsEdition.Pro],
                    Architectures = [CpuArchitecture.X64],
                },
                Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.FakeTested }],
            };
            var catJson = Encoding.UTF8.GetBytes(CatalogJson.Serialize(new Revifox.Catalog.Catalog
            {
                SchemaVersion = CatalogSchema.CurrentVersion,
                MinEngineVersion = "1.0.0",
                Version = version,
                Entries = [entry],
            }));
            var keyList = Revifox.CatalogSign.CatalogSigner.SignKeyList(
                rootPem, catPubHex, version: 1, notBefore: now.AddDays(-1).ToUnixTimeSeconds(), expires: now.AddDays(30).ToUnixTimeSeconds());
            var signer = signingPem ?? catPem;
            var manifest = Revifox.CatalogSign.CatalogSigner.SignManifest(signer, catJson);
            var timestamp = Revifox.CatalogSign.CatalogSigner.SignTimestamp(signer, manifest, revocationsVersion: 0, issuedAt: now.ToUnixTimeSeconds(), expires: tsExpiry.ToUnixTimeSeconds());
            return new CatalogBundle(keyList, manifest, timestamp, null, new Dictionary<string, byte[]> { [Manifest.CatalogArtifactName] = catJson });
        }

        var catDir = new DiskCatalogDirectory(Path.Combine(_tempRoot, "cat-store"));
        var store = new CatalogStore(catDir, "1.0.0", rootPub);
        var currentTime = now;

        // 1. Initial signed v1 accepted.
        var v1 = MakeSignedBundle(1, now.AddDays(7));
        var client1 = new CatalogUpdateClient(store, new FakeCatalogTransport(_ => v1), () => currentTime);
        var r1 = await client1.CheckAndUpdateAsync("https://updates.revifox.example/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.Updated, r1.Outcome);
        Assert.Equal(1, r1.ActiveCatalogVersion);
        Assert.False(r1.FreshnessUnconfirmedWarning);

        // 2. Monotonic upgrade v1 -> v2 accepted.
        var v2 = MakeSignedBundle(2, now.AddDays(7));
        var client2 = new CatalogUpdateClient(store, new FakeCatalogTransport(_ => v2), () => currentTime);
        var r2 = await client2.CheckAndUpdateAsync("https://updates.revifox.example/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.Updated, r2.Outcome);
        Assert.Equal(2, r2.ActiveCatalogVersion);

        // 3. Downgrade v2 -> v1 rejected, keeps v2!
        var rDown = await client1.CheckAndUpdateAsync("https://updates.revifox.example/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.RejectedKeptLastGood, rDown.Outcome);
        Assert.Equal(2, rDown.ActiveCatalogVersion);

        // 4. Wrong-key candidate rejected, keeps v2!
        var rogueV3 = MakeSignedBundle(3, now.AddDays(7), signingPem: roguePem);
        var rRogue = await new CatalogUpdateClient(store, new FakeCatalogTransport(_ => rogueV3), () => currentTime)
            .CheckAndUpdateAsync("https://updates.revifox.example/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.RejectedKeptLastGood, rRogue.Outcome);
        Assert.Equal(2, rRogue.ActiveCatalogVersion);

        // 5. Offline failure keeps v2 working with freshness warning (never block!).
        var offlineClient = new CatalogUpdateClient(store, new FakeCatalogTransport(_ => throw new HttpRequestException("offline")), () => currentTime);
        var rOffline = await offlineClient.CheckAndUpdateAsync("https://updates.revifox.example/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.OfflineKeptLastGood, rOffline.Outcome);
        Assert.Equal(2, rOffline.ActiveCatalogVersion);
        Assert.True(rOffline.FreshnessUnconfirmedWarning);
        Assert.NotNull(rOffline.ActiveCatalog);
        Assert.True(rOffline.ActiveCatalog!.IsAccepted);

        // 6. Stale timestamp (10 days later) keeps v2 working with freshness warning!
        currentTime = now.AddDays(10);
        var disabledClient = new CatalogUpdateClient(store, new FakeCatalogTransport(_ => throw new InvalidOperationException("must not be called")), () => currentTime)
        {
            OnlineChecksEnabled = false,
        };
        var rDisabled = await disabledClient.CheckAndUpdateAsync("https://updates.revifox.example/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.DisabledKeptLastGood, rDisabled.Outcome);
        Assert.Equal(2, rDisabled.ActiveCatalogVersion);
        Assert.True(rDisabled.FreshnessUnconfirmedWarning);
    }

    private sealed class FakeCatalogTransport(Func<Uri, CatalogBundle> fetch) : ICatalogUpdateTransport
    {
        public Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct) => Task.FromResult(fetch(httpsBaseUri));
    }
}
