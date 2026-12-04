using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Windows;
using Revifox.Ipc.Client;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;
using Revifox.Updater;

namespace Revifox.Security.Tests;

/// <summary>
/// Regression and adversarial verification suite for the 1.0.1 audit remediations:
/// H1 (crash recovery in production startup &amp; uninstall-revert + unresolved-recovery gating),
/// L1 (removed elevated network commands), L3 (IPC startup self-signature enforcement),
/// L4 (uninstall-revert dry-run simplification), L6 (MSI Repair watcher task),
/// M6 (battery-enabled watcher task), E5 (atomic signed catalog upgrades &amp; Undo continuity),
/// and E6 (PlanRevertAll / RevertAll / KeepCurrent over IPC).
/// </summary>
public sealed class AuditRemediationSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-audit-sec-" + Guid.NewGuid().ToString("N"));
    private readonly string _installDir;
    private readonly string _engineDataDir;
    private readonly string _catalogDir;
    private readonly string _measurementsDir;
    private readonly string _updatesDir;

    public AuditRemediationSecurityTests()
    {
        _installDir = Path.Combine(_tempRoot, "ProgramFiles", "Revifox");
        _engineDataDir = Path.Combine(_tempRoot, "ProgramData", "Revifox", "engine");
        _catalogDir = Path.Combine(_engineDataDir, "catalog");
        _measurementsDir = Path.Combine(_tempRoot, "ProgramData", "Revifox", "measurements");
        _updatesDir = Path.Combine(_engineDataDir, "updates");
        Directory.CreateDirectory(_installDir);
        Directory.CreateDirectory(_engineDataDir);
        Directory.CreateDirectory(_catalogDir);
        Directory.CreateDirectory(_measurementsDir);
        Directory.CreateDirectory(_updatesDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private EngineHostEnvironment MakeEnv(
        ISignatureVerifier? verifier = null,
        ISystemAdapter? adapter = null,
        ITargetEnumerator? targets = null,
        ICallerIdentityProvider? identities = null,
        bool verifySelfSignature = true,
        Func<DateTimeOffset>? clock = null) => new()
    {
        ProcessPath = Path.Combine(_installDir, "Revifox.Engine.Host.exe"),
        TrustedInstallRoots = [_installDir],
        EngineDataDirectory = _engineDataDir,
        CatalogDirectory = _catalogDir,
        ExportDirectory = _measurementsDir,
        UpdatesDirectory = _updatesDir,
        EnforceAdminAcl = false,
        VerifySelfSignature = verifySelfSignature,
        CreateSignatureVerifier = verifier is null ? null : _ => verifier,
        CreateSystemAdapter = adapter is null ? null : () => adapter,
        CreateTargetEnumerator = targets is null ? null : () => targets,
        CallerIdentityProvider = identities,
        Clock = clock,
    };

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Revifox.sln not found.");
    }

    private static CatalogEntry MakeReversibleServiceEntry(string id, string serviceName, string title)
    {
        var op = new SetServiceStartType { Service = new EngineTargetId(serviceName), StartType = ServiceStartType.Manual };
        var undoOp = new SetServiceStartType { Service = new EngineTargetId(serviceName), StartType = ServiceStartType.Automatic };
        return new CatalogEntry
        {
            Id = id,
            Title = title,
            Explanation = "Test reversible service entry for audit verification.",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.ThirdParty,
            OemRole = OemRole.None,
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }, new TestedBuild { FeatureVersion = "11-24H2", Build = 26100 }],
            Operations = [op, undoOp],
            Detect = [op],
            Apply = [op],
            Verify = [op],
            Undo = [undoOp],
            Compatibility = new Compatibility
            {
                FeatureVersions = ["11-24H2", "11-25H2", "11-26H2"],
                Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education],
                Architectures = [CpuArchitecture.X64],
            },
            Validation =
            [
                new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education] },
                new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education] },
            ],
        };
    }

    private static void WriteSignedBundle(string targetDir, string rootPriv, string catPriv, string catPubHex, long version, DateTimeOffset now, params CatalogEntry[] entries)
    {
        Directory.CreateDirectory(targetDir);
        var cat = new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = version,
            Entries = entries,
        };
        var catalogBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(cat));
        File.WriteAllBytes(Path.Combine(targetDir, Manifest.CatalogArtifactName), catalogBytes);

        var keyList = CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, now.AddHours(-1).ToUnixTimeSeconds(), now.AddDays(30).ToUnixTimeSeconds());
        File.WriteAllBytes(Path.Combine(targetDir, CatalogFiles.KeyList), keyList);

        var manifestBytes = CatalogSigner.SignManifest(catPriv, catalogBytes);
        File.WriteAllBytes(Path.Combine(targetDir, CatalogFiles.Manifest), manifestBytes);

        var timestampBytes = CatalogSigner.SignTimestamp(catPriv, manifestBytes, 0, now.AddMinutes(-5).ToUnixTimeSeconds(), now.AddDays(7).ToUnixTimeSeconds());
        File.WriteAllBytes(Path.Combine(targetDir, CatalogFiles.Timestamp), timestampBytes);
    }

    private void WriteTrustConfig(string rootPubHex)
    {
        var json = JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        File.WriteAllText(Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName), json);
    }

    private ChangeJournal OpenEngineJournal()
    {
        var dir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        return dir.OpenAuthenticatedJournal();
    }

    // ---- L1: elevated network commands removed ----

    [Theory]
    [InlineData("--update-check-and-stage")]
    [InlineData("--catalog-check")]
    public async Task L1_elevated_network_update_and_catalog_check_commands_are_refused(string removedVerb)
    {
        var env = MakeEnv(verifier: new AlwaysSigned());
        var stderr = new StringWriter();
        var rc = await EngineHostRunner.RunAsync([removedVerb, "--endpoint", "https://example.invalid"], env, new StringWriter(), stderr, TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitInvalidArguments, rc);
    }

    // ---- L3: self-signature check at IPC startup ----

    [Fact]
    public async Task L3_ipc_session_refuses_startup_when_engine_self_signature_fails()
    {
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var env = MakeEnv(
            verifier: new RejectSelfOnly(Path.Combine(_installDir, "Revifox.Engine.Host.exe")),
            identities: new FixedCaller(me, sessionId, Path.Combine(_installDir, "Revifox.App.exe")),
            verifySelfSignature: true);

        var stderr = new StringWriter();
        var rc = await EngineHostRunner.RunAsync(
            ["--ipc-session", "--pipe", "revifox-l3-" + Guid.NewGuid().ToString("N"), "--user-sid", me, "--session-id", sessionId.ToString()],
            env, new StringWriter(), stderr, TestContext.Current.CancellationToken);

        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError, rc);
        Assert.Contains("signature", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    // ---- H1: crash recovery wired into production IPC startup and uninstall-revert ----

    [Fact]
    public async Task H1_ipc_startup_recovers_interrupted_operation_surfaces_report_and_blocks_unsafe_reapply_on_conflict()
    {
        var t0 = new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        WriteTrustConfig(rootPubHex);

        var entry = MakeReversibleServiceEntry("manual-test-svc", "TestRecoverSvc", "Set TestRecoverSvc to Manual");
        WriteSignedBundle(Path.Combine(_installDir, "catalog", "signed"), rootPriv, catPriv, catPubHex, version: 1, t0, entry);

        // Seed an interrupted Applying row in the production keyed journal where the target drifted externally (causing Conflict on recovery!).
        var op = new SetServiceStartType { Service = new EngineTargetId("TestRecoverSvc"), StartType = ServiceStartType.Manual };
        using (var journal = OpenEngineJournal())
        {
            var row = journal.Plan("crashed-batch", 0, entry.Id, 0, op, Reversibility.Reversible, []);
            journal.RecordOriginal(row.ChangeId, new StateSnapshot(OperationKind.SetServiceStartType, "TestRecoverSvc", "start:Automatic", "fp1"));
            journal.Transition(row.ChangeId, ChangeState.Applying);
        }

        // Target is now Disabled (neither Original Automatic nor Desired Manual) -> recovery must record Conflict and keep exact original!
        var world = new FakeSystemAdapter().SeedService("TestRecoverSvc", ServiceStartType.Disabled);

        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var pipeName = "revifox-h1-" + Guid.NewGuid().ToString("N");
        var env = MakeEnv(
            verifier: new AlwaysSigned(),
            adapter: world,
            targets: world,
            identities: new FixedCaller(me, sessionId, Path.Combine(_installDir, "Revifox.App.exe")),
            clock: () => t0);

        // Opt-in live mode so we can also test unresolved-recovery blocking live ApplyBatch.
        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--set-apply-optin", "on", "--user-confirmed"], env, new StringWriter(), new StringWriter(), TestContext.Current.CancellationToken));

        var hostTask = EngineHostRunner.RunAsync(
            ["--ipc-session", "--pipe", pipeName, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "15"],
            env, new StringWriter(), new StringWriter(), TestContext.Current.CancellationToken);

        using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
            using var client = await IpcClientSession.ConnectAsync(pipe, TestContext.Current.CancellationToken);

            var status = await client.GetStatusAsync(null, TestContext.Current.CancellationToken);
            Assert.NotNull(status.Recovery);
            Assert.Equal(1, status.Recovery!.InterruptedBatches);
            Assert.Equal(1, status.Recovery.NeedsDecision);
            Assert.Equal(1, status.NeedsDecisionCount);
            Assert.False(status.HasUnresolvedRecovery); // No in-flight rows left; Conflict is tracked in NeedsDecisionCount and still blocks re-applying the same entry.

            var recoveredRow = Assert.Single(status.Changes);
            Assert.Equal(WireChangeState.Conflict, recoveredRow.State);

            // Live ApplyBatch for the same EntryId while Conflict is unresolved MUST be rejected with UnresolvedRecovery!
            var plan = await client.PlanBatchAsync(new ApplyBatchBody
            {
                BatchId = "plan-1",
                EntryIds = [entry.Id],
                ApprovedEntryIds = [entry.Id],
                Parameters = [],
            }, TestContext.Current.CancellationToken);
            var digest = Assert.Single(plan.Entries).Digest!;

            var ex = await Assert.ThrowsAsync<IpcClientException>(() => client.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "apply-1",
                EntryIds = [entry.Id],
                ApprovedEntryIds = [entry.Id],
                Parameters = [],
                PreviewDigests = [new EntryDigest { EntryId = entry.Id, Digest = digest }],
            }, TestContext.Current.CancellationToken));
            Assert.Equal(ErrorCode.UnresolvedRecovery, ex.Code);

            // E6 / H1: resolving via KeepCurrent durably marks Conflict -> Kept and clears NeedsDecisionCount.
            var kept = await client.KeepCurrentAsync(new KeepCurrentBody { ChangeId = recoveredRow.ChangeId }, TestContext.Current.CancellationToken);
            Assert.Equal(WireChangeState.Kept, kept.State);
            var afterKeep = await client.GetStatusAsync(null, TestContext.Current.CancellationToken);
            Assert.Equal(0, afterKeep.NeedsDecisionCount);
            Assert.False(afterKeep.HasUnresolvedRecovery);
        }

        Assert.Equal(EngineHostRunner.ExitOk, await hostTask.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        // Verify original state remained preserved in the journal after recovery.
        using (var journal = OpenEngineJournal())
        {
            var row = Assert.Single(journal.Changes("crashed-batch"));
            Assert.Contains("start:Automatic", row.OriginalText);
            Assert.Equal(ChangeState.Kept, row.State);
        }
    }

    [Fact]
    public async Task H1_and_L4_uninstall_revert_recovers_interrupted_applied_row_and_respects_dry_run_flag()
    {
        var t0 = new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
        var op = new SetServiceStartType { Service = new EngineTargetId("TestUninstSvc"), StartType = ServiceStartType.Manual };
        var initialSnapshot = new FakeSystemAdapter().SeedService("TestUninstSvc", ServiceStartType.Automatic).Detect(op)!;
        using (var journal = OpenEngineJournal())
        {
            var row = journal.Plan("interrupted-before-uninstall", 0, "manual-test-svc", 0, op, Reversibility.Reversible, []);
            journal.RecordOriginal(row.ChangeId, initialSnapshot);
            journal.Transition(row.ChangeId, ChangeState.Applying);
            journal.Transition(row.ChangeId, ChangeState.Applied);
        }

        // L4: Without --apply, uninstall-revert stays dry-run (service stays Manual).
        var dryWorld = new FakeSystemAdapter().SeedService("TestUninstSvc", ServiceStartType.Manual);
        var dryEnv = MakeEnv(verifier: new AlwaysSigned(), adapter: dryWorld, targets: dryWorld, clock: () => t0);
        var dryOut = new StringWriter();
        var rcDry = await EngineHostRunner.RunAsync(["--uninstall-revert", "--user-confirmed"], dryEnv, dryOut, new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, rcDry);
        Assert.Equal("start:Manual", dryWorld.ValueOf(op));

        // H1 + L4: With --apply --user-confirmed, startup recovery promotes Applied -> Verified, and uninstall-revert restores Automatic!
        var liveWorld = new FakeSystemAdapter().SeedService("TestUninstSvc", ServiceStartType.Manual);
        var liveEnv = MakeEnv(verifier: new AlwaysSigned(), adapter: liveWorld, targets: liveWorld, clock: () => t0);
        var liveOut = new StringWriter();
        var rcLive = await EngineHostRunner.RunAsync(["--uninstall-revert", "--apply", "--user-confirmed"], liveEnv, liveOut, new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, rcLive);
        Assert.Equal("start:Automatic", liveWorld.ValueOf(op));
    }

    // ---- E5: atomic signed catalog updates, downgrade/rogue/tamper rejection, and Undo continuity ----

    [Fact]
    public async Task E5_signed_catalog_upgrade_is_atomic_rejects_downgrades_and_rogues_and_preserves_prior_undo()
    {
        var t0 = new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        var (roguePriv, roguePubHex) = CatalogSigner.GenerateKeyPair();
        WriteTrustConfig(rootPubHex);

        var v1Entry = MakeReversibleServiceEntry("manual-v1-svc", "SvcV1", "V1 service");
        var v2Entry = MakeReversibleServiceEntry("manual-v2-svc", "SvcV2", "V2 service");

        var shippedDir = Path.Combine(_installDir, "catalog", "signed");
        void StageShipped(Action write)
        {
            if (Directory.Exists(shippedDir)) Directory.Delete(shippedDir, recursive: true);
            write();
        }

        var env = MakeEnv(verifier: new AlwaysSigned(), clock: () => t0.AddMinutes(15));

        // 1. Seed v1 from installed catalog\signed via --catalog-sync (which refuses arbitrary path arguments — T18).
        StageShipped(() => WriteSignedBundle(shippedDir, rootPriv, catPriv, catPubHex, version: 1, t0, v1Entry));
        Assert.Equal(EngineHostRunner.ExitInvalidArguments, await EngineHostRunner.RunAsync(["--catalog-sync", "--dir", shippedDir], env, new StringWriter(), new StringWriter(), TestContext.Current.CancellationToken));
        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--catalog-sync"], env, new StringWriter(), new StringWriter(), TestContext.Current.CancellationToken));

        // Record a real verified change made under catalog v1 (entry no longer present in v2!).
        var world = new FakeSystemAdapter().SeedService("SvcV1", ServiceStartType.Automatic);
        var v1Op = new SetServiceStartType { Service = new EngineTargetId("SvcV1"), StartType = ServiceStartType.Manual };
        string v1ChangeId;
        using (var journal = OpenEngineJournal())
        {
            var runner = new ChangeRunner(journal, world);
            var batch = runner.Run("v1-batch", [new ChangeSpec(v1Entry.Id, 0, v1Op, Reversibility.Reversible, [])]);
            v1ChangeId = Assert.Single(batch.Changes).ChangeId;
            Assert.Equal("start:Manual", world.ValueOf(v1Op));
        }

        // 2. Upgrade cleanly from v1 -> v2 when newer signed catalog ships in install dir
        StageShipped(() => WriteSignedBundle(shippedDir, rootPriv, catPriv, catPubHex, version: 2, t0.AddMinutes(5), v2Entry));
        var upOut = new StringWriter();
        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--catalog-sync"], env, upOut, new StringWriter(), TestContext.Current.CancellationToken));
        Assert.Contains("version=2", upOut.ToString());

        // 3. Reject older version (downgrade to v1) while keeping v2 active
        StageShipped(() => WriteSignedBundle(shippedDir, rootPriv, catPriv, catPubHex, version: 1, t0, v1Entry));
        var downOut = new StringWriter();
        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--catalog-sync"], env, downOut, new StringWriter(), TestContext.Current.CancellationToken));
        Assert.Contains("version=2", downOut.ToString());

        // 4. Reject rogue-signed v3 while keeping v2 active
        StageShipped(() => WriteSignedBundle(shippedDir, roguePriv, catPriv, catPubHex, version: 3, t0.AddMinutes(10), v2Entry));
        var rogueOut = new StringWriter();
        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--catalog-sync"], env, rogueOut, new StringWriter(), TestContext.Current.CancellationToken));
        Assert.Contains("version=2", rogueOut.ToString());

        // Verify v2 is still active in CatalogStore
        var store = new CatalogStore(new DiskCatalogDirectory(_catalogDir), "1.0.1", Convert.FromHexString(rootPubHex));
        var active = store.Load(t0.AddMinutes(15));
        Assert.NotNull(active);
        Assert.Equal(VerificationStatus.Accepted, active!.Status);
        Assert.Equal(2, active.Catalog!.Version);

        // 5. Undo of the v1 change STILL succeeds cleanly after upgrading to v2 (even though v2 removed manual-v1-svc)!
        using (var journal = OpenEngineJournal())
        {
            var undoService = new UndoService(journal, world);
            var undone = undoService.Undo(v1ChangeId, new UndoOptions { DryRun = false });
            Assert.Equal(UndoVerdict.Restore, undone.Verdict);
            Assert.Equal("start:Automatic", world.ValueOf(v1Op));
        }

        // 6. Tamper with active stored catalog (and previous slot if present) -> fail-closed: --catalog-sync MUST refuse to overwrite a tampered store!
        var tamperedCount = 0;
        foreach (var slot in new[] { CatalogStore.Current, CatalogStore.Previous })
        {
            var slotCatalogFile = Path.Combine(_catalogDir, slot, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName);
            if (File.Exists(slotCatalogFile))
            {
                File.WriteAllText(slotCatalogFile, File.ReadAllText(slotCatalogFile) + " ");
                tamperedCount++;
            }
        }
        Assert.True(tamperedCount > 0);
        StageShipped(() => WriteSignedBundle(shippedDir, rootPriv, catPriv, catPubHex, version: 3, t0.AddMinutes(20), v2Entry));
        var rcTampered = await EngineHostRunner.RunAsync(["--catalog-sync"], env, new StringWriter(), new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError, rcTampered);
    }

    // ---- L6 & M6: MSI Repair watcher condition + battery-enabled watcher XML ----

    [Fact]
    public void L6_and_M6_wix_repair_and_battery_watcher_invariants_hold()
    {
        var root = RepoRoot();
        var wxs = XDocument.Load(Path.Combine(root, "installer", "wix", "Revifox.wxs"));
        XNamespace wixNs = "http://wixtoolset.org/schemas/v4/wxs";
        var regAction = wxs.Descendants(wixNs + "Custom")
            .Single(e => (string?)e.Attribute("Action") == "RegisterWatcherTask");
        var cond = (string?)regAction.Attribute("Condition") ?? "";
        Assert.Contains("REINSTALL", cond, StringComparison.Ordinal);
        Assert.Contains("NOT REMOVE", cond, StringComparison.Ordinal);

        // Ensure L5 is NOT present (no OS-version Launch condition blocking Windows 10 / Windows Server).
        Assert.Empty(wxs.Descendants(wixNs + "Launch"));

        var taskXml = File.ReadAllText(Path.Combine(root, "installer", "task", "RevifoxWatcherTask.xml"));
        var taskAudit = WatcherTaskSpec.AuditTaskXml(taskXml);
        Assert.True(taskAudit.IsCompliant, string.Join("; ", taskAudit.Violations));
        Assert.Contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", taskXml);
        Assert.Contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>", taskXml);
        Assert.Contains("<WakeToRun>false</WakeToRun>", taskXml);
        Assert.Contains("<ExecutionTimeLimit>PT1M</ExecutionTimeLimit>", taskXml);
    }

    // ---- Test doubles ----

    private sealed class AlwaysSigned : ISignatureVerifier
    {
        public bool IsSignedByUs(string executablePath) => true;
    }

    private sealed class RejectSelfOnly(string selfPath) : ISignatureVerifier
    {
        public bool IsSignedByUs(string executablePath) =>
            !string.Equals(Path.GetFullPath(executablePath), Path.GetFullPath(selfPath), StringComparison.OrdinalIgnoreCase);
    }

    private sealed class FixedCaller(string sid, int sessionId, string exePath) : ICallerIdentityProvider
    {
        public CallerIdentity? Identify(NamedPipeServerStream connectedPipe) => new(4242, sid, sessionId, exePath);
    }
}
