using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Catalog;
using Revifox.CatalogView;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Client;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;
using Revifox.Storage;
using Revifox.Updater;
using Revifox.Watcher;
using Revifox.Windows;
using Xunit;

namespace Revifox.Security.Tests;

/// <summary>
/// Full composition-level end-to-end regression test exercising the real production path:
/// Watcher startup discovery + process observation -> MeasurementStore persistence ->
/// historical retrieval -> StartupRuleEvaluator -> OptimizationDecisionEngine -> user selection ->
/// EngineHostRunner (--ipc-session) + WindowsEngineFactory + NamedPipeIpcServer + IpcClientSession +
/// WindowsSystemAdapter + WindowsStartupEntryStore + StartupBinder -> PlanBatch -> Protected Consent ->
/// ApplyBatch -> AppliedChangesExporter receipt -> UndoChange -> verified journal &amp; restored native state.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class FullWorkflowCompositionTests : IDisposable
{
    private static readonly DateTimeOffset Boot1Time = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Boot2Time = new(2026, 12, 6, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Now = Boot2Time.AddSeconds(46);
    private const string Fv = "11-25H2";
    private const string StartupTemplateId = "disable-discovered-startup-entry";
    private static readonly PcProfile UnmanagedPro = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    private readonly string _root;
    private readonly string _installDir;
    private readonly string _engineDataDir;
    private readonly string _catalogDir;
    private readonly string _updatesDir;
    private readonly string _exportDir;
    private readonly string _measureDbPath;

    public FullWorkflowCompositionTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "revifox-int07-e2e-" + Guid.NewGuid().ToString("N"));
        _installDir = Path.Combine(_root, "Program Files", "Revifox");
        _engineDataDir = Path.Combine(_root, "ProgramData", "Revifox", "Engine");
        _catalogDir = Path.Combine(_root, "ProgramData", "Revifox", "Catalog");
        _updatesDir = Path.Combine(_root, "ProgramData", "Revifox", "Updates");
        _exportDir = Path.Combine(_root, "ProgramData", "Revifox", "Export");
        _measureDbPath = Path.Combine(_root, "UserData", "measurements.db");
        Directory.CreateDirectory(_installDir);
        Directory.CreateDirectory(_engineDataDir);
        Directory.CreateDirectory(_catalogDir);
        Directory.CreateDirectory(_updatesDir);
        Directory.CreateDirectory(_exportDir);
        Directory.CreateDirectory(Path.GetDirectoryName(_measureDbPath)!);
        File.WriteAllBytes(Path.Combine(_installDir, "Revifox.Engine.Host.exe"), [0x4D, 0x5A]);
        File.WriteAllBytes(Path.Combine(_installDir, "Revifox.App.exe"), [0x4D, 0x5A]);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { /* best effort */ }
    }

    [Fact]
    public async Task EndToEnd_Scan_Persist_Decision_Select_Consent_Apply_Receipt_Undo_over_real_composition_path()
    {
        var ct = TestContext.Current.CancellationToken;
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var ownerKey = EvidenceRecord.PseudonymousOwnerKey(me, isMachineWide: false);
        var appExe = Path.Combine(_installDir, "Revifox.App.exe");

        // ─── STAGE 1: SCAN / WATCH & PERSIST (2 Cold boots via real WatcherRun + WatcherInputs.CreateStartupEvidenceCollector) ───
        const string startupName = "HeavyTrayHelper";
        const string startupCmd = @"C:\Apps\HeavyTray\heavytray.exe --autostart";

        var watcherReg = new FakeWatcherReg();
        watcherReg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "26200");
        watcherReg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion", "25H2");
        watcherReg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID", "Professional");
        watcherReg.SetString(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", startupName, startupCmd);

        using (var store = MeasurementStore.Open(_measureDbPath))
        {
            foreach (var (bootTime, cpuMs, readBytes, logonId) in new[]
            {
                (Boot1Time, 980.0, 14L * 1024 * 1024, "00000000000e2e01"),
                (Boot2Time, 1120.0, 16L * 1024 * 1024, "00000000000e2e02"),
            })
            {
                var logonTime = bootTime.AddSeconds(10);
                var sampleTime = bootTime.AddSeconds(45);
                var clock = new FixedClock(sampleTime);
                var events = new FakeEvents(bootTime);
                var session = new FakeSession(new SessionIdentityInfo(SourceStatus.Ok, me, logonId, logonTime));
                var launch = new StartupLaunchIdentity(
                    StartupTargetToken.For(RunScope.CurrentUser, startupName), ownerKey,
                    StartupDiscoveryCollector.CommandFingerprint($"HKU\\{ownerKey}\\64", startupCmd)!,
                    $"boot:{bootTime.ToUnixTimeMilliseconds()}:Cold", logonId, "fixture-workload");
                var process = new ProcessCounterSample(5200, logonTime.AddSeconds(4), "heavytray.exe", ownerKey,
                    cpuMs, readBytes, 2048, Launch: launch);
                var procs = new FakeProcs(clock, process);
                long Uptime() => 45;
                var collector = WatcherInputs.CreateStartupEvidenceCollector(watcherReg, new EmptyDirs(), events, session, procs, clock, Uptime);
                var inputs = new WatcherInputs(events, watcherReg, new EmptyDirs(), () => ReaderResult<PowerState>.Ok(new PowerState(true, null, false, "Balanced")), Uptime, StartupEvidenceCollector: collector);
                WatcherRun.Execute(inputs, store, clock, machineOnly: false, ct);
            }
        }

        using (var store = MeasurementStore.Open(_measureDbPath, readOnly: true))
        {
            var observations = store.GetStartupObservations();
            Assert.Equal(2, observations.Count);
            Assert.All(observations, o => Assert.NotNull(o.ComparableContext));
            Assert.Equal([980.0, 1120.0], observations.Select(o => o.CpuMs!.Value));
            Assert.NotEmpty(store.GetEvidence(capability: StartupEvidenceJoinerCore.CapabilityStartupLaunchImpact));
        }

        var startupRegBackend = new InMemoryStartupRegBackend();
        Assert.True(StartupTargetToken.TryResolveLocation(RunScope.CurrentUser, me, out var hkcuLoc, out _));
        startupRegBackend.SeedRun(hkcuLoc!, startupName, startupCmd);
        var sharedStartupStore = new WindowsStartupEntryStore(startupRegBackend, targetUserSid: me, engineUserSid: me);
        var templateEntry = StartupTemplate();
        var safeDisable = new DisableStartupEntry { Entry = new EngineTargetId(startupName), State = EnabledState.Disabled };
        var safeEnable = safeDisable with { State = EnabledState.Enabled };
        var safeEntry = templateEntry with
        {
            Id = "disable-fixture-heavy-helper",
            Tier = Tier.Safe, OemRole = OemRole.Bloat, TargetTemplate = null,
            Operations = [safeDisable, safeEnable], Detect = [safeDisable], Apply = [safeDisable], Verify = [safeDisable], Undo = [safeEnable],
        };
        const string dependentStartup = "DependentHelper";
        startupRegBackend.SeedRun(hkcuLoc!, dependentStartup, @"C:\Apps\Companion\helper.exe");
        var dependentDisable = safeDisable with { Entry = new EngineTargetId(dependentStartup) };
        var dependentEnable = dependentDisable with { State = EnabledState.Enabled };
        var dependentEntry = safeEntry with
        {
            Id = "disable-fixture-dependent-helper",
            PrerequisiteEntryIds = [safeEntry.Id],
            Operations = [dependentDisable, dependentEnable], Detect = [dependentDisable], Apply = [dependentDisable],
            Verify = [dependentDisable], Undo = [dependentEnable],
        };

        // ─── STAGE 3: SIGNED CATALOG + REAL ENGINE HOST IPC SESSION -> PLAN -> CONSENT -> APPLY -> RECEIPT -> UNDO ───
        const string ordinaryStartup = "OrdinaryHelper";
        startupRegBackend.SeedRun(hkcuLoc!, ordinaryStartup, @"C:\Apps\Ordinary\helper.exe");
        var ordinaryDisable = safeDisable with { Entry = new EngineTargetId(ordinaryStartup) };
        var ordinaryEnable = ordinaryDisable with { State = EnabledState.Enabled };
        var ordinaryEntry = safeEntry with
        {
            Id = "disable-fixture-ordinary-helper",
            Operations = [ordinaryDisable, ordinaryEnable], Detect = [ordinaryDisable], Apply = [ordinaryDisable],
            Verify = [ordinaryDisable], Undo = [ordinaryEnable],
        };
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        File.WriteAllText(Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName), JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        var keyList = CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, Now.AddHours(-1).ToUnixTimeSeconds(), Now.AddDays(7).ToUnixTimeSeconds());
        var catalog = new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 7, Entries = [templateEntry, safeEntry, dependentEntry, ordinaryEntry] };
        var catBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(catalog));
        var appCatalogDir = Path.Combine(_installDir, "catalog", "entries");
        Directory.CreateDirectory(appCatalogDir);
        File.WriteAllText(Path.Combine(appCatalogDir, "startup.json"), CatalogJson.Serialize(catalog with { Entries = [templateEntry, ordinaryEntry] }));
        var intent = new UserIntentProfileV1 { ProfileLevel = OptimizationProfileLevel.Balanced };
        var boot2Session = new FakeSession(new SessionIdentityInfo(SourceStatus.Ok, me, "00000000000e2e02", Boot2Time.AddSeconds(10)));
        // As installed: this account's own state, and its own results, are in its profile, apart from the shared files.
        var ownDb = Path.Combine(_exportDir, "..", "profile", "user.db");
        var ownFile = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(ownDb))!, AppPaths.AppliedChangesFileName);
        var appData = new LiveAppData(_measureDbPath, userStateDatabasePath: ownDb, registry: watcherReg, startupFolders: new EmptyDirs(),
            events: new FakeEvents(Boot2Time), sessionIdentity: boot2Session, clock: new FixedClock(Now),
            uptimeSeconds: () => 46, readOptimizationProfile: () => intent, readPolicy: () => HostPolicyFixture.Read(Now),
            startupCatalog: ShippedCatalog.Load(appCatalogDir));

        var row = Assert.Single(appData.LoadStartup().Rows);
        Assert.True(row.Recommended);
        Assert.Equal(RecommendationStatus.Recommended, row.Decision!.RecommendationStatus);
        Assert.Contains(appData.LoadFindings().Findings, f => f.Id == $"boot.startup.{row.EvidenceFinding!.TargetRef}");
        var selection = Assert.IsType<StartupSelection>(row.Selection);

        intent = intent with { ProfileLevel = OptimizationProfileLevel.Conservative };
        Assert.Equal(RecommendationStatus.BlockedByProfileLevel, Assert.Single(appData.LoadStartup().Rows).Decision!.RecommendationStatus);
        intent = intent with { ProfileLevel = OptimizationProfileLevel.Balanced, ProtectedTargetRefs = [selection.Token] };
        var protectedRow = Assert.Single(appData.LoadStartup().Rows);
        Assert.Equal(ManualAvailabilityStatus.BlockedByProtection, protectedRow.Decision!.ManualAvailability);
        Assert.Null(protectedRow.Selection);
        intent = intent with { ProtectedTargetRefs = [] };

        watcherReg.SetString(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", startupName, startupCmd + " --changed");
        var replacedRow = Assert.Single(appData.LoadStartup().Rows);
        Assert.Equal(RecommendationStatus.NeedsMeasurement, replacedRow.Decision!.RecommendationStatus);
        Assert.False(replacedRow.Recommended);
        watcherReg.SetString(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", startupName, startupCmd);

        var bootContext = StartupDiscoveryCollector.Collect(watcherReg, new EmptyDirs(), new FakeEvents(Boot2Time), boot2Session,
            new FixedClock(Now), () => 46, cancellationToken: ct).Context;

        var manifest = CatalogSigner.SignManifest(catPriv, catBytes);
        var revocations = CatalogSigner.SignRevocations(catPriv, 1, []);
        var ts = CatalogSigner.SignTimestamp(catPriv, manifest, 1, Now.ToUnixTimeSeconds(), Now.AddDays(3).ToUnixTimeSeconds());
        var bundle = new CatalogBundle(keyList, manifest, ts, revocations, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catBytes });
        var catalogStore = new CatalogStore(new DiskCatalogDirectory(_catalogDir), "1.0.0", Convert.FromHexString(rootPubHex));
        Assert.Equal(CatalogUpdateOutcome.Updated, (await new CatalogUpdateClient(catalogStore, new FixedCatalogTransport(bundle), () => Now)
            .CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: ct)).Outcome);

        var gate = new ApprovingGate(() => Now);
        var txSeq = 0;
        var pendingReboot = KnownBoolState.Disabled;
        var evidenceAvailable = false;
        EngineHostEnvironment MakeEnv(IProtectedConsentGate? consentGate) => new()
        {
            ProcessPath = Path.Combine(_installDir, "Revifox.Engine.Host.exe"),
            TrustedInstallRoots = [Path.Combine(_root, "Program Files")],
            EngineDataDirectory = _engineDataDir,
            CatalogDirectory = _catalogDir,
            UpdatesDirectory = _updatesDir,
            ExportDirectory = _exportDir,
            EnforceAdminAcl = false,
            VerifySelfSignature = false,
            RequireCommittedInstallAdmission = false,
            CreateSignatureVerifier = _ => new AlwaysSigned(),
            CallerIdentityProvider = new FixedCaller(new CallerIdentity(7777, me, sessionId, appExe, LogonId: "00000000000e2e02")),
            CreateStartupEntryStore = () => sharedStartupStore,
            Preflight = new ClearPreflight(),
            RestorePointBackend = new DisabledRestorePoint(),
            ReadPcEnvironment = () => (Fv, UnmanagedPro),
            ReadPolicyInventory = () => HostPolicyFixture.Read(Now, pendingReboot),
            ReadStartupContext = () => evidenceAvailable ? bootContext : null,
            MeasurementsDatabasePath = _measureDbPath,
            ReleaseEpoch = 5,
            PolicyEpoch = 3,
            Clock = () => Now,
            ConsentGate = consentGate,
            NextTransactionId = () => $"tx-e2e-{++txSeq}",
        };

        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--set-apply-optin", "on", "--user-confirmed"], MakeEnv(null), new StringWriter(), new StringWriter(), ct));

        Task<int> Serve(string pipe) => EngineHostRunner.RunAsync(
            ["--ipc-session", "--pipe", pipe, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "15"],
            MakeEnv(gate), new StringWriter(), new StringWriter(), ct);

        var sessions = new List<Task<int>>();
        async Task<Stream> Connect(CancellationToken cancellation)
        {
            var name = "revifox-fix-app-" + Guid.NewGuid().ToString("N");
            sessions.Add(Serve(name));
            var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(5000, cancellation);
            return pipe;
        }

        string appliedChangeId = "";
        string prerequisiteChangeId = "";
        string dependentChangeId = "";
        await OnReviewThreadAsync(async () =>
        {
            using var appClient = new IpcEngineClient(Connect, Connect, () => intent, saveOwnResults: r => Revifox.Diagnostics.EngineJournalAppliedChangeSource.SaveOwn(ownFile, r));
            var services = new AppServices(new AppSettings(), appData, appClient);
            var view = new StartupViewModel(services);
            view.Refresh();
            Assert.Single(view.Rows).IsChecked = true;
            view.Preview();
            Assert.Equal(selection, Assert.Single(services.PendingReview!.Startup).Selection);
            var review = new ReviewViewModel(services);
            review.Refresh();

            pendingReboot = KnownBoolState.Unknown;
            var blocked = Assert.Single((await appClient.PlanStartupAsync("plan-blocked", [selection], ct)).Entries);
            Assert.Equal(WireDisposition.Refused, blocked.Disposition);
            Assert.Contains("reboot", blocked.Reason, StringComparison.OrdinalIgnoreCase);
            pendingReboot = KnownBoolState.Disabled;
            var safe = await appClient.PlanSafeFixesAsync("safe-metric-only", [WireMetricKind.Boot], ct);
            Assert.Empty(safe.Recommended);
            Assert.False(safe.HealthyPcRuleApplied);

            evidenceAvailable = true;
            var measured = await appClient.PlanSafeFixesAsync("safe-exact-evidence", [WireMetricKind.Boot], ct);
            Assert.Equal(safeEntry.Id, Assert.Single(measured.Recommended).EntryId);
            Assert.Equal(WireDisposition.Planned, Assert.Single(measured.Plan!.Entries).Disposition);
            intent = intent with { ProtectedTargetRefs = [selection.Token] };
            Assert.Empty((await appClient.PlanSafeFixesAsync("safe-protected", [WireMetricKind.Boot], ct)).Recommended);
            intent = intent with { ProtectedTargetRefs = [] };

            await review.PlanAsync();
            var startupConfirmation = Assert.Single(review.ConfirmItems);
            Assert.False(startupConfirmation.IsChecked);
            Assert.Equal("startup:" + selection.Token, startupConfirmation.Id);
            startupConfirmation.IsChecked = true;
            gate.OnPrompt = () => pendingReboot = KnownBoolState.Enabled;
            await review.ApplyAsync();
            Assert.False(review.HasConfirm);
            Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, startupName).Exists);
            Assert.Equal(StartupBinder.TargetIdFor(selection.Token), Assert.Single(Assert.Single(gate.Plans).Items).TargetKey);
            gate.OnPrompt = null;
            pendingReboot = KnownBoolState.Disabled;

            Assert.Single(review.Items, i => i.Id == ordinaryEntry.Id).IsChecked = true;
            await review.PlanAsync();
            Assert.Equal(2, review.ConfirmItems.Count);
            Assert.Single(review.ConfirmItems, i => i.Id == startupConfirmation.Id).IsChecked = true;
            await review.ApplyAsync();
            Assert.Equal(2, review.Plan.Count);
            Assert.All(review.Plan, item => Assert.Equal(Revifox.App.Resources.Strings.Get("Disposition_Executed"), item.Disposition));

            var receiptPath = Path.Combine(_exportDir, AppPaths.AppliedChangesFileName);
            Assert.True(File.Exists(receiptPath));
            using (var journal = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false).OpenAuthenticatedJournal())
            {
                appliedChangeId = Assert.Single(journal.Changes(), r => r.EntryId == StartupTemplateId && r.State == ChangeState.Verified).ChangeId;
                // A per-user startup change never reaches the file every account can read; it reaches its owner over the authenticated session.
                Assert.DoesNotContain(appliedChangeId, File.ReadAllText(receiptPath), StringComparison.Ordinal);
                Assert.Contains(appliedChangeId, File.ReadAllText(ownFile), StringComparison.Ordinal);
                Assert.False(journal.IsTransactionConsumed("tx-e2e-1", out _));
            }
            Assert.Equal(0x03, startupRegBackend.ReadApproved(hkcuLoc!, startupName).Bytes![0]);
            Assert.Equal(0x03, startupRegBackend.ReadApproved(hkcuLoc!, ordinaryStartup).Bytes![0]);

            var undo = await appClient.UndoChangeAsync(appliedChangeId, ct);
            Assert.True(undo.WorldChanged);
            Assert.Equal(WireUndoVerdict.Restore, undo.Verdict);

            var dependentPlan = await appClient.PlanAsync("plan-with-prerequisite", [dependentEntry.Id, safeEntry.Id], [], ct);
            Assert.Equal(new[] { safeEntry.Id, dependentEntry.Id }, dependentPlan.Entries.Select(e => e.EntryId));
            var applied = await appClient.ApplyAsync("apply-with-prerequisite",
                dependentPlan.Entries.Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! }).ToList(), [], [], ct);
            prerequisiteChangeId = Assert.Single(applied.Entries[0].Changes).ChangeId!;
            dependentChangeId = Assert.Single(applied.Entries[1].Changes).ChangeId!;
            Assert.Equal(WireUndoVerdict.Conflict, (await appClient.UndoChangeAsync(prerequisiteChangeId, ct)).Verdict);
            var reverted = await appClient.RevertAllAsync("undo-dependent-batch", ct);
            Assert.Equal([dependentChangeId, prerequisiteChangeId], reverted.Items.Take(2).Select(i => i.ChangeId));
            Assert.Equal(3, reverted.RestoredCount);
            Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, dependentStartup).Exists);
            Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, ordinaryStartup).Exists);
        });

        foreach (var host in sessions)
            Assert.Equal(EngineHostRunner.ExitOk, await host.WaitAsync(TimeSpan.FromSeconds(15), ct));

        // Verify exact restoration of native StartupApproved (absent again!) and authenticated journal integrity + authorizations!
        Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, startupName).Exists);
        Assert.Equal(6, gate.Plans.Count);
        Assert.Equal(AuthorizedPlanActionKind.ApplyBatch, gate.Plans[0].ActionKind);
        Assert.Equal(AuthorizedPlanActionKind.ApplyBatch, gate.Plans[1].ActionKind);
        Assert.Equal(AuthorizedPlanActionKind.ApplyBatch, gate.Plans[2].ActionKind);
        Assert.Equal(StartupBinder.TargetIdFor(selection.Token), Assert.Single(gate.Plans[2].Items).TargetKey);
        Assert.Equal(AuthorizedPlanActionKind.UndoChange, gate.Plans[3].ActionKind);
        Assert.Equal(AuthorizedPlanActionKind.ApplyBatch, gate.Plans[4].ActionKind);
        Assert.Equal(AuthorizedPlanActionKind.RevertAll, gate.Plans[5].ActionKind);
        Assert.False(string.IsNullOrWhiteSpace(gate.Plans[0].ConnectionNonce));
        Assert.Equal(gate.Plans[1].ConnectionNonce, gate.Plans[2].ConnectionNonce);
        Assert.False(new ProtectedDesktopConsentGate().RequestProtectedApproval(
            gate.Plans[1] with { ExpiresAtUnix = 0 }, ct).Approved);

        using var verifyJournal = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false).OpenAuthenticatedJournal();
        Assert.True(verifyJournal.Integrity.Ok);
        Assert.Contains(verifyJournal.LoadDependencyGraph().Edges,
            e => e.DependentChangeId == dependentChangeId && e.PrerequisiteChangeId == prerequisiteChangeId);
        var finalRow = verifyJournal.Get(appliedChangeId)!;
        Assert.Equal(ChangeState.Reverted, finalRow.State);
        Assert.Equal("tx-e2e-3", finalRow.TransactionId);
        Assert.Equal(ChangeJournal.CurrentDecoderVersion, finalRow.DecoderVersion);
        Assert.False(verifyJournal.IsTransactionConsumed("tx-e2e-1", out _));
        Assert.True(verifyJournal.IsTransactionConsumed("tx-e2e-2", out _));
        Assert.True(verifyJournal.IsTransactionConsumed("tx-e2e-3", out _));
        var auths = verifyJournal.GetMutationAuthorizations();
        Assert.Contains(auths, a => a.ChangeId == appliedChangeId && a.Action == "Undoing" && a.TransactionId == "tx-e2e-4" && a.DecoderVersion == ChangeJournal.CurrentDecoderVersion);
        Assert.Contains(auths, a => a.ChangeId == appliedChangeId && a.Action == "Reverted" && a.TransactionId == "tx-e2e-4" && a.DecoderVersion == ChangeJournal.CurrentDecoderVersion);
    }

    private static Task OnReviewThreadAsync(Func<Task> run)
    {
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            var dispatcher = System.Windows.Threading.Dispatcher.CurrentDispatcher;
            dispatcher.InvokeAsync(async () =>
            {
                try { await run(); completed.SetResult(); }
                catch (Exception ex) { completed.SetException(ex); }
                finally { dispatcher.BeginInvokeShutdown(System.Windows.Threading.DispatcherPriority.Background); }
            });
            System.Windows.Threading.Dispatcher.Run();
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return completed.Task;
    }

    private static CatalogEntry StartupTemplate()
    {
        var op = new DisableStartupEntry { Entry = new EngineTargetId("discovered-run-entry"), State = EnabledState.Disabled };
        var undo = new DisableStartupEntry { Entry = new EngineTargetId("discovered-run-entry"), State = EnabledState.Enabled };
        return new CatalogEntry
        {
            Id = StartupTemplateId,
            Title = "Disable startup item",
            Explanation = "End-to-end startup template",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.ThirdParty,
            OemRole = OemRole.UnknownOem,
            TargetTemplate = TargetTemplate.DiscoveredRunEntry,
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = Fv, Build = 26200 }],
            Operations = [op, undo],
            Detect = [op],
            Apply = [op],
            Verify = [op],
            Undo = [undo],
            Compatibility = new Compatibility { FeatureVersions = [Fv], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = Fv, Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
        };
    }

    private sealed class FixedClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private sealed class FakeSession(SessionIdentityInfo info) : ISessionIdentityProvider { public SessionIdentityInfo Read() => info; }
    private sealed class FakeProcs(FixedClock clock, ProcessCounterSample ending) : IProcessCounterSource
    {
        private bool _baseline = true;

        public ReaderResult<IReadOnlyList<ProcessCounterSample>> ReadSnapshot(CancellationToken ct = default)
        {
            if (_baseline)
            {
                _baseline = false;
                return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([ending with
                {
                    CpuMs = 100.0,
                    ReadBytes = 1024,
                    WriteBytes = 256,
                }]);
            }
            clock.Now = clock.Now.AddMilliseconds(500);
            return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([ending with
            {
                CpuMs = ending.CpuMs + 100.0,
                ReadBytes = ending.ReadBytes + 1024,
                WriteBytes = ending.WriteBytes + 256,
            }]);
        }
    }
    private sealed class EmptyDirs : IDirectoryLister { public ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide) => ReaderResult<IReadOnlyList<string>>.Ok([]); }
    private sealed class AlwaysSigned : ISignatureVerifier { public bool IsSignedByUs(string imagePath) => true; }
    private sealed class FixedCaller(CallerIdentity caller) : ICallerIdentityProvider { public CallerIdentity? Identify(NamedPipeServerStream connected) => caller; }
    private sealed class ClearPreflight : IPreflight { public PreflightResult Check(PreflightRequest request) => new(true, true, true, true, []); }
    private sealed class FixedCatalogTransport(CatalogBundle bundle) : ICatalogUpdateTransport { public Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct) => Task.FromResult(bundle); }
    private sealed class DisabledRestorePoint : IRestorePointBackend
    {
        public RestorePointStatus QueryStatus(long systemDriveTotalBytes) => new(SystemProtectionState.Disabled, false, 0, 0, "disabled");
        public bool TryEnableSystemProtection(out string error) { error = "disabled"; return false; }
        public (bool Succeeded, bool Hit24HourLimit, long SequenceNumber, string Error) CreateRestorePoint(string description) => (false, false, 0, "disabled");
    }
    private sealed class ApprovingGate(Func<DateTimeOffset> clock) : IProtectedConsentGate
    {
        public List<AuthorizedPlanV1> Plans { get; } = [];
        public Action? OnPrompt { get; set; }
        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct)
        {
            Plans.Add(plan);
            OnPrompt?.Invoke();
            return ProtectedConsentReceipt.Approve(plan, clock());
        }
    }
    private sealed class FakeEvents(DateTimeOffset bootTime) : IEventSource
    {
        public EventQueryResult Query(string channel, string xPath, IReadOnlyList<string> fieldNames, int maxEvents)
        {
            if (channel == "System" && xPath.Contains("EventID=27", StringComparison.Ordinal))
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(27, "Microsoft-Windows-Kernel-Boot", bootTime.AddSeconds(-15), ["0"])]);
            if (channel.Contains("Diagnostics-Performance", StringComparison.Ordinal))
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(100, "Microsoft-Windows-Diagnostics-Performance", bootTime, ["25000", "14000", "11000", "2"])]);
            return new EventQueryResult(SourceStatus.Ok, []);
        }
    }
    private sealed class FakeWatcherReg : IRegistryReader
    {
        private readonly Dictionary<(RegistryHive, RegistryView, string), Dictionary<string, string>> _data = [];
        public void SetString(RegistryHive h, RegistryView v, string key, string name, string val)
        {
            var k = (h, v, key.ToUpperInvariant());
            if (!_data.TryGetValue(k, out var d)) _data[k] = d = new(StringComparer.OrdinalIgnoreCase);
            d[name] = val;
        }
        public ReaderResult<string?> ReadString(RegistryHive h, RegistryView v, string key, string valueName) =>
            _data.TryGetValue((h, v, key.ToUpperInvariant()), out var d) && d.TryGetValue(valueName, out var o) ? ReaderResult<string?>.Ok(o) : ReaderResult<string?>.NotAvailable();
        public ReaderResult<long?> ReadNumber(RegistryHive h, RegistryView v, string key, string valueName) => ReaderResult<long?>.NotAvailable();
        public ReaderResult<byte[]?> ReadBytes(RegistryHive h, RegistryView v, string key, string valueName) => ReaderResult<byte[]?>.NotAvailable();
        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive h, RegistryView v, string key) => ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive h, RegistryView v, string key) =>
            _data.TryGetValue((h, v, key.ToUpperInvariant()), out var d) ? ReaderResult<IReadOnlyList<string>>.Ok(d.Keys.ToList()) : ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    }
    private sealed class InMemoryStartupRegBackend : IStartupRegistryBackend
    {
        private readonly Dictionary<string, Dictionary<string, string>> _runs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Dictionary<string, RawRegistryValue>> _approved = new(StringComparer.OrdinalIgnoreCase);
        private static string Key(StartupLocationSpec loc, bool approved) => $"{loc.OwnerAccountKey}|{loc.HiveAndView}|{(approved ? loc.ApprovedSubKey : loc.RunSubKey)}";
        public void SeedRun(StartupLocationSpec loc, string name, string command)
        {
            var k = Key(loc, false);
            if (!_runs.TryGetValue(k, out var d)) _runs[k] = d = new(StringComparer.OrdinalIgnoreCase);
            d[name] = command;
        }
        public RawRegistryValue ReadApproved(StartupLocationSpec loc, string name) =>
            _approved.TryGetValue(Key(loc, true), out var d) && d.TryGetValue(name, out var v) ? v : new RawRegistryValue(false, RegistryValueKind.None, null);
        public IReadOnlyList<string> EnumerateRunValueNames(StartupLocationSpec loc, int maxValues) =>
            _runs.TryGetValue(Key(loc, false), out var d) ? d.Keys.Take(maxValues).ToArray() : [];
        public string? ReadRunCommand(StartupLocationSpec loc, string valueName) =>
            _runs.TryGetValue(Key(loc, false), out var d) && d.TryGetValue(valueName, out var cmd) ? cmd : null;
        public RawRegistryValue ReadApprovedRaw(StartupLocationSpec loc, string valueName) => ReadApproved(loc, valueName);
        public void WriteApprovedRaw(StartupLocationSpec loc, string valueName, RegistryValueKind kind, byte[] bytes)
        {
            var k = Key(loc, true);
            if (!_approved.TryGetValue(k, out var d)) _approved[k] = d = new(StringComparer.OrdinalIgnoreCase);
            d[valueName] = new RawRegistryValue(true, kind, (byte[])bytes.Clone());
        }
        public void DeleteApprovedValue(StartupLocationSpec loc, string valueName)
        {
            if (_approved.TryGetValue(Key(loc, true), out var d)) d.Remove(valueName);
        }
    }
}
