using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.CatalogView;
using Revifox.Core;
using Revifox.Diagnostics;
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

/// <summary>The Library tells the user what each change reaches; the engine decides it. The two must agree.</summary>
[SupportedOSPlatform("windows")]
public sealed class LibraryScopeMatchesTheEngineTests
{
    [Fact]
    public void Every_registry_setting_the_engine_knows_is_labelled_with_the_account_it_really_changes()
    {
        Assert.All(Revifox.Catalog.EngineSettings.RegistrySettingKeys, key =>
        {
            Assert.True(Revifox.Engine.Windows.RegistrySettingMap.TryResolve(new Revifox.Catalog.EngineTargetId(key), out var setting));
            var expected = setting!.Hive == Microsoft.Win32.RegistryHive.CurrentUser ? LibraryScope.User : LibraryScope.Machine;
            Assert.True(expected == LibraryViewModel.ScopeOf(new("SetRegistryValue", key, "0")), key);
        });
    }

    [Fact]
    public void Every_shipped_and_every_typed_operation_is_labelled_the_way_the_engine_owns_it()
    {
        var engine = new Revifox.Engine.Windows.WindowsSystemAdapter();
        var directory = Revifox.CatalogView.ShippedCatalog.Locate(AppContext.BaseDirectory)!;
        var shipped = Directory.EnumerateFiles(directory, "*.json").SelectMany(f => Revifox.Catalog.CatalogJson.Deserialize(File.ReadAllText(f)).Entries)
            .Where(e => e.TargetTemplate is null).SelectMany(e => e.Apply);
        var id = new Revifox.Catalog.EngineTargetId("x");
        var typed = Enum.GetValues<Revifox.Catalog.MsiRemovalScope>()
            .Select(scope => (Revifox.Catalog.Operation)new Revifox.Catalog.UninstallMsiProduct { Product = id, Scope = scope })
            .Append(new Revifox.Catalog.RemoveProvisionedPackage { Package = id })
            .Append(new Revifox.Catalog.SetPerAppGpuPreference { App = id, Preference = Revifox.Catalog.GpuPreferenceMode.HighPerformance })
            .Append(new Revifox.Catalog.SetWindowsOptionalFeature { Feature = id, State = Revifox.Catalog.EnabledState.Disabled })
            .Append(new Revifox.Catalog.SetNetworkDns { Interface = id, Preset = Revifox.Catalog.NetworkDnsPreset.Dhcp });

        Assert.All(shipped.Concat(typed).Where(op => op is not Revifox.Catalog.DisableStartupEntry), op =>
        {
            var value = op switch { Revifox.Catalog.UninstallMsiProduct m => m.Scope.ToString(), _ => "" };
            var target = op switch
            {
                Revifox.Catalog.SetRegistryValue r => r.Setting.Value,
                Revifox.Catalog.CleanRegenerableLocation c => c.Location.ToString(),
                _ => "x",
            };
            var expected = engine.IsPerUser(op) ? LibraryScope.User : LibraryScope.Machine;
            Assert.True(expected == LibraryViewModel.ScopeOf(new(op.GetType().Name, target, value)), $"{op.GetType().Name} {target} {value}");
        });
    }
}

/// <summary>
/// Bounded preparation (non-mutating development fixtures).
/// Exercises the full Scan -> Select -> Deselect (zero writes) -> Optimize -> Protected Consent Denial
/// (selection preserved, zero writes) -> Approve -> Apply -> Receipt -> Pending Results -> Confirmed
/// Improved / NoMeasurableChange / Regressed -> Undo workflow through the real application architecture
/// using strictly isolated in-memory / temp fixtures without enabling live OS mutation or production trust.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WorkflowIntegrationTests : IDisposable
{
    private static readonly DateTimeOffset AnchorNow = DateTimeOffset.UtcNow;
    private static readonly DateTimeOffset BaseBoot1 = AnchorNow.AddDays(-3);
    private static readonly DateTimeOffset BaseBoot2 = AnchorNow.AddDays(-2);
    private static readonly DateTimeOffset BaseBoot3 = AnchorNow.AddSeconds(-46);
    private static readonly DateTimeOffset ApplyTime = AnchorNow;
    private const string Fv = "11-25H2";
    private const string StartupTemplateId = "disable-discovered-startup-item";
    private const string BenignName = "BenignStartupFixture";
    private const string BenignCmd = @"C:\Apps\BenignFixture\benign.exe --tray";
    private const string UnrelatedName = "UnrelatedControlApp";
    private const string UnrelatedCmd = @"C:\Apps\Unrelated\control.exe";
    private static readonly PcProfile UnmanagedPro = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    private readonly string _root;
    private readonly string _installDir;
    private readonly string _engineDataDir;
    private readonly string _catalogDir;
    private readonly string _updatesDir;
    private readonly string _exportDir;
    private readonly string _measureDbPath;

    public WorkflowIntegrationTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "revifox-phase4-prep-" + Guid.NewGuid().ToString("N"));
        _installDir = Path.Combine(_root, "Program Files", "Revifox");
        _engineDataDir = Path.Combine(_root, "ProgramData", "Revifox", "Engine");
        _catalogDir = Path.Combine(_root, "ProgramData", "Revifox", "Catalog");
        _updatesDir = Path.Combine(_root, "ProgramData", "Revifox", "Updates");
        _exportDir = Path.Combine(_root, "ProgramData", "Revifox", "export");
        _measureDbPath = Path.Combine(_root, "ProgramData", "Revifox", "measurements", "measurements.db");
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
    public async Task Full_Simulated_Workflow_Home_Select_Deny_Apply_Pending_Confirmed_And_Undo()
    {
        var ct = TestContext.Current.CancellationToken;
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var ownerKey = EvidenceRecord.PseudonymousOwnerKey(me, isMachineWide: false);
        var appExe = Path.Combine(_installDir, "Revifox.App.exe");

        // This workflow runs on development trust; the pinned production roots stay distinct from it.
        Assert.True(EngineHostTrustConfig.CompiledProduction().HasDistinctRoleRoots);

        // ─── STAGE 1: 3 COMPARABLE COLD BASELINE BOOTS VIA REAL WATCHER -> MEASUREMENT STORE ───
        var reg = new FakeReg();
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "26200");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion", "25H2");
        reg.SetString(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID", "Professional");
        reg.SetString(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", BenignName, BenignCmd);
        reg.SetString(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UnrelatedName, UnrelatedCmd);

        using (var store = MeasurementStore.Open(_measureDbPath))
        {
            foreach (var (bootTime, totalMs, logonId) in new[]
            {
                (BaseBoot1, 26_100, "00000000000p4001"),
                (BaseBoot2, 26_300, "00000000000p4002"),
                (BaseBoot3, 25_900, "00000000000p4003"),
            })
            {
                RecordComparableColdBoot(store, reg, me, ownerKey, bootTime, totalMs, logonId, includeBenignProcess: true, ct);
            }
        }

        // ─── STAGE 2: ISOLATED DEV-TRUST FIXTURE CATALOG + IN-MEMORY STARTUP STORE ───
        var startupRegBackend = new InMemoryStartupRegBackend();
        Assert.True(StartupTargetToken.TryResolveLocation(RunScope.CurrentUser, me, out var hkcuLoc, out _));
        startupRegBackend.SeedRun(hkcuLoc!, BenignName, BenignCmd);
        startupRegBackend.SeedRun(hkcuLoc!, UnrelatedName, UnrelatedCmd);
        var sharedStartupStore = new WindowsStartupEntryStore(startupRegBackend, targetUserSid: me, engineUserSid: me);

        var templateEntry = Cat01sStartupTemplate();
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        File.WriteAllText(Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName), JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        var clock = new FixedClock(ApplyTime);
        var keyList = CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, ApplyTime.AddHours(-1).ToUnixTimeSeconds(), ApplyTime.AddDays(30).ToUnixTimeSeconds());
        var catalog = new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 1,
            Entries = [templateEntry],
        };
        var catBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(catalog));
        var appCatalogDir = Path.Combine(_installDir, "catalog", "entries");
        Directory.CreateDirectory(appCatalogDir);
        File.WriteAllText(Path.Combine(appCatalogDir, "startup.json"), CatalogJson.Serialize(catalog));

        var manifest = CatalogSigner.SignManifest(catPriv, catBytes);
        var revocations = CatalogSigner.SignRevocations(catPriv, 1, []);
        var ts = CatalogSigner.SignTimestamp(catPriv, manifest, 1, ApplyTime.ToUnixTimeSeconds(), ApplyTime.AddDays(7).ToUnixTimeSeconds());
        var bundle = new CatalogBundle(keyList, manifest, ts, revocations, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catBytes });
        var catalogStore = new CatalogStore(new DiskCatalogDirectory(_catalogDir), "1.0.0", Convert.FromHexString(rootPubHex));
        Assert.Equal(CatalogUpdateOutcome.Updated, (await new CatalogUpdateClient(catalogStore, new FixedCatalogTransport(bundle), () => clock.Now)
            .CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: ct)).Outcome);

        var intent = new UserIntentProfileV1 { ProfileLevel = OptimizationProfileLevel.Balanced };
        var latestSession = new FakeSession(new SessionIdentityInfo(SourceStatus.Ok, me, "00000000000p4003", BaseBoot3.AddSeconds(10)));
        var exportFile = Path.Combine(_exportDir, AppPaths.AppliedChangesFileName);
        // As installed: this account's own state and results are in its profile, apart from the shared files.
        var ownDb = Path.Combine(_exportDir, "..", "profile", "user.db");
        var ownFile = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(ownDb))!, AppPaths.AppliedChangesFileName);
        var appData = new LiveAppData(
            _measureDbPath,
            userStateDatabasePath: ownDb,
            registry: reg,
            startupFolders: new EmptyDirs(),
            events: new FakeEvents(BaseBoot3, 25_900),
            sessionIdentity: latestSession,
            clock: clock,
            uptimeSeconds: () => 46,
            readOptimizationProfile: () => intent,
            readPolicy: () => HostPolicyFixture.Read(clock.Now),
            startupCatalog: ShippedCatalog.Load(appCatalogDir));

        var gate = new ControllableConsentGate(() => clock.Now);
        var txSeq = 0;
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
            CallerIdentityProvider = new FixedCaller(new CallerIdentity(8888, me, sessionId, appExe, LogonId: "00000000000p4003")),
            CreateStartupEntryStore = () => sharedStartupStore,
            Preflight = new ClearPreflight(),
            RestorePointBackend = new DisabledRestorePoint(),
            ReadPcEnvironment = () => (Fv, UnmanagedPro),
            ReadPolicyInventory = () => HostPolicyFixture.Read(clock.Now, KnownBoolState.Disabled),
            MeasurementsDatabasePath = _measureDbPath,
            ReleaseEpoch = 5,
            PolicyEpoch = 3,
            Clock = () => clock.Now,
            ConsentGate = consentGate,
            NextTransactionId = () => $"tx-p4-{++txSeq}",
        };

        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--set-apply-optin", "on", "--user-confirmed"], MakeEnv(null), new StringWriter(), new StringWriter(), ct));

        var sessions = new List<Task<int>>();
        Action? whileConnecting = null;
        async Task<Stream> Connect(CancellationToken cancellation)
        {
            Interlocked.Exchange(ref whileConnecting, null)?.Invoke();
            var name = "revifox-p4-" + Guid.NewGuid().ToString("N");
            sessions.Add(EngineHostRunner.RunAsync(
                ["--ipc-session", "--pipe", name, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "15"],
                MakeEnv(gate), new StringWriter(), new StringWriter(), ct));
            var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(5000, cancellation);
            return pipe;
        }

        // Home words a failed startup preview generically; keep the real reason for the failure output.
        var refusals = new System.Collections.Concurrent.ConcurrentQueue<string>();
        void Note(object? sender, System.Runtime.ExceptionServices.FirstChanceExceptionEventArgs e)
        {
            if (e.Exception is EngineUnavailableException u) refusals.Enqueue($"{u.GetType().Name} {u.Code}: {u.Message}");
            else if (e.Exception is IOException or UnauthorizedAccessException or TimeoutException) refusals.Enqueue($"{e.Exception.GetType().Name}: {e.Exception.Message}");
        }
        AppDomain.CurrentDomain.FirstChanceException += Note;
        using var stopNoting = new Defer(() => AppDomain.CurrentDomain.FirstChanceException -= Note);
        void PreviewReached(ReviewViewModel r) => Assert.True(r.Banner?.Message != Strings.Get("StartupPreviewUnavailable"),
            "The startup preview failed: " + string.Join(" | ", refusals));

        string appliedChangeId = "";
        await OnStaThreadAsync(async () =>
        {
            using var appClient = new IpcEngineClient(Connect, Connect, () => intent, saveOwnResults: r => Revifox.Diagnostics.EngineJournalAppliedChangeSource.SaveOwn(ownFile, r));
            var services = new AppServices(new AppSettings(), appData, appClient);
            var navigated = new List<string>();
            services.Navigate = k => navigated.Add(k);

            // ─── STAGE 3: HOME SCAN / SELECT / DESELECT (ZERO WRITES) / RESELECT / OPTIMIZE ───
            var home = new HomeViewModel(services);
            await home.RefreshAsync();
            Assert.True(home.HasStartupCandidates);
            var benignCandidate = Assert.Single(home.StartupCandidates, c => c.PlainName == BenignName);
            var unrelatedCandidate = Assert.Single(home.StartupCandidates, c => c.PlainName == UnrelatedName);
            Assert.True(benignCandidate.Recommended);
            Assert.True(benignCandidate.IsChecked);
            Assert.False(unrelatedCandidate.Recommended);
            Assert.False(unrelatedCandidate.IsChecked);
            Assert.Equal(1, home.SelectedCount);

            // Deselect proves zero writes and blocks Optimize.
            benignCandidate.IsChecked = false;
            Assert.Equal(0, home.SelectedCount);
            Assert.False(home.OptimizeSelectedCommand.CanExecute(null));
            await home.OptimizeSelectedAsync();
            Assert.Null(services.PendingReview);
            Assert.False(home.Optimizer.HasPlan);
            Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, BenignName).Exists);

            // Reselect and Optimize in Home.
            benignCandidate.IsChecked = true;
            Assert.True(home.OptimizeSelectedCommand.CanExecute(null));

            // A selection changed while the preview is in flight drops it before any approval is asked for.
            whileConnecting = () => unrelatedCandidate.IsChecked = true;
            await home.OptimizeSelectedAsync();
            PreviewReached(home.Optimizer);
            Assert.Equal(Strings.Get("PlanSuperseded"), home.Optimizer.Banner!.Message);
            Assert.Empty(gate.Seen);
            Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, BenignName).Exists);
            Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, UnrelatedName).Exists);
            unrelatedCandidate.IsChecked = false;

            // ─── STAGE 4: ONE OPTIMIZE PRESS -> PROTECTED CONSENT DENIAL PRESERVES SELECTION -> RETRY & APPLY ───
            var review = home.Optimizer;
            gate.Approve = false;
            await home.OptimizeSelectedAsync();
            PreviewReached(review);
            Assert.Equal(Strings.Get("ApplyConsentDenied"), review.Banner!.Message);
            Assert.False(review.HasApplied);
            Assert.True(review.HasConfirm);
            Assert.True(Assert.Single(review.ConfirmItems).IsChecked);
            Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, BenignName).Exists);
            // Leaving Home and coming back keeps both the selection and the denied confirmation.
            await home.RefreshAsync();
            Assert.Equal(1, home.SelectedCount);
            Assert.True(Assert.Single(review.ConfirmItems).IsChecked);

            gate.Approve = true;
            await review.ApplyAsync();
            Assert.True(review.HasApplied);
            Assert.Equal(Strings.Get("ApplyDone"), review.Banner!.Message);
            Assert.Equal(0x03, startupRegBackend.ReadApproved(hkcuLoc!, BenignName).Bytes![0]);
            Assert.True(File.Exists(exportFile));
            // The approval covered exactly the selected registration.
            var approvedItem = Assert.Single(gate.Seen[^1].Items);
            Assert.Contains(BenignName, approvedItem.TargetKey, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(UnrelatedName, approvedItem.TargetKey, StringComparison.OrdinalIgnoreCase);

            Assert.Equal(0, home.SelectedCount); // every change was made, so the ticks are spent
            review.ViewResultsCommand.Execute(null);
            Assert.Equal("results", navigated.Last());

            // ─── STAGE 5: PENDING RESULTS (2 VALID POST-CHANGE BOOTS + 2 EXCLUDED BOOTS) ───
            using (var store = MeasurementStore.Open(_measureDbPath))
            {
                RecordComparableColdBoot(store, reg, me, ownerKey, ApplyTime.AddDays(1), 23_800, "00000000000p4004", includeBenignProcess: false, ct);
                RecordComparableColdBoot(store, reg, me, ownerKey, ApplyTime.AddDays(2), 23_900, "00000000000p4005", includeBenignProcess: false, ct);
                // Add 1 FastStartup boot and 1 servicing-overlapped cold boot -> both MUST be excluded!
                store.UpsertBoots([
                    new BootRecord(ApplyTime.AddDays(2).AddHours(4), BootType.FastStartup, 14_000, null, null, null),
                    new BootRecord(ApplyTime.AddDays(2).AddHours(8), BootType.Cold, 33_000, null, null, null),
                ]);
                store.UpsertTimelineEvents([
                    new TimelineEvent(ApplyTime.AddDays(2).AddHours(7).AddMinutes(45), TimelineEventKind.WindowsUpdateInstalled, "Cumulative Update for Windows 11", null),
                ]);
            }

            clock.Now = ApplyTime.AddDays(2).AddHours(10);
            var results = new ResultsViewModel(services);
            results.Refresh();
            Assert.True(results.HasPending);
            var pendingOutcome = Assert.Single(results.Outcomes);
            Assert.Equal(ExperimentStateStatus.Applied, pendingOutcome.Outcome.State);
            Assert.Equal(ExperimentStabilityStatus.PendingWindow, pendingOutcome.Outcome.Stability);
            Assert.Equal(ExperimentPerformanceStatus.Pending, pendingOutcome.Outcome.Performance);
            Assert.Equal(1, pendingOutcome.BootsRemaining);
            Assert.Equal(2, pendingOutcome.Outcome.ExcludedCount);
            Assert.True(pendingOutcome.Outcome.AttributionVerified);

            await home.RefreshAsync();
            Assert.True(home.HasOptimizationActivity);
            Assert.Equal(1, home.PendingResultsCount);

            // ─── STAGE 6: 3RD COMPARABLE POST-CHANGE BOOT -> CONFIRMED IMPROVED (>1,500 MS) ───
            using (var store = MeasurementStore.Open(_measureDbPath))
            {
                RecordComparableColdBoot(store, reg, me, ownerKey, ApplyTime.AddDays(4), 23_700, "00000000000p4006", includeBenignProcess: false, ct);
            }

            clock.Now = ApplyTime.AddDays(4).AddHours(2);
            results.Refresh();
            Assert.False(results.HasPending);
            var confirmedOutcome = Assert.Single(results.Outcomes);
            Assert.True(ExperimentCodec.Validate(confirmedOutcome.Experiment, out var expErr), expErr);
            Assert.True(ExperimentCodec.Validate(confirmedOutcome.Outcome, out var outErr), outErr);
            Assert.Equal(ExperimentStateStatus.Applied, confirmedOutcome.Outcome.State);
            Assert.Equal(ExperimentStabilityStatus.Stable, confirmedOutcome.Outcome.Stability);
            Assert.Equal(ExperimentPerformanceStatus.Improved, confirmedOutcome.Outcome.Performance);
            Assert.Equal(3, confirmedOutcome.Outcome.ValidBeforeCount);
            Assert.Equal(3, confirmedOutcome.Outcome.ValidAfterCount);
            Assert.True(confirmedOutcome.Outcome.AttributionVerified);
            Assert.True(confirmedOutcome.Outcome.Delta <= -1_500.0);

            // ─── STAGE 7: UNDO VIA CHANGES VIEW MODEL -> EXACT RESTORATION ───
            results.OpenHistoryCommand.Execute(null);
            Assert.Equal("changes", navigated.Last());

            var changes = new ChangesViewModel(services);
            await changes.LoadAsync();
            var changeRow = Assert.Single(changes.Rows, r => r.CanUndo);
            appliedChangeId = changeRow.ChangeId;
            await changes.UndoAsync(appliedChangeId, restoreAnyway: false);
            Assert.False(startupRegBackend.ReadApproved(hkcuLoc!, BenignName).Exists);
            Assert.Equal(BenignCmd, startupRegBackend.ReadRunCommand(hkcuLoc!, BenignName));

            // ─── MIXED TRANSACTIONS: the first registration is approved, the second declined ───
            var mixed = new HomeViewModel(services);
            await mixed.RefreshAsync();
            foreach (var candidate in mixed.StartupCandidates) candidate.IsChecked = true;
            Assert.Equal(2, mixed.SelectedCount);
            gate.Seen.Clear();
            gate.ApprovalsLeft = 1;
            await mixed.OptimizeSelectedAsync();
            Assert.Equal(2, gate.Seen.Count);
            var written = new[] { BenignName, UnrelatedName }.Where(n => startupRegBackend.ReadApproved(hkcuLoc!, n).Exists).ToList();
            Assert.Contains(Assert.Single(written), Assert.Single(gate.Seen[0].Items).TargetKey, StringComparison.OrdinalIgnoreCase);
            Assert.NotEqual(Strings.Get("ApplyDone"), mixed.Optimizer.Banner!.Message);
            Assert.NotEqual(Strings.Get("ApplyConsentDenied"), mixed.Optimizer.Banner!.Message);
            Assert.Equal(1, mixed.SelectedCount); // only the declined one stays ticked
        });

        foreach (var host in sessions)
            Assert.Equal(EngineHostRunner.ExitOk, await host.WaitAsync(TimeSpan.FromSeconds(15), ct));

        using var verifyJournal = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false).OpenAuthenticatedJournal();
        Assert.True(verifyJournal.Integrity.Ok);
        Assert.Equal(ChangeState.Reverted, verifyJournal.Get(appliedChangeId)!.State);
    }

    [Fact]
    public void ResultsViewModel_Distinguishes_SubThreshold_NoMeasurableChange_And_Regression_Controls()
    {
        var applied = ApplyTime;
        var boots = new List<BootRecord>
        {
            new(BaseBoot1, BootType.Cold, 26_000, null, null, null),
            new(BaseBoot2, BootType.Cold, 26_100, null, null, null),
            new(BaseBoot3, BootType.Cold, 25_900, null, null, null),
            // Sub-threshold (-900 ms, below 1,500 ms practical threshold) for first change
            new(applied.AddDays(1), BootType.Cold, 25_100, null, null, null),
            new(applied.AddDays(2), BootType.Cold, 25_000, null, null, null),
            new(applied.AddDays(3), BootType.Cold, 25_200, null, null, null),
        };
        using (var store = MeasurementStore.Open(_measureDbPath))
            store.UpsertBoots(boots);

        var doc = new AppliedChangesExportDocument
        {
            SchemaVersion = AppliedChangesExportDocument.CurrentSchemaVersion,
            UpdatedUtc = applied,
            Changes =
            [
                new AppliedChangeExportRecord
                {
                    ChangeId = "c1",
                    BatchId = "b1",
                    EntryId = "entry-subthreshold",
                    Title = "Sub-threshold change",
                    AppliedAtUtc = applied,
                    State = "Verified",
                },
            ],
        };
        File.WriteAllBytes(Path.Combine(_exportDir, AppPaths.AppliedChangesFileName),
            JsonSerializer.SerializeToUtf8Bytes(doc, AppliedChangesJsonContext.Default.AppliedChangesExportDocument));

        var appData = new LiveAppData(_measureDbPath, clock: new FixedClock(applied.AddDays(4)));
        var services = new AppServices(new AppSettings(), appData, new SimulatedEngineClient([], [], new Dictionary<string, UndoOutcome>()));

        var results = new ResultsViewModel(services);
        results.Refresh();
        Assert.False(results.HasPending);
        Assert.False(results.HasRegression);
        var subOutcome = Assert.Single(results.Outcomes);
        Assert.Equal(ExperimentPerformanceStatus.NoMeasurableChange, subOutcome.Outcome.Performance);

        // Regression control (+2,400 ms slower)
        var regRoot = Path.Combine(_root, "RegControl");
        var regDb = Path.Combine(regRoot, "measurements", "measurements.db");
        var regExport = Path.Combine(regRoot, "export");
        Directory.CreateDirectory(regExport);
        File.WriteAllBytes(Path.Combine(regExport, AppPaths.AppliedChangesFileName),
            JsonSerializer.SerializeToUtf8Bytes(doc, AppliedChangesJsonContext.Default.AppliedChangesExportDocument));
        using (var store = MeasurementStore.Open(regDb))
        {
            store.UpsertBoots([
                new(BaseBoot1, BootType.Cold, 24_000, null, null, null),
                new(BaseBoot2, BootType.Cold, 24_100, null, null, null),
                new(BaseBoot3, BootType.Cold, 23_900, null, null, null),
                new(applied.AddDays(1), BootType.Cold, 26_400, null, null, null),
                new(applied.AddDays(2), BootType.Cold, 26_500, null, null, null),
                new(applied.AddDays(3), BootType.Cold, 26_300, null, null, null),
            ]);
        }
        var regAppData = new LiveAppData(regDb, clock: new FixedClock(applied.AddDays(4)));
        var regResults = new ResultsViewModel(new AppServices(new AppSettings(), regAppData, new SimulatedEngineClient([], [], new Dictionary<string, UndoOutcome>())));
        regResults.Refresh();
        Assert.True(regResults.HasRegression);
        Assert.Equal(ExperimentPerformanceStatus.Regressed, Assert.Single(regResults.Outcomes).Outcome.Performance);
    }

    private static void RecordComparableColdBoot(
        MeasurementStore store,
        FakeReg reg,
        string userSid,
        string ownerKey,
        DateTimeOffset bootTime,
        int totalMs,
        string logonId,
        bool includeBenignProcess,
        CancellationToken ct)
    {
        var logonTime = bootTime.AddSeconds(10);
        var sampleTime = bootTime.AddSeconds(45);
        var clock = new FixedClock(sampleTime);
        var events = new FakeEvents(bootTime, totalMs);
        var session = new FakeSession(new SessionIdentityInfo(SourceStatus.Ok, userSid, logonId, logonTime));
        var processes = new List<ProcessCounterSample>();
        if (includeBenignProcess)
        {
            var launch = new StartupLaunchIdentity(
                StartupTargetToken.For(RunScope.CurrentUser, BenignName),
                ownerKey,
                StartupDiscoveryCollector.CommandFingerprint($"HKU\\{ownerKey}\\64", BenignCmd)!,
                $"boot:{bootTime.ToUnixTimeMilliseconds()}:Cold",
                logonId,
                "cat01s-fixture-workload");
            processes.Add(new ProcessCounterSample(6100, logonTime.AddSeconds(3), "benign.exe", ownerKey, 1050.0, 15L * 1024 * 1024, 4096, Launch: launch));
        }
        var procs = new FakeProcs(clock, processes);
        long Uptime() => 45;
        var collector = WatcherInputs.CreateStartupEvidenceCollector(reg, new EmptyDirs(), events, session, procs, clock, Uptime);
        var inputs = new WatcherInputs(events, reg, new EmptyDirs(), () => ReaderResult<PowerState>.Ok(new PowerState(true, null, false, "Balanced")), Uptime, StartupEvidenceCollector: collector);
        WatcherRun.Execute(inputs, store, clock, machineOnly: false, ct);
    }

    private static Task OnStaThreadAsync(Func<Task> run)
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

    private static CatalogEntry Cat01sStartupTemplate()
    {
        var op = new DisableStartupEntry { Entry = new EngineTargetId("discovered-run-entry"), State = EnabledState.Disabled };
        var undo = new DisableStartupEntry { Entry = new EngineTargetId("discovered-run-entry"), State = EnabledState.Enabled };
        return new CatalogEntry
        {
            Id = StartupTemplateId,
            Title = "Disable startup item",
            Explanation = "Isolated development fixture startup template",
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

    private sealed class FixedClock(DateTimeOffset utc) : TimeProvider { public DateTimeOffset Now { get; set; } = utc; public override DateTimeOffset GetUtcNow() => Now; }
    private sealed class FakeSession(SessionIdentityInfo info) : ISessionIdentityProvider { public SessionIdentityInfo Read() => info; }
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
    private sealed class Defer(Action undo) : IDisposable { public void Dispose() => undo(); }

    private sealed class ControllableConsentGate(Func<DateTimeOffset> clock) : IProtectedConsentGate
    {
        public bool Approve { get; set; } = true;
        public int ApprovalsLeft { get; set; } = int.MaxValue;
        public List<AuthorizedPlanV1> Seen { get; } = [];
        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct)
        {
            Seen.Add(plan);
            return Approve && ApprovalsLeft-- > 0 ? ProtectedConsentReceipt.Approve(plan, clock()) : ProtectedConsentReceipt.Deny(plan, "User declined in test.", clock());
        }
    }
    private sealed class FakeProcs(FixedClock clock, IReadOnlyList<ProcessCounterSample> ending) : IProcessCounterSource
    {
        private bool _baseline = true;
        public ReaderResult<IReadOnlyList<ProcessCounterSample>> ReadSnapshot(CancellationToken ct = default)
        {
            if (ending.Count == 0) return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([]);
            if (_baseline)
            {
                _baseline = false;
                return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok(ending.Select(e => e with { CpuMs = 100.0, ReadBytes = 1024, WriteBytes = 256 }).ToList());
            }
            clock.Now = clock.Now.AddMilliseconds(500);
            return ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok(ending.Select(e => e with { CpuMs = e.CpuMs + 100.0, ReadBytes = e.ReadBytes + 1024, WriteBytes = e.WriteBytes + 256 }).ToList());
        }
    }
    private sealed class FakeEvents(DateTimeOffset bootTime, int totalMs) : IEventSource
    {
        public EventQueryResult Query(string channel, string xPath, IReadOnlyList<string> fieldNames, int maxEvents)
        {
            if (channel == "System" && xPath.Contains("EventID=27", StringComparison.Ordinal))
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(27, "Microsoft-Windows-Kernel-Boot", bootTime.AddSeconds(-15), ["0"])]);
            if (channel.Contains("Diagnostics-Performance", StringComparison.Ordinal))
                return new EventQueryResult(SourceStatus.Ok, [new EventRecordData(100, "Microsoft-Windows-Diagnostics-Performance", bootTime, [totalMs.ToString(), "14000", (totalMs - 14000).ToString(), "2"])]);
            return new EventQueryResult(SourceStatus.Ok, []);
        }
    }
    private sealed class FakeReg : IRegistryReader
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
