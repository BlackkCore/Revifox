using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Client;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;
using Revifox.Updater;

namespace Revifox.Security.Tests;

/// <summary>
/// Verifies the packaged elevated <c>Revifox.Engine.Host.exe</c> entry points (M7-3, M7-4, T1/T11/T14/T18):
/// installed-only execution, closed command set, dry-run IPC enforcement, quarantine assembly isolation,
/// explicit uninstall-revert opt-in, and updater recovery/apply gating.
/// </summary>
public sealed class EngineHostEntryPointSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-host-sec-" + Guid.NewGuid().ToString("N"));
    private readonly string _trustedInstallDir;
    private readonly string _engineDataDir;
    private readonly string _catalogDir;
    private readonly string _updatesDir;

    public EngineHostEntryPointSecurityTests()
    {
        _trustedInstallDir = Path.Combine(_tempRoot, "ProgramFiles", "Revifox");
        _engineDataDir = Path.Combine(_tempRoot, "ProgramData", "Revifox", "engine");
        _catalogDir = Path.Combine(_engineDataDir, "catalog");
        _updatesDir = Path.Combine(_engineDataDir, "updates");
        Directory.CreateDirectory(_trustedInstallDir);
        Directory.CreateDirectory(_engineDataDir);
        Directory.CreateDirectory(_catalogDir);
        Directory.CreateDirectory(_updatesDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private EngineHostEnvironment CreateInstalledEnv(
        ISignatureVerifier? verifier = null,
        IMsiPackageInspector? msiInspector = null,
        IInstallerRunner? installerRunner = null,
        ISystemAdapter? adapter = null,
        ITargetEnumerator? targets = null,
        ICallerIdentityProvider? identities = null) => new()
    {
        ProcessPath = Path.Combine(_trustedInstallDir, "Revifox.Engine.Host.exe"),
        TrustedInstallRoots = [_trustedInstallDir],
        EngineDataDirectory = _engineDataDir,
        CatalogDirectory = _catalogDir,
        UpdatesDirectory = _updatesDir,
        EnforceAdminAcl = false,
        CreateSignatureVerifier = verifier is null ? null : _ => verifier,
        MsiInspector = msiInspector,
        InstallerRunner = installerRunner,
        CreateSystemAdapter = adapter is null ? null : () => adapter,
        CreateTargetEnumerator = targets is null ? null : () => targets,
        CallerIdentityProvider = identities,
    };

    [Fact]
    public void Engine_host_never_references_quarantine_assemblies()
    {
        var referenced = typeof(EngineHostRunner).Assembly
            .GetReferencedAssemblies()
            .Select(a => a.Name)
            .ToArray();

        Assert.DoesNotContain("Revifox.Quarantine", referenced);
        Assert.DoesNotContain("Revifox.Quarantine.Windows", referenced);
    }

    private string WriteTaskTemplate(string installDir, Func<string, string>? edit = null)
    {
        var repo = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(repo.FullName, "Revifox.sln"))) repo = repo.Parent!;
        var xml = File.ReadAllText(Path.Combine(repo.FullName, "installer", "task", "RevifoxWatcherTask.xml"));
        Directory.CreateDirectory(Path.Combine(installDir, "task"));
        var path = Path.Combine(installDir, "task", "RevifoxWatcherTask.xml");
        File.WriteAllText(path, edit is null ? xml : edit(xml));
        return path;
    }

    [Fact]
    public async Task Watcher_task_is_registered_with_the_watcher_of_the_actual_install_folder()
    {
        var installDir = Path.Combine(_tempRoot, "My Apps & Tools", "Revifox");
        WriteTaskTemplate(installDir);
        string[]? called = null;
        string? command = null, taskFile = null;
        var env = CreateInstalledEnv() with
        {
            ProcessPath = Path.Combine(installDir, "Revifox.Engine.Host.exe"),
            TrustedInstallRoots = [installDir],
            RunSchtasks = args =>
            {
                called = [.. args];
                taskFile = args[4];
                command = System.Xml.Linq.XDocument.Load(taskFile).Descendants().Single(e => e.Name.LocalName == "Command").Value;
                return 0;
            },
        };

        var exit = await EngineHostRunner.RunAsync(["--register-watcher-task"], env, new StringWriter(), new StringWriter(), TestContext.Current.CancellationToken);

        Assert.Equal(EngineHostRunner.ExitOk, exit);
        Assert.Equal(["/Create", "/TN", @"\Revifox\RevifoxWatcher", "/XML", taskFile!, "/F"], called!);
        Assert.Equal(Path.Combine(installDir, "Revifox.Watcher.exe"), command);
        Assert.Equal(_engineDataDir, Path.GetDirectoryName(taskFile)); // admin-only, never %TEMP%
        Assert.False(File.Exists(taskFile));
    }

    [Fact]
    public async Task Watcher_task_registration_refuses_a_changed_template_extra_options_and_reports_failure()
    {
        var calls = 0;
        var env = CreateInstalledEnv() with { RunSchtasks = _ => { calls++; return 1; } };
        async Task<int> Run(params string[] args) => await EngineHostRunner.RunAsync(args, env, new StringWriter(), new StringWriter(), TestContext.Current.CancellationToken);

        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError, await Run("--register-watcher-task")); // no template

        WriteTaskTemplate(_trustedInstallDir, xml => xml.Replace("<Arguments>--installed</Arguments>", @"<Arguments>--db C:\x.db</Arguments>"));
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError, await Run("--register-watcher-task"));

        Assert.Equal(EngineHostRunner.ExitInvalidArguments, await Run("--register-watcher-task", "--xml", @"C:\x.xml"));
        Assert.Equal(0, calls);

        WriteTaskTemplate(_trustedInstallDir);
        Assert.Equal(EngineHostRunner.ExitSecurityOrRuntimeError, await Run("--register-watcher-task")); // schtasks said no
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Engine_host_refuses_to_run_from_a_folder_a_standard_user_could_change()
    {
        var env = CreateInstalledEnv() with { VerifyInstallDirectory = dir => "Standard users can change " + dir };
        var stderr = new StringWriter();

        var exit = await EngineHostRunner.RunAsync(["--uninstall-revert", "--dry-run"], env, new StringWriter(), stderr, TestContext.Current.CancellationToken);

        Assert.Equal(EngineHostRunner.ExitPortableRefused, exit);
        Assert.Contains("Standard users can change " + _trustedInstallDir, stderr.ToString(), StringComparison.Ordinal);
        Assert.NotNull(EngineHostEnvironment.Live().VerifyInstallDirectory);
    }

    [Fact]
    public async Task Engine_host_refuses_portable_paths_and_unapproved_commands()
    {
        var portableEnv = CreateInstalledEnv() with
        {
            ProcessPath = Path.Combine(_tempRoot, "Downloads", "Portable", "Revifox.Engine.Host.exe"),
        };

        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var portableExit = await EngineHostRunner.RunAsync(["--uninstall-revert", "--dry-run"], portableEnv, stdout, stderr, TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitPortableRefused, portableExit);

        // Installed path refuses arbitrary/unapproved verbs and live-mutation IPC flags (T18).
        var installedEnv = CreateInstalledEnv();
        foreach (var badArgs in new[]
        {
            new[] { "--exec", "cmd.exe" },
            new[] { "--set-registry", "HKLM\\Software\\Test" },
            new[] { "--disable-service", "WinDefend" },
            new[] { "--ipc-session", "--pipe", "p", "--user-sid", "S-1-5-18", "--session-id", "1", "--live" },
            new[] { "--ipc-session", "--pipe", "p", "--user-sid", "S-1-5-18", "--session-id", "1", "--no-dry-run" },
            new[] { "--uninstall-revert", "--apply" }, // missing --user-confirmed
            new[] { "--ipc-session", "--pipe", "p", "--user-sid", "S-1-5-18", "--session-id", "1", "--apply-optin", "on" },
            new[] { "--set-apply-optin", "on" },               // missing --user-confirmed
            new[] { "--set-apply-optin", "--user-confirmed" }, // missing on|off
        })
        {
            var err = new StringWriter();
            var rc = await EngineHostRunner.RunAsync(badArgs, installedEnv, new StringWriter(), err, TestContext.Current.CancellationToken);
            Assert.Equal(EngineHostRunner.ExitInvalidArguments, rc);
        }
    }

    [Fact]
    public async Task Engine_host_uninstall_revert_enforces_explicit_opt_in_and_reverts_journaled_changes()
    {
        var fake = new FakeSystemAdapter();
        fake.SeedRegistry("visual-effects.transparency", 1);
        var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };

        // Seed a verified applied change inside the authenticated admin journal.
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        using (var journal = adminDir.OpenAuthenticatedJournal())
        {
            var r = journal.Plan("batch-1", 0, "disable-transparency", 0, op, Reversibility.Reversible, []);
            var orig = fake.Detect(op);
            journal.RecordOriginal(r.ChangeId, orig);
            journal.Transition(r.ChangeId, ChangeState.Applying);
            Assert.True(fake.Apply(op, MutationPrecondition.Expecting(orig)).IsOk);
            journal.Transition(r.ChangeId, ChangeState.Applied);
            journal.Transition(r.ChangeId, ChangeState.Verified);
        }
        Assert.Equal(Vocabulary.Dword(0), fake.Detect(op).Value);

        var env = CreateInstalledEnv(adapter: fake, targets: fake);

        // 1. Dry-run preview must NOT mutate the system.
        var outDry = new StringWriter();
        var rcDry = await EngineHostRunner.RunAsync(["--uninstall-revert", "--dry-run", "--user-confirmed"], env, outDry, new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, rcDry);
        Assert.Equal(Vocabulary.Dword(0), fake.Detect(op).Value);

        // 2. Live apply WITH explicit --user-confirmed reverts the journaled change cleanly and writes audit record.
        var outLive = new StringWriter();
        var rcLive = await EngineHostRunner.RunAsync(["--uninstall-revert", "--apply", "--user-confirmed"], env, outLive, new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, rcLive);
        Assert.Equal(Vocabulary.Dword(1), fake.Detect(op).Value);

        var auditPath = Path.Combine(_engineDataDir, EngineHostRunner.UninstallRevertAuditFileName);
        Assert.True(File.Exists(auditPath));
        var auditText = File.ReadAllText(auditPath);
        Assert.Contains("\"executedLive\": true", auditText);
        Assert.Contains("\"allRevertedCleanly\": true", auditText);
    }

    [Fact]
    public async Task Engine_host_ipc_session_serves_authenticated_dry_run_status_and_exits()
    {
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var pipeName = "revifox-host-ipc-" + Guid.NewGuid().ToString("N");
        var appExe = Path.Combine(_trustedInstallDir, "Revifox.App.exe");

        var env = CreateInstalledEnv(
            verifier: new AlwaysSignedForTest(),
            identities: new FixedIdentity(new CallerIdentity(4242, me, sessionId, appExe)));

        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var hostTask = EngineHostRunner.RunAsync(
            ["--ipc-session", "--pipe", pipeName, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"],
            env,
            stdout,
            stderr,
            TestContext.Current.CancellationToken);

        // Connect as client and request status over the real named pipe.
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
        using (var client = await IpcClientSession.ConnectAsync(pipe, TestContext.Current.CancellationToken))
        {
            var status = await client.GetStatusAsync(null, TestContext.Current.CancellationToken);
            Assert.True(status.DryRun);
        }

        var exitCode = await hostTask.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, exitCode);
        Assert.Contains("ipc-ended: SessionEnded", stdout.ToString());
        Assert.Contains("apply-mode: dry-run (apply opt-in off)", stdout.ToString());
    }

    // ------------------------------------------------------------ live apply opt-in (engine-side only)

    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
    private const string Fv = "11-26H2";
    private static readonly PcProfile UnmanagedPro = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    private string OptInPath => Path.Combine(_engineDataDir, EngineHostRunner.ApplyOptInFileName);

    private async Task<(int Rc, string Out, string Err)> HostAsync(params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var rc = await EngineHostRunner.RunAsync(args, CreateInstalledEnv(), o, e, TestContext.Current.CancellationToken);
        return (rc, o.ToString(), e.ToString());
    }

    private static CatalogEntry RegEntry(string id, ValidationStatus status)
    {
        var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var undoOp = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 };
        return new CatalogEntry
        {
            Id = id,
            Title = "Live gate entry " + id,
            Explanation = "Live gate test entry.",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft,
            OemRole = OemRole.None,
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = Fv, Build = 26300 }],
            Operations = [op, undoOp],
            Detect = [op],
            Apply = [op],
            Verify = [op],
            Undo = [undoOp],
            Compatibility = new Compatibility
            {
                FeatureVersions = [Fv, "11-24H2", "11-25H2"],
                Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education],
                Architectures = [CpuArchitecture.X64],
            },
            Validation = [new ValidationRecord { FeatureVersion = Fv, Status = status, Editions = [WindowsEdition.Pro] }],
        };
    }

    private static readonly CatalogEntry[] GateEntries =
        [RegEntry("live-devpc-entry", ValidationStatus.DevPcValidated), RegEntry("live-faketested-entry", ValidationStatus.FakeTested)];

    /// <summary>Pins a test root key in the admin trust config and stores a signed, accepted catalog in the verified store.</summary>
    private async Task SeedVerifiedCatalogAsync()
    {
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        File.WriteAllText(Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName), JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        var keyList = CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, T0.AddHours(-1).ToUnixTimeSeconds(), T0.AddDays(7).ToUnixTimeSeconds());
        var cat = new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 2, Entries = GateEntries };
        var catBytes = System.Text.Encoding.UTF8.GetBytes(CatalogJson.Serialize(cat));
        var manifest = CatalogSigner.SignManifest(catPriv, catBytes);
        var revocations = CatalogSigner.SignRevocations(catPriv, 1, []);
        var ts = CatalogSigner.SignTimestamp(catPriv, manifest, 1, T0.ToUnixTimeSeconds(), T0.AddDays(3).ToUnixTimeSeconds());
        var bundle = new CatalogBundle(keyList, manifest, ts, revocations, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catBytes });
        var store = new CatalogStore(new DiskCatalogDirectory(_catalogDir), "1.0.0", Convert.FromHexString(rootPubHex));
        var up = await new CatalogUpdateClient(store, new FixedCatalogTransport(bundle), () => T0).CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.Updated, up.Outcome);
    }

    private void SeedBundledCatalog()
    {
        var dir = Path.Combine(_trustedInstallDir, "catalog", "entries");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "bundled.json"), CatalogJson.Serialize(new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 1, Entries = GateEntries,
        }));
    }

    /// <summary>Pins a test root and ships, in the install directory, the bundle a release would: assembled from the repository's entries, no timestamp.</summary>
    private void ShipSignedBundle(DateTimeOffset keyListExpires)
    {
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        File.WriteAllText(Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName), JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            RootPublicKeyHex = rootPubHex,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        var repo = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(repo!.FullName, "Revifox.sln"))) repo = repo.Parent;
        var catalog = CatalogSigner.Assemble(Path.Combine(repo.FullName, "catalog", "entries"), 1);

        var dir = Path.Combine(_trustedInstallDir, EngineHostRunner.ShippedBundleSubfolder);
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, CatalogFiles.KeyList),
            CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, T0.AddHours(-1).ToUnixTimeSeconds(), keyListExpires.ToUnixTimeSeconds()));
        File.WriteAllBytes(Path.Combine(dir, CatalogFiles.Manifest), CatalogSigner.SignManifest(catPriv, catalog));
        File.WriteAllBytes(Path.Combine(dir, Manifest.CatalogArtifactName), catalog);
    }

    private (ActiveCatalog Active, string Log) LoadAt(DateTimeOffset now)
    {
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        var log = new StringWriter();
        var active = EngineHostRunner.LoadActiveCatalog(_trustedInstallDir, CreateInstalledEnv() with { Clock = () => now },
            EngineHostTrustConfig.LoadFromAdminDirectory(adminDir), log);
        return (active, log.ToString());
    }

    [Fact]
    public void A_clean_install_verifies_and_stores_the_shipped_signed_catalog()
    {
        Directory.Delete(_catalogDir);
        ShipSignedBundle(keyListExpires: T0.AddDays(7));

        var (active, log) = LoadAt(T0);

        Assert.Equal(CatalogProvenance.VerifiedCatalogStore, active.Provenance);
        Assert.NotNull(active.Catalog.Find("set-ac-display-timeout-15m"));
        Assert.Contains("catalog-seed: Accepted", log);
        // Kept for later sessions, even after the key list expires.
        Assert.Equal(CatalogProvenance.VerifiedCatalogStore, LoadAt(T0.AddDays(30)).Active.Provenance);
    }

    [Fact]
    public void A_shipped_catalog_that_does_not_verify_leaves_the_install_in_dry_run()
    {
        ShipSignedBundle(keyListExpires: T0.AddMinutes(-1));

        var (active, log) = LoadAt(T0);

        Assert.Equal(CatalogProvenance.BundledEntries, active.Provenance);
        Assert.Contains("catalog-seed: Rejected reason=KeyListExpired stored=False", log);
    }

    [Fact]
    public void The_shipped_catalog_never_overwrites_a_tampered_store()
    {
        ShipSignedBundle(keyListExpires: T0.AddDays(7));
        Assert.Equal(CatalogProvenance.VerifiedCatalogStore, LoadAt(T0).Active.Provenance);
        File.AppendAllText(Path.Combine(_catalogDir, CatalogStore.Current, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName), " ");

        var (active, log) = LoadAt(T0);

        Assert.Equal(CatalogProvenance.FailedClosed, active.Provenance);
        Assert.DoesNotContain("catalog-seed", log);
    }

    /// <summary>
    /// The real upgrade: the slot a signed 1.0.0 install stores (production signature), then this build's lint and shipped catalog.
    /// 1.0.0's catalog fails the newer lint rules; failing closed on it would leave an upgraded PC unable to apply or undo anything.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_catalog_stored_by_1_0_0_is_replaced_by_the_shipped_one_unless_it_was_tampered_with(bool tamper)
    {
        var repo = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(repo!.FullName, "Revifox.sln"))) repo = repo.Parent;
        var current = Path.Combine(_catalogDir, CatalogStore.Current);
        Directory.CreateDirectory(current);
        foreach (var f in Directory.GetFiles(Path.Combine(repo.FullName, "tests", "Revifox.Security.Tests", "Fixtures", "catalog-1.0.0")))
            File.Copy(f, Path.Combine(current, Path.GetFileName(f)));
        if (tamper) File.AppendAllText(Path.Combine(current, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName), " ");
        var shipped = Path.Combine(_trustedInstallDir, EngineHostRunner.ShippedBundleSubfolder);
        Directory.CreateDirectory(shipped);
        foreach (var f in Directory.GetFiles(Path.Combine(repo.FullName, "catalog", "signed")))
            File.Copy(f, Path.Combine(shipped, Path.GetFileName(f)));
        var log = new StringWriter();
        var now = DateTimeOffset.FromUnixTimeSeconds(1_796_400_000); // after the fixture was accepted, inside both key lists' validity

        var active = EngineHostRunner.LoadActiveCatalog(_trustedInstallDir, CreateInstalledEnv() with { EngineVersion = "1.0.1", Clock = () => now },
            new EngineHostTrustConfig { RootPublicKeyHex = EngineHostTrustConfig.ProductionRootPublicKeyHex }, log);

        Assert.Equal(tamper ? CatalogProvenance.FailedClosed : CatalogProvenance.VerifiedCatalogStore, active.Provenance);
        Assert.Equal(!tamper, log.ToString().Contains("catalog-upgrade: Accepted") && log.ToString().Contains("from=1 to=2"));
    }

    /// <summary>
    /// The host's own decision chain (flag file -> catalog provenance -> DecideApplyMode -> engine settings, as WindowsEngineFactory maps it),
    /// wired to the in-memory FAKE adapter instead of the real Windows one. Nothing real is touched.
    /// </summary>
    private (RequestHandler Handler, bool Live, ChangeJournal Journal) GateRig(FakeSystemAdapter fake)
    {
        var env = CreateInstalledEnv() with { Clock = () => T0 };
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        var active = EngineHostRunner.LoadActiveCatalog(_trustedInstallDir, env, EngineHostTrustConfig.LoadFromAdminDirectory(adminDir), new StringWriter());
        var (live, _) = EngineHostRunner.DecideApplyMode(EngineHostRunner.ReadApplyOptIn(adminDir), active.Provenance);
        var journal = adminDir.OpenAuthenticatedJournal();
        var settings = new EngineIpcSettings { FeatureVersion = Fv, Pc = UnmanagedPro, DryRun = !live, ExplicitOptIn = live };
        return (new RequestHandler(journal, fake, fake, new Preflight(new Space(), new Battery()), active.Catalog, settings), live, journal);
    }

    private static ApplyBatchBody Batch(string id, string entry, bool approved = true) =>
        new() { BatchId = id, EntryIds = [entry], ApprovedEntryIds = approved ? [entry] : [], Parameters = [] };

    private static readonly SetRegistryValue TransparencyOff = new() { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };

    [Fact]
    public async Task Set_apply_optin_refuses_without_user_confirmed_and_writes_then_clears_the_flag_atomically()
    {
        foreach (var bad in new[] { new[] { "--set-apply-optin", "on" }, new[] { "--set-apply-optin", "off" }, new[] { "--set-apply-optin" },
                     new[] { "--set-apply-optin", "yes", "--user-confirmed" }, new[] { "--set-apply-optin", "on", "off", "--user-confirmed" },
                     new[] { "--set-apply-optin", "on", "--user-confirmed", "--user-confirmed" }, new[] { "--set-apply-optin", "on", "--user-confirmed", "--path", @"C:\x" } })
        {
            var (rc, _, err) = await HostAsync(bad);
            Assert.Equal(EngineHostRunner.ExitInvalidArguments, rc);
            Assert.Contains("Refused", err);
            Assert.False(File.Exists(OptInPath));
        }

        var on = await HostAsync("--set-apply-optin", "on", "--user-confirmed");
        Assert.Equal((EngineHostRunner.ExitOk, "apply-optin: on"), (on.Rc, on.Out.Trim()));
        Assert.True(File.Exists(OptInPath));
        Assert.False(File.Exists(OptInPath + ".tmp"));
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        Assert.True(EngineHostRunner.ReadApplyOptIn(adminDir));

        // Idempotent re-set, then off removes the flag.
        Assert.Equal(EngineHostRunner.ExitOk, (await HostAsync("--set-apply-optin", "--user-confirmed", "on")).Rc);
        Assert.True(EngineHostRunner.ReadApplyOptIn(adminDir));
        var off = await HostAsync("--set-apply-optin", "off", "--user-confirmed");
        Assert.Equal((EngineHostRunner.ExitOk, "apply-optin: off"), (off.Rc, off.Out.Trim()));
        Assert.False(File.Exists(OptInPath));
        Assert.False(EngineHostRunner.ReadApplyOptIn(adminDir));
        Assert.Equal(EngineHostRunner.ExitOk, (await HostAsync("--set-apply-optin", "off", "--user-confirmed")).Rc);   // off when already off
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{\"enabled\":false,\"setUtc\":\"x\"}")]
    [InlineData("{\"enabled\":\"true\",\"setUtc\":\"x\"}")]
    [InlineData("{\"enabled\":true}")]
    [InlineData("{\"enabled\":true,\"setUtc\":\"x\",\"catalog\":\"any\"}")]
    [InlineData("true")]
    public void A_malformed_or_disabled_opt_in_flag_reads_as_off(string content)
    {
        File.WriteAllText(OptInPath, content);
        Assert.False(EngineHostRunner.ReadApplyOptIn(new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false)));
    }

    [Theory]
    [InlineData(false, CatalogProvenance.VerifiedCatalogStore, false, "dry-run (apply opt-in off)")]
    [InlineData(false, CatalogProvenance.BundledEntries, false, "dry-run (apply opt-in off)")]
    [InlineData(false, CatalogProvenance.FailedClosed, false, "dry-run (apply opt-in off)")]
    [InlineData(true, CatalogProvenance.BundledEntries, false, "dry-run (bundled catalog)")]
    [InlineData(true, CatalogProvenance.FailedClosed, false, "dry-run (catalog failed closed)")]
    [InlineData(true, CatalogProvenance.VerifiedCatalogStore, true, "live (apply opt-in on, verified catalog)")]
    public void Live_needs_both_the_opt_in_flag_and_a_verified_catalog(bool optIn, CatalogProvenance provenance, bool live, string reason) =>
        Assert.Equal((live, reason), EngineHostRunner.DecideApplyMode(optIn, provenance));

    [Fact]
    public async Task Opt_in_off_with_a_verified_catalog_only_plans_a_devpc_validated_entry()
    {
        await SeedVerifiedCatalogAsync();
        var fake = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var (handler, live, journal) = GateRig(fake);
        using var _ = journal;

        Assert.False(live);
        var reply = handler.ApplyBatch(Batch("off-1", "live-devpc-entry"), TestContext.Current.CancellationToken);
        Assert.True(reply.DryRun);
        Assert.Equal(WireDisposition.Planned, Assert.Single(reply.Entries).Disposition);
        Assert.Equal(0, fake.CallCount(AdapterCall.Apply));
        Assert.Equal(Vocabulary.Dword(1), fake.Detect(TransparencyOff).Value);
        Assert.True(handler.GetStatus(new GetStatusBody()).DryRun);
    }

    [Fact]
    public async Task Opt_in_on_with_a_bundled_catalog_stays_dry_run()
    {
        SeedBundledCatalog();
        Assert.Equal(EngineHostRunner.ExitOk, (await HostAsync("--set-apply-optin", "on", "--user-confirmed")).Rc);
        var fake = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var (handler, live, journal) = GateRig(fake);
        using var _ = journal;

        Assert.False(live);
        var reply = handler.ApplyBatch(Batch("bundled-1", "live-devpc-entry"), TestContext.Current.CancellationToken);
        Assert.True(reply.DryRun);
        Assert.Equal(WireDisposition.Planned, Assert.Single(reply.Entries).Disposition);
        Assert.Equal(0, fake.CallCount(AdapterCall.Apply));
        Assert.True(handler.GetStatus(new GetStatusBody()).DryRun);
    }

    [Fact]
    public async Task Opt_in_on_with_a_failed_closed_catalog_stays_dry_run_and_serves_nothing()
    {
        await SeedVerifiedCatalogAsync();
        SeedBundledCatalog();
        File.AppendAllText(Path.Combine(_catalogDir, CatalogStore.Current, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName), " ");
        Assert.Equal(EngineHostRunner.ExitOk, (await HostAsync("--set-apply-optin", "on", "--user-confirmed")).Rc);
        var fake = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var (handler, live, journal) = GateRig(fake);
        using var _ = journal;

        Assert.False(live);
        Assert.Equal(ErrorCode.UnknownEntry, Assert.Throws<RequestRejectedException>(() => handler.ApplyBatch(Batch("fc-1", "live-devpc-entry"), TestContext.Current.CancellationToken)).Code);
        Assert.Equal(0, fake.CallCount(AdapterCall.Apply));
        Assert.True(handler.GetStatus(new GetStatusBody()).DryRun);
    }

    [Fact]
    public async Task Opt_in_on_with_a_verified_catalog_executes_only_what_every_gate_allows_and_undo_restores_it()
    {
        await SeedVerifiedCatalogAsync();
        Assert.Equal(EngineHostRunner.ExitOk, (await HostAsync("--set-apply-optin", "on", "--user-confirmed")).Rc);
        var fake = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var (handler, live, journal) = GateRig(fake);
        using var _ = journal;
        var ct = TestContext.Current.CancellationToken;

        Assert.True(live);
        Assert.False(handler.GetStatus(new GetStatusBody()).DryRun);

        // PlanBatch inside the live session: forced dry-run, nothing applied, only NotApplied rows.
        var plan = handler.PlanBatch(Batch("plan-1", "live-devpc-entry"), ct);
        Assert.True(plan.DryRun);
        Assert.Equal(WireDisposition.Planned, Assert.Single(plan.Entries).Disposition);
        Assert.Equal(0, fake.CallCount(AdapterCall.Apply));
        Assert.All(journal.Changes("plan-1"), r => Assert.Equal(ChangeState.NotApplied, r.State));

        static EntryDigest Digest(ApplyBatchReply plan)
        {
            var entry = Assert.Single(plan.Entries);
            return new EntryDigest { EntryId = entry.EntryId, Digest = entry.Digest! };
        }

        // NeedsOk without the user's approval: skipped.
        Assert.Equal(WireDisposition.Skipped, Assert.Single(handler.ApplyBatch(Batch("unapproved-1", "live-devpc-entry", approved: false) with { PreviewDigests = [Digest(plan)] }, ct).Entries).Disposition);
        Assert.Equal(0, fake.CallCount(AdapterCall.Apply));

        // Reversible but without a real test record: skipped until the user accepts the warning, even in a live session.
        var unaccepted = Assert.Single(handler.ApplyBatch(Batch("faketested-1", "live-faketested-entry") with { PreviewDigests = [Digest(handler.PlanBatch(Batch("fake-plan", "live-faketested-entry"), ct))] }, ct).Entries);
        Assert.Equal(WireDisposition.Skipped, unaccepted.Disposition);
        Assert.True(unaccepted.Untested);
        Assert.Equal(0, fake.CallCount(AdapterCall.Apply));

        // DevPcValidated + approved: executes on the FAKE adapter, reports the engine's tier/reversibility, and undo restores it.
        var applied = handler.ApplyBatch(Batch("live-1", "live-devpc-entry") with { PreviewDigests = [Digest(plan)] }, ct);
        Assert.False(applied.DryRun);
        var entry = Assert.Single(applied.Entries);
        Assert.Equal(WireDisposition.Executed, entry.Disposition);
        Assert.Equal((WireTier.NeedsOk, WireReversibility.Reversible), (entry.Tier, entry.Reversibility));
        Assert.Equal(Vocabulary.Dword(0), fake.Detect(TransparencyOff).Value);

        var undo = handler.UndoChange(new UndoChangeBody { ChangeId = Assert.Single(entry.Changes).ChangeId!, RestoreAnyway = false }, ct);
        Assert.Equal(WireUndoVerdict.Restore, undo.Verdict);
        Assert.False(undo.DryRun);
        Assert.Equal(Vocabulary.Dword(1), fake.Detect(TransparencyOff).Value);
    }

    [Fact]
    public async Task Engine_host_ipc_session_logs_the_effective_mode_and_status_reports_it()
    {
        // Bundled catalog + opt-in on: the real host session stays dry-run (only GetStatus is sent: nothing is applied).
        SeedBundledCatalog();
        Assert.Equal(EngineHostRunner.ExitOk, (await HostAsync("--set-apply-optin", "on", "--user-confirmed")).Rc);
        var (bundledOut, bundledStatus) = await StatusOverRealPipeAsync();
        Assert.Contains("source=BundledEntries", bundledOut);
        Assert.Contains("apply-mode: dry-run (bundled catalog)", bundledOut);
        Assert.True(bundledStatus);

        // Verified catalog + opt-in on: live. Still only GetStatus: the real host uses the real adapter, so no apply is ever sent here.
        await SeedVerifiedCatalogAsync();
        var (verifiedOut, verifiedStatus) = await StatusOverRealPipeAsync();
        Assert.Contains("source=VerifiedCatalogStore", verifiedOut);
        Assert.Contains("apply-mode: live (apply opt-in on, verified catalog)", verifiedOut);
        Assert.False(verifiedStatus);
    }

    private async Task<(string Stdout, bool StatusDryRun)> StatusOverRealPipeAsync()
    {
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var pipeName = "revifox-host-mode-" + Guid.NewGuid().ToString("N");
        var env = CreateInstalledEnv(
            verifier: new AlwaysSignedForTest(),
            identities: new FixedIdentity(new CallerIdentity(4242, me, sessionId, Path.Combine(_trustedInstallDir, "Revifox.App.exe")))) with { Clock = () => T0 };
        var stdout = new StringWriter();
        var hostTask = EngineHostRunner.RunAsync(
            ["--ipc-session", "--pipe", pipeName, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"],
            env, stdout, new StringWriter(), TestContext.Current.CancellationToken);

        bool dryRun;
        using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
            using var client = await IpcClientSession.ConnectAsync(pipe, TestContext.Current.CancellationToken);
            dryRun = (await client.GetStatusAsync(null, TestContext.Current.CancellationToken)).DryRun;
        }
        Assert.Equal(EngineHostRunner.ExitOk, await hostTask.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        return (stdout.ToString(), dryRun);
    }

    private sealed class Space : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Battery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    [Fact]
    public async Task Engine_host_update_recover_and_apply_staged_preserve_dry_run_and_version_binding()
    {
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (relPriv, relPubHex) = CatalogSigner.GenerateKeyPair();
        var rootPubBytes = Convert.FromHexString(rootPubHex);

        // Store test root key in admin-only trust-config.json (never via CLI).
        var trustJson = JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        File.WriteAllText(Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName), trustJson);

        var msiBytes = "REAL-TEST-MSI-1.1.0"u8.ToArray();
        var sha = Convert.ToHexString(SHA256.HashData(msiBytes));
        var now = DateTimeOffset.UtcNow;
        var keyList = CatalogSigner.SignKeyList(rootPriv, relPubHex, 1, now.AddHours(-1).ToUnixTimeSeconds(), now.AddDays(30).ToUnixTimeSeconds());
        var manifestBytes = AppManifestCodec.SignManifest(relPriv, new AppUpdateManifest
        {
            Version = "1.1.0",
            MonotonicVersion = 2,
            DownloadUrl = "https://updates.example.invalid/Revifox-1.1.0-x64.msi",
            InstallerFileName = "Revifox-1.1.0-x64.msi",
            InstallerSha256 = sha,
            InstallerSizeBytes = msiBytes.Length,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        });

        var fakeInspector = new FixedMsiInspector("1.1.0", AppUpdateManager.DefaultUpgradeCode);
        var manager = new AppUpdateManager(_updatesDir, new AlwaysSignedForTest(), rootPubBytes, fakeInspector, AppUpdateManager.DefaultUpgradeCode, enforceAdminAcl: false);
        var staged = await manager.StageVerifiedUpdateAsync(
            new AppUpdateManifestBundle(keyList, manifestBytes),
            new FixedBytesTransport(msiBytes),
            "1.0.0",
            1,
            nowUtc: now,
            ct: TestContext.Current.CancellationToken);
        Assert.Equal(UpdateOutcome.StagedAndVerified, staged.Outcome);

        var runner = new CountingRunner();
        var env = CreateInstalledEnv(verifier: new AlwaysSignedForTest(), msiInspector: fakeInspector, installerRunner: runner);

        // 1. Default --update-apply-staged stays strictly dry-run (runner not executed).
        var outDry = new StringWriter();
        var rcDry = await EngineHostRunner.RunAsync(["--update-apply-staged"], env, outDry, new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, rcDry);
        Assert.Contains("DryRunVerified", outDry.ToString());
        Assert.Equal(0, runner.Calls);

        // 2. Explicit --apply --explicit-opt-in executes the verified installer once.
        var outApply = new StringWriter();
        var rcApply = await EngineHostRunner.RunAsync(["--update-apply-staged", "--apply", "--explicit-opt-in"], env, outApply, new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, rcApply);
        Assert.Contains("Applied", outApply.ToString());
        Assert.Equal(1, runner.Calls);

        // 3. --update-recover runs cleanly via packaged host entry point.
        var outRec = new StringWriter();
        var rcRec = await EngineHostRunner.RunAsync(["--update-recover", "--installed-version", "1.1.0", "--installed-monotonic", "2"], env, outRec, new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, rcRec);
        Assert.Contains("preserved=True", outRec.ToString());
    }

    [Fact]
    public async Task Engine_host_loads_verified_catalog_updates_serves_last_good_offline_and_preserves_gates()
    {
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        var (roguePriv, _) = CatalogSigner.GenerateKeyPair();
        var rootPubBytes = Convert.FromHexString(rootPubHex);

        // Configure pinned root key inside admin-only trust-config.json.
        var trustJson = JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        File.WriteAllText(Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName), trustJson);

        var t0 = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var keyList = CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, t0.AddHours(-1).ToUnixTimeSeconds(), t0.AddDays(7).ToUnixTimeSeconds());

        CatalogEntry MakeEntry(string id)
        {
            var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
            var undoOp = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 };
            return new CatalogEntry
            {
                Id = id,
                Title = "Verified update entry " + id,
                Explanation = "Verified catalog test entry.",
                Tier = Tier.NeedsOk,
                Reversibility = Reversibility.Reversible,
                TargetPublisher = TargetPublisher.Microsoft,
                OemRole = OemRole.None,
                DependencyChecks = [],
                TestedOn = [],
                Operations = [op, undoOp],
                Detect = [op],
                Apply = [op],
                Verify = [op],
                Undo = [undoOp],
                Compatibility = new Compatibility
                {
                    FeatureVersions = ["11-26H2", "11-24H2", "11-25H2", "10-22H2"],
                    Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education],
                    Architectures = [CpuArchitecture.X64],
                },
                Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.FakeTested }],
            };
        }

        // 1. Seed a verified v2 catalog update (with one active entry + one revoked entry) via CatalogUpdateClient.
        var catV2 = new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 2,
            Entries = [MakeEntry("verified-v2-entry"), MakeEntry("revoked-v2-entry")],
        };
        var catV2Bytes = System.Text.Encoding.UTF8.GetBytes(CatalogJson.Serialize(catV2));
        var manifestV2 = CatalogSigner.SignManifest(catPriv, catV2Bytes);
        var revocationsV1 = CatalogSigner.SignRevocations(catPriv, 1, [new RevocationEntry { EntryId = "revoked-v2-entry", Reason = RevocationReason.Broken, Action = RevocationAction.StopOffering }]);
        var tsV2 = CatalogSigner.SignTimestamp(catPriv, manifestV2, 1, t0.ToUnixTimeSeconds(), t0.AddDays(3).ToUnixTimeSeconds());
        var bundleV2 = new CatalogBundle(keyList, manifestV2, tsV2, revocationsV1, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catV2Bytes });

        var store = new CatalogStore(new DiskCatalogDirectory(_catalogDir), "1.0.0", rootPubBytes);
        var client = new CatalogUpdateClient(store, new FixedCatalogTransport(bundleV2), () => t0);
        var upRes = await client.CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.Updated, upRes.Outcome);
        Assert.Equal(2, upRes.ActiveCatalogVersion);

        // 2. Reject a rogue-signed v3 and an incompatible MinEngineVersion v3 — last good v2 must remain active.
        var catV3Bad = catV2 with { Version = 3, MinEngineVersion = "9.9.9", Entries = [MakeEntry("incompatible-v3-entry")] };
        var catV3BadBytes = System.Text.Encoding.UTF8.GetBytes(CatalogJson.Serialize(catV3Bad));
        var manifestV3Incompat = CatalogSigner.SignManifest(catPriv, catV3BadBytes);
        var bundleIncompat = new CatalogBundle(keyList, manifestV3Incompat, null, revocationsV1, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catV3BadBytes });
        var incompatRes = await new CatalogUpdateClient(store, new FixedCatalogTransport(bundleIncompat), () => t0).CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.RejectedKeptLastGood, incompatRes.Outcome);
        Assert.Equal(2, incompatRes.ActiveCatalogVersion);

        var rogueManifest = CatalogSigner.SignManifest(roguePriv, catV3BadBytes);
        var rogueBundle = new CatalogBundle(keyList, rogueManifest, null, revocationsV1, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catV3BadBytes });
        var rogueRes = await new CatalogUpdateClient(store, new FixedCatalogTransport(rogueBundle), () => t0).CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.RejectedKeptLastGood, rogueRes.Outcome);
        Assert.Equal(2, rogueRes.ActiveCatalogVersion);

        // 3. Offline check AFTER key-list and timestamp expiry: keeps last good v2 with FreshnessUnconfirmedWarning.
        var tOffline = t0.AddDays(30);
        var offlineRes = await new CatalogUpdateClient(store, new OfflineCatalogTransport(), () => tOffline).CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.OfflineKeptLastGood, offlineRes.Outcome);
        Assert.True(offlineRes.FreshnessUnconfirmedWarning);
        Assert.Equal(2, offlineRes.ActiveCatalogVersion);

        // 4. EngineHostRunner --ipc-session loads v2 OFFLINE (at tOffline!), serves verified-v2-entry in strict dry-run,
        //    and refuses revoked-v2-entry as UnknownEntry!
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var pipeName = "revifox-host-catv2-" + Guid.NewGuid().ToString("N");
        var appExe = Path.Combine(_trustedInstallDir, "Revifox.App.exe");

        var env = CreateInstalledEnv(
            verifier: new AlwaysSignedForTest(),
            identities: new FixedIdentity(new CallerIdentity(4242, me, sessionId, appExe))) with
        {
            Clock = () => tOffline,
        };

        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var hostTask = EngineHostRunner.RunAsync(
            ["--ipc-session", "--pipe", pipeName, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"],
            env,
            stdout,
            stderr,
            TestContext.Current.CancellationToken);

        using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
            using var ipc = await IpcClientSession.ConnectAsync(pipe, TestContext.Current.CancellationToken);

            // Verified v2 entry is recognized and planned in strict dry-run.
            var plan = await ipc.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "cat-v2-check",
                EntryIds = ["verified-v2-entry"],
                ApprovedEntryIds = ["verified-v2-entry"],
                Parameters = [],
            }, TestContext.Current.CancellationToken);
            Assert.True(plan.DryRun);
            Assert.Single(plan.Entries);
            Assert.Equal("verified-v2-entry", plan.Entries[0].EntryId);

            // Revoked v2 entry is excluded and rejected as UnknownEntry.
            var revEx = await Assert.ThrowsAsync<IpcClientException>(() => ipc.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "cat-v2-revoked",
                EntryIds = ["revoked-v2-entry"],
                ApprovedEntryIds = ["revoked-v2-entry"],
                Parameters = [],
            }, TestContext.Current.CancellationToken));
            Assert.Equal(ErrorCode.UnknownEntry, revEx.Code);
        }

        Assert.Equal(EngineHostRunner.ExitOk, await hostTask.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.Contains("source=VerifiedCatalogStore version=2", stdout.ToString());
        Assert.Contains("freshnessUnconfirmed=True", stdout.ToString());

        // 5. Tampering the stored catalog fails closed (never silently falls back to unsigned bundled entries).
        var bundledDir = Path.Combine(_trustedInstallDir, "catalog", "entries");
        Directory.CreateDirectory(bundledDir);
        File.WriteAllText(Path.Combine(bundledDir, "bundled.json"), CatalogJson.Serialize(catV2 with { Version = 1, Entries = [MakeEntry("bundled-fallback-entry")] }));
        var currentCatalogArtifact = Path.Combine(_catalogDir, CatalogStore.Current, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName);
        File.AppendAllText(currentCatalogArtifact, " ");

        var tamperOut = new StringWriter();
        var trust = EngineHostTrustConfig.LoadFromAdminDirectory(new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false));
        var failedClosed = EngineHostRunner.LoadActiveCatalog(_trustedInstallDir, env, trust, tamperOut);
        Assert.Equal(CatalogProvenance.FailedClosed, failedClosed.Provenance);
        Assert.Null(failedClosed.Catalog.Find("bundled-fallback-entry"));
        Assert.Null(failedClosed.Catalog.Find("verified-v2-entry"));
        Assert.Contains("VerifiedCatalogStoreFailedClosed", tamperOut.ToString());
    }

    private sealed class FixedCatalogTransport(CatalogBundle bundle) : ICatalogUpdateTransport
    {
        public Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct) => Task.FromResult(bundle);
    }

    private sealed class OfflineCatalogTransport : ICatalogUpdateTransport
    {
        public Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct) =>
            Task.FromException<CatalogBundle>(new HttpRequestException("Offline test"));
    }

    private sealed class AlwaysSignedForTest : ISignatureVerifier
    {
        public bool IsSignedByUs(string imagePath) => true;
    }

    private sealed class FixedIdentity(CallerIdentity id) : ICallerIdentityProvider
    {
        public CallerIdentity? Identify(NamedPipeServerStream connected) => id;
    }

    private sealed class FixedMsiInspector(string version, string upgradeCode) : IMsiPackageInspector
    {
        public bool TryReadMetadata(string msiPath, out MsiPackageMetadata? metadata, out string error)
        {
            metadata = new MsiPackageMetadata(version, upgradeCode, "Revifox", version);
            error = "";
            return true;
        }
    }

    private sealed class FixedBytesTransport(byte[] bytes) : IAppUpdateTransport
    {
        public Task<byte[]> DownloadAsync(Uri httpsUri, long maxBytes, CancellationToken ct) => Task.FromResult(bytes);
    }

    private sealed class CountingRunner : IInstallerRunner
    {
        public int Calls { get; private set; }
        public int RunMsi(string verifiedAdminInstallerPath)
        {
            Calls++;
            return 0;
        }
    }
}
