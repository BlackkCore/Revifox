using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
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
using Xunit;

namespace Revifox.Security.Tests;

/// <summary>
/// Exact post-apply native StartupApproved state persistence, external-modification
/// Conflict preservation through actual WindowsSystemAdapter + RequestHandler, and catalog-independent
/// live IPC recovery when the forward catalog fails closed.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ExactStartupRecoveryIntegrationTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 6, 18, 0, 0, TimeSpan.Zero);
    private const string Fv = "11-25H2";
    private const string StartupTemplateId = "disable-discovered-startup-entry";
    private static readonly PcProfile UnmanagedPro = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    private readonly string _root;
    private readonly string _installDir;
    private readonly string _engineDataDir;
    private readonly string _catalogDir;
    private readonly string _updatesDir;

    public ExactStartupRecoveryIntegrationTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "revifox-int02-" + Guid.NewGuid().ToString("N"));
        _installDir = Path.Combine(_root, "Program Files", "Revifox");
        _engineDataDir = Path.Combine(_root, "ProgramData", "Revifox", "Engine");
        _catalogDir = Path.Combine(_root, "ProgramData", "Revifox", "Catalog");
        _updatesDir = Path.Combine(_root, "ProgramData", "Revifox", "Updates");
        Directory.CreateDirectory(_installDir);
        Directory.CreateDirectory(_engineDataDir);
        Directory.CreateDirectory(_catalogDir);
        Directory.CreateDirectory(_updatesDir);
        File.WriteAllBytes(Path.Combine(_installDir, "Revifox.Engine.Host.exe"), [0x4D, 0x5A]);
        File.WriteAllBytes(Path.Combine(_installDir, "Revifox.App.exe"), [0x4D, 0x5A]);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { /* best effort */ }
    }

    private sealed class InMemoryStartupRegBackend : IStartupRegistryBackend
    {
        private readonly Dictionary<string, Dictionary<string, string>> _runs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Dictionary<string, RawRegistryValue>> _approved = new(StringComparer.OrdinalIgnoreCase);
        public int Writes { get; private set; }

        private static string Key(StartupLocationSpec loc, bool approved) =>
            $"{loc.OwnerAccountKey}|{loc.HiveAndView}|{(approved ? loc.ApprovedSubKey : loc.RunSubKey)}";

        public void SeedRun(StartupLocationSpec loc, string name, string command)
        {
            var k = Key(loc, false);
            if (!_runs.TryGetValue(k, out var d)) _runs[k] = d = new(StringComparer.OrdinalIgnoreCase);
            d[name] = command;
        }

        public RawRegistryValue ReadApproved(StartupLocationSpec loc, string name) =>
            _approved.TryGetValue(Key(loc, true), out var d) && d.TryGetValue(name, out var v)
                ? v
                : new RawRegistryValue(false, RegistryValueKind.None, null);

        public IReadOnlyList<string> EnumerateRunValueNames(StartupLocationSpec loc, int maxValues) =>
            _runs.TryGetValue(Key(loc, false), out var d) ? d.Keys.Take(maxValues).ToArray() : [];

        public string? ReadRunCommand(StartupLocationSpec loc, string valueName) =>
            _runs.TryGetValue(Key(loc, false), out var d) && d.TryGetValue(valueName, out var cmd) ? cmd : null;

        public RawRegistryValue ReadApprovedRaw(StartupLocationSpec loc, string valueName) => ReadApproved(loc, valueName);

        public void WriteApprovedRaw(StartupLocationSpec loc, string valueName, RegistryValueKind kind, byte[] bytes)
        {
            Writes++;
            var k = Key(loc, true);
            if (!_approved.TryGetValue(k, out var d)) _approved[k] = d = new(StringComparer.OrdinalIgnoreCase);
            d[valueName] = new RawRegistryValue(true, kind, (byte[])bytes.Clone());
        }

        public void DeleteApprovedValue(StartupLocationSpec loc, string valueName)
        {
            Writes++;
            if (_approved.TryGetValue(Key(loc, true), out var d))
                d.Remove(valueName);
        }
    }

    private sealed class AlwaysSigned : ISignatureVerifier { public bool IsSignedByUs(string imagePath) => true; }
    private sealed class FixedCaller(CallerIdentity caller) : ICallerIdentityProvider { public CallerIdentity? Identify(NamedPipeServerStream connected) => caller; }
    private sealed class ClearPreflight : IPreflight { public PreflightResult Check(PreflightRequest request) => new(true, true, true, true, []); }
    private sealed class DisabledRestorePoint : IRestorePointBackend
    {
        public RestorePointStatus QueryStatus(long systemDriveTotalBytes) => new(SystemProtectionState.Disabled, false, 0, 0, "disabled");
        public bool TryEnableSystemProtection(out string error) { error = "disabled"; return false; }
        public (bool Succeeded, bool Hit24HourLimit, long SequenceNumber, string Error) CreateRestorePoint(string description) => (false, false, 0, "disabled");
    }
    private sealed class ApprovingGate(Func<DateTimeOffset> clock) : IProtectedConsentGate
    {
        public List<AuthorizedPlanV1> Plans { get; } = [];
        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct)
        {
            Plans.Add(plan);
            return ProtectedConsentReceipt.Approve(plan, clock());
        }
    }
    private sealed class FixedCatalogTransport(CatalogBundle bundle) : ICatalogUpdateTransport
    {
        public Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct) => Task.FromResult(bundle);
    }

    private static CatalogEntry StartupTemplate()
    {
        var op = new DisableStartupEntry { Entry = new EngineTargetId("discovered-run-entry"), State = EnabledState.Disabled };
        var undo = new DisableStartupEntry { Entry = new EngineTargetId("discovered-run-entry"), State = EnabledState.Enabled };
        return new CatalogEntry
        {
            Id = StartupTemplateId,
            Title = "Disable startup item",
            Explanation = "Startup template",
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

    private static CatalogEntry TransparencyEntry()
    {
        var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var undo = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 };
        return new CatalogEntry
        {
            Id = "int02-transparency",
            Title = "Transparency",
            Explanation = "Recovery test",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft,
            OemRole = OemRole.None,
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Startup_apply_preserves_native_bytes_on_noop_and_undo_preserves_external_raw_modification_as_conflict(bool alreadyDisabled)
    {
        const string userSid = "S-1-5-21-2000-2000-2000-1001";
        var reg = new InMemoryStartupRegBackend();
        Assert.True(StartupTargetToken.TryResolveLocation(RunScope.CurrentUser, userSid, out var loc, out _));
        reg.SeedRun(loc!, "BenignApp", @"C:\Program Files\Benign\app.exe --minimized");
        byte[] disabledBytes = [0x03, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
        if (alreadyDisabled)
            reg.WriteApprovedRaw(loc!, "BenignApp", RegistryValueKind.Binary, disabledBytes);
        var initialWrites = reg.Writes;

        var store = new WindowsStartupEntryStore(reg, targetUserSid: userSid, engineUserSid: userSid);
        var adapter = new WindowsSystemAdapter(startup: store, callerIsEngineUser: true);
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        using var journal = adminDir.OpenAuthenticatedJournal();
        var gate = new ApprovingGate(() => T0);
        var tx = 0;

        var handler = new RequestHandler(
            journal,
            adapter,
            adapter,
            new ClearPreflight(),
            new InMemoryEngineCatalog([StartupTemplate()]),
            new EngineIpcSettings
            {
                FeatureVersion = Fv,
                Pc = UnmanagedPro,
                DryRun = false,
                ExplicitOptIn = true,
                RequireProtectedConsent = true,
                ConsentGate = gate,
                ConnectionNonce = "nonce-int02-c3",
                RequesterSid = userSid,
                RequesterLogonId = "00000000000c3001",
                RequesterSessionId = 1,
                TargetAccountSid = userSid,
                ElevatedActorSid = userSid,
                ReleaseEpoch = 1,
                CatalogEpoch = 1,
                PolicyEpoch = 1,
                Clock = () => T0,
                NextTransactionId = () => $"tx-c3-{++tx}",
            },
            startup: new StartupBindingSource(store, userSid, userSid));

        var token = StartupTargetToken.For(RunScope.CurrentUser, "BenignApp");
        var plan = handler.PlanBatch(new ApplyBatchBody
        {
            BatchId = "plan-c3",
            EntryIds = [StartupTemplateId],
            ApprovedEntryIds = [],
            Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = token }],
        }, CancellationToken.None);
        var digest = Assert.Single(plan.Entries).Digest!;

        var apply = handler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "apply-c3",
            EntryIds = [StartupTemplateId],
            ApprovedEntryIds = [StartupTemplateId],
            Parameters = [],
            StartupTargets = [new StartupTarget { EntryId = StartupTemplateId, Token = token }],
            PreviewDigests = [new EntryDigest { EntryId = StartupTemplateId, Digest = digest }],
        }, CancellationToken.None);

        var changeId = Assert.Single(Assert.Single(apply.Entries).Changes).ChangeId!;
        var verifiedRow = journal.Get(changeId)!;
        if (alreadyDisabled)
        {
            Assert.Equal(ChangeState.NotApplied, verifiedRow.State);
            Assert.Equal(initialWrites, reg.Writes);
            Assert.Equal(disabledBytes, reg.ReadApproved(loc!, "BenignApp").Bytes);
            return;
        }

        Assert.Equal(initialWrites + 1, reg.Writes);
        Assert.Equal(ChangeState.Verified, verifiedRow.State);
        // C3: authenticated journal row MUST record byte-exact post-apply StartupApproved state!
        Assert.NotNull(verifiedRow.ObservedText);
        Assert.Contains(";raw=3:", verifiedRow.ObservedText, StringComparison.Ordinal);

        // Simulate an external tool / Task Manager rewriting StartupApproved with different disabled timestamp bytes!
        var externalBytes = new byte[] { 0x03, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44 };
        reg.WriteApprovedRaw(loc!, "BenignApp", RegistryValueKind.Binary, externalBytes);

        // Undo MUST compare against the recorded post-apply native bytes, detect Conflict, and preserve externalBytes!
        var undo = handler.UndoChange(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, CancellationToken.None);
        Assert.Equal(WireUndoVerdict.Conflict, undo.Verdict);
        Assert.False(undo.WorldChanged);
        Assert.Equal(ChangeState.Conflict, journal.Get(changeId)!.State);
        var afterExternal = reg.ReadApproved(loc!, "BenignApp");
        Assert.True(afterExternal.Exists);
        Assert.Equal(externalBytes, afterExternal.Bytes);
    }

    [Theory]
    [InlineData(false)] // original StartupApproved value absent
    [InlineData(true)]  // original StartupApproved value present with exact raw enabled bytes
    public void Interrupted_startup_apply_and_undo_reopen_authenticated_journal_and_restore_exact_bytes(bool hadOriginalBytes)
    {
        const string userSid = "S-1-5-21-2000-2000-2000-1009";
        byte[] originalEnabledBytes = [0x02, 0x00, 0x00, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        var reg = new InMemoryStartupRegBackend();
        Assert.True(StartupTargetToken.TryResolveLocation(RunScope.CurrentUser, userSid, out var loc, out _));
        reg.SeedRun(loc!, "BenignCrashApp", @"C:\Program Files\Benign\crashapp.exe");
        if (hadOriginalBytes)
            reg.WriteApprovedRaw(loc!, "BenignCrashApp", RegistryValueKind.Binary, originalEnabledBytes);

        var store = new WindowsStartupEntryStore(reg, targetUserSid: userSid, engineUserSid: userSid);
        var adapter = new WindowsSystemAdapter(startup: store, callerIsEngineUser: true);
        var adminDir = new AdminDataDirectory(Path.Combine(_root, "crash-recovery-" + (hadOriginalBytes ? "bytes" : "absent")), enforceAdminAcl: false);
        var token = StartupTargetToken.For(RunScope.CurrentUser, "BenignCrashApp");
        var op = new DisableStartupEntry { Entry = new EngineTargetId(StartupBinder.TargetIdFor(token)), State = EnabledState.Disabled };

        // 1. Interrupted Apply: simulate hard crash right after WindowsSystemAdapter wrote StartupApproved (before MarkApplied).
        using (var j1 = adminDir.OpenAuthenticatedJournal())
        {
            var kill = new DelegateKillPoint(p => { if (p is { Step: Step.Apply, Phase: Phase.After }) throw new SimulatedCrash(p); });
            Assert.Throws<SimulatedCrash>(() =>
                _ = new ChangeRunner(j1, adapter, kill).Run("b-crash-apply", [new ChangeSpec(StartupTemplateId, 0, op, Reversibility.Reversible)]));
        }

        // Cold reopen from disk with zero in-memory state and NO forward catalog -> reconcile interrupted Apply.
        string changeId;
        using (var j2 = adminDir.OpenAuthenticatedJournal())
        {
            var row = Assert.Single(j2.Changes());
            changeId = row.ChangeId;
            Assert.Equal(ChangeState.Applying, row.State);
            var rec = Recovery.RunClassified(j2, adapter);
            Assert.Equal(JournalRecoveryStatus.Recovered, rec.Status);
            Assert.Equal(ChangeState.Verified, j2.Get(changeId)!.State);

            // 2. Interrupted Undo: simulate hard crash right after WindowsSystemAdapter restored StartupApproved (before UndoWrite).
            var killUndo = new DelegateKillPoint(p => { if (p is { Step: Step.UndoWrite, Phase: Phase.Before }) throw new SimulatedCrash(p); });
            Assert.Throws<SimulatedCrash>(() =>
                _ = new UndoService(j2, adapter, killUndo).Undo(changeId, UndoOptions.Live));
        }

        // Cold reopen again from disk with NO forward catalog -> reconcile interrupted Undoing and verify byte-exact original!
        using (var j3 = adminDir.OpenAuthenticatedJournal())
        {
            Assert.Equal(ChangeState.Undoing, j3.Get(changeId)!.State);
            var rec = Recovery.RunClassified(j3, adapter);
            Assert.Equal(JournalRecoveryStatus.Recovered, rec.Status);
            Assert.Equal(ChangeState.Reverted, j3.Get(changeId)!.State);
        }

        var finalState = reg.ReadApproved(loc!, "BenignCrashApp");
        if (hadOriginalBytes)
        {
            Assert.True(finalState.Exists);
            Assert.Equal(originalEnabledBytes, finalState.Bytes);
        }
        else
        {
            Assert.False(finalState.Exists);
        }
    }

    private sealed class DelegateKillPoint(Action<KillPoint> onPoint) : IKillPoints
    {
        public void Reached(KillPoint point) => onPoint(point);
    }

    [Fact]
    public async Task Live_ipc_recovery_succeeds_with_protected_consent_even_after_forward_catalog_fails_closed()
    {
        var ct = TestContext.Current.CancellationToken;
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var appExe = Path.Combine(_installDir, "Revifox.App.exe");

        // 1. Seed a verified catalog + opt-in ON and apply a change over the real host IPC session.
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        File.WriteAllText(Path.Combine(_engineDataDir, EngineHostTrustConfig.FileName), JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        var keyList = CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, T0.AddHours(-1).ToUnixTimeSeconds(), T0.AddDays(7).ToUnixTimeSeconds());
        var cat = new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 4, Entries = [TransparencyEntry()] };
        var catBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(cat));
        var manifest = CatalogSigner.SignManifest(catPriv, catBytes);
        var revocations = CatalogSigner.SignRevocations(catPriv, 1, []);
        var ts = CatalogSigner.SignTimestamp(catPriv, manifest, 1, T0.ToUnixTimeSeconds(), T0.AddDays(3).ToUnixTimeSeconds());
        var bundle = new CatalogBundle(keyList, manifest, ts, revocations, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catBytes });
        var store = new CatalogStore(new DiskCatalogDirectory(_catalogDir), "1.0.0", Convert.FromHexString(rootPubHex));
        Assert.Equal(CatalogUpdateOutcome.Updated, (await new CatalogUpdateClient(store, new FixedCatalogTransport(bundle), () => T0)
            .CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: ct)).Outcome);

        var world = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var gate1 = new ApprovingGate(() => T0);
        EngineHostEnvironment MakeEnv(IProtectedConsentGate? gate) => new()
        {
            ProcessPath = Path.Combine(_installDir, "Revifox.Engine.Host.exe"),
            TrustedInstallRoots = [Path.Combine(_root, "Program Files")],
            EngineDataDirectory = _engineDataDir,
            CatalogDirectory = _catalogDir,
            UpdatesDirectory = _updatesDir,
            EnforceAdminAcl = false,
            VerifySelfSignature = false,
            RequireCommittedInstallAdmission = false,
            CreateSignatureVerifier = _ => new AlwaysSigned(),
            CallerIdentityProvider = new FixedCaller(new CallerIdentity(4242, me, sessionId, appExe, LogonId: "00000000000i5001")),
            CreateSystemAdapter = () => world,
            CreateTargetEnumerator = () => world,
            Preflight = new ClearPreflight(),
            RestorePointBackend = new DisabledRestorePoint(),
            ReadPcEnvironment = () => (Fv, UnmanagedPro),
            ReadPolicyInventory = () => HostPolicyFixture.Read(T0),
            ReleaseEpoch = 5,
            PolicyEpoch = 3,
            Clock = () => T0,
            ConsentGate = gate,
        };

        Assert.Equal(EngineHostRunner.ExitOk, await EngineHostRunner.RunAsync(["--set-apply-optin", "on", "--user-confirmed"], MakeEnv(null), new StringWriter(), new StringWriter(), ct));

        var pipe1 = "revifox-int02-apply-" + Guid.NewGuid().ToString("N");
        var host1 = EngineHostRunner.RunAsync(["--ipc-session", "--pipe", pipe1, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"], MakeEnv(gate1), new StringWriter(), new StringWriter(), ct);
        string changeId;
        using (var pipe = new NamedPipeClientStream(".", pipe1, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, ct);
            using var client = await IpcClientSession.ConnectAsync(pipe, ct);
            var plan = await client.PlanBatchAsync(new ApplyBatchBody { BatchId = "p1", EntryIds = ["int02-transparency"], ApprovedEntryIds = [], Parameters = [] }, ct);
            var apply = await client.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "a1",
                EntryIds = ["int02-transparency"],
                ApprovedEntryIds = ["int02-transparency"],
                Parameters = [],
                PreviewDigests = [new EntryDigest { EntryId = "int02-transparency", Digest = Assert.Single(plan.Entries).Digest! }],
            }, ct);
            changeId = Assert.Single(Assert.Single(apply.Entries).Changes).ChangeId!;
        }
        Assert.Equal(EngineHostRunner.ExitOk, await host1.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.Equal(Vocabulary.Dword(0), world.Detect(TransparencyEntry().Apply[0]).Value);

        // 2. Corrupt the verified catalog on disk -> next host session loads CatalogProvenance.FailedClosed!
        File.AppendAllText(Path.Combine(_catalogDir, CatalogStore.Current, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName), " ");

        // 3. Even with forward catalog FAILED CLOSED, live authorized UndoChange over IPC MUST succeed with protected consent,
        // while forward ApplyBatch stays strictly blocked!
        var gate2 = new ApprovingGate(() => T0);
        var pipe2 = "revifox-int02-recover-" + Guid.NewGuid().ToString("N");
        var out2 = new StringWriter();
        var host2 = EngineHostRunner.RunAsync(["--ipc-session", "--pipe", pipe2, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"], MakeEnv(gate2), out2, new StringWriter(), ct);
        using (var pipe = new NamedPipeClientStream(".", pipe2, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, ct);
            using var client = await IpcClientSession.ConnectAsync(pipe, ct);

            var status = await client.GetStatusAsync(null, ct);
            Assert.True(status.DryRun); // forward Apply is strictly dry-run / failed closed!

            var err = await Assert.ThrowsAsync<IpcClientException>(() => client.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "a2",
                EntryIds = ["int02-transparency"],
                ApprovedEntryIds = ["int02-transparency"],
                Parameters = [],
            }, ct));
            Assert.Equal(ErrorCode.CatalogRejected, err.Code);

            var undo = await client.UndoChangeAsync(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, ct);
            Assert.False(undo.DryRun);
            Assert.Equal(WireUndoVerdict.Restore, undo.Verdict);
            Assert.True(undo.WorldChanged);
        }
        Assert.Equal(EngineHostRunner.ExitOk, await host2.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.Contains("VerifiedCatalogStoreFailedClosed", out2.ToString());
        Assert.Single(gate2.Plans);
        Assert.Equal(AuthorizedPlanActionKind.UndoChange, gate2.Plans[0].ActionKind);
        Assert.Equal(Vocabulary.Dword(1), world.Detect(TransparencyEntry().Apply[0]).Value);
    }
}
