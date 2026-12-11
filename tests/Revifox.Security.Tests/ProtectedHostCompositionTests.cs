using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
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
using Revifox.Windows.Security;
using Xunit;

namespace Revifox.Security.Tests;

/// <summary>
/// Verifies the ACTUAL host factory and EngineHostRunner IPC composition
/// (EngineHostRunner -> WindowsEngineFactory -> NamedPipeIpcServer -> IpcSession -> RequestHandler -> Executor/UndoService -> ChangeJournal):
/// mandatory protected consent, fail-closed when consent or authenticated session context is unavailable,
/// real live connection/account/logon/session/epoch/ordered-operation bindings, and persisted transaction + decoder version in journal.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ProtectedHostCompositionTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 6, 17, 0, 0, TimeSpan.Zero);
    private const string Fv = "11-25H2";
    private static readonly PcProfile UnmanagedPro = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    private readonly string _root;
    private readonly string _installDir;
    private readonly string _engineDataDir;
    private readonly string _catalogDir;
    private readonly string _updatesDir;

    public ProtectedHostCompositionTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "revifox-int01-" + Guid.NewGuid().ToString("N"));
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

    private sealed class AlwaysSigned : ISignatureVerifier { public bool IsSignedByUs(string imagePath) => true; }
    private sealed class FixedCaller(CallerIdentity? caller) : ICallerIdentityProvider { public CallerIdentity? Identify(NamedPipeServerStream connected) => caller; }
    private sealed class ClearPreflight : IPreflight { public PreflightResult Check(PreflightRequest request) => new(true, true, true, true, []); }
    private sealed class DisabledRestorePoint : IRestorePointBackend
    {
        public RestorePointStatus QueryStatus(long systemDriveTotalBytes) => new(SystemProtectionState.Disabled, false, 0, 0, "disabled in test");
        public bool TryEnableSystemProtection(out string error) { error = "disabled in test"; return false; }
        public (bool Succeeded, bool Hit24HourLimit, long SequenceNumber, string Error) CreateRestorePoint(string description) => (false, false, 0, "disabled in test");
    }

    private sealed class RecordingConsentGate(bool approve, Func<DateTimeOffset> clock) : IProtectedConsentGate
    {
        public List<AuthorizedPlanV1> SeenPlans { get; } = [];
        public Action? OnPrompt { get; init; }
        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct)
        {
            SeenPlans.Add(plan);
            OnPrompt?.Invoke();
            return approve
                ? ProtectedConsentReceipt.Approve(plan, clock())
                : ProtectedConsentReceipt.Deny(plan, "User denied in test", clock());
        }
    }

    private static CatalogEntry TransparencyEntry()
    {
        var apply = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var undo = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 };
        return new CatalogEntry
        {
            Id = "int01-transparency",
            Title = "Transparency",
            Explanation = "Host composition test entry",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft,
            OemRole = OemRole.None,
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = Fv, Build = 26200 }],
            Operations = [apply, undo],
            Detect = [apply],
            Apply = [apply],
            Verify = [apply],
            Undo = [undo],
            Compatibility = new Compatibility { FeatureVersions = [Fv], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = Fv, Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
        };
    }

    private async Task<Action<bool>> SeedVerifiedCatalogAndOptInAsync(long catalogVersion = 7)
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
        var cat = new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = catalogVersion, Entries = [TransparencyEntry()] };
        var catBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(cat));
        var manifest = CatalogSigner.SignManifest(catPriv, catBytes);
        var revocations = CatalogSigner.SignRevocations(catPriv, 1, []);
        var ts = CatalogSigner.SignTimestamp(catPriv, manifest, 1, T0.ToUnixTimeSeconds(), T0.AddDays(3).ToUnixTimeSeconds());
        var bundle = new CatalogBundle(keyList, manifest, ts, revocations, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catBytes });
        var store = new CatalogStore(new DiskCatalogDirectory(_catalogDir), "1.0.0", Convert.FromHexString(rootPubHex));
        var up = await new CatalogUpdateClient(store, new FixedCatalogTransport(bundle), () => T0)
            .CheckAndUpdateAsync("https://updates.example.invalid/catalog/", ct: TestContext.Current.CancellationToken);
        Assert.Equal(CatalogUpdateOutcome.Updated, up.Outcome);

        var optInEnv = BaseEnv(adapter: null, caller: null, consentGate: null);
        var rc = await EngineHostRunner.RunAsync(["--set-apply-optin", "on", "--user-confirmed"], optInEnv, new StringWriter(), new StringWriter(), TestContext.Current.CancellationToken);
        Assert.Equal(EngineHostRunner.ExitOk, rc);

        return revoke =>
        {
            long revocationVersion = revoke ? 2 : 1;
            var nextCatalog = revoke ? cat : cat with { Version = cat.Version + 1 };
            var bytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(nextCatalog));
            var signedManifest = CatalogSigner.SignManifest(catPriv, bytes);
            var next = new CatalogBundle(keyList, signedManifest,
                CatalogSigner.SignTimestamp(catPriv, signedManifest, revocationVersion, T0.ToUnixTimeSeconds(), T0.AddDays(3).ToUnixTimeSeconds()),
                CatalogSigner.SignRevocations(catPriv, revocationVersion,
                    revoke ? [new RevocationEntry { EntryId = "int01-transparency", Reason = RevocationReason.Broken, Action = RevocationAction.StopOffering }] : []),
                new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = bytes });
            Assert.True(store.Update(next, T0).Swapped);
        };
    }

    private EngineHostEnvironment BaseEnv(
        FakeSystemAdapter? adapter,
        CallerIdentity? caller,
        IProtectedConsentGate? consentGate,
        Func<string>? nextTxId = null) => new()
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
        CallerIdentityProvider = new FixedCaller(caller),
        CreateSystemAdapter = adapter is null ? null : () => adapter,
        CreateTargetEnumerator = adapter is null ? null : () => adapter,
        Preflight = new ClearPreflight(),
        RestorePointBackend = new DisabledRestorePoint(),
        ReadPcEnvironment = () => (Fv, UnmanagedPro),
        ReadPolicyInventory = () => HostPolicyFixture.Read(T0),
        Clock = () => T0,
        ConsentGate = consentGate,
        ReleaseEpoch = 5,
        PolicyEpoch = 3,
        NextTransactionId = nextTxId,
    };

    private sealed class FixedCatalogTransport(CatalogBundle bundle) : ICatalogUpdateTransport
    {
        public Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct) => Task.FromResult(bundle);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Real_host_refuses_forward_consent_when_the_active_catalog_is_replaced_or_revoked(bool revoke)
    {
        var replace = await SeedVerifiedCatalogAndOptInAsync();
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var pipeName = "revifox-catalog-consent-" + Guid.NewGuid().ToString("N");
        var ct = TestContext.Current.CancellationToken;
        var world = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var gate = new RecordingConsentGate(true, () => T0) { OnPrompt = () => replace(revoke) };
        var env = BaseEnv(world, new CallerIdentity(4242, me, sessionId, Path.Combine(_installDir, "Revifox.App.exe"),
            LogonId: "00000000000cafe1"), gate, () => "tx-catalog-change");
        var host = EngineHostRunner.RunAsync(
            ["--ipc-session", "--pipe", pipeName, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"],
            env, new StringWriter(), new StringWriter(), ct);
        using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, ct);
            using var client = await IpcClientSession.ConnectAsync(pipe, ct);
            var request = new ApplyBatchBody
            {
                BatchId = "catalog-before-consent",
                EntryIds = ["int01-transparency"],
                ApprovedEntryIds = ["int01-transparency"],
                Parameters = [],
            };
            var entry = Assert.Single((await client.PlanBatchAsync(request, ct)).Entries);
            Assert.NotNull(entry.Digest);
            var rejected = await Assert.ThrowsAsync<IpcClientException>(() => client.ApplyBatchAsync(request with
            {
                BatchId = "catalog-after-consent",
                PreviewDigests = [new EntryDigest { EntryId = entry.EntryId, Digest = entry.Digest! }],
            }, ct));
            Assert.Equal(ErrorCode.PreviewChanged, rejected.Code);
            var preview = await Assert.ThrowsAsync<IpcClientException>(() => client.PlanBatchAsync(request with { BatchId = "catalog-stale-session" }, ct));
            Assert.Equal(ErrorCode.PreviewChanged, preview.Code);
        }
        Assert.Equal(EngineHostRunner.ExitOk, await host.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.Single(gate.SeenPlans);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
        using var journal = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false).OpenAuthenticatedJournal();
        Assert.False(journal.IsTransactionConsumed("tx-catalog-change", out _));
        Assert.Empty(journal.Changes("catalog-after-consent"));
    }

    [Fact]
    public async Task Real_host_ipc_session_fails_closed_without_consent_gate_and_without_authenticated_logon_context()
    {
        await SeedVerifiedCatalogAndOptInAsync(catalogVersion: 7);
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var appExe = Path.Combine(_installDir, "Revifox.App.exe");
        var ct = TestContext.Current.CancellationToken;

        // Case A: ConsentGate == null (production Live default) -> ApplyBatch fails closed with ConsentDenied and zero writes.
        var fakeA = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var pipeA = "revifox-int01-nogate-" + Guid.NewGuid().ToString("N");
        var envA = BaseEnv(fakeA, new CallerIdentity(4242, me, sessionId, appExe, LogonId: "00000000000abcde"), consentGate: null);
        var hostA = EngineHostRunner.RunAsync(["--ipc-session", "--pipe", pipeA, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"], envA, new StringWriter(), new StringWriter(), ct);

        using (var pipe = new NamedPipeClientStream(".", pipeA, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, ct);
            using var client = await IpcClientSession.ConnectAsync(pipe, ct);
            var plan = await client.PlanBatchAsync(new ApplyBatchBody { BatchId = "p-a", EntryIds = ["int01-transparency"], ApprovedEntryIds = [], Parameters = [] }, ct);
            var digest = Assert.Single(plan.Entries).Digest!;
            var err = await Assert.ThrowsAsync<IpcClientException>(() => client.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "a-a",
                EntryIds = ["int01-transparency"],
                ApprovedEntryIds = ["int01-transparency"],
                Parameters = [],
                PreviewDigests = [new EntryDigest { EntryId = "int01-transparency", Digest = digest }],
            }, ct));
            Assert.Equal(ErrorCode.ConsentDenied, err.Code);
        }
        Assert.Equal(EngineHostRunner.ExitOk, await hostA.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.Equal(0, fakeA.CallCount(AdapterCall.Apply));

        // Case B: Authenticated logon ID missing on caller -> fails closed with Unauthenticated BEFORE invoking consent gate.
        var fakeB = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var gateB = new RecordingConsentGate(approve: true, () => T0);
        var pipeB = "revifox-int01-nologon-" + Guid.NewGuid().ToString("N");
        var envB = BaseEnv(fakeB, new CallerIdentity(4242, me, sessionId, appExe, LogonId: null), consentGate: gateB);
        var hostB = EngineHostRunner.RunAsync(["--ipc-session", "--pipe", pipeB, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"], envB, new StringWriter(), new StringWriter(), ct);

        using (var pipe = new NamedPipeClientStream(".", pipeB, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, ct);
            using var client = await IpcClientSession.ConnectAsync(pipe, ct);
            var plan = await client.PlanBatchAsync(new ApplyBatchBody { BatchId = "p-b", EntryIds = ["int01-transparency"], ApprovedEntryIds = [], Parameters = [] }, ct);
            var digest = Assert.Single(plan.Entries).Digest!;
            var err = await Assert.ThrowsAsync<IpcClientException>(() => client.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "a-b",
                EntryIds = ["int01-transparency"],
                ApprovedEntryIds = ["int01-transparency"],
                Parameters = [],
                PreviewDigests = [new EntryDigest { EntryId = "int01-transparency", Digest = digest }],
            }, ct));
            Assert.Equal(ErrorCode.Unauthenticated, err.Code);
        }
        Assert.Equal(EngineHostRunner.ExitOk, await hostB.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.Empty(gateB.SeenPlans);
        Assert.Equal(0, fakeB.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public async Task Real_host_ipc_session_binds_live_connection_epochs_and_persists_transaction_and_decoder_through_apply_and_undo()
    {
        await SeedVerifiedCatalogAndOptInAsync(catalogVersion: 7);
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var appExe = Path.Combine(_installDir, "Revifox.App.exe");
        var ct = TestContext.Current.CancellationToken;

        var fake = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var gate = new RecordingConsentGate(approve: true, () => T0);
        var txSeq = 0;
        var pipeName = "revifox-int01-live-" + Guid.NewGuid().ToString("N");
        var env = BaseEnv(
            fake,
            new CallerIdentity(4242, me, sessionId, appExe, LogonId: "00000000000cafe1"),
            consentGate: gate,
            nextTxId: () => $"tx-host-{++txSeq}");

        var hostTask = EngineHostRunner.RunAsync(
            ["--ipc-session", "--pipe", pipeName, "--user-sid", me, "--session-id", sessionId.ToString(), "--idle-timeout-seconds", "10"],
            env, new StringWriter(), new StringWriter(), ct);

        string changeId;
        using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, ct);
            using var client = await IpcClientSession.ConnectAsync(pipe, ct);

            var plan = await client.PlanBatchAsync(new ApplyBatchBody { BatchId = "plan-1", EntryIds = ["int01-transparency"], ApprovedEntryIds = [], Parameters = [] }, ct);
            var digest = Assert.Single(plan.Entries).Digest!;

            var applied = await client.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "live-1",
                EntryIds = ["int01-transparency"],
                ApprovedEntryIds = ["int01-transparency"],
                Parameters = [],
                PreviewDigests = [new EntryDigest { EntryId = "int01-transparency", Digest = digest }],
            }, ct);
            Assert.False(applied.DryRun);
            var entryRes = Assert.Single(applied.Entries);
            Assert.Equal(WireDisposition.Executed, entryRes.Disposition);
            changeId = Assert.Single(entryRes.Changes).ChangeId!;

            var undone = await client.UndoChangeAsync(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, ct);
            Assert.False(undone.DryRun);
            Assert.Equal(WireUndoVerdict.Restore, undone.Verdict);
        }

        Assert.Equal(EngineHostRunner.ExitOk, await hostTask.WaitAsync(TimeSpan.FromSeconds(10), ct));

        // Both ApplyBatch and UndoChange went through protected consent bound to the SAME live IPC connection nonce & real epochs!
        Assert.Equal(2, gate.SeenPlans.Count);
        var applyPlan = gate.SeenPlans[0];
        var undoPlan = gate.SeenPlans[1];
        Assert.False(string.IsNullOrWhiteSpace(applyPlan.ConnectionNonce));
        Assert.Equal(applyPlan.ConnectionNonce, undoPlan.ConnectionNonce);
        Assert.Equal(me, applyPlan.RequesterSid);
        Assert.Equal("00000000000cafe1", applyPlan.RequesterLogonId);
        Assert.Equal(sessionId, applyPlan.RequesterSessionId);
        Assert.Equal(5, applyPlan.ReleaseEpoch);
        Assert.Equal(7, applyPlan.CatalogEpoch);
        Assert.Equal(3, applyPlan.PolicyEpoch);
        Assert.Equal("int01-transparency[0]:SetRegistryValue|visual-effects.transparency|0", Assert.Single(applyPlan.Items).OperationIdentity);
        Assert.Equal(AuthorizedPlanActionKind.UndoChange, undoPlan.ActionKind);

        // Verify persisted consumed transactions, change_bindings, decoder version, and mutation_authorizations in journal!
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        using var journal = adminDir.OpenAuthenticatedJournal();
        Assert.True(journal.Recheck().Ok);
        var row = journal.Get(changeId);
        Assert.NotNull(row);
        Assert.Equal("tx-host-1", row.TransactionId);
        Assert.Equal(ChangeJournal.CurrentDecoderVersion, row.DecoderVersion);
        Assert.True(journal.IsTransactionConsumed("tx-host-1", out var applyPd));
        Assert.Equal(applyPlan.OrderedPlanDigest, applyPd);
        Assert.True(journal.IsTransactionConsumed("tx-host-2", out var undoPd));
        Assert.Equal(undoPlan.OrderedPlanDigest, undoPd);

        var mutAuths = journal.GetMutationAuthorizations(changeId);
        Assert.Contains(mutAuths, m => m.TransactionId == "tx-host-2" && m.DecoderVersion == ChangeJournal.CurrentDecoderVersion && m.Action == nameof(ChangeState.Reverted));
    }

    [Fact]
    public void WindowsEngineFactory_never_allows_live_handler_to_bypass_protected_consent()
    {
        var adminDir = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false);
        using var journal = adminDir.OpenAuthenticatedJournal();
        var fake = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var catalog = new InMemoryEngineCatalog([TransparencyEntry()]);

        // Caller explicitly tries to disable RequireProtectedConsent on a live handler -> factory enforces true and fails closed!
        var handler = WindowsEngineFactory.CreateRequestHandler(
            journal,
            catalog,
            settings: new EngineIpcSettings
            {
                FeatureVersion = Fv,
                Pc = UnmanagedPro,
                DryRun = false,
                ExplicitOptIn = true,
                RequireProtectedConsent = false,
                ConnectionNonce = "nonce-1",
                RequesterSid = "S-1-5-21-1-1001",
                RequesterLogonId = "00000000000abcde",
                RequesterSessionId = 1,
                TargetAccountSid = "S-1-5-21-1-1001",
                ElevatedActorSid = "S-1-5-21-1-500",
            },
            preflight: new ClearPreflight(),
            restorePointBackend: new DisabledRestorePoint(),
            customAdapter: fake,
            customTargets: fake);

        var plan = handler.PlanBatch(new ApplyBatchBody { BatchId = "p-1", EntryIds = ["int01-transparency"], ApprovedEntryIds = [], Parameters = [] }, CancellationToken.None);
        var digest = Assert.Single(plan.Entries).Digest!;
        var ex = Assert.Throws<RequestRejectedException>(() => handler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "a-1",
            EntryIds = ["int01-transparency"],
            ApprovedEntryIds = ["int01-transparency"],
            Parameters = [],
            PreviewDigests = [new EntryDigest { EntryId = "int01-transparency", Digest = digest }],
        }, CancellationToken.None));

        Assert.Equal(ErrorCode.ConsentDenied, ex.Code);
        Assert.Equal(0, fake.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Production_factory_applies_an_untested_fix_only_after_the_warning_is_accepted_and_still_blocks_on_a_pending_restart()
    {
        var repo = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(repo!.FullName, "Revifox.sln"))) repo = repo.Parent;
        const string Id = "disable-transparency-effects";
        var catalog = new InMemoryEngineCatalog(WindowsEngineFactory.LoadCatalogEntries(Path.Combine(repo.FullName, "catalog", "entries")));
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var fake = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var gate = new RecordingConsentGate(approve: true, () => T0);
        var restartPending = KnownBoolState.Disabled;
        using var journal = new AdminDataDirectory(_engineDataDir, enforceAdminAcl: false).OpenAuthenticatedJournal();
        var handler = WindowsEngineFactory.CreateRequestHandler(
            journal, catalog,
            preflight: new ClearPreflight(), restorePointBackend: new DisabledRestorePoint(),
            callerUserSid: me, callerSessionId: 1, liveApply: true, catalogEpoch: 1, consentGate: gate, clock: () => T0,
            customAdapter: fake, customTargets: fake,
            readPcEnvironment: () => ("11-26H2", UnmanagedPro),
            readPolicy: () => new WindowsPolicySecurityInventory("scan", T0, T0.AddMinutes(10), EvidenceScope.Machine,
                new OsInfo(26300, 1000, "26H2", "Professional", "X64", 300, false, false),
                new ManagedPcAssessment(ManagedPcState.Unmanaged, []),
                new PendingRebootSnapshot(KnownBoolState.Disabled, KnownBoolState.Disabled, restartPending),
                new SecurityControlSnapshot(KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled),
                EvidenceQuality.Reported, []));
        handler.BindConnection(new IpcConnectionContext("nonce-1", new CallerIdentity(4242, me, 1, "Revifox.App.exe", LogonId: "00000000000cafe1")));
        EntryResult Plan(string batch) => Assert.Single(handler.PlanBatch(new ApplyBatchBody { BatchId = batch, EntryIds = [Id], ApprovedEntryIds = [], Parameters = [] }, CancellationToken.None).Entries);
        ApplyBatchBody Apply(string batch, string digest, params string[] accepted) => new()
        {
            BatchId = batch, EntryIds = [Id], ApprovedEntryIds = [Id], AcceptedWarningEntryIds = accepted, Parameters = [],
            PreviewDigests = [new EntryDigest { EntryId = Id, Digest = digest }],
        };

        var plan = Plan("p-1");
        Assert.True(plan.Untested, plan.Reason);
        var refused = Assert.Single(handler.ApplyBatch(Apply("a-1", plan.Digest!), CancellationToken.None).Entries);
        Assert.Equal(WireDisposition.Skipped, refused.Disposition);
        Assert.Equal(0, fake.CallCount(AdapterCall.Apply));

        var applied = Assert.Single(handler.ApplyBatch(Apply("a-2", Plan("p-2").Digest!, Id), CancellationToken.None).Entries);
        Assert.Equal(WireDisposition.Executed, applied.Disposition);
        var undone = handler.UndoChange(new UndoChangeBody { ChangeId = Assert.Single(applied.Changes).ChangeId!, RestoreAnyway = false }, CancellationToken.None);
        Assert.Equal(WireUndoVerdict.Restore, undone.Verdict);

        restartPending = KnownBoolState.Enabled;
        var blocked = Plan("p-3");
        Assert.Equal(WireDisposition.Refused, blocked.Disposition);
        Assert.Contains("reboot is pending", blocked.Reason);
    }
}
