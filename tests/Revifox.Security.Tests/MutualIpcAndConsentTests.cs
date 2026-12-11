using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Security.Tests;

/// <summary>
/// acceptance tests (T): mutual endpoint authentication (both client and server),
/// remote/squatted pipe rejection, logon/session/process-creation identity binding, alternate credentials,
/// host-formed AuthorizedPlanV1, positive protected consent, changed-plan rejection, expiry, denial,
/// disconnect/cancellation, and durable one-use transaction consumption under the writer lock.
/// </summary>
public sealed class MutualIpcAndConsentTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-trust03-" + Guid.NewGuid().ToString("N"));

    public MutualIpcAndConsentTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best effort */ }
    }

    private sealed class AllowPathsVerifier(params string[] allowed) : ISignatureVerifier
    {
        public bool IsSignedByUs(string imagePath) =>
            allowed.Any(a => string.Equals(Path.GetFullPath(a), Path.GetFullPath(imagePath), StringComparison.OrdinalIgnoreCase));
    }

    private sealed class ScriptedConsentGate(Func<AuthorizedPlanV1, CancellationToken, ProtectedConsentReceipt> handler) : IProtectedConsentGate
    {
        public List<AuthorizedPlanV1> SeenPlans { get; } = [];

        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct)
        {
            SeenPlans.Add(plan);
            return handler(plan, ct);
        }
    }

    private sealed class ClearPreflight : IPreflight
    {
        public PreflightResult Check(PreflightRequest request) => new(true, true, true, true, []);
    }

    private static CatalogEntry TransparencyEntry() => new()
    {
        Id = "disable-transparency",
        Title = "Disable transparency",
        Tier = Tier.NeedsOk,
        Reversibility = Reversibility.Reversible,
        TargetPublisher = TargetPublisher.Microsoft,
        OemRole = OemRole.None,
        Explanation = "Test transparency entry",
        Compatibility = new Compatibility { FeatureVersions = ["11-25H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
        Validation = [new ValidationRecord { FeatureVersion = "11-25H2", Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
        DependencyChecks = [],
        TestedOn = [new TestedBuild { FeatureVersion = "11-25H2", Build = 26200 }],
        Operations =
        [
            new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 },
            new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 },
        ],
        Detect = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 }],
        Apply = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 }],
        Verify = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 }],
        Undo = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 }],
    };

    [Fact]
    public void Mutual_endpoint_policies_enforce_local_only_logon_creation_time_and_anti_squatting()
    {
        const string installRoot = @"C:\Program Files\Revifox";
        const string appExe = @"C:\Program Files\Revifox\Revifox.App.exe";
        const string hostExe = @"C:\Program Files\Revifox\Revifox.Engine.Host.exe";
        var verifier = new AllowPathsVerifier(appExe, hostExe);

        // 1. Server-side CallerPolicy enforces remote, user, logon, session, process creation time, path, and signature.
        var callerPolicy = new CallerPolicy(
            expectedUserSid: "S-1-5-21-1000-1001",
            expectedSessionId: 2,
            allowedImageRoots: [installRoot],
            signature: verifier,
            expectedLogonId: "00000000000abcde",
            expectedProcessCreationTimeUtcFileTime: 133_800_000_000_000_000L);

        var validClient = new CallerIdentity(4242, "S-1-5-21-1000-1001", 2, appExe, 133_800_000_000_000_000L, "00000000000abcde", IsRemoteClient: false, IsElevated: false);
        Assert.Equal(CallerVerdict.Allowed, callerPolicy.Check(validClient));
        Assert.Equal(CallerVerdict.RemoteClient, callerPolicy.Check(validClient with { IsRemoteClient = true }));
        Assert.Equal(CallerVerdict.WrongUser, callerPolicy.Check(validClient with { UserSid = "S-1-5-21-1000-9999" }));
        Assert.Equal(CallerVerdict.WrongLogon, callerPolicy.Check(validClient with { LogonId = "00000000000fffff" }));
        Assert.Equal(CallerVerdict.WrongSession, callerPolicy.Check(validClient with { SessionId = 1 }));
        Assert.Equal(CallerVerdict.ProcessIdentityMismatch, callerPolicy.Check(validClient with { ProcessCreationTimeUtcFileTime = 133_800_000_000_000_999L }));
        Assert.Equal(CallerVerdict.UntrustedLocation, callerPolicy.Check(validClient with { ImagePath = @"C:\Program Files\RevifoxEvil\Revifox.App.exe" }));
        Assert.Equal(CallerVerdict.BadSignature, callerPolicy.Check(validClient with { ImagePath = @"C:\Program Files\Revifox\Unsigned.exe" }));

        // 2. Client-side PipeServerPeerPolicy defeats pipe squatting by unelevated, foreign, remote, or wrong-PID servers.
        var serverPolicy = new Revifox.Ipc.Client.PipeServerPeerPolicy(
            expectedServerImagePath: hostExe,
            allowedImageRoots: [installRoot],
            verifyServerBinary: verifier.IsSignedByUs,
            requireElevated: true,
            expectedServerProcessId: 9001,
            expectedServerCreationTimeUtcFileTime: 133_800_000_000_000_555L);

        var validServer = new Revifox.Ipc.Client.ServerPeerIdentity(9001, "S-1-5-21-1000-500", 2, hostExe, 133_800_000_000_000_555L, "00000000000admin", IsRemoteServer: false, IsElevated: true);
        Assert.Equal(Revifox.Ipc.Client.ServerPeerVerdict.Allowed, serverPolicy.Check(validServer));
        Assert.Equal(Revifox.Ipc.Client.ServerPeerVerdict.NotElevatedServer, serverPolicy.Check(validServer with { IsElevated = false }));
        Assert.Equal(Revifox.Ipc.Client.ServerPeerVerdict.RemoteServer, serverPolicy.Check(validServer with { IsRemoteServer = true }));
        Assert.Equal(Revifox.Ipc.Client.ServerPeerVerdict.ProcessIdentityMismatch, serverPolicy.Check(validServer with { ProcessId = 9002 }));
        Assert.Equal(Revifox.Ipc.Client.ServerPeerVerdict.UntrustedLocation, serverPolicy.Check(validServer with { ImagePath = appExe }));
        Assert.Equal(Revifox.Ipc.Client.ServerPeerVerdict.BadSignature, new Revifox.Ipc.Client.PipeServerPeerPolicy(hostExe, [installRoot], _ => false).Check(validServer));
    }

    [Fact]
    public void Host_formed_plan_requires_protected_consent_detects_changed_state_and_consumes_one_use_transaction()
    {
        var adminDir = new AdminDataDirectory(Path.Combine(_tempRoot, "engine"), enforceAdminAcl: false);
        using var journal = adminDir.OpenAuthenticatedJournal();
        var adapter = new FakeSystemAdapter();
        adapter.SeedRegistry("visual-effects.transparency", 1);
        var catalog = new InMemoryEngineCatalog([TransparencyEntry()]);
        var now = new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
        var clock = now;
        var nextTxId = "tx-one-use-001";

        EngineIpcSettings MakeSettings(IProtectedConsentGate? gate) => new()
        {
            FeatureVersion = "11-25H2",
            Pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new Revifox.Core.ManagedPcAssessment(Revifox.Core.ManagedPcState.Unmanaged, [])),
            DryRun = false,
            ExplicitOptIn = true,
            RequireProtectedConsent = true,
            ConsentGate = gate,
            ConnectionNonce = "nonce-conn-1234",
            RequesterSid = "S-1-5-21-1000-1001",
            RequesterLogonId = "00000000000abcde",
            RequesterSessionId = 2,
            TargetAccountSid = "MACHINE",
            ElevatedActorSid = "S-1-5-21-1000-500", // alternate admin credentials!
            ReleaseEpoch = 3,
            CatalogEpoch = 2,
            PolicyEpoch = 1,
            Clock = () => clock,
            NextTransactionId = () => nextTxId,
        };

        // Plan preview first to obtain exact entry digest.
        var previewHandler = new RequestHandler(journal, adapter, adapter, new ClearPreflight(), catalog, MakeSettings(null));
        var planReply = previewHandler.PlanBatch(new ApplyBatchBody { BatchId = "plan-1", EntryIds = ["disable-transparency"], ApprovedEntryIds = [], Parameters = [] }, CancellationToken.None);
        var entryDigest = Assert.Single(planReply.Entries).Digest!;
        var applyReq = new ApplyBatchBody
        {
            BatchId = "apply-1",
            EntryIds = ["disable-transparency"],
            ApprovedEntryIds = ["disable-transparency"],
            Parameters = [],
            PreviewDigests = [new EntryDigest { EntryId = "disable-transparency", Digest = entryDigest }],
        };

        // 1. Fail-closed when no consent gate is wired (durable opt-in alone NEVER grants plan authority!).
        var exNoGate = Assert.Throws<RequestRejectedException>(() => previewHandler.ApplyBatch(applyReq, CancellationToken.None));
        Assert.Equal(ErrorCode.ConsentDenied, exNoGate.Code);
        Assert.Equal(Vocabulary.Dword(1), adapter.Detect(TransparencyEntry().Apply[0]).Value);
        Assert.Empty(journal.Changes());

        // 2. User denies in protected confirmation UI -> ConsentDenied, zero writes.
        var denyGate = new ScriptedConsentGate((p, _) => ProtectedConsentReceipt.Deny(p, "User clicked Deny", clock));
        var denyHandler = new RequestHandler(journal, adapter, adapter, new ClearPreflight(), catalog, MakeSettings(denyGate));
        Assert.Equal(ErrorCode.ConsentDenied, Assert.Throws<RequestRejectedException>(() => denyHandler.ApplyBatch(applyReq, CancellationToken.None)).Code);
        Assert.True(Assert.Single(denyGate.SeenPlans).UsesAlternateAdminCredentials);
        Assert.Empty(journal.Changes());

        // 2b. The screen could not be shown (infrastructure failure): a distinct code, still zero writes, never an approval.
        var failGate = new ScriptedConsentGate((p, _) => ProtectedConsentReceipt.Failed(p, "desktop switch failed", clock));
        var failHandler = new RequestHandler(journal, adapter, adapter, new ClearPreflight(), catalog, MakeSettings(failGate));
        Assert.Equal(ErrorCode.ConsentUnavailable, Assert.Throws<RequestRejectedException>(() => failHandler.ApplyBatch(applyReq, CancellationToken.None)).Code);
        Assert.False(ProtectedConsentReceipt.Failed(Assert.Single(failGate.SeenPlans), "x", clock).Approved);
        Assert.Empty(journal.Changes());

        // 2c. The authorization window ended before anyone decided: its own code (not "declined"), zero writes.
        var expireGate = new ScriptedConsentGate((p, _) => ProtectedConsentReceipt.Expire(p, "window ended", clock));
        var expireHandler = new RequestHandler(journal, adapter, adapter, new ClearPreflight(), catalog, MakeSettings(expireGate));
        Assert.Equal(ErrorCode.ConsentExpired, Assert.Throws<RequestRejectedException>(() => expireHandler.ApplyBatch(applyReq, CancellationToken.None)).Code);
        Assert.Empty(journal.Changes());

        // 3. Disconnect / cancellation during consent -> Cancelled, zero writes.
        using var cts = new CancellationTokenSource();
        var cancelGate = new ScriptedConsentGate((p, _) => { cts.Cancel(); return ProtectedConsentReceipt.Approve(p, clock); });
        var cancelHandler = new RequestHandler(journal, adapter, adapter, new ClearPreflight(), catalog, MakeSettings(cancelGate));
        Assert.Equal(ErrorCode.Cancelled, Assert.Throws<RequestRejectedException>(() => cancelHandler.ApplyBatch(applyReq, cts.Token)).Code);
        Assert.Empty(journal.Changes());

        // 4. World changes between confirmation and writer execution -> PreviewChanged, zero writes.
        var raceGate = new ScriptedConsentGate((p, _) =>
        {
            adapter.SeedRegistry("visual-effects.transparency", 2);
            return ProtectedConsentReceipt.Approve(p, clock);
        });
        var raceHandler = new RequestHandler(journal, adapter, adapter, new ClearPreflight(), catalog, MakeSettings(raceGate));
        Assert.Equal(ErrorCode.PreviewChanged, Assert.Throws<RequestRejectedException>(() => raceHandler.ApplyBatch(applyReq, CancellationToken.None)).Code);
        Assert.Empty(journal.Changes());
        adapter.SeedRegistry("visual-effects.transparency", 1); // restore baseline

        // 5. Expired consent receipt -> refused (PreviewChanged), zero writes.
        var expiredGate = new ScriptedConsentGate((p, _) =>
        {
            clock = clock.AddMinutes(5);
            return ProtectedConsentReceipt.Approve(p, now);
        });
        var expiredHandler = new RequestHandler(journal, adapter, adapter, new ClearPreflight(), catalog, MakeSettings(expiredGate));
        Assert.Equal(ErrorCode.PreviewChanged, Assert.Throws<RequestRejectedException>(() => expiredHandler.ApplyBatch(applyReq, CancellationToken.None)).Code);
        Assert.Empty(journal.Changes());
        clock = now;

        // 6. Positive approval executes exact plan AND durably consumes tx-one-use-001.
        var approveGate = new ScriptedConsentGate((p, _) => ProtectedConsentReceipt.Approve(p, clock));
        var liveHandler = new RequestHandler(journal, adapter, adapter, new ClearPreflight(), catalog, MakeSettings(approveGate));
        var applied = liveHandler.ApplyBatch(applyReq, CancellationToken.None);
        Assert.False(applied.DryRun);
        Assert.Equal(Vocabulary.Dword(0), adapter.Detect(TransparencyEntry().Apply[0]).Value);
        Assert.True(journal.IsTransactionConsumed("tx-one-use-001", out _));
        var changeId = Assert.Single(Assert.Single(applied.Entries).Changes).ChangeId!;

        // 7. Replaying the same transaction ID on a fresh request is rejected as Replay with zero writes.
        var replayUndo = Assert.Throws<RequestRejectedException>(() =>
            liveHandler.UndoChange(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, CancellationToken.None));
        Assert.Equal(ErrorCode.Replay, replayUndo.Code);
        Assert.Equal(Vocabulary.Dword(0), adapter.Detect(TransparencyEntry().Apply[0]).Value);

        // 8. Undo with a fresh transaction ID requires fresh positive consent: denial preserves state, approval restores cleanly.
        nextTxId = "tx-one-use-002";
        Assert.Equal(ErrorCode.ConsentDenied, Assert.Throws<RequestRejectedException>(() =>
            denyHandler.UndoChange(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, CancellationToken.None)).Code);
        Assert.Equal(Vocabulary.Dword(0), adapter.Detect(TransparencyEntry().Apply[0]).Value);

        var undone = liveHandler.UndoChange(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, CancellationToken.None);
        Assert.Equal(WireUndoVerdict.Restore, undone.Verdict);
        Assert.Equal(Vocabulary.Dword(1), adapter.Detect(TransparencyEntry().Apply[0]).Value);
        Assert.True(journal.IsTransactionConsumed("tx-one-use-002", out _));
    }
}
