using Revifox.Catalog;
using Revifox.Core;
using Revifox.Core.Apps;
using Revifox.Core.Optimization;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Engine.Windows.Tests;

public sealed class TypedOperationHardeningTests
{
    private const string EdgePackage = "Microsoft.MicrosoftEdge.Stable_157.0.4341.42_neutral__8wekyb3d8bbwe";
    private const string Exe = @"C:\Program Files\Lab Game\labgame.exe";
    private const long Plenty = 10L << 30;

    private static readonly SetWindowsOptionalFeature DisableTelnet = new() { Feature = new("TelnetClient"), State = EnabledState.Disabled };
    private static readonly SetPerAppGpuPreference FastGpu = new() { App = new("lab_game"), Preference = GpuPreferenceMode.HighPerformance };

    // ---------------------------------------------------------------- Microsoft Edge

    [Fact]
    public void Edge_is_never_removed_as_a_package_or_as_an_msi_product()
    {
        var dismCalls = 0;
        var provisioned = new WindowsProvisionedPackageStore((args, _) =>
        {
            if (!args.Contains("/Get-ProvisionedAppxPackages")) dismCalls++;
            return (0, $"DisplayName : Microsoft.MicrosoftEdge.Stable\nVersion : 157.0\nPackageName : {EdgePackage}\n\nThe operation completed successfully.", "", false);
        });
        var adapter = new WindowsSystemAdapter(provisionedPackages: provisioned);
        var op = new RemoveProvisionedPackage { Package = new(EdgePackage) };

        Assert.True(WindowsAppPackageStore.IsProtectedPackage("Microsoft.MicrosoftEdge.Stable_8wekyb3d8bbwe"));
        Assert.Null(adapter.Find(OperationKind.RemoveProvisionedPackage, EdgePackage));
        Assert.False(adapter.Apply(op, MutationPrecondition.Expecting(adapter.Detect(op))).IsOk);
        Assert.Equal(0, dismCalls);

        const string guid = "{11111111-2222-3333-4444-555555555555}";
        var msi = new WindowsMsiRemovalStore((_, _, _) => true, (_, _) => throw new InvalidOperationException(), (_, _, _) => "Microsoft Edge");
        var product = new Win32ProductDescriptor("p", guid, "VerifiedMsi", "msi", Win32ProviderKind.WindowsInstallerMsi,
            AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit64, guid, null, null, false, false);
        Assert.Equal(Win32RemovalOutcomeStatus.BlockedUnsupportedOrInvalid, msi.UninstallMsi(product, false, TestContext.Current.CancellationToken).Status);
    }

    [Fact]
    public void Msiexec_success_that_removes_nothing_does_not_read_as_Succeeded()
    {
        const string guid = "{11111111-2222-3333-4444-555555555555}";
        var msi = new WindowsMsiRemovalStore((_, _, _) => true, (_, _) => (0, "", false), (_, _, _) => "Vendor Tool");
        var product = new Win32ProductDescriptor("p", "Vendor Tool", "Vendor", "1.0", Win32ProviderKind.WindowsInstallerMsi,
            AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit64, guid, null, null, false, false);
        var result = msi.UninstallMsi(product, false, TestContext.Current.CancellationToken);
        Assert.Equal(Win32RemovalOutcomeStatus.Failed, result.Status);
        Assert.Contains("still registered", result.Detail);
    }

    // ---------------------------------------------------------------- optional features

    private sealed class FeatureWorld
    {
        public string State = "Enabled";
        public bool RebootPending;
        public long Free = Plenty;
        public List<string> Writes { get; } = [];

        public WindowsServicingStore Store() => new((_, args, _) =>
        {
            if (args.Contains("/Get-FeatureInfo")) return (0, $"Feature Name : TelnetClient\r\nState : {State}\r\n", "", false);
            Writes.Add(string.Join(' ', args));
            State = args.Contains("/Disable-Feature") ? "Disable Pending" : "Enable Pending";
            RebootPending = true;
            return (3010, "", "", false);
        });

        public WindowsSystemAdapter Adapter(bool forward) => new(servicing: Store(),
            servicingPreconditions: () => new(IsElevated: true, RebootPending, Free), allowForwardServicing: forward);
    }

    [Theory]
    [InlineData("Enabled", true)]
    [InlineData("Enable Pending", true)]
    [InlineData("Disabled", false)]
    [InlineData("Disable Pending", false)]
    [InlineData("Disabled with Payload Removed", null)]
    [InlineData("Something New", null)]
    public void Feature_state_comes_from_dism_and_an_unknown_state_fails_closed(string dismState, bool? expected)
    {
        var world = new FeatureWorld { State = dismState };
        Assert.Equal(expected, world.Store().ReadOptionalFeature("TelnetClient", TestContext.Current.CancellationToken));
        Assert.Null(new WindowsServicingStore((_, _, _) => (1, "State : Enabled", "", false)).ReadOptionalFeature("TelnetClient", TestContext.Current.CancellationToken));
        if (expected is null) Assert.Throws<InvalidOperationException>(() => { _ = world.Adapter(forward: true).Detect(DisableTelnet); });
    }

    [Theory]
    [InlineData(true, Plenty)]
    [InlineData(false, 1L)]
    public void A_pending_reboot_or_a_full_disk_blocks_the_dism_write(bool pending, long free)
    {
        var world = new FeatureWorld { RebootPending = pending, Free = free };
        var adapter = world.Adapter(forward: true);
        var result = adapter.Apply(DisableTelnet, MutationPrecondition.Expecting(adapter.Detect(DisableTelnet)));
        Assert.Equal(AdapterOutcome.Failed, result.Outcome);
        Assert.Empty(world.Writes);
    }

    [Fact]
    public void An_unreadable_or_set_reboot_signal_counts_as_pending()
    {
        var clear = new PendingRebootSnapshot(KnownBoolState.Disabled, KnownBoolState.Disabled, KnownBoolState.Disabled);
        Assert.False(WindowsSystemAdapter.ToServicingPreconditions(true, clear, Plenty).ServicingOrRebootPending);
        Assert.True(WindowsSystemAdapter.ToServicingPreconditions(true, clear with { WindowsUpdateRebootRequired = KnownBoolState.Enabled }, Plenty).ServicingOrRebootPending);
        Assert.True(WindowsSystemAdapter.ToServicingPreconditions(true, clear with { CbsRebootPending = KnownBoolState.Denied }, Plenty).ServicingOrRebootPending);
    }

    [Fact]
    public void Apply_that_needs_a_restart_verifies_and_its_undo_waits_for_the_restart_then_restores()
    {
        var world = new FeatureWorld();
        var adapter = world.Adapter(forward: true);
        var before = adapter.Detect(DisableTelnet);
        Assert.True(adapter.Apply(DisableTelnet, MutationPrecondition.Expecting(before)).IsOk);
        Assert.True(adapter.Verify(DisableTelnet, before).IsOk);

        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var row = Verified(journal, DisableTelnet, before);

        // The next host start builds an adapter that may not apply anything new; recovery must still work through it.
        var undo = new UndoService(journal, world.Adapter(forward: false), targets: world.Adapter(forward: false));
        var early = undo.Undo(row, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Failed, early.Verdict);
        Assert.Equal(ChangeState.Verified, early.State);
        Assert.Single(world.Writes);

        (world.RebootPending, world.State) = (false, "Disabled");
        var later = undo.Undo(row, UndoOptions.Live);
        Assert.Equal(ChangeState.Reverted, later.State);
        Assert.Contains("/Enable-Feature", world.Writes[^1]);
    }

    [Fact]
    public void A_composition_that_is_not_development_cannot_apply_a_feature_change()
    {
        var world = new FeatureWorld();
        var adapter = world.Adapter(forward: false);
        Assert.Equal(AdapterOutcome.Failed, adapter.Apply(DisableTelnet, MutationPrecondition.Expecting(adapter.Detect(DisableTelnet))).Outcome);
        Assert.Empty(world.Writes);
    }

    [Fact]
    public void Undo_never_enables_smb1()
    {
        var world = new FeatureWorld { State = "Disabled" };
        var adapter = world.Adapter(forward: true);
        var op = new SetWindowsOptionalFeature { Feature = new("SMB1Protocol"), State = EnabledState.Disabled };
        var original = new StateSnapshot(OperationKind.SetWindowsOptionalFeature, "SMB1Protocol", Vocabulary.Enabled(EnabledState.Enabled), "policy:none");
        Assert.False(adapter.Undo(op, original, MutationPrecondition.Expecting(adapter.Detect(op))).IsOk);
        Assert.Empty(world.Writes);
    }

    // ---------------------------------------------------------------- per-app GPU preference

    private sealed class GpuWorld
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? Registered = Exe;
        public ExecutableIdentity? Identity = new("Lab Publisher", "AA11");

        public GpuAppResolver Resolver() => new([new("lab_game", "labgame.exe", "Lab Publisher")],
            name => name == "labgame.exe" ? Registered : null, _ => Identity, () => Values.Keys.ToList());

        public WindowsSystemAdapter Adapter(bool? sameUser = true) => new(callerIsEngineUser: sameUser, gpuApps: Resolver(),
            perAppGpu: new WindowsPerAppGpuPreferenceStore(sameUser, p => Values.GetValueOrDefault(p), (p, v) => Values[p] = v, p => Values.Remove(p)));
    }

    private static SetPerAppGpuPreference Bound(WindowsSystemAdapter adapter) =>
        Assert.IsType<SetPerAppGpuPreference>(((ITargetEnumerator)adapter).Bind(FastGpu));

    [Theory]
    [InlineData(null)]
    [InlineData(@"Lab Game\labgame.exe")]
    [InlineData(@"\\server\share\labgame.exe")]
    [InlineData(@"\\?\C:\Program Files\Lab Game\labgame.exe")]
    [InlineData(@"C:\Program Files\Lab Game\other.exe")]
    [InlineData(@"C:\Program Files\Lab Game\labgame.exe:stream")]
    public void An_app_registration_that_is_not_the_expected_local_executable_is_not_bound(string? registered)
    {
        var world = new GpuWorld { Registered = registered };
        Assert.Null(((ITargetEnumerator)world.Adapter()).Bind(FastGpu));
    }

    [Fact]
    public void Binding_needs_the_expected_publisher_a_known_app_and_the_requesting_user()
    {
        var world = new GpuWorld();
        var bound = Bound(world.Adapter());
        Assert.StartsWith("gpu-lab_game-", bound.App.Value);
        Assert.Null(((ITargetEnumerator)world.Adapter()).Bind(FastGpu with { App = new("unknown_app") }));
        foreach (bool? other in new bool?[] { false, null })
        {
            Assert.Null(((ITargetEnumerator)world.Adapter(other)).Bind(FastGpu));
            Assert.Null(world.Adapter(other).Find(OperationKind.SetPerAppGpuPreference, bound.App.Value));
            Assert.Throws<InvalidOperationException>(() => { _ = world.Adapter(other).Detect(bound); });
        }

        world.Identity = new("Someone Else", "BB22");
        Assert.Null(((ITargetEnumerator)world.Adapter()).Bind(FastGpu));
        var adapter = world.Adapter();
        Assert.False(adapter.Apply(bound, MutationPrecondition.Expecting(adapter.Detect(bound))).IsOk);
        world.Identity = null;
        Assert.False(adapter.Apply(bound, MutationPrecondition.Expecting(adapter.Detect(bound))).IsOk);
        Assert.Empty(world.Values);
    }

    [Fact]
    public void The_production_table_admits_no_application()
    {
        Assert.Empty(GpuAppResolver.Admitted);
        Assert.Null(((ITargetEnumerator)new WindowsSystemAdapter(callerIsEngineUser: true)).Bind(FastGpu));
    }

    [Theory]
    [InlineData(null, "game updated")]
    [InlineData(null, "game uninstalled")]
    [InlineData(null, "game moved")]
    [InlineData("AutoHDREnable=1;", "game moved")]
    [InlineData("AutoHDREnable=1;GpuPreference=1;", "game uninstalled")]
    public void Undo_restores_the_exact_original_even_after_the_game_changed(string? original, string change)
    {
        var world = new GpuWorld();
        if (original is not null) world.Values[Exe] = original;
        var adapter = world.Adapter();
        var op = Bound(adapter);
        var before = adapter.Detect(op);
        Assert.True(adapter.Apply(op, MutationPrecondition.Expecting(before)).IsOk);
        Assert.True(adapter.Verify(op, before).IsOk);
        Assert.Equal("policy:none", adapter.Detect(op).Fingerprint);

        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var row = Verified(journal, op, before, adapter.Detect(op), ChangeOwner.Of(adapter, op));

        if (change == "game updated") world.Identity = new("Lab Publisher", "CC33");
        else { world.Identity = null; world.Registered = change == "game moved" ? @"D:\Games\labgame.exe" : null; }

        var result = new UndoService(journal, world.Adapter(), targets: world.Adapter()).Undo(row, UndoOptions.Live);
        Assert.Equal(ChangeState.Reverted, result.State);
        Assert.Equal(original, world.Values.GetValueOrDefault(Exe));
        Assert.Equal(original is null ? 0 : 1, world.Values.Count);
    }

    [Fact]
    public void A_restore_snapshot_without_the_raw_original_is_refused()
    {
        var world = new GpuWorld();
        var adapter = world.Adapter();
        var op = Bound(adapter);
        Assert.True(adapter.Apply(op, MutationPrecondition.Expecting(adapter.Detect(op))).IsOk);
        var applied = adapter.Detect(op);
        var noRaw = new StateSnapshot(applied.Kind, applied.Target, Vocabulary.GpuPreference(GpuPreferenceMode.PowerSaving), applied.Fingerprint);
        Assert.False(adapter.Undo(op, noRaw, MutationPrecondition.Expecting(applied)).IsOk);
        Assert.Equal("GpuPreference=2;", world.Values[Exe]);
    }

    // ---------------------------------------------------------------- consent, through the real request handler

    [Fact]
    public void Consent_for_a_feature_change_says_a_restart_is_needed_for_apply_and_undo()
    {
        var world = new FeatureWorld();
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var plans = new List<AuthorizedPlanV1>();
        var adapter = world.Adapter(forward: true);
        var handler = Handler(journal, adapter, Entry("feature-entry", DisableTelnet, DisableTelnet with { State = EnabledState.Enabled }), plans);

        var applied = Apply(handler, "feature-entry");
        Assert.Equal(WireDisposition.Executed, applied.Disposition);
        Assert.True(Assert.Single(plans[0].Items).RequiresReboot);

        (world.RebootPending, world.State) = (false, "Disabled");
        handler.UndoChange(new UndoChangeBody { ChangeId = applied.Changes[0].ChangeId!, RestoreAnyway = false }, TestContext.Current.CancellationToken);
        Assert.True(Assert.Single(plans[1].Items).RequiresReboot);
    }

    [Fact]
    public void Consent_for_a_gpu_change_names_the_exact_executable_and_a_swap_after_approval_writes_nothing()
    {
        var world = new GpuWorld();
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var plans = new List<AuthorizedPlanV1>();
        var swap = true;
        var adapter = world.Adapter();
        var entry = Entry("gpu-entry", FastGpu, FastGpu with { Preference = GpuPreferenceMode.SystemDefault });
        var handler = Handler(journal, adapter, entry, plans, _ => { if (swap) world.Identity = new("Lab Publisher", "DD44"); });

        Assert.Throws<RequestRejectedException>(() => Apply(handler, "gpu-entry"));
        Assert.Empty(world.Values);
        Assert.Contains(Exe, Assert.Single(plans[0].Items).TargetKey);
        Assert.Contains("Lab Publisher", plans[0].Items[0].TargetKey);

        swap = false;
        var applied = Apply(handler, "gpu-entry", "second");
        Assert.Equal(WireDisposition.Executed, applied.Disposition);
        Assert.Equal("GpuPreference=2;", world.Values[Exe]);
        Assert.StartsWith("gpu-lab_game-", journal.Get(applied.Changes[0].ChangeId!)!.Target.Target);
    }

    [Fact]
    public void Live_apply_of_these_operations_is_refused_without_protected_consent()
    {
        var world = new FeatureWorld();
        using var data = new TempData();
        using var journal = ChangeJournal.Open(data.Admin);
        var handler = Handler(journal, world.Adapter(forward: true),
            Entry("feature-entry", DisableTelnet, DisableTelnet with { State = EnabledState.Enabled }), [], protectedConsent: false);
        Assert.Throws<RequestRejectedException>(() => Apply(handler, "feature-entry"));
        Assert.Empty(world.Writes);
    }

    // ---------------------------------------------------------------- helpers

    private static string Verified(ChangeJournal journal, Operation op, StateSnapshot before, StateSnapshot? after = null, string? account = null)
    {
        var row = journal.Plan("b1", 0, "e1", 0, op, Reversibility.Reversible, [], account);
        journal.RecordOriginal(row.ChangeId, before);
        journal.Transition(row.ChangeId, ChangeState.Applying);
        journal.Transition(row.ChangeId, ChangeState.Applied, observed: after);
        journal.Transition(row.ChangeId, ChangeState.Verified);
        return row.ChangeId;
    }

    private static CatalogEntry Entry(string id, Operation apply, Operation undo) => new()
    {
        Id = id, Title = id, Explanation = id, Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible,
        TargetPublisher = TargetPublisher.Microsoft, OemRole = OemRole.None, DependencyChecks = [],
        Compatibility = new Compatibility { FeatureVersions = ["11-25H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
        Validation = [new ValidationRecord { FeatureVersion = "11-25H2", Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
        TestedOn = [new TestedBuild { FeatureVersion = "11-25H2", Build = 26200 }],
        Operations = [apply, undo], Detect = [apply], Apply = [apply], Verify = [apply], Undo = [undo],
    };

    private static RequestHandler Handler(ChangeJournal journal, WindowsSystemAdapter adapter, CatalogEntry entry,
        List<AuthorizedPlanV1> plans, Action<AuthorizedPlanV1>? whileAsking = null, bool protectedConsent = true)
    {
        var settings = new EngineIpcSettings
        {
            FeatureVersion = "11-25H2",
            Pc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
            DryRun = false, ExplicitOptIn = true, AllowLiveRecovery = true, RequireExactTupleAdmission = false,
            RequireProtectedConsent = protectedConsent, ReleaseEpoch = 1, CatalogEpoch = 1, PolicyEpoch = 1,
            ConsentGate = new Gate(plan => { plans.Add(plan); whileAsking?.Invoke(plan); return ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow); }),
            ConnectionNonce = "conn-typed-001", RequesterSid = "S-1-5-21-1001", RequesterLogonId = "LUID-1001", RequesterSessionId = 1,
            TargetAccountSid = "S-1-5-21-1001", ElevatedActorSid = "S-1-5-21-1001",
        };
        return new RequestHandler(journal, adapter, adapter, new PassPreflight(), new InMemoryEngineCatalog([entry]), settings);
    }

    private static EntryResult Apply(RequestHandler handler, string id, string run = "first")
    {
        var ct = TestContext.Current.CancellationToken;
        var plan = handler.PlanBatch(new ApplyBatchBody { BatchId = "plan-" + run, EntryIds = [id], ApprovedEntryIds = [id], Parameters = [] }, ct);
        return handler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "batch-" + run, EntryIds = [id], ApprovedEntryIds = [id], Parameters = [],
            PreviewDigests = [new EntryDigest { EntryId = id, Digest = plan.Entries[0].Digest! }],
        }, ct).Entries[0];
    }

    private sealed class Gate(Func<AuthorizedPlanV1, ProtectedConsentReceipt> ask) : IProtectedConsentGate
    {
        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct = default) => ask(plan);
    }

    private sealed class PassPreflight : IPreflight
    {
        public PreflightResult Check(PreflightRequest request) => new(true, true, true, true, []);
    }

    private sealed class TempData : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("revifox-typed-");
        public AdminDataDirectory Admin => new(_dir.FullName, enforceAdminAcl: false);
        public void Dispose() { try { _dir.Delete(recursive: true); } catch (IOException) { } }
    }
}
