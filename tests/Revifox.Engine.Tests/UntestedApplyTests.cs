using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>
/// A reversible fix may be applied on any unmanaged Windows 11 x64 client PC, with no test record needed for it, but only after the user accepts
/// "Not tested on your Windows version or edition" (and/or the out-of-support warning). Startup fixes are excepted: their original is not stored
/// exactly. Fake adapter only.
/// </summary>
public class UntestedApplyTests
{
    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class UnreadableAdapter(FakeSystemAdapter inner) : ISystemAdapter
    {
        public StateSnapshot Detect(Operation op) => throw new InvalidOperationException("cannot read");
        public AdapterResult Apply(Operation op, MutationPrecondition precondition) => inner.Apply(op, precondition);
        public AdapterResult Verify(Operation op, StateSnapshot? expectedOrigin = null) => inner.Verify(op, expectedOrigin);
        public AdapterResult Undo(Operation op, StateSnapshot restore, MutationPrecondition precondition) => inner.Undo(op, restore, precondition);
    }

    private static readonly DateTimeOffset Today = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);

    /// <summary>Proven on 24H2 Enterprise only, and its compatibility lists nothing else.</summary>
    private static CatalogEntry Proven() => EntryFx.Service() with
    {
        Compatibility = new Compatibility { FeatureVersions = ["11-24H2"], Editions = [WindowsEdition.Enterprise], Architectures = [CpuArchitecture.X64] },
        TestedOn = [new TestedBuild { FeatureVersion = "11-24H2", Build = 26100 }],
        Validation = [new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Enterprise] }],
    };

    private static PcProfile Pc(WindowsEdition? edition) => EntryFx.Pc with { Edition = edition };

    private static FakeSystemAdapter World() => new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Manual).SeedStartup("foo-helper", EnabledState.Enabled);

    private static ExecutionOptions Options(CatalogEntry entry, string fv, PcProfile pc, bool accept, bool real = true) => new()
    {
        FeatureVersion = fv,
        Pc = pc,
        DryRun = !real,
        ExplicitOptIn = real,
        ApprovedEntryIds = new HashSet<string> { entry.Id },
        AcceptedWarningEntryIds = accept ? new HashSet<string> { entry.Id } : new HashSet<string>(),
    };

    private static (EntryReport Report, FakeSystemAdapter World) Run(CatalogEntry entry, string fv, PcProfile pc, bool accept, bool real = true, DateTimeOffset? now = null)
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = World();
        var report = EntryFx.Executor(journal, world, clock: new FixedClock(now ?? Today)).Execute("b1", [entry], Options(entry, fv, pc, accept, real));
        return (Assert.Single(report.Entries), world);
    }

    [Fact]
    public void Untested_without_acceptance_is_skipped_and_nothing_changes()
    {
        var (report, world) = Run(Proven(), "11-25H2", Pc(WindowsEdition.Home), accept: false);
        Assert.Equal(EntryDisposition.Skipped, report.Disposition);
        Assert.Contains("Not tested on your Windows version or edition", report.Reason);
        Assert.True(report.Warning.Untested);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Preview_plans_an_untested_fix_and_carries_the_warning()
    {
        var (report, world) = Run(Proven(), "11-25H2", Pc(WindowsEdition.Pro), accept: false, real: false);
        Assert.Equal(EntryDisposition.Planned, report.Disposition);
        Assert.True(report.Warning.Untested);
        Assert.False(report.Warning.OutOfSupport);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Theory]
    [InlineData("11-21H2", WindowsEdition.Home)]
    [InlineData("11-22H2", WindowsEdition.Pro)]
    [InlineData("11-23H2", WindowsEdition.Education)]
    [InlineData("11-24H2", WindowsEdition.Home)]
    [InlineData("11-25H2", WindowsEdition.Pro)]
    [InlineData("11-26H1", WindowsEdition.Pro)]
    [InlineData("11-26H2", WindowsEdition.Pro)]
    [InlineData("11-26H2", WindowsEdition.Home)]
    public void Accepted_untested_applies_saves_the_original_and_undo_restores_it(string fv, WindowsEdition edition)
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = World();
        var entry = Proven();

        var report = Assert.Single(EntryFx.Executor(journal, world, clock: new FixedClock(Today)).Execute("b1", [entry], Options(entry, fv, Pc(edition), accept: true)).Entries);

        Assert.Equal(EntryDisposition.Executed, report.Disposition);
        Assert.Equal("start:Disabled", world.ValueOf(Ops.Svc()));
        var row = Assert.Single(journal.Changes("b1"));
        Assert.Equal("start:Manual", row.Original!.Value);

        var undo = new UndoService(journal, world, targets: world).Undo(row.ChangeId, UndoOptions.Live);
        Assert.True(undo.WorldChanged, undo.Explanation);
        Assert.Equal("start:Manual", world.ValueOf(Ops.Svc()));
    }

    [Theory]
    [InlineData("11-21H2", WindowsEdition.Pro, true)]
    [InlineData("11-22H2", WindowsEdition.Enterprise, true)]
    [InlineData("11-23H2", WindowsEdition.Home, true)]
    [InlineData("11-23H2", WindowsEdition.Enterprise, true)]
    [InlineData("11-24H2", WindowsEdition.Pro, true)]
    [InlineData("11-24H2", WindowsEdition.Education, false)]
    [InlineData("11-25H2", WindowsEdition.Home, false)]
    [InlineData("11-26H1", WindowsEdition.Home, false)] // no end date known to this app: not claimed
    [InlineData("11-26H2", WindowsEdition.Pro, false)]  // no end date encoded: never blocks, never claimed
    public void Out_of_support_is_stated_only_when_known(string fv, WindowsEdition edition, bool ended)
    {
        var (report, _) = Run(Proven(), fv, Pc(edition), accept: false);
        Assert.Equal(ended, report.Warning.OutOfSupport);
        Assert.Equal(ended, report.Reason.Contains("Microsoft no longer supports this version of Windows"));
    }

    [Fact]
    public void Tested_and_supported_needs_no_acceptance()
    {
        var (report, _) = Run(Proven(), "11-24H2", Pc(WindowsEdition.Enterprise), accept: false);
        Assert.Equal(EntryDisposition.Executed, report.Disposition);
        Assert.False(report.Warning.Needed);
    }

    [Fact]
    public void Tested_but_out_of_support_needs_acceptance_of_that_warning_only()
    {
        var later = new DateTimeOffset(2028, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var (skipped, world) = Run(Proven(), "11-24H2", Pc(WindowsEdition.Enterprise), accept: false, now: later);
        Assert.Equal(EntryDisposition.Skipped, skipped.Disposition);
        Assert.False(skipped.Warning.Untested);
        Assert.True(skipped.Warning.OutOfSupport);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));

        Assert.Equal(EntryDisposition.Executed, Run(Proven(), "11-24H2", Pc(WindowsEdition.Enterprise), accept: true, now: later).Report.Disposition);
    }

    [Theory]
    [InlineData("ProfessionalWorkstation", true)]
    [InlineData("ProfessionalEducation", true)]
    [InlineData("IoTEnterprise", true)]
    [InlineData("EnterpriseS", true)]
    [InlineData("ServerStandard", false)] // Windows Server is not Windows 11
    [InlineData("ServerDatacenter", false)]
    [InlineData("", false)]               // edition unreadable: fail closed
    public void Other_client_editions_are_open_after_acceptance_but_server_and_unreadable_are_not(string editionId, bool open)
    {
        var os = new OsInfo(26100, 1, "24H2", editionId, "X64", 60, false, false);
        var pc = PcProfile.From(os, EntryFx.Pc.Managed);
        var (report, world) = Run(Proven(), os.FeatureVersion, pc, accept: true);
        Assert.Equal(open ? EntryDisposition.Executed : EntryDisposition.Refused, report.Disposition);
        Assert.Equal(open ? 1 : 0, world.CallCount(AdapterCall.Apply));
    }

    [Theory]
    [InlineData("11-25H2", "arm64")]
    [InlineData("11-25H2", "managed")]
    [InlineData("11-25H2", "possiblyManaged")]
    [InlineData("11-25H2", "notAssessed")]
    [InlineData("10-22H2", "plain")]
    [InlineData("11-25H2", "managedModeThatAllowsSomeFixes")]
    public void Everything_else_stays_closed_even_when_accepted(string fv, string kind)
    {
        var pc = Pc(WindowsEdition.Pro);
        pc = kind switch
        {
            "arm64" => pc with { Architecture = CpuArchitecture.Arm64 },
            "managed" => pc with { Managed = new ManagedPcAssessment(ManagedPcState.Managed, []) },
            "possiblyManaged" => pc with { Managed = new ManagedPcAssessment(ManagedPcState.PossiblyManaged, []) },
            "notAssessed" => pc with { Managed = null },
            "managedModeThatAllowsSomeFixes" => pc with { Managed = new ManagedPcAssessment(ManagedPcState.Managed, []), ManagedMode = ManagedPcMode.AllowFixesNotControlledByPolicy },
            _ => pc,
        };
        var (report, world) = Run(Proven(), fv, pc, accept: true);
        Assert.NotEqual(EntryDisposition.Executed, report.Disposition);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void A_fix_with_no_real_test_record_anywhere_still_opens_after_acceptance()
    {
        var neverTested = Proven() with { Validation = [new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.FakeTested }] };

        var (skipped, untouched) = Run(neverTested, "11-24H2", Pc(WindowsEdition.Enterprise), accept: false);
        Assert.Equal(EntryDisposition.Skipped, skipped.Disposition);
        Assert.True(skipped.Warning.Untested);
        Assert.Equal(0, untouched.CallCount(AdapterCall.Apply));

        Assert.Equal(EntryDisposition.Executed, Run(neverTested, "11-26H2", Pc(WindowsEdition.Pro), accept: true).Report.Disposition);
    }

    [Fact]
    public void A_fix_that_cannot_be_fully_undone_stays_closed()
    {
        foreach (var r in new[] { Reversibility.PartlyReversible, Reversibility.NotReversible })
            Assert.False(ValidationGate.OpenByAcceptance(Proven() with { Reversibility = r }, "11-25H2", WindowsEdition.Pro, CpuArchitecture.X64));
        Assert.True(ValidationGate.OpenByAcceptance(Proven(), "11-25H2", WindowsEdition.Pro, CpuArchitecture.X64));
    }

    [Fact]
    public void A_startup_fix_keeps_the_strict_path_because_its_original_is_not_stored_exactly()
    {
        var startup = EntryFx.Startup();
        Assert.False(ValidationGate.OpenByAcceptance(startup, "11-25H2", WindowsEdition.Pro, CpuArchitecture.X64));
        var (report, world) = Run(startup, "11-25H2", Pc(WindowsEdition.Pro), accept: true);
        Assert.NotEqual(EntryDisposition.Executed, report.Disposition);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Theory]
    [InlineData("26H2", "Professional", "11-26H2", WindowsEdition.Pro)]
    [InlineData("26H2", "Core", "11-26H2", WindowsEdition.Home)]
    [InlineData("27H2", "Professional", "11-27H2", WindowsEdition.Pro)]
    public void What_Windows_reports_reaches_the_warn_and_accept_path(string display, string editionId, string featureVersion, WindowsEdition edition)
    {
        var os = new OsInfo(26300, 1, display, editionId, "X64", 60, false, false);
        var pc = PcProfile.From(os, EntryFx.Pc.Managed);
        Assert.Equal(featureVersion, os.FeatureVersion);
        Assert.Equal(edition, pc.Edition);
        Assert.True(pc.OpenByAcceptance(Proven(), os.FeatureVersion));
    }

    [Fact]
    public void Acceptance_never_overrides_policy()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = World().MarkPolicyControlled(OperationKind.SetServiceStartType, "foo-svc");
        var entry = Proven();
        var report = Assert.Single(EntryFx.Executor(journal, world, clock: new FixedClock(Today)).Execute("b1", [entry], Options(entry, "11-25H2", Pc(WindowsEdition.Pro), accept: true)).Entries);
        Assert.NotEqual(EntryDisposition.Executed, report.Disposition);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Acceptance_never_overrides_a_dependency_check()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = World();
        var entry = Proven() with { DependencyChecks = [DependencyCheck.PrintersInstalled] };
        var probe = new FakeDependencyProbe().Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present);
        var executor = new Executor(journal, world, world, new Preflight(new Space(), new Battery()), dependencies: probe, clock: new FixedClock(Today));
        var report = Assert.Single(executor.Execute("b1", [entry], Options(entry, "11-25H2", Pc(WindowsEdition.Pro), accept: true)).Entries);
        Assert.NotEqual(EntryDisposition.Executed, report.Disposition);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    private const string GpuKey = "graphics.hardware-gpu-scheduling";

    private static SetRegistryValue Hags(uint value) => new() { Setting = new EngineTargetId(GpuKey), Value = value };

    // Deliberately not the shipped id: the block follows the setting. Everything else about it would let it run.
    private static CatalogEntry Gpu() => Proven() with
    {
        Id = "faster-graphics",
        TargetPublisher = TargetPublisher.Microsoft,
        Compatibility = new Compatibility
        {
            FeatureVersions = ["11-24H2", "11-25H2"],
            Editions = [WindowsEdition.Pro, WindowsEdition.Enterprise],
            Architectures = [CpuArchitecture.X64],
        },
        Operations = [Hags(2), Hags(1)],
        Detect = [Hags(2)],
        Apply = [Hags(2)],
        Verify = [Hags(2)],
        Undo = [Hags(1)],
    };

    private static (EntryReport Report, FakeSystemAdapter World) RunGpu(string fv, WindowsEdition edition, bool real)
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = new FakeSystemAdapter().SeedRegistry(GpuKey, 1).MarkMicrosoft(OperationKind.SetRegistryValue, GpuKey);
        var entry = Gpu();
        var report = EntryFx.Executor(journal, world, clock: new FixedClock(Today)).Execute("b1", [entry], Options(entry, fv, Pc(edition), accept: true, real));
        return (Assert.Single(report.Entries), world);
    }

    [Theory]
    [InlineData("11-24H2", WindowsEdition.Enterprise)] // even with a real-machine record for exactly this PC
    [InlineData("11-25H2", WindowsEdition.Pro)]
    public void Accepting_the_warning_cannot_enable_gpu_scheduling(string fv, WindowsEdition edition)
    {
        var (report, world) = RunGpu(fv, edition, real: true);
        Assert.NotEqual(EntryDisposition.Executed, report.Disposition);
        Assert.Contains("graphics card", report.Reason);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Gpu_scheduling_can_still_be_previewed_and_offers_no_acceptance()
    {
        var (report, world) = RunGpu("11-25H2", WindowsEdition.Pro, real: false);
        Assert.Equal(EntryDisposition.Planned, report.Disposition);
        Assert.False(report.Warning.Needed);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void A_background_reapply_of_gpu_scheduling_is_refused_too()
    {
        var entry = Gpu();
        var world = new FakeSystemAdapter().SeedRegistry(GpuKey, 1).MarkMicrosoft(OperationKind.SetRegistryValue, GpuKey);
        var decision = EngineAuthorization.AuthorizeForward(new ForwardAuthRequest(entry, null, null, "11-24H2", Pc(WindowsEdition.Enterprise), world, null,
            RequireLiveGate: false, ExplicitOptIn: true, ApprovedEntryIds: null, PersistedMinimum: DependencyPolicy.Unestablished,
            EnforceMinimumValidationInDryRun: true, RequireApprovalEvenInDryRun: false));
        Assert.False(decision.Authorized);
        Assert.Contains("graphics card", decision.Reason);
    }

    [Fact]
    public void Gpu_scheduling_is_labelled_preview_only_even_with_a_record_for_this_pc()
    {
        var label = Revifox.CatalogView.EntryAvailabilityRules.Evaluate(Gpu(), new Revifox.CatalogView.PcFacts("11-24H2", "Enterprise", "X64", ManagedPcState.Unmanaged), Today);
        Assert.Equal("HardwareNotVerified", label.Kind.ToString());
        Assert.False(label.CanApply);
    }

    private sealed class Space : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Battery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    [Fact]
    public void Acceptance_never_replaces_the_opt_in()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = World();
        var entry = Proven();
        var options = Options(entry, "11-25H2", Pc(WindowsEdition.Pro), accept: true) with { ExplicitOptIn = false };
        var report = EntryFx.Executor(journal, world, clock: new FixedClock(Today)).Execute("b1", [entry], options);
        Assert.True(report.DryRun);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void An_original_that_cannot_be_read_stops_before_any_change()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = World();
        var entry = Proven();
        var report = EntryFx.Executor(journal, world, adapter: new UnreadableAdapter(world), clock: new FixedClock(Today))
            .Execute("b1", [entry], Options(entry, "11-25H2", Pc(WindowsEdition.Pro), accept: true));
        Assert.True(report.Halted);
        Assert.Contains("could not read the original state", report.HaltReason);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }
}
