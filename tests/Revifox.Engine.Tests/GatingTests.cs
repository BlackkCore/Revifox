using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

// M4 Task 7: managed-PC / policy gating, compatibility (version + edition + architecture), dependency checks, entry rollback.
// All against the in-memory fake; nothing here can reach Windows.

internal static class GateFx
{
    public static FakeSystemAdapter World() => new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);

    public static Executor Exec(ChangeJournal j, FakeSystemAdapter w, IDependencyProbe? probe = null) =>
        new(j, w, w, new Preflight(new Free(), new Charged()), null, probe);

    private sealed class Free : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Charged : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    /// <summary>Safe entry with a dependency check on a startup disable.</summary>
    public static CatalogEntry WithDependency(DependencyCheck check = DependencyCheck.BatteryPresent) => EntryFx.Startup() with { DependencyChecks = [check] };

    /// <summary>NeedsOk, Microsoft-published Print Spooler entry (the linter forces the PrintersInstalled declaration).</summary>
    public static CatalogEntry Spooler() => EntryFx.Service("spooler", id: "disable-spooler") with
    {
        TargetPublisher = TargetPublisher.Microsoft,
        DependencyChecks = [DependencyCheck.PrintersInstalled],
    };

    /// <summary>One entry, two operations: foo-helper then bar-helper.</summary>
    public static CatalogEntry TwoOps() => EntryFx.Startup("two-ops") with
    {
        Operations = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper"), Ops.Startup("foo-helper", EnabledState.Enabled), Ops.Startup("bar-helper", EnabledState.Enabled)],
        Detect = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
        Apply = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
        Verify = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
        Undo = [Ops.Startup("foo-helper", EnabledState.Enabled), Ops.Startup("bar-helper", EnabledState.Enabled)],
    };

    public static FakeSystemAdapter TwoWorld() => World().SeedStartup("bar-helper", EnabledState.Enabled);
}

public class ManagedPcGatingTests
{
    [Theory]
    [InlineData(ManagedPcState.Managed, false)]
    [InlineData(ManagedPcState.Managed, true)]
    [InlineData(ManagedPcState.PossiblyManaged, false)]
    [InlineData(ManagedPcState.PossiblyManaged, true)]
    public void A_managed_or_possibly_managed_pc_is_diagnosis_only_in_dry_run_and_real_runs_with_the_banner(ManagedPcState state, bool real)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = GateFx.World();
        var options = (real ? EntryFx.Real() : EntryFx.Dry()) with { Pc = EntryFx.Managed(state) };

        var report = GateFx.Exec(j, w).Execute("b1", [EntryFx.Startup()], options);

        var entry = Assert.Single(report.Entries);
        Assert.Equal(EntryDisposition.Refused, entry.Disposition);
        Assert.True(entry.DiagnosisOnly);
        Assert.Contains("diagnosis-only", entry.Reason);
        Assert.True(report.ManagedPcBanner);
        Assert.Equal(state, report.ManagedPcState);
        Assert.Empty(j.Changes());
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup()));
    }

    [Fact]
    public void A_pc_that_was_never_assessed_fails_closed_as_possibly_managed()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var options = EntryFx.Real() with { Pc = EntryFx.Pc with { Managed = null } };
        var report = GateFx.Exec(j, GateFx.World()).Execute("b1", [EntryFx.Startup()], options);
        Assert.True(report.Entries[0].DiagnosisOnly);
        Assert.True(report.ManagedPcBanner);
        Assert.Equal(ManagedPcState.PossiblyManaged, report.ManagedPcState);
    }

    [Fact]
    public void An_unmanaged_pc_has_no_banner_and_the_entry_is_planned()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var report = GateFx.Exec(j, GateFx.World()).Execute("b1", [EntryFx.Startup()], EntryFx.Dry());
        Assert.False(report.ManagedPcBanner);
        Assert.Equal(ManagedPcState.Unmanaged, report.ManagedPcState);
        Assert.Equal(EntryDisposition.Planned, report.Entries[0].Disposition);
        Assert.False(report.Entries[0].DiagnosisOnly);
    }

    [Fact]
    public void With_the_explicit_policy_opt_in_a_managed_pc_still_gets_the_banner_but_policy_settings_stay_diagnosis_only()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = GateFx.World().SeedStartup("pol-helper", EnabledState.Enabled);
        w.Put(OperationKind.DisableStartupEntry, "pol-helper", "enabled:Enabled", "policy:gpo");
        var options = EntryFx.Real() with { Pc = EntryFx.Managed(ManagedPcState.Managed, ManagedPcMode.AllowFixesNotControlledByPolicy) };

        var report = GateFx.Exec(j, w).Execute("b1", [EntryFx.Startup(), EntryFx.Startup("disable-pol", "pol-helper")], options);

        Assert.True(report.ManagedPcBanner);
        Assert.Equal(EntryDisposition.Executed, report.Entries[0].Disposition);
        Assert.Equal("enabled:Disabled", w.ValueOf(Ops.Startup()));
        Assert.Equal(EntryDisposition.Refused, report.Entries[1].Disposition);
        Assert.True(report.Entries[1].DiagnosisOnly);
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("pol-helper")));
    }
}

public class PolicyGatingTests
{
    [Fact]
    public void A_policy_controlled_setting_is_diagnosis_only_at_plan_time_in_dry_run_and_real_runs()
    {
        foreach (var real in new[] { false, true })
        {
            using var dir = new TempDataDirectory();
            using var j = ChangeJournal.Open(dir);
            var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
            w.Put(OperationKind.DisableStartupEntry, "foo-helper", "enabled:Enabled", "policy:mdm");

            var report = GateFx.Exec(j, w).Execute("b1", [EntryFx.Startup()], real ? EntryFx.Real() : EntryFx.Dry());

            var entry = Assert.Single(report.Entries);
            Assert.Equal(EntryDisposition.Refused, entry.Disposition);
            Assert.True(entry.DiagnosisOnly);
            Assert.Contains("organizational policy", entry.Reason);
            Assert.Empty(j.Changes());
            Assert.Equal(0, w.CallCount(AdapterCall.Apply));
        }
    }

    [Fact]
    public void A_policy_probe_result_on_a_setting_without_a_fingerprint_also_blocks()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        w.MarkPolicyControlled(OperationKind.SetRegistryValue, "visual-effects.transparency");
        var entry = EntryFx.Startup("tweak", "x") with
        {
            Operations = [Ops.Reg(), Ops.Reg(v: 1)], Detect = [Ops.Reg()], Apply = [Ops.Reg()], Verify = [Ops.Reg()], Undo = [Ops.Reg(v: 1)],
        };
        var report = GateFx.Exec(j, w).Execute("b1", [entry], EntryFx.Real());
        Assert.True(report.Entries[0].DiagnosisOnly);
        Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition);
    }

    [Fact]
    public void Apply_time_refusal_policy_that_appears_between_plan_and_apply_is_never_overridden()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = GateFx.World();
        // plan time passes (no policy); the very first Detect of the run sees the policy appear
        w.ChangeBefore(AdapterCall.Detect, 1, x => x.Put(OperationKind.DisableStartupEntry, "foo-helper", "enabled:Enabled", "policy:gpo"));

        var report = GateFx.Exec(j, w).Execute("b1", [EntryFx.Startup()], EntryFx.Real());

        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup()));
        var row = Assert.Single(j.Changes("b1"));
        Assert.Equal(ChangeState.NotApplied, row.State);
        Assert.StartsWith("refused at apply time", row.Note, StringComparison.Ordinal);
        Assert.Contains("policy", row.Note);
        Assert.NotNull(row.OriginalText); // the original was durable before the refusal
        Assert.Contains("did not complete", report.Entries[0].Reason);
    }

    [Fact]
    public void Apply_time_refusal_also_covers_a_policy_probe_result_that_arrives_late()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = GateFx.World();
        w.ChangeBefore(AdapterCall.Detect, 1, x => x.MarkPolicyControlled(OperationKind.DisableStartupEntry, "foo-helper"));
        GateFx.Exec(j, w).Execute("b1", [EntryFx.Startup()], EntryFx.Real());
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
        Assert.Equal(ChangeState.NotApplied, Assert.Single(j.Changes("b1")).State);
    }
}

public class CompatibilityGatingTests
{
    [Theory]
    [InlineData("Pro", "X64", "11-26H2", true)]
    [InlineData("Home", "X64", "11-26H2", true)]
    [InlineData("Enterprise", "X64", "11-26H2", false)]   // edition outside the entry's list
    [InlineData("Pro", "Arm64", "11-26H2", false)]        // architecture outside
    [InlineData("Pro", "X64", "10-22H2", false)]          // feature version outside
    [InlineData(null, "X64", "11-26H2", false)]           // unknown edition fails closed
    [InlineData("Pro", null, "11-26H2", false)]           // unknown architecture fails closed
    public void Feature_version_edition_and_architecture_must_all_be_inside_the_tested_range(string? edition, string? arch, string version, bool inside)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var pc = EntryFx.Pc with
        {
            Edition = edition is null ? null : Enum.Parse<WindowsEdition>(edition),
            Architecture = arch is null ? null : Enum.Parse<CpuArchitecture>(arch),
        };
        // The tested range binds a fix that cannot be fully undone; reversible ones are covered by UntestedApplyTests.
        var strict = EntryFx.NotFullyReversible(EntryFx.Startup());
        var options = EntryFx.Dry(strict.Id) with { FeatureVersion = version, Pc = pc };

        var report = GateFx.Exec(j, GateFx.World()).Execute("b1", [strict], options);

        var entry = Assert.Single(report.Entries);
        if (inside)
        {
            Assert.Equal(EntryDisposition.Planned, entry.Disposition);
            return;
        }
        Assert.Equal(EntryDisposition.Refused, entry.Disposition);
        Assert.True(entry.DiagnosisOnly);
        Assert.Contains("outside the tested range", entry.Reason);
        Assert.Empty(j.Changes());
    }

    [Theory]
    [InlineData("Core", WindowsEdition.Home)]
    [InlineData("CoreN", WindowsEdition.Home)]
    [InlineData("Professional", WindowsEdition.Pro)]
    [InlineData("Enterprise", WindowsEdition.Enterprise)]
    [InlineData("Education", WindowsEdition.Education)]
    [InlineData("IoTEnterprise", null)]
    [InlineData("ProfessionalWorkstation", null)]
    [InlineData("", null)]
    public void The_os_info_edition_maps_to_the_catalog_edition_and_anything_else_is_unknown(string editionId, WindowsEdition? expected)
    {
        var os = new OsInfo(26300, 1, "26H2", editionId, "X64", 0, true, true);
        Assert.Equal(expected, Revifox.Engine.PcProfile.From(os, null).Edition);
        Assert.Equal(CpuArchitecture.X64, Revifox.Engine.PcProfile.From(os, null).Architecture);
        Assert.Equal(CpuArchitecture.Arm64, Revifox.Engine.PcProfile.From(os with { Architecture = "Arm64" }, null).Architecture);
        Assert.Null(Revifox.Engine.PcProfile.From(os with { Architecture = "RiscV" }, null).Architecture);
    }
}

public class DependencyGatingTests
{
    [Fact]
    public void A_disabling_operation_whose_dependent_is_present_is_diagnosis_only_and_nothing_is_journalled()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedService("spooler", ServiceStartType.Automatic);
        w.MarkMicrosoft(OperationKind.SetServiceStartType, "spooler");
        var probe = new FakeDependencyProbe().Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present);

        var report = GateFx.Exec(j, w, probe).Execute("b1", [GateFx.Spooler()], EntryFx.Real("disable-spooler"));

        var entry = Assert.Single(report.Entries);
        Assert.Equal(EntryDisposition.Refused, entry.Disposition);
        Assert.True(entry.DiagnosisOnly);
        Assert.Contains("printer is installed", entry.Reason);
        Assert.Empty(j.Changes());
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc("spooler")));
    }

    [Fact]
    public void With_no_printer_the_spooler_entry_runs_once_the_user_ticked_it_and_not_before()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedService("spooler", ServiceStartType.Automatic);
        w.MarkMicrosoft(OperationKind.SetServiceStartType, "spooler");
        var probe = new FakeDependencyProbe();

        var unticked = GateFx.Exec(j, w, probe).Execute("b1", [GateFx.Spooler()], EntryFx.Real());
        Assert.Equal(EntryDisposition.Skipped, unticked.Entries[0].Disposition);
        Assert.Equal("needs your OK", unticked.Entries[0].Reason);

        var ticked = GateFx.Exec(j, w, probe).Execute("b2", [GateFx.Spooler()], EntryFx.Real("disable-spooler"));
        Assert.Equal(EntryDisposition.Executed, ticked.Entries[0].Disposition);
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("spooler")));
        Assert.Contains(DependencyCheck.PrintersInstalled, probe.Asked);
    }

    [Theory]
    [InlineData(DependencyCheck.PrintersInstalled)]
    [InlineData(DependencyCheck.BluetoothAdapter)]
    [InlineData(DependencyCheck.SearchDependents)]
    [InlineData(DependencyCheck.BatteryPresent)]
    public void Every_check_blocks_when_its_dependent_is_present_and_is_ignored_for_a_non_disabling_operation(DependencyCheck check)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var probe = new FakeDependencyProbe().Set(check, DependencyPresence.Present);

        var blocked = GateFx.Exec(j, GateFx.World(), probe).Execute("b1", [GateFx.WithDependency(check)], EntryFx.Dry());
        Assert.True(blocked.Entries[0].DiagnosisOnly);

        // enabling a startup entry is not a disabling operation: the dependency is irrelevant
        var enabling = GateFx.WithDependency(check) with { Apply = [Ops.Startup("foo-helper", EnabledState.Enabled)] };
        Assert.False(Dependencies.IsDisabling(enabling.Apply[0]));
        Assert.Equal(DependencyVerdict.Ok, Dependencies.Evaluate(enabling, probe).Verdict);
    }

    [Fact]
    public void An_unknown_or_unreadable_dependency_is_never_treated_as_absent()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var unknown = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Unknown);
        var throws = new FakeDependencyProbe().Unreadable(DependencyCheck.BatteryPresent);

        foreach (var probe in new IDependencyProbe?[] { unknown, throws, null })
        {
            var report = GateFx.Exec(j, GateFx.World(), probe).Execute($"b-{Guid.NewGuid():N}", [GateFx.WithDependency()], EntryFx.Dry());
            Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition); // Safe tier: not offered without a confirmed check
            Assert.True(report.Entries[0].DiagnosisOnly);
            Assert.Contains("could not confirm", report.Entries[0].Reason);
        }
    }

    [Fact]
    public void An_unknown_dependency_on_a_NeedsOk_entry_needs_the_ticked_ok_with_the_reason()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var entry = GateFx.WithDependency() with { Tier = Tier.NeedsOk, Id = "needs-ok-startup" };
        var unknown = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Unknown);

        var unticked = GateFx.Exec(j, GateFx.World(), unknown).Execute("b1", [entry], EntryFx.Dry());
        Assert.Equal(EntryDisposition.Skipped, unticked.Entries[0].Disposition);
        Assert.Contains("could not confirm", unticked.Entries[0].Reason);

        var ticked = GateFx.Exec(j, GateFx.World(), unknown).Execute("b2", [entry], EntryFx.Dry(entry.Id));
        Assert.Equal(EntryDisposition.Planned, ticked.Entries[0].Disposition);
    }

    [Fact]
    public void Apply_time_refusal_a_printer_added_between_plan_and_apply_stops_the_disable()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedService("spooler", ServiceStartType.Automatic);
        w.MarkMicrosoft(OperationKind.SetServiceStartType, "spooler");
        var probe = new FakeDependencyProbe();
        w.ChangeBefore(AdapterCall.Detect, 1, _ => probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));

        var report = GateFx.Exec(j, w, probe).Execute("b1", [GateFx.Spooler()], EntryFx.Real("disable-spooler"));

        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc("spooler")));
        var row = Assert.Single(j.Changes("b1"));
        Assert.Equal(ChangeState.NotApplied, row.State);
        Assert.Contains("printer", row.Note);
        Assert.Contains("did not complete", report.Entries[0].Reason);
    }
}

public class EntryRollbackTests
{
    [Fact]
    public void A_failure_in_the_second_operation_rolls_back_the_verified_first_one()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = GateFx.TwoWorld().FailOn(AdapterCall.Apply, 2);

        var report = GateFx.Exec(j, w).Execute("b1", [GateFx.TwoOps()], EntryFx.Real());

        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("foo-helper"))); // rolled back through the journal
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("bar-helper")));
        var rows = j.Changes("b1");
        Assert.Equal([ChangeState.Reverted, ChangeState.NotApplied], rows.Select(r => r.State));
        Assert.True(report.Halted);
        var entry = Assert.Single(report.Entries);
        Assert.Contains("rolled back", entry.Reason);
        Assert.Contains("not half applied", entry.Reason);
        Assert.Equal(ChangeState.Reverted, entry.Changes[0].State);
        Assert.Equal(1, w.CallCount(AdapterCall.Undo)); // the journalled original was restored, once
    }

    [Fact]
    public void A_verify_failure_in_the_second_operation_rolls_back_both_and_a_different_entry_is_untouched()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = GateFx.TwoWorld().SeedStartup("baz-helper", EnabledState.Enabled).FailOn(AdapterCall.Verify, 2);
        var other = EntryFx.Startup("other-entry", "baz-helper");

        var report = GateFx.Exec(j, w).Execute("b1", [GateFx.TwoOps(), other], EntryFx.Real());

        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("foo-helper")));
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("bar-helper")));
        Assert.Equal("enabled:Disabled", w.ValueOf(Ops.Startup("baz-helper"))); // an independent entry still completes
        Assert.Equal(ChangeState.Verified, j.Changes("b1").Single(r => r.EntryId == "other-entry").State);
        Assert.Equal([ChangeState.Reverted, ChangeState.RolledBack], j.Changes("b1").Where(r => r.EntryId == "two-ops").Select(r => r.State));
        Assert.Equal("all changes completed", report.Entries[1].Reason);
    }

    [Fact]
    public void An_operation_refused_at_apply_time_rolls_back_the_earlier_ones_and_later_ones_are_not_applied()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = GateFx.TwoWorld();
        // the second operation's Detect (the 2nd one in the run) sees policy appear
        w.ChangeBefore(AdapterCall.Detect, 2, x => x.Put(OperationKind.DisableStartupEntry, "bar-helper", "enabled:Enabled", "policy:gpo"));

        var report = GateFx.Exec(j, w).Execute("b1", [GateFx.TwoOps()], EntryFx.Real());

        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("foo-helper")));
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("bar-helper")));
        Assert.Equal(1, w.CallCount(AdapterCall.Apply)); // only the first operation was ever applied
        Assert.Equal([ChangeState.Reverted, ChangeState.NotApplied], j.Changes("b1").Select(r => r.State));
        Assert.Contains("rolled back", report.Entries[0].Reason);
    }

    [Fact]
    public void An_item_that_vanished_meanwhile_cannot_be_rolled_back_and_the_entry_is_reported_as_partly_applied()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = GateFx.TwoWorld().FailOn(AdapterCall.Apply, 2);
        // between the first apply and the failure the first startup entry disappears: it is never recreated
        w.ChangeBefore(AdapterCall.Apply, 2, x => x.Remove(OperationKind.DisableStartupEntry, "foo-helper"));

        var report = GateFx.Exec(j, w).Execute("b1", [GateFx.TwoOps()], EntryFx.Real());

        Assert.Equal(Vocabulary.Absent, w.ValueOf(Ops.Startup("foo-helper")));
        Assert.Equal(ChangeState.NoLongerApplicable, j.Changes("b1")[0].State);
        Assert.Contains("partly applied", report.Entries[0].Reason);
    }

    [Fact]
    public void Rollback_that_the_engine_cannot_do_is_reported_as_partly_applied()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedPackage("Contoso.Bloat_1a2b").SeedStartup("foo-helper", EnabledState.Enabled);
        var entry = EntryFx.Remove() with
        {
            Id = "remove-then-startup",
            Operations = [Ops.Pkg(), Ops.Startup()],
            Detect = [Ops.Pkg(), Ops.Startup()],
            Apply = [Ops.Pkg(), Ops.Startup()],
            Verify = [Ops.Pkg(), Ops.Startup()],
        };
        w.FailOn(AdapterCall.Apply, 2);

        var report = GateFx.Exec(j, w).Execute("b1", [entry], EntryFx.Real(entry.Id));

        Assert.Equal(ChangeState.Verified, j.Changes("b1")[0].State); // a package removal is never undone by the engine
        Assert.Contains("partly applied", report.Entries[0].Reason);
    }
}

public class ReApplyGuardTests
{
    private static (string Id, FakeSystemAdapter World) Reverted(ChangeJournal j, string entryId = "entry-a")
    {
        var w = new FakeSystemAdapter().Put(UndoFx.Svc, "foo-svc", "start:Manual", "image:a1");
        var result = new ChangeRunner(j, w).Run($"u{j.HeadSeq}", [Ops.Spec(Ops.Svc(), entryId)]);
        w.Put(UndoFx.Svc, "foo-svc", "start:Manual", "image:a1"); // Windows reverted it
        return (result.Changes[0].ChangeId, w);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_revoked_entry_is_not_re_applied_in_dry_run_or_live(bool live)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = Reverted(j);
        var applyCalls = w.CallCount(AdapterCall.Apply);

        var r = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w, new FakeRevocations("entry-a")), dryRun: !live);

        Assert.Equal(ReApplyOutcome.Revoked, r.Outcome);
        Assert.Equal(applyCalls, w.CallCount(AdapterCall.Apply));
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State);
        Assert.Single(j.Changes()); // no new change
    }

    [Fact]
    public void A_revocation_lookup_that_throws_fails_closed_before_anything_is_read()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = Reverted(j);
        var detects = w.CallCount(AdapterCall.Detect);

        var r = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w, new ThrowingRevocations()), dryRun: false);

        Assert.Equal(ReApplyOutcome.Revoked, r.Outcome);
        Assert.Equal(detects, w.CallCount(AdapterCall.Detect));
    }

    private sealed class ThrowingRevocations : IRevocationCheck { public bool IsRevoked(string entryId) => throw new InvalidOperationException("no list"); }

    [Fact]
    public void Pre_flight_failure_stops_a_live_re_apply_but_not_the_dry_run_report()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = Reverted(j);
        var lowBattery = new BatteryStatus(true, 5, false);

        var live = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w, battery: lowBattery), dryRun: false);
        Assert.Equal(ReApplyOutcome.PreflightFailed, live.Outcome);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
        Assert.Single(j.Changes());

        var noSpace = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w, freeBytes: 10), dryRun: false);
        Assert.Equal(ReApplyOutcome.PreflightFailed, noSpace.Outcome);

        Assert.Equal(ReApplyOutcome.ReApplied, UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w, battery: lowBattery)).Outcome);
    }

    [Fact]
    public void A_managed_pc_is_never_re_applied_even_when_everything_else_allows_it()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = Reverted(j);
        var r = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w, pc: EntryFx.Managed(ManagedPcState.PossiblyManaged)), dryRun: false);
        Assert.Equal(ReApplyOutcome.ManagedPc, r.Outcome);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void Policy_from_the_enumeration_is_never_overridden_by_a_re_apply()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = Reverted(j);
        w.MarkPolicyControlled(UndoFx.Svc, "foo-svc");
        var r = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w), dryRun: false);
        Assert.Equal(ReApplyOutcome.PolicyControlled, r.Outcome);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void The_old_change_is_marked_reverted_only_after_the_new_one_is_verified()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = Reverted(j);
        w.FailOn(AdapterCall.Apply, 2); // the re-apply's apply fails

        var failed = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w), dryRun: false);

        Assert.Equal(ReApplyOutcome.Failed, failed.Outcome);
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State); // the record of the fix is not lost by a failed re-apply

        var ok = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w), dryRun: false);
        Assert.Equal(ReApplyOutcome.ReApplied, ok.Outcome);
        Assert.Equal(ChangeState.Reverted, j.Get(id)!.State);
        Assert.Contains(ok.NewChangeId!, j.Get(id)!.Note, StringComparison.Ordinal);
    }
}
