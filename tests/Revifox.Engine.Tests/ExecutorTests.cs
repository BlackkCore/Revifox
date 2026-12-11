using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

public class DryRunTests
{
    private static FakeSystemAdapter World() => new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);

    [Fact]
    public void Dry_run_is_the_default_and_never_calls_apply_or_undo()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = World();
        var options = new ExecutionOptions { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc }; // nothing else set
        Assert.True(options.DryRun);
        Assert.False(options.ExplicitOptIn);

        var report = EntryFx.Executor(j, w).Execute("b1", [EntryFx.Startup()], options);

        Assert.True(report.DryRun);
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), w.ValueOf(Ops.Startup()));
        var entry = Assert.Single(report.Entries);
        Assert.Equal(EntryDisposition.Planned, entry.Disposition);
        var change = Assert.Single(entry.Changes);
        Assert.Equal("enabled:Enabled", change.Current);
        Assert.Equal("enabled:Disabled", change.Target);
        Assert.Contains("would set startup entry 'foo-helper' to enabled:Disabled", change.Note);
        var row = Assert.Single(j.Changes("b1"));
        Assert.Equal(ChangeState.NotApplied, row.State);
        Assert.StartsWith("dry-run:", row.Note, StringComparison.Ordinal);
        Assert.Null(row.OriginalText); // nothing was captured because nothing was touched
    }

    [Fact]
    public void Dry_run_reports_an_item_already_in_the_desired_state()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Disabled);
        var report = EntryFx.Executor(j, w).Execute("b1", [EntryFx.Startup()], EntryFx.Dry());
        Assert.Contains("already in the desired state", report.Entries[0].Changes[0].Note);
    }

    [Theory]
    [InlineData(true, true)]    // DryRun left on, opt-in given
    [InlineData(false, false)]  // DryRun turned off, no opt-in
    public void Either_flag_alone_stays_dry_run(bool dryRun, bool optIn)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = World();
        var options = EntryFx.Dry() with { DryRun = dryRun, ExplicitOptIn = optIn };
        Assert.False(options.LeavesDryRun);
        var report = EntryFx.Executor(j, w).Execute("b1", [EntryFx.Startup()], options);
        Assert.True(report.DryRun);
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
        Assert.Equal(EntryDisposition.Planned, report.Entries[0].Disposition);
    }

    [Fact]
    public void A_dry_run_batch_leaves_nothing_for_recovery_to_resolve()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = World();
        EntryFx.Executor(j, w).Execute("b1", [EntryFx.Startup()], EntryFx.Dry());
        Assert.Equal("Nothing to recover.", Recovery.Run(j, w).Summary);
    }

    [Fact]
    public void A_draft_entry_may_still_be_dry_run_planned()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var report = EntryFx.Executor(j, World()).Execute("b1", [EntryFx.Startup(status: ValidationStatus.Draft)], EntryFx.Dry());
        Assert.Equal(EntryDisposition.Planned, report.Entries[0].Disposition);
    }
}

public class EntryStatusGateTests
{
    [Theory]
    [InlineData(ValidationStatus.Draft, true, false)]
    [InlineData(ValidationStatus.FakeTested, true, false)]
    [InlineData(ValidationStatus.DevPcValidated, true, true)]
    [InlineData(ValidationStatus.BetaValidated, true, true)]
    [InlineData(ValidationStatus.Released, true, true)]
    [InlineData(ValidationStatus.Draft, false, false)]
    [InlineData(ValidationStatus.DevPcValidated, false, false)]
    [InlineData(ValidationStatus.Released, false, false)]
    public void Only_devpc_validated_or_better_with_explicit_opt_in_may_leave_dry_run(ValidationStatus status, bool optIn, bool expected) =>
        Assert.Equal(expected, ExecutionGate.Evaluate(EntryFx.Startup(status: status), EntryFx.Fv, EntryFx.Pc.Edition, optIn).MayLeaveDryRun);

    [Fact]
    public void No_validation_record_for_this_feature_version_counts_as_draft()
    {
        var entry = EntryFx.Startup(status: null);
        Assert.Equal(ValidationStatus.Draft, ExecutionGate.StatusFor(entry, EntryFx.Fv, EntryFx.Pc.Edition));
        Assert.False(ExecutionGate.Evaluate(entry, EntryFx.Fv, EntryFx.Pc.Edition, true).MayLeaveDryRun);
        // validated for another version only: still draft here
        var other = entry with { Validation = [new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.Released }] };
        Assert.Equal(ValidationStatus.Draft, ExecutionGate.StatusFor(other, EntryFx.Fv, EntryFx.Pc.Edition));
    }

    [Fact]
    public void A_real_run_executes_a_validated_entry_against_the_fake_and_refuses_a_draft_one()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled).SeedStartup("bar-helper", EnabledState.Enabled);
        var good = EntryFx.Startup();
        var draft = EntryFx.Startup("disable-bar-helper", "bar-helper", ValidationStatus.FakeTested);

        var report = EntryFx.Executor(j, w).Execute("b1", [good, draft], EntryFx.Real());

        Assert.False(report.DryRun);
        Assert.Equal(EntryDisposition.Executed, report.Entries.Single(e => e.EntryId == good.Id).Disposition);
        var refused = report.Entries.Single(e => e.EntryId == draft.Id);
        Assert.Equal(EntryDisposition.Refused, refused.Disposition);
        Assert.Contains("FakeTested", refused.Reason);
        Assert.Equal("enabled:Disabled", w.ValueOf(Ops.Startup("foo-helper")));
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("bar-helper")));
        Assert.Equal(ChangeState.Verified, Assert.Single(j.Changes("b1")).State);
    }

    [Fact]
    public void The_real_adapter_slot_is_a_stub_so_a_real_run_on_it_is_refused_and_nothing_is_journalled()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var report = EntryFx.Executor(j, w, adapter: RealAdapterUnavailable.Instance).Execute("b1", [EntryFx.Startup()], EntryFx.Real());
        Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition);
        Assert.Contains("real adapter is not available", report.Entries[0].Reason);
        Assert.Empty(j.Changes());
        var stub = RealAdapterUnavailable.Instance;
        var snap = new StateSnapshot(OperationKind.DisableStartupEntry, "foo-helper", "enabled:Enabled");
        var pre = MutationPrecondition.Expecting(snap);
        Assert.Throws<RealAdapterUnavailableException>(() => stub.Detect(Ops.Startup()));
        Assert.Throws<RealAdapterUnavailableException>(() => stub.Apply(Ops.Startup(), pre));
        Assert.Throws<RealAdapterUnavailableException>(() => stub.Verify(Ops.Startup(), snap));
        Assert.Throws<RealAdapterUnavailableException>(() => stub.Undo(Ops.Startup(), snap, pre));
    }
}

public class ExecutorPlanTimeTests
{
    [Fact]
    public void Plan_time_lint_refuses_a_signed_but_malicious_entry_with_a_security_weakening_target()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedService("WinDefend", ServiceStartType.Automatic);
        var evil = EntryFx.Service("WinDefend", id: "disable-defender");
        var report = EntryFx.Executor(j, w).Execute("b1", [evil], EntryFx.Real(evil.Id));
        var e = Assert.Single(report.Entries);
        Assert.Equal(EntryDisposition.Refused, e.Disposition);
        Assert.Contains("CAT-SECURITY-WEAKENING", e.Reason);
        Assert.Empty(j.Changes());
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Plan_time_lint_refuses_an_entry_the_linter_rejects()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var bad = EntryFx.Startup() with { Undo = null }; // Reversible without undo
        var report = EntryFx.Executor(j, w).Execute("b1", [bad], EntryFx.Dry());
        Assert.Contains("CAT-UNDO-MISSING", report.Entries[0].Reason);
    }

    [Fact]
    public void A_target_the_engine_did_not_enumerate_is_refused()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter(); // no such startup entry in the world
        var report = EntryFx.Executor(j, w).Execute("b1", [EntryFx.Startup()], EntryFx.Dry());
        Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition);
        Assert.Contains("not enumerated", report.Entries[0].Reason);
        Assert.Empty(j.Changes());
    }

    [Fact]
    public void Publisher_truth_comes_from_enumeration_a_safe_entry_on_a_microsoft_target_is_refused()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled).MarkMicrosoft(OperationKind.DisableStartupEntry, "foo-helper");
        var report = EntryFx.Executor(j, w).Execute("b1", [EntryFx.Startup()], EntryFx.Dry());
        Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition);
        Assert.Contains("Microsoft", report.Entries[0].Reason);
    }

    [Fact]
    public void A_protected_id_is_never_enumerated_by_the_fake()
    {
        var w = new FakeSystemAdapter().SeedService("WinDefend", ServiceStartType.Automatic);
        Assert.Null(w.Find(OperationKind.SetServiceStartType, "WinDefend"));
        Assert.NotNull(new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Manual).Find(OperationKind.SetServiceStartType, "foo-svc"));
    }

    [Fact]
    public void A_needs_ok_entry_runs_only_when_the_user_ticked_it()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Manual);
        var entry = EntryFx.Service();
        var skipped = EntryFx.Executor(j, w).Execute("b1", [entry], EntryFx.Real());
        Assert.Equal(EntryDisposition.Skipped, skipped.Entries[0].Disposition);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
        var ran = EntryFx.Executor(j, w).Execute("b2", [entry], EntryFx.Real(entry.Id));
        Assert.Equal(EntryDisposition.Executed, ran.Entries[0].Disposition);
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void An_entry_outside_the_tested_feature_versions_is_diagnosis_only()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var report = EntryFx.Executor(j, w).Execute("b1", [EntryFx.Startup()], EntryFx.Dry() with { FeatureVersion = "10-22H2" });
        Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition);
        Assert.Contains("diagnosis-only", report.Entries[0].Reason);
    }

    [Fact]
    public void Two_entries_changing_one_target_do_not_both_run()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var report = EntryFx.Executor(j, w).Execute("b1", [EntryFx.Startup(), EntryFx.Startup("other-entry")], EntryFx.Dry());
        Assert.Equal(EntryDisposition.Planned, report.Entries[0].Disposition);
        Assert.Equal(EntryDisposition.Refused, report.Entries[1].Disposition);
        Assert.Contains("already changed by another entry", report.Entries[1].Reason);
        var twice = EntryFx.Executor(j, w).Execute("b2", [EntryFx.Startup(), EntryFx.Startup()], EntryFx.Dry());
        Assert.Contains("listed twice", Assert.Single(twice.Entries, e => e.Disposition == EntryDisposition.Refused).Reason);
    }

    [Theory]
    [InlineData(0, OperationKind.SetRegistryValue)]
    [InlineData(1, OperationKind.SetServiceStartType)]
    [InlineData(2, OperationKind.DisableScheduledTask)]
    [InlineData(3, OperationKind.DisableStartupEntry)]
    [InlineData(4, OperationKind.RemoveAppPackage)]
    [InlineData(5, OperationKind.CleanRegenerableLocation)]
    [InlineData(6, OperationKind.SetPowerSetting)]
    public void The_closed_dispatch_covers_every_kind_and_an_unknown_kind_is_an_error(int i, OperationKind kind)
    {
        var op = Ops.AllKinds().ElementAt(i);
        Assert.Contains(OperationInfo.TargetOf(op), Executor.Describe(kind, op), StringComparison.Ordinal);
        Assert.Throws<ArgumentOutOfRangeException>(() => Executor.Describe((OperationKind)99, op));
    }
}

public class ExecutorBatchAndPreflightTests
{
    [Fact]
    public void A_batch_is_a_sequence_of_individually_recoverable_changes_and_halts_on_failure()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("a-up", EnabledState.Enabled).SeedStartup("b-up", EnabledState.Enabled).SeedStartup("c-up", EnabledState.Enabled);
        w.FailOn(AdapterCall.Apply, 2);
        var entries = new[] { EntryFx.Startup("e-a", "a-up"), EntryFx.Startup("e-b", "b-up"), EntryFx.Startup("e-c", "c-up") };

        var report = EntryFx.Executor(j, w).Execute("b1", entries, EntryFx.Real());

        Assert.True(report.Halted);
        var rows = j.Changes("b1");
        Assert.Equal([ChangeState.Verified, ChangeState.NotApplied, ChangeState.Planned], rows.Select(r => r.State));
        // each change is individually recoverable: a restart finds nothing wrong with the finished ones and reports the unstarted one
        var recovery = Recovery.Run(j, w);
        Assert.Equal(1, recovery.Interrupted);
        Assert.Equal("enabled:Disabled", w.ValueOf(Ops.Startup("a-up")));
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("b-up")));
        Assert.Equal("enabled:Enabled", w.ValueOf(Ops.Startup("c-up")));
    }

    [Fact]
    public void A_multi_operation_entry_becomes_one_change_per_operation()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("a-up", EnabledState.Enabled).SeedStartup("b-up", EnabledState.Enabled);
        var entry = EntryFx.Startup() with
        {
            Operations = [Ops.Startup("a-up"), Ops.Startup("b-up"), Ops.Startup("a-up", EnabledState.Enabled), Ops.Startup("b-up", EnabledState.Enabled)],
            Detect = [Ops.Startup("a-up"), Ops.Startup("b-up")],
            Apply = [Ops.Startup("a-up"), Ops.Startup("b-up")],
            Verify = [Ops.Startup("a-up"), Ops.Startup("b-up")],
            Undo = [Ops.Startup("a-up", EnabledState.Enabled), Ops.Startup("b-up", EnabledState.Enabled)],
        };
        var report = EntryFx.Executor(j, w).Execute("b1", [entry], EntryFx.Real());
        Assert.Equal(2, report.Entries[0].Changes.Count);
        Assert.All(j.Changes("b1"), r => Assert.Equal(ChangeState.Verified, r.State));
        Assert.Equal([0, 1], j.Changes("b1").Select(r => r.OpIndex));
    }

    [Fact]
    public void Preflight_blocks_a_real_run_without_journal_space_and_journals_nothing()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var report = EntryFx.Executor(j, w, freeBytes: 10).Execute("b1", [EntryFx.Startup()], EntryFx.Real());
        Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition);
        Assert.Contains("pre-flight failed", report.Entries[0].Reason);
        Assert.NotEmpty(report.PreflightIssues);
        Assert.Empty(j.Changes());
        Assert.Equal(0, w.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Preflight_blocks_a_real_run_on_a_low_battery_without_the_charger()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var report = EntryFx.Executor(j, w, battery: new BatteryStatus(true, 10, false)).Execute("b1", [EntryFx.Startup()], EntryFx.Real());
        Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition);
        Assert.Contains("Battery", report.Entries[0].Reason);
    }

    [Fact]
    public void A_dry_run_reports_preflight_issues_but_is_not_blocked_by_them()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var report = EntryFx.Executor(j, w, battery: new BatteryStatus(true, 10, false)).Execute("b1", [EntryFx.Startup()], EntryFx.Dry());
        Assert.Equal(EntryDisposition.Planned, report.Entries[0].Disposition);
        Assert.NotEmpty(report.PreflightIssues);
    }
}
