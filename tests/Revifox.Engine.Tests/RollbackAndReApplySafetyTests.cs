using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine.Tests;

/// <summary>
/// Regression and crash-injection tests for:
/// 1. Rollback safety (verification-failure rollback and multi-op entry rollback): enforces policy, target identity/fingerprint,
///    expected state, dependency restrictions, and apply-time guards; records Conflict instead of mutating replaced or policy-owned targets.
/// 2. ReApply safety: revalidates current state/fingerprint/policy/dependencies at the final mutation boundary, requires the verified
///    catalog entry, enforces current compatibility and validation-status gates, and fails closed on missing authorization/context.
/// </summary>
public sealed class RollbackAndReApplySafetyTests
{
    private const OperationKind Svc = OperationKind.SetServiceStartType;
    private const OperationKind Startup = OperationKind.DisableStartupEntry;

    // =========================================================================
    // 1. Verification-failure rollback safety (ChangeRunner.RollBack)
    // =========================================================================

    [Fact]
    public void Verify_failure_rollback_refuses_to_touch_replaced_target_and_records_conflict()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "foo-svc", "start:Manual", "image:v1")
            .FailOn(AdapterCall.Verify, 1);
        // After Verify fails and before DetectForRollback (2nd Detect), the service binary is replaced (image:v2) with same start:Disabled value.
        w.ChangeBefore(AdapterCall.Detect, 2, x => x.Put(Svc, "foo-svc", "start:Disabled", "image:v2"));

        var res = new ChangeRunner(j, w).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]);

        Assert.Equal(0, w.CallCount(AdapterCall.Undo)); // NEVER undo a replaced target
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("foo-svc"))); // current state preserved
        var row = Assert.Single(res.Changes);
        Assert.Equal(ChangeState.Conflict, row.State);
        Assert.Contains("replaced", row.Note, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verify_failure_rollback_refuses_newly_applied_policy_in_fingerprint_and_records_conflict()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "foo-svc", "start:Manual", "image:v1,policy:none")
            .FailOn(AdapterCall.Verify, 1);
        w.ChangeBefore(AdapterCall.Detect, 2, x => x.Put(Svc, "foo-svc", "start:Disabled", "image:v1,policy:gpo"));

        var res = new ChangeRunner(j, w).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]);

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("foo-svc")));
        var row = Assert.Single(res.Changes);
        Assert.Equal(ChangeState.Conflict, row.State);
        Assert.Contains("policy", row.Note, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verify_failure_rollback_through_executor_refuses_enumerator_policy_and_preserves_state()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "foo-svc", "start:Manual", "image:v1")
            .FailOn(AdapterCall.Verify, 1);
        // PolicyProbe reports policy-controlled right after Verify fails, before rollback detect.
        w.ChangeBefore(AdapterCall.Detect, 2, x => x.MarkPolicyControlled(Svc, "foo-svc"));
        var entry = EntryFx.Service("foo-svc", id: "disable-foo-svc");

        var report = EntryFx.Executor(j, w).Execute("b1", [entry], EntryFx.Real(entry.Id));

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("foo-svc")));
        var row = Assert.Single(j.Changes("b1"));
        Assert.Equal(ChangeState.Conflict, row.State);
        Assert.Contains("policy", row.Note, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(ChangeState.Conflict, report.Entries[0].Changes[0].State);
    }

    [Fact]
    public void Verify_failure_rollback_through_executor_refuses_when_dependency_restriction_appears()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "spooler", "start:Manual", "image:sp1")
            .MarkMicrosoft(Svc, "spooler")
            .FailOn(AdapterCall.Verify, 1);
        var probe = new FakeDependencyProbe();
        // Dependency appears after Apply/Verify, before rollback guard runs.
        w.ChangeBefore(AdapterCall.Detect, 2, _ => probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));
        var spooler = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };

        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        var report = exec.Execute("b1", [spooler], EntryFx.Real(spooler.Id));

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("spooler")));
        var row = Assert.Single(j.Changes("b1"));
        Assert.Equal(ChangeState.Conflict, row.State);
        Assert.Contains("printer", row.Note, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verify_failure_rollback_refuses_when_fingerprint_dependency_changed_and_preserves_state()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "foo-svc", "start:Manual", "image:v1,deps:printers=0")
            .FailOn(AdapterCall.Verify, 1);
        w.ChangeBefore(AdapterCall.Detect, 2, x => x.Put(Svc, "foo-svc", "start:Disabled", "image:v1,deps:printers=1"));

        var res = new ChangeRunner(j, w).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]);

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("foo-svc")));
        Assert.Equal(ChangeState.Conflict, Assert.Single(res.Changes).State);
    }

    [Fact]
    public void Verify_failure_rollback_killed_before_conflict_mark_recovers_safely_without_corrupting_journal()
    {
        // Crash right before MarkConflict when rollback detects a replaced target -> journal stays VerifyFailed (recovery-required), target untouched.
        using var dir = new TempDataDirectory();
        var w = new FakeSystemAdapter()
            .Put(Svc, "foo-svc", "start:Manual", "image:v1")
            .FailOn(AdapterCall.Verify, 1);
        w.ChangeBefore(AdapterCall.Detect, 2, x => x.Put(Svc, "foo-svc", "start:Disabled", "image:v2"));

        using (var j1 = ChangeJournal.Open(dir))
        {
            var kill = new KillOnStep(Step.MarkConflict, Phase.Before);
            Assert.Throws<SimulatedCrash>(() => new ChangeRunner(j1, w, kill).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]));
        }

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        using var j2 = ChangeJournal.Open(dir);
        Assert.True(j2.Recheck().Ok);
        var row = Assert.Single(j2.Changes("b1"));
        Assert.Equal(ChangeState.VerifyFailed, row.State);
        // Recovery sees VerifyFailed (terminal/recovery-required for user review) and never mutates the replaced target.
        Recovery.Run(j2, w);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("foo-svc")));
    }

    // =========================================================================
    // 2. Multi-op entry rollback safety (Executor.RunReal -> UndoService)
    // =========================================================================

    [Fact]
    public void Entry_rollback_refuses_when_earlier_op_became_policy_controlled_via_enumerator_and_records_conflict()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .SeedStartup("foo-helper", EnabledState.Enabled)
            .SeedStartup("bar-helper", EnabledState.Enabled)
            .FailOn(AdapterCall.Apply, 2);
        // Right before op 2 fails, op 1's target becomes policy-controlled via PolicyProbe (ITargetEnumerator).
        w.ChangeBefore(AdapterCall.Apply, 2, x => x.MarkPolicyControlled(Startup, "foo-helper"));

        var twoOps = EntryFx.Startup("two-ops", "foo-helper") with
        {
            Operations = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper"), Ops.Startup("foo-helper", EnabledState.Enabled), Ops.Startup("bar-helper", EnabledState.Enabled)],
            Detect = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Apply = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Verify = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Undo = [Ops.Startup("foo-helper", EnabledState.Enabled), Ops.Startup("bar-helper", EnabledState.Enabled)],
        };

        var report = EntryFx.Executor(j, w).Execute("b1", [twoOps], EntryFx.Real());

        Assert.Equal(0, w.CallCount(AdapterCall.Undo)); // NEVER override policy!
        Assert.Equal("enabled:Disabled", w.ValueOf(Ops.Startup("foo-helper")));
        var op0 = j.Changes("b1")[0];
        Assert.Equal(ChangeState.Conflict, op0.State);
        Assert.Contains("policy", op0.Note, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("partly applied", report.Entries[0].Reason);
    }

    [Fact]
    public void Entry_rollback_refuses_when_earlier_op_target_was_replaced_and_marks_no_longer_applicable()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Startup, "foo-helper", "enabled:Enabled", "image:orig")
            .Put(Startup, "bar-helper", "enabled:Enabled", "image:bar1")
            .FailOn(AdapterCall.Apply, 2);
        // Between op 1 and op 2 failure, foo-helper is replaced by a newer version (image:v2).
        w.ChangeBefore(AdapterCall.Apply, 2, x => x.Put(Startup, "foo-helper", "enabled:Disabled", "image:v2"));

        var twoOps = EntryFx.Startup("two-ops", "foo-helper") with
        {
            Operations = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper"), Ops.Startup("foo-helper", EnabledState.Enabled), Ops.Startup("bar-helper", EnabledState.Enabled)],
            Detect = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Apply = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Verify = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Undo = [Ops.Startup("foo-helper", EnabledState.Enabled), Ops.Startup("bar-helper", EnabledState.Enabled)],
        };

        var report = EntryFx.Executor(j, w).Execute("b1", [twoOps], EntryFx.Real());

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("enabled:Disabled", w.ValueOf(Ops.Startup("foo-helper")));
        Assert.Equal(ChangeState.NoLongerApplicable, j.Changes("b1")[0].State);
        Assert.Contains("partly applied", report.Entries[0].Reason);
    }

    // =========================================================================
    // 3. ReApply safety (final mutation boundary, catalog/compatibility/status gates)
    // =========================================================================

    private static (string Id, FakeSystemAdapter World, CatalogEntry Entry) RevertedService(
        ChangeJournal j,
        string service = "foo-svc",
        string entryId = "entry-a",
        string fp = "image:a1",
        ValidationStatus? status = ValidationStatus.DevPcValidated)
    {
        var w = new FakeSystemAdapter().Put(Svc, service, "start:Manual", fp);
        var result = new ChangeRunner(j, w).Run($"u{j.HeadSeq}", [Ops.Spec(Ops.Svc(service), entryId)]);
        w.Put(Svc, service, "start:Manual", fp); // Windows reverted it
        return (result.Changes[0].ChangeId, w, EntryFx.Service(service: service, id: entryId, status: status));
    }

    [Fact]
    public void ReApply_fails_closed_when_required_catalog_entry_or_feature_version_or_opt_in_is_missing()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry) = RevertedService(j);
        var appliesBefore = w.CallCount(AdapterCall.Apply);
        var svc = new UndoService(j, w, pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey);

        // Missing verified catalog source
        var noSource = new ReApplyChecks(null!, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), EntryFx.Pc, w, FeatureVersion: EntryFx.Fv, ExplicitOptIn: true);
        Assert.Equal(ReApplyOutcome.UntrustedCatalog, svc.ReApply(id, noSource, dryRun: false).Outcome);

        // Missing feature version
        var noFv = EntryFx.Checks(w, entry: entry, featureVersion: "");
        Assert.Equal(ReApplyOutcome.Incompatible, svc.ReApply(id, noFv, dryRun: false).Outcome);

        // Missing ExplicitOptIn (live run)
        var noOptIn = EntryFx.Checks(w, entry: entry, explicitOptIn: false);
        Assert.Equal(ReApplyOutcome.Unvalidated, svc.ReApply(id, noOptIn, dryRun: false).Outcome);

        // Missing NeedsOk approval (stale previous authorization cannot bypass!)
        var noApproval = EntryFx.Checks(w, entry: entry, approved: new HashSet<string>());
        Assert.Equal(ReApplyOutcome.Unvalidated, svc.ReApply(id, noApproval, dryRun: false).Outcome);

        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void ReApply_refuses_incompatible_pc_profile_and_unvalidated_catalog_entry()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry) = RevertedService(j);
        var appliesBefore = w.CallCount(AdapterCall.Apply);
        var svc = new UndoService(j, w, pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey);

        // Wrong feature version (outside tested range)
        Assert.Equal(ReApplyOutcome.Incompatible,
            svc.ReApply(id, EntryFx.Checks(w, entry: entry, featureVersion: "11-23H2"), dryRun: false).Outcome);

        // Incompatible architecture (Arm64 not in entry's X64 list)
        var arm64Pc = EntryFx.Pc with { Architecture = CpuArchitecture.Arm64 };
        Assert.Equal(ReApplyOutcome.Incompatible,
            svc.ReApply(id, EntryFx.Checks(w, entry: entry, pc: arm64Pc), dryRun: false).Outcome);

        // Unknown edition fails closed
        var unknownEdition = EntryFx.Pc with { Edition = null };
        Assert.Equal(ReApplyOutcome.Incompatible,
            svc.ReApply(id, EntryFx.Checks(w, entry: entry, pc: unknownEdition), dryRun: false).Outcome);

        // Unvalidated catalog entry (FakeTested < DevPcValidated) refused even in dry-run!
        var unvalidated = EntryFx.Service("foo-svc", id: "entry-a", status: ValidationStatus.FakeTested);
        Assert.Equal(ReApplyOutcome.Unvalidated,
            svc.ReApply(id, EntryFx.Checks(w, entry: unvalidated), dryRun: false).Outcome);
        Assert.Equal(ReApplyOutcome.Unvalidated,
            svc.ReApply(id, EntryFx.Checks(w, entry: unvalidated), dryRun: true).Outcome);

        // Mismatched catalog entry ID
        var wrongEntry = EntryFx.Service("foo-svc", id: "other-entry");
        Assert.Equal(ReApplyOutcome.Incompatible,
            svc.ReApply(id, EntryFx.Checks(w, entry: wrongEntry), dryRun: false).Outcome);

        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void ReApply_refuses_intervening_value_change_between_first_detect_and_final_mutation_boundary()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry) = RevertedService(j);
        var appliesBefore = w.CallCount(AdapterCall.Apply);

        // Detect #1 was initial Apply; Detect #2 is UndoDetect in ReApply (sees start:Manual);
        // Right before Detect #3 (ChangeRunner.DetectOriginal), user sets service to start:Automatic!
        w.ChangeBefore(AdapterCall.Detect, 3, x => x.Put(Svc, "foo-svc", "start:Automatic", "image:a1"));

        var r = new UndoService(j, w, pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey).ReApply(id, EntryFx.Checks(w, entry: entry), dryRun: false);

        Assert.Equal(ReApplyOutcome.Conflict, r.Outcome);
        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply)); // NEVER overwrote user's Automatic!
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc()));
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State);
    }

    [Fact]
    public void ReApply_refuses_intervening_fingerprint_replacement_between_reads()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry) = RevertedService(j);
        var appliesBefore = w.CallCount(AdapterCall.Apply);

        // Between UndoDetect (Detect #2) and ChangeRunner.DetectOriginal (Detect #3), binary image changes to image:v2.
        w.ChangeBefore(AdapterCall.Detect, 3, x => x.Put(Svc, "foo-svc", "start:Manual", "image:v2"));

        var r = new UndoService(j, w, pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey).ReApply(id, EntryFx.Checks(w, entry: entry), dryRun: false);

        Assert.Equal(ReApplyOutcome.NoLongerApplicable, r.Outcome);
        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void ReApply_refuses_intervening_policy_and_dependency_changes_between_reads()
    {
        // Intervening policy via PolicyProbe (enumerator) between reads
        using (var dir = new TempDataDirectory())
        using (var j = ChangeJournal.Open(dir))
        {
            var (id, w, entry) = RevertedService(j);
            var appliesBefore = w.CallCount(AdapterCall.Apply);
            w.ChangeBefore(AdapterCall.Detect, 3, x => x.MarkPolicyControlled(Svc, "foo-svc"));

            var r = new UndoService(j, w, pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey).ReApply(id, EntryFx.Checks(w, entry: entry), dryRun: false);
            Assert.Equal(ReApplyOutcome.PolicyControlled, r.Outcome);
            Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
        }

        // Intervening dependency probe change between reads
        using (var dir = new TempDataDirectory())
        using (var j = ChangeJournal.Open(dir))
        {
            var (id, w, _) = RevertedService(j, service: "spooler", entryId: "disable-spooler");
            w.MarkMicrosoft(Svc, "spooler");
            var spooler = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };
            var probe = new FakeDependencyProbe();
            var appliesBefore = w.CallCount(AdapterCall.Apply);
            w.ChangeBefore(AdapterCall.Detect, 3, _ => probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));

            var r = new UndoService(j, w, pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey).ReApply(id, EntryFx.Checks(w, entry: spooler, dependencies: probe), dryRun: false);
            Assert.Equal(ReApplyOutcome.DependencyChanged, r.Outcome);
            Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));
        }
    }

    // ---- Test helpers ----

    private sealed class FakeFreeSpace(long free) : IFreeSpaceProbe { public long FreeBytes() => free; }
    private sealed class FakeBattery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    private sealed class KillOnStep(Step step, Phase phase) : IKillPoints
    {
        public void Reached(KillPoint point)
        {
            if (point.Step == step && point.Phase == phase)
                throw new SimulatedCrash(point);
        }
    }
}
