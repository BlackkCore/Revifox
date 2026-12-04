using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

// Spec section 19 table: one named test per row.
//   Row 1  current equals the value the app set, fingerprint unchanged   -> restore the original        (Row1_...)
//   Row 2  already equals the original                                   -> "already reverted"          (Row2_...)
//   Row 3  different (Windows update, user, another app)                 -> conflict, keep current;
//                                                                           Advanced "restore anyway"    (Row3_...)
//   Row 4  service/app removed or replaced                               -> "no longer applicable",
//                                                                           never recreated              (Row4_...)
//   Row 5  now controlled by organizational policy                       -> never overridden             (Row5_...)
//   Row 6  a dependency changed (printer added after Spooler disabled)   -> undo recommended, with reason (Row6_...)
// Paths that must re-detect before acting: single undo (Row tests), revert-all, revert-on-uninstall, stay-fixed re-apply (Path_...).
// Adversarial (ENGINE-MUST 5 and journal tampering): Adversarial_... in UndoAdversarialTests.

internal static class UndoFx
{
    public static readonly OperationKind Svc = OperationKind.SetServiceStartType;

    /// <summary>Runs one change to Verified through the real runner against the fake world and returns its change id.</summary>
    public static string Applied(ChangeJournal j, FakeSystemAdapter w, Operation op, string? batch = null, Reversibility r = Reversibility.Reversible)
    {
        var result = new ChangeRunner(j, w).Run(batch ?? $"u{j.HeadSeq}", [Ops.Spec(op, "entry-a", r)]);
        Assert.Equal(ChangeState.Verified, result.Changes[0].State);
        return result.Changes[0].ChangeId;
    }

    /// <summary>"foo-svc" Manual to Disabled, verified.</summary>
    public static (string Id, FakeSystemAdapter World) ServiceDisabled(ChangeJournal j, string service = "foo-svc", string fingerprint = "image:a1")
    {
        var w = new FakeSystemAdapter().Put(Svc, service, "start:Manual", fingerprint);
        return (Applied(j, w, Ops.Svc(service)), w);
    }

    public static UndoService Undo(ChangeJournal j, FakeSystemAdapter w) => new(j, w, pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey);
}

public class UndoTableTests
{
    [Fact]
    public void Row1_equals_the_value_the_app_set_with_the_fingerprint_unchanged_restores_the_original()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);

        var r = UndoFx.Undo(j, w).Undo(id, UndoOptions.Live);

        Assert.Equal(UndoVerdict.Restore, r.Verdict);
        Assert.True(r.WorldChanged);
        Assert.Equal(ChangeState.Reverted, r.State);
        Assert.Null(r.Recommendation);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
        Assert.Equal(1, w.CallCount(AdapterCall.Undo));
        Assert.Equal(ChangeState.Reverted, j.Get(id)!.State);
    }

    [Fact]
    public void Undo_is_dry_run_by_default_and_changes_nothing()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        var head = j.HeadSeq;

        var r = UndoFx.Undo(j, w).Undo(id);

        Assert.True(r.DryRun);
        Assert.Equal(UndoVerdict.Restore, r.Verdict);
        Assert.False(r.WorldChanged);
        Assert.Contains("would restore", r.Explanation);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc()));
        Assert.Equal(head, j.HeadSeq);
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State);
    }

    [Fact]
    public void Row2_already_equals_the_original_is_marked_already_reverted()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        w.Put(UndoFx.Svc, "foo-svc", "start:Manual", "image:a1"); // the user put it back themselves

        var r = UndoFx.Undo(j, w).Undo(id, UndoOptions.Live);

        Assert.Equal(UndoVerdict.AlreadyReverted, r.Verdict);
        Assert.Equal(ChangeState.Reverted, r.State);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void Row3_different_value_is_a_conflict_that_keeps_the_current_value_by_default()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        w.Put(UndoFx.Svc, "foo-svc", "start:Automatic", "image:a1"); // a Windows update or another app changed it

        var r = UndoFx.Undo(j, w).Undo(id, UndoOptions.Live);

        Assert.Equal(UndoVerdict.Conflict, r.Verdict);
        Assert.Equal(ChangeState.Conflict, r.State);
        Assert.Contains("start:Automatic", r.Explanation);
        Assert.Contains("start:Disabled", r.Explanation);
        Assert.Contains("keeping the current value", r.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc()));
        Assert.Equal("start:Automatic", j.Get(id)!.Observed!.Value);
    }

    [Fact]
    public void Row3_advanced_restore_anyway_restores_the_journalled_original_only_when_asked()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        w.Put(UndoFx.Svc, "foo-svc", "start:Automatic", "image:a1");
        var svc = UndoFx.Undo(j, w);
        Assert.Equal(UndoVerdict.Conflict, svc.Undo(id, UndoOptions.Live).Verdict);

        var r = svc.Undo(id, new UndoOptions { DryRun = false, RestoreAnyway = true });

        Assert.Equal(UndoVerdict.Restore, r.Verdict);
        Assert.Contains("anyway", r.Explanation);
        Assert.Equal(ChangeState.Reverted, r.State);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void Row3_the_user_can_keep_the_current_value_and_the_change_stops_asking()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        w.Put(UndoFx.Svc, "foo-svc", "start:Automatic", "image:a1");
        var svc = UndoFx.Undo(j, w);
        svc.Undo(id, UndoOptions.Live);

        var kept = svc.KeepCurrent(id);

        Assert.Equal(ChangeState.Kept, kept.State);
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc()));
        Assert.Equal(UndoVerdict.NotUndoable, svc.Undo(id, UndoOptions.Live).Verdict);
        Assert.Equal(UndoVerdict.NotUndoable, svc.KeepCurrent(id).Verdict);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
    }

    [Fact]
    public void Row4_a_removed_service_is_no_longer_applicable_and_is_never_recreated()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        w.Remove(UndoFx.Svc, "foo-svc");

        var r = UndoFx.Undo(j, w).Undo(id, new UndoOptions { DryRun = false, RestoreAnyway = true }); // not even "restore anyway"

        Assert.Equal(UndoVerdict.NoLongerApplicable, r.Verdict);
        Assert.Equal(ChangeState.NoLongerApplicable, r.State);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Null(w.Find(UndoFx.Svc, "foo-svc")); // still not in the world
    }

    [Fact]
    public void Row4_a_replaced_service_image_is_no_longer_applicable()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        w.Put(UndoFx.Svc, "foo-svc", "start:Disabled", "image:b2"); // same value, different binary

        var r = UndoFx.Undo(j, w).Undo(id, UndoOptions.Live);

        Assert.Equal(UndoVerdict.NoLongerApplicable, r.Verdict);
        Assert.Contains("replaced", r.Explanation);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void Row5_a_policy_controlled_setting_is_never_overridden_even_with_restore_anyway()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var reg = Ops.Reg("visual-effects.transparency", 0);
        var w = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var id = UndoFx.Applied(j, w, reg);
        w.Put(OperationKind.SetRegistryValue, "visual-effects.transparency", "dword:1", "policy:group-policy"); // the organization now sets it

        foreach (var anyway in new[] { false, true })
        {
            var r = UndoFx.Undo(j, w).Undo(id, new UndoOptions { DryRun = false, RestoreAnyway = anyway });
            Assert.Equal(UndoVerdict.PolicyControlled, r.Verdict);
            Assert.Contains("policy", r.Explanation);
        }
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("dword:1", w.ValueOf(reg));
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State); // nothing was written to the journal either
    }

    [Fact]
    public void Row6_a_changed_dependency_makes_undo_recommended_with_the_reason()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j, "foo-svc", "image:a1,deps:printers=0");
        w.Put(UndoFx.Svc, "foo-svc", "start:Disabled", "image:a1,deps:printers=1"); // a printer was added after the service was disabled
        var svc = UndoFx.Undo(j, w);

        var assessed = svc.Undo(id); // dry-run
        Assert.Equal(UndoVerdict.Restore, assessed.Verdict);
        Assert.Contains("printers", assessed.Recommendation);
        Assert.Contains("printers=0", assessed.Recommendation);
        Assert.Contains("printers=1", assessed.Recommendation);
        Assert.Equal(id, Assert.Single(svc.Recommendations()).ChangeId);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));

        var done = svc.Undo(id, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Restore, done.Verdict);
        Assert.Contains("Undo recommended", done.Explanation);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void A_change_that_was_never_applied_has_nothing_to_undo()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        EntryFx.Executor(j, w).Execute("d1", [EntryFx.Startup()], EntryFx.Dry()); // dry-run row: NotApplied, no original
        var r = UndoFx.Undo(j, w).Undo("d1:0", UndoOptions.Live);
        Assert.Equal(UndoVerdict.NotUndoable, r.Verdict);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Throws<KeyNotFoundException>(() => UndoFx.Undo(j, w).Undo("nope:0"));
    }

    [Fact]
    public void A_package_removal_is_not_reversible_by_the_engine()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().SeedPackage("Contoso.Bloat_1a2b");
        var id = UndoFx.Applied(j, w, Ops.Pkg(), null, Reversibility.NotReversible);
        var r = UndoFx.Undo(j, w).Undo(id, UndoOptions.Live);
        Assert.Equal(UndoVerdict.NotReversible, r.Verdict);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Null(w.Find(OperationKind.RemoveAppPackage, "Contoso.Bloat_1a2b")); // never recreated
    }

    [Fact]
    public void A_failed_undo_that_changed_nothing_can_be_retried_and_a_wrong_result_becomes_a_conflict()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        w.FailOn(AdapterCall.Undo, 1);
        var svc = UndoFx.Undo(j, w);
        var failed = svc.Undo(id, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Failed, failed.Verdict);
        Assert.Equal(ChangeState.Verified, failed.State);
        Assert.Equal(UndoVerdict.Restore, svc.Undo(id, UndoOptions.Live).Verdict);

        // an undo whose result the world then contradicts is recorded as a conflict, not as success
        var (id2, w2) = UndoFx.ServiceDisabled(j, "bar-svc");
        w2.ChangeBefore(AdapterCall.Detect, w2.CallCount(AdapterCall.Detect) + 2, x => x.Put(UndoFx.Svc, "bar-svc", "start:Automatic", "image:a1"));
        var bad = UndoFx.Undo(j, w2).Undo(id2, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Conflict, bad.Verdict);
        Assert.Equal(ChangeState.Conflict, bad.State);
    }

    [Fact]
    public void A_crash_between_the_adapter_undo_and_the_journal_write_is_repaired_by_the_next_undo()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        var cur = w.Detect(Ops.Svc());
        w.Undo(Ops.Svc(), j.Get(id)!.Original!, MutationPrecondition.Expecting(cur)); // the adapter did its part, then the process died before the journal write
        var r = UndoFx.Undo(j, w).Undo(id, UndoOptions.Live);
        Assert.Equal(UndoVerdict.AlreadyReverted, r.Verdict);
        Assert.Equal(ChangeState.Reverted, r.State);
    }

    [Fact]
    public void Undo_refuses_the_real_adapter_stub_up_front()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, _) = UndoFx.ServiceDisabled(j);
        var r = new UndoService(j, RealAdapterUnavailable.Instance).Undo(id, UndoOptions.Live);
        Assert.Equal(UndoVerdict.NotUndoable, r.Verdict);
        Assert.Contains("real adapter", r.Explanation);
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State);
    }
}

public class UndoPathTests
{
    [Fact]
    public void Path_revert_all_goes_newest_first_so_a_cross_batch_chain_restores_to_the_very_first_value()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        const string key = "visual-effects.menu-show-delay-ms";
        var w = new FakeSystemAdapter().SeedRegistry(key, 1);
        var first = UndoFx.Applied(j, w, Ops.Reg(key, 2), "b1");   // 1 -> 2
        var second = UndoFx.Applied(j, w, Ops.Reg(key, 3), "b2");  // 2 -> 3
        var svc = UndoFx.Undo(j, w);

        // undoing the OLDER change first would be a false conflict (the value is 3, not the 2 it set)
        Assert.Equal(UndoVerdict.Conflict, svc.Undo(first).Verdict);

        var results = svc.RevertAll(dryRun: false);
        Assert.Equal([second, first], results.Select(r => r.ChangeId));
        Assert.All(results, r => Assert.Equal(UndoVerdict.Restore, r.Verdict));
        Assert.Equal("dword:1", w.ValueOf(Ops.Reg(key, 1)));
        Assert.All(j.Changes(), r => Assert.Equal(ChangeState.Reverted, r.State));
    }

    [Fact]
    public void Path_revert_all_is_dry_run_by_default_and_never_uses_restore_anyway()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        var svc = UndoFx.Undo(j, w);
        Assert.Equal(UndoVerdict.Restore, Assert.Single(svc.RevertAll()).Verdict);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        w.Put(UndoFx.Svc, "foo-svc", "start:Automatic", "image:a1");
        var live = Assert.Single(svc.RevertAll(dryRun: false));
        Assert.Equal(UndoVerdict.Conflict, live.Verdict);
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc()));
        Assert.Equal(id, live.ChangeId);
    }

    [Fact]
    public void Path_revert_on_uninstall_reverts_what_it_can_and_says_what_stays_as_it_is()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().Put(UndoFx.Svc, "ok-svc", "start:Manual", "image:a1").Put(UndoFx.Svc, "moved-svc", "start:Manual", "image:a1");
        var ok = UndoFx.Applied(j, w, Ops.Svc("ok-svc"), "b1");
        var moved = UndoFx.Applied(j, w, Ops.Svc("moved-svc"), "b2");
        w.Put(UndoFx.Svc, "moved-svc", "start:Automatic", "image:a1");
        var svc = UndoFx.Undo(j, w);

        var report = svc.RevertForUninstall(dryRun: false);

        Assert.False(report.Clean);
        Assert.StartsWith(moved + ":", Assert.Single(report.LeftAsIs), StringComparison.Ordinal);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("ok-svc")));
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc("moved-svc"))); // a later change is never silently overwritten
        Assert.Equal(ChangeState.Reverted, j.Get(ok)!.State);

        // once the user keeps the conflicting value, the next uninstall pass is clean
        svc.KeepCurrent(moved);
        Assert.True(svc.RevertForUninstall(dryRun: false).Clean);
    }

    [Fact]
    public void Path_stay_fixed_re_applies_after_Windows_reverted_the_fix_as_a_new_journalled_change()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        w.Put(UndoFx.Svc, "foo-svc", "start:Manual", "image:a1"); // Windows reverted it
        var svc = UndoFx.Undo(j, w);

        var dry = svc.ReApply(id, EntryFx.Checks(w));
        Assert.Equal(ReApplyOutcome.ReApplied, dry.Outcome);
        Assert.True(dry.DryRun);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
        Assert.Equal(1, w.CallCount(AdapterCall.Apply)); // only the original apply

        var live = svc.ReApply(id, EntryFx.Checks(w), dryRun: false);
        Assert.Equal(ReApplyOutcome.ReApplied, live.Outcome);
        Assert.Equal(ChangeState.Verified, live.NewState);
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc()));
        Assert.Equal(ChangeState.Reverted, j.Get(id)!.State);
        Assert.Equal(ChangeState.Verified, j.Get(live.NewChangeId!)!.State);
        Assert.Equal("start:Manual", j.Get(live.NewChangeId!)!.Original!.Value); // the new change is itself undoable
        Assert.Equal(UndoVerdict.Restore, svc.Undo(live.NewChangeId!, UndoOptions.Live).Verdict);
    }

    [Fact]
    public void Path_stay_fixed_never_re_applies_over_a_conflict_policy_a_removed_item_or_a_changed_dependency()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);

        ReApplyResult Try(Action<FakeSystemAdapter> world, string service, string fp = "image:a1")
        {
            var (id, w) = UndoFx.ServiceDisabled(j, service, fp);
            world(w);
            var r = UndoFx.Undo(j, w).ReApply(id, EntryFx.Checks(w, service: service), dryRun: false);
            Assert.Equal(1, w.CallCount(AdapterCall.Apply)); // never a second apply
            return r;
        }

        Assert.Equal(ReApplyOutcome.Conflict, Try(w => w.Put(UndoFx.Svc, "a-svc", "start:Automatic", "image:a1"), "a-svc").Outcome);
        Assert.Equal(ReApplyOutcome.PolicyControlled, Try(w => w.Put(UndoFx.Svc, "b-svc", "start:Manual", "image:a1,policy:mdm"), "b-svc").Outcome);
        Assert.Equal(ReApplyOutcome.NoLongerApplicable, Try(w => w.Remove(UndoFx.Svc, "c-svc"), "c-svc").Outcome);
        Assert.Equal(ReApplyOutcome.NoLongerApplicable, Try(w => w.Put(UndoFx.Svc, "d-svc", "start:Manual", "image:zz"), "d-svc").Outcome);
        var dep = Try(w => w.Put(UndoFx.Svc, "e-svc", "start:Manual", "image:a1,deps:printers=1"), "e-svc", "image:a1,deps:printers=0");
        Assert.Equal(ReApplyOutcome.DependencyChanged, dep.Outcome);
        Assert.Contains("printers", dep.Explanation);
        Assert.Equal(ReApplyOutcome.StillApplied, Try(_ => { }, "f-svc").Outcome);
    }
}

public class UndoAdversarialTests
{
    [Fact]
    public void Adversarial_a_lint_clean_catalog_undo_value_more_permissive_than_the_journalled_original_is_ignored()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var entry = EntryFx.Service("foo-svc", undo: ServiceStartType.Automatic); // original Manual; the catalog "undoes" to Automatic
        Assert.DoesNotContain(CatalogLinter.Lint(new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 1, Entries = [entry] }), f => f.Severity == LintSeverity.Error);
        var (id, w) = UndoFx.ServiceDisabled(j);

        var r = UndoFx.Undo(j, w).Undo(id, new UndoOptions { DryRun = false, CatalogUndoHint = entry.Undo![0] });

        Assert.Equal(UndoVerdict.Restore, r.Verdict);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc())); // the journalled original, not the catalog's Automatic
        Assert.Contains("more permissive", r.IgnoredCatalogHint);
    }

    [Fact]
    public void Adversarial_an_attack_surface_service_is_never_restored_to_automatic_even_from_the_journalled_original()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().Put(UndoFx.Svc, "RemoteRegistry", "start:Automatic", "image:a1");
        var id = UndoFx.Applied(j, w, Ops.Svc("RemoteRegistry"));
        var hint = Ops.Svc("RemoteRegistry", ServiceStartType.Automatic);

        var r = UndoFx.Undo(j, w).Undo(id, new UndoOptions { DryRun = false, CatalogUndoHint = hint });

        Assert.Equal(UndoVerdict.Restore, r.Verdict);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("RemoteRegistry")));
        Assert.Contains("remote-access", r.Explanation);
        Assert.NotNull(r.IgnoredCatalogHint);
        Assert.Equal(ChangeState.Reverted, r.State);
    }

    [Fact]
    public void Adversarial_an_attack_surface_startup_entry_is_never_re_enabled()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        const string id = "remotedesktop-helper";
        var w = new FakeSystemAdapter().SeedStartup(id, EnabledState.Enabled);
        var change = UndoFx.Applied(j, w, Ops.Startup(id));
        var r = UndoFx.Undo(j, w).Undo(change, new UndoOptions { DryRun = false, RestoreAnyway = true });
        Assert.Equal(UndoVerdict.Withheld, r.Verdict);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("enabled:Disabled", w.ValueOf(Ops.Startup(id)));
    }

    [Fact]
    public void Adversarial_a_journal_edited_after_it_was_opened_is_refused_by_every_undo_path_and_nothing_is_touched()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w) = UndoFx.ServiceDisabled(j);
        Assert.True(j.Integrity.Ok);
        // an attacker with write access makes the recorded original look like Automatic
        Raw.Exec(dir.JournalPath, "UPDATE events SET original_snapshot='SetServiceStartType|foo-svc|start:Automatic|image:a1' WHERE original_snapshot IS NOT NULL");
        var svc = UndoFx.Undo(j, w);
        var calls = w.Calls.Count;

        Assert.Throws<JournalTamperedException>(() => svc.Undo(id, UndoOptions.Live));
        Assert.Throws<JournalTamperedException>(() => svc.Undo(id));
        Assert.Throws<JournalTamperedException>(() => svc.RevertAll(dryRun: false));
        Assert.Throws<JournalTamperedException>(() => svc.RevertForUninstall(dryRun: false));
        Assert.Throws<JournalTamperedException>(() => svc.ReApply(id, EntryFx.Checks(w), dryRun: false));
        Assert.Throws<JournalTamperedException>(() => svc.KeepCurrent(id));
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal(calls, w.Calls.Count); // refused before even reading the world
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void Adversarial_a_journal_deleted_row_or_reopened_tampered_file_is_refused()
    {
        using var dir = new TempDataDirectory();
        string id;
        FakeSystemAdapter w;
        using (var j0 = ChangeJournal.Open(dir)) (id, w) = UndoFx.ServiceDisabled(j0);
        Raw.Exec(dir.JournalPath, "DELETE FROM events WHERE seq=3");
        using var j = ChangeJournal.Open(dir);
        Assert.False(j.Integrity.Ok);
        Assert.Throws<JournalTamperedException>(() => UndoFx.Undo(j, w).Undo(id, UndoOptions.Live));
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
    }

    [Theory]
    [InlineData(OperationKind.SetServiceStartType, "foo-svc", "start:Boot")]
    [InlineData(OperationKind.SetServiceStartType, "foo-svc", "start:automatic")]
    [InlineData(OperationKind.SetServiceStartType, "foo-svc", "dword:1")]
    [InlineData(OperationKind.SetServiceStartType, "other-svc", "start:Manual")]  // wrong target
    public void Adversarial_a_recorded_original_that_is_not_a_valid_value_of_its_kind_is_refused(OperationKind kind, string target, string value)
    {
        var snapshot = new StateSnapshot(kind, target, value);
        Assert.NotNull(UndoService.RestoreProblem(Ops.Svc("foo-svc"), snapshot));
    }

    [Fact]
    public void Adversarial_restore_values_of_every_reversible_kind_are_validated_and_valid_ones_pass()
    {
        Assert.Null(UndoService.RestoreProblem(Ops.Svc(), new StateSnapshot(OperationKind.SetServiceStartType, "foo-svc", "start:Manual")));
        Assert.Null(UndoService.RestoreProblem(Ops.Reg(), new StateSnapshot(OperationKind.SetRegistryValue, "visual-effects.transparency", "absent")));
        Assert.Null(UndoService.RestoreProblem(Ops.Reg(), new StateSnapshot(OperationKind.SetRegistryValue, "visual-effects.transparency", "dword:7")));
        Assert.NotNull(UndoService.RestoreProblem(Ops.Reg(), new StateSnapshot(OperationKind.SetRegistryValue, "visual-effects.transparency", "dword:07")));
        Assert.NotNull(UndoService.RestoreProblem(Ops.Reg(), new StateSnapshot(OperationKind.SetRegistryValue, "visual-effects.transparency", "dword:-1")));
        Assert.Null(UndoService.RestoreProblem(Ops.Task(), new StateSnapshot(OperationKind.DisableScheduledTask, "foo-task", "enabled:Enabled")));
        Assert.NotNull(UndoService.RestoreProblem(Ops.Task(), new StateSnapshot(OperationKind.DisableScheduledTask, "foo-task", "enabled:yes")));
        Assert.Null(UndoService.RestoreProblem(Ops.Power(), new StateSnapshot(OperationKind.SetPowerSetting, "DisplayTimeoutSeconds.Dc", "dword:600")));
        Assert.NotNull(UndoService.RestoreProblem(Ops.Pkg(), new StateSnapshot(OperationKind.RemoveAppPackage, "Contoso.Bloat_1a2b", "present:1.0")));
    }

    [Theory]
    [InlineData("-", "-", false, 0)]
    [InlineData("image:a1,policy:none", "image:a1,policy:none", false, 0)]
    [InlineData("image:a1", "image:b2", false, 1)]
    [InlineData("image:a1,deps:printers=0", "image:a1,deps:printers=1", false, 1)]
    [InlineData("policy:none", "policy:gpo", true, 1)]
    [InlineData("policy:none", "policy:", true, 1)]   // fail closed on an empty policy value
    [InlineData("-", "policy:mdm", true, 1)]
    public void The_fingerprint_convention_classifies_components(string was, string now, bool policy, int changed)
    {
        Assert.Equal(policy, Fingerprints.IsPolicyControlled(now));
        Assert.Equal(changed, Fingerprints.Changed(was, now).Count);
    }
}
