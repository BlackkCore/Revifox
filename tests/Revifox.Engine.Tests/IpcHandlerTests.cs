using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Client;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Engine.Tests;

/// <summary>
///, engine side: validated IPC requests map onto the existing Executor/UndoService and everything unknown, unenumerated or out of range
/// is rejected BEFORE execution with a closed code. Everything runs against the in-memory fake adapter; nothing real is touched.
/// </summary>
public class IpcHandlerTests
{
    private sealed class Space : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Battery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    private static CatalogEntry Reg(string id = "set-transparency") =>
        EntryFx.Startup(id, "x") with
        {
            Tier = Tier.NeedsOk,
            Operations = [Ops.Reg(), Ops.Reg(v: 1)],
            Detect = [Ops.Reg()],
            Apply = [Ops.Reg()],
            Verify = [Ops.Reg()],
            Undo = [Ops.Reg(v: 1)],
        };

    private static CatalogEntry Power(string id = "set-display-timeout") =>
        EntryFx.Startup(id, "x") with
        {
            Tier = Tier.NeedsOk,
            Operations = [Ops.Power(v: 300), Ops.Power(v: 600)],
            Detect = [Ops.Power(v: 300)],
            Apply = [Ops.Power(v: 300)],
            Verify = [Ops.Power(v: 300)],
            Undo = [Ops.Power(v: 600)],
        };

    private sealed class Rig : IDisposable
    {
        public TempDataDirectory Dir { get; } = new();
        public ChangeJournal Journal { get; }
        public FakeSystemAdapter World { get; }
        public RequestHandler Handler { get; }
        public EngineIpcSettings Settings { get; }

        public Rig(EngineIpcSettings? settings = null, ISystemAdapter? adapter = null, ITargetEnumerator? targets = null, IEnumerable<CatalogEntry>? entries = null, ChangeJournal? journal = null, FakeSystemAdapter? world = null, IPreflight? preflight = null)
        {
            Journal = journal ?? ChangeJournal.Open(Dir);
            World = world ?? new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled).SeedService("foo-svc", ServiceStartType.Automatic).SeedRegistry("visual-effects.transparency", 1).SeedPower(PowerSettingKey.DisplayTimeoutSeconds, PowerSource.Dc, 600);
            Settings = settings ?? new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc };
            var catalog = new InMemoryEngineCatalog(entries ?? [EntryFx.Startup(), EntryFx.Service(), Reg(), Power(), EntryFx.Remove()]);
            Handler = new RequestHandler(Journal, adapter ?? World, targets ?? World, preflight ?? new Preflight(new Space(), new Battery()), catalog, Settings);
        }

        public void Dispose() { Journal.Dispose(); Dir.Dispose(); }
    }

    /// <summary>The fake world as an engine elevated with another account sees it: per-user registry settings are out of reach.</summary>
    private sealed class OtherAccount(FakeSystemAdapter world) : ITargetEnumerator
    {
        public EnumeratedTarget? Find(OperationKind kind, string target) => kind == OperationKind.SetRegistryValue ? null : ((ITargetEnumerator)world).Find(kind, target);
        public bool IsOtherAccountsSetting(OperationKind kind, string target) => kind == OperationKind.SetRegistryValue;
    }

    [Fact]
    public void A_per_user_fix_of_another_account_is_refused_on_its_own_and_the_rest_of_the_batch_still_plans()
    {
        var world = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled).SeedRegistry("visual-effects.transparency", 1);
        using var rig = new Rig(world: world, targets: new OtherAccount(world));
        var reply = rig.Handler.PlanBatch(Batch("b1", ["set-transparency", "disable-foo-helper-startup"]), Ct);

        Assert.Equal(["set-transparency", "disable-foo-helper-startup"], reply.Entries.Select(e => e.EntryId));
        Assert.Equal((WireDisposition.Refused, RefusalReasons.OtherAccountSetting), (reply.Entries[0].Disposition, reply.Entries[0].Reason));
        Assert.Null(reply.Entries[0].Digest);
        Assert.Equal(WireDisposition.Planned, reply.Entries[1].Disposition);
        // A batch of only such fixes is answered too, not rejected.
        Assert.Equal(WireDisposition.Refused, Assert.Single(rig.Handler.PlanBatch(Batch("b2", ["set-transparency"]), Ct).Entries).Disposition);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    private static ApplyBatchBody Batch(string id, string[] entries, string[]? approved = null, params ParameterValue[] parameters) =>
        new() { BatchId = id, EntryIds = entries, ApprovedEntryIds = approved ?? [], Parameters = parameters };

    private static ErrorCode Rejected(Action act) => Assert.Throws<RequestRejectedException>(act).Code;

    private static readonly CancellationToken Ct = CancellationToken.None;

    // ------------------------------------------------------------ dry-run stays the default, and no message can change it

    [Fact]
    public void Dry_run_is_the_default_and_apply_is_never_called()
    {
        using var rig = new Rig();
        var reply = rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct);

        Assert.True(reply.DryRun);
        var entry = Assert.Single(reply.Entries);
        Assert.Equal(WireDisposition.Planned, entry.Disposition);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), rig.World.ValueOf(Ops.Startup()));
        Assert.Equal(WireChangeState.NotApplied, Assert.Single(entry.Changes).State);
    }

    [Fact]
    public void Turning_dry_run_off_without_the_explicit_opt_in_still_does_not_apply()
    {
        using var rig = new Rig(new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false });
        var reply = rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct);
        Assert.True(reply.DryRun);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        Assert.True(rig.Handler.GetStatus(new GetStatusBody()).DryRun);
    }

    [Fact]
    public void The_opt_in_is_engine_side_only_and_then_the_entry_status_gate_still_applies()
    {
        var real = new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true };

        using (var rig = new Rig(real))
        {
            var reply = rig.Handler.ApplyBatch(rig.Handler.Previewed(Batch("b1", ["disable-foo-helper-startup"])), Ct);
            Assert.False(reply.DryRun);
            Assert.Equal(WireDisposition.Executed, Assert.Single(reply.Entries).Disposition);
            Assert.Equal(WireChangeState.Verified, Assert.Single(Assert.Single(reply.Entries).Changes).State);
            Assert.Equal(Vocabulary.Enabled(EnabledState.Disabled), rig.World.ValueOf(Ops.Startup()));   // the FAKE world, via the fake adapter
        }

        using (var rig = new Rig(real, entries: [EntryFx.Startup(status: ValidationStatus.FakeTested)]))
        {
            var entry = Assert.Single(rig.Handler.ApplyBatch(rig.Handler.Previewed(Batch("b1", ["disable-foo-helper-startup"])), Ct).Entries);
            Assert.Equal(WireDisposition.Refused, entry.Disposition);   // below devpc-validated: never leaves dry-run, whatever the settings
            Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        }
    }

    [Fact]
    public void A_managed_pc_engine_applies_nothing_over_ipc_even_with_the_opt_in()
    {
        using var rig = new Rig(new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Managed(), DryRun = false, ExplicitOptIn = true });
        var entry = Assert.Single(rig.Handler.ApplyBatch(rig.Handler.Previewed(Batch("b1", ["disable-foo-helper-startup"])), Ct).Entries);
        Assert.Equal(WireDisposition.Refused, entry.Disposition);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void A_dry_run_engine_assesses_undo_without_changing_anything_even_with_restore_anyway()
    {
        using var rig = new Rig(new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true });
        rig.Handler.ApplyBatch(rig.Handler.Previewed(Batch("b1", ["disable-foo-helper-startup"])), Ct);
        var dry = new RequestHandler(rig.Journal, rig.World, rig.World, new Preflight(new Space(), new Battery()), new InMemoryEngineCatalog([EntryFx.Startup()]),
            new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc });

        var r = dry.UndoChange(new UndoChangeBody { ChangeId = "b1:0", RestoreAnyway = true }, Ct);
        Assert.True(r.DryRun);
        Assert.False(r.WorldChanged);
        Assert.Equal(Vocabulary.Enabled(EnabledState.Disabled), rig.World.ValueOf(Ops.Startup()));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Undo));

        var live = rig.Handler.UndoChange(new UndoChangeBody { ChangeId = "b1:0", RestoreAnyway = false }, Ct);
        Assert.Equal(WireUndoVerdict.Restore, live.Verdict);
        Assert.True(live.WorldChanged);
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), rig.World.ValueOf(Ops.Startup()));
    }

    // ------------------------------------------------------------ PlanBatch: a preview that stays dry-run inside a live session

    private static readonly EngineIpcSettings Live = new() { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true };

    [Fact]
    public void PlanBatch_in_a_live_session_changes_nothing_and_journals_only_not_applied_rows()
    {
        using var rig = new Rig(Live);
        var plan = rig.Handler.PlanBatch(Batch("p1", ["disable-foo-helper-startup", "set-transparency"], ["set-transparency"]), Ct);

        Assert.True(plan.DryRun);
        Assert.All(plan.Entries, e => Assert.Equal(WireDisposition.Planned, e.Disposition));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), rig.World.ValueOf(Ops.Startup()));
        Assert.All(rig.Journal.Changes("p1"), r => Assert.Equal(ChangeState.NotApplied, r.State));
        Assert.False(rig.Handler.GetStatus(new GetStatusBody()).DryRun);   // the session itself is live

        // The same batch content under a fresh id is what executes; PlanBatch never consumed the opt-in.
        var real = rig.Handler.ApplyBatch(rig.Handler.Previewed(Batch("a1", ["disable-foo-helper-startup"])), Ct);
        Assert.False(real.DryRun);
        Assert.Equal(WireDisposition.Executed, Assert.Single(real.Entries).Disposition);
        Assert.Equal(Vocabulary.Enabled(EnabledState.Disabled), rig.World.ValueOf(Ops.Startup()));
    }

    [Fact]
    public void PlanBatch_is_validated_exactly_like_ApplyBatch()
    {
        using var rig = new Rig(Live);
        Assert.Equal(ErrorCode.UnknownEntry, Rejected(() => rig.Handler.PlanBatch(Batch("p1", ["no-such-entry"]), Ct)));
        Assert.Equal(ErrorCode.Malformed, Rejected(() => rig.Handler.PlanBatch(Batch("bad id", ["set-transparency"]), Ct)));
        Assert.Equal(ErrorCode.InvalidParameter, Rejected(() => rig.Handler.PlanBatch(Batch("p2", ["set-transparency"], null, new ParameterValue { EntryId = "set-transparency", OpIndex = 5, Value = 1 }), Ct)));
        Assert.Empty(rig.Journal.Changes());
        Assert.Empty(rig.World.Calls);
    }

    [Fact]
    public void A_live_session_skips_an_unapproved_needs_ok_entry()
    {
        using var rig = new Rig(Live);
        var entry = Assert.Single(rig.Handler.ApplyBatch(rig.Handler.Previewed(Batch("b1", ["set-transparency"])), Ct).Entries);
        Assert.Equal(WireDisposition.Skipped, entry.Disposition);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Entry_results_carry_the_tier_and_reversibility_the_engine_resolved()
    {
        using var rig = new Rig(world: new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled).SeedRegistry("visual-effects.transparency", 1).SeedPackage("Contoso.Bloat_1a2b"));
        var reply = rig.Handler.PlanBatch(Batch("p1", ["disable-foo-helper-startup", "set-transparency", "remove-bloat"], ["set-transparency", "remove-bloat"]), Ct);
        var byId = reply.Entries.ToDictionary(e => e.EntryId);
        Assert.Equal((WireTier.Safe, WireReversibility.Reversible), (byId["disable-foo-helper-startup"].Tier, byId["disable-foo-helper-startup"].Reversibility));
        Assert.Equal((WireTier.NeedsOk, WireReversibility.Reversible), (byId["set-transparency"].Tier, byId["set-transparency"].Reversibility));
        Assert.Equal((WireTier.NeedsOk, WireReversibility.NotReversible), (byId["remove-bloat"].Tier, byId["remove-bloat"].Reversibility));

        var applied = rig.Handler.ApplyBatch(Batch("a1", ["remove-bloat"], ["remove-bloat"]), Ct);
        Assert.Equal(WireReversibility.NotReversible, Assert.Single(applied.Entries).Reversibility);
    }

    // ------------------------------------------------------------ unknown ids

    [Fact]
    public void An_entry_id_the_engine_does_not_know_is_rejected_before_anything_is_journalled()
    {
        using var rig = new Rig();
        Assert.Equal(ErrorCode.UnknownEntry, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup", "no-such-entry"]), Ct)));
        Assert.Empty(rig.Journal.Changes());
        Assert.Empty(rig.World.Calls);
    }

    [Fact]
    public void A_known_entry_whose_target_the_engine_did_not_enumerate_is_rejected()
    {
        using var rig = new Rig(world: new FakeSystemAdapter());   // the world has no foo-helper: it was never enumerated
        Assert.Equal(ErrorCode.UnknownTarget, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct)));
        Assert.Empty(rig.Journal.Changes());
    }

    [Fact]
    public void A_protected_target_is_never_enumerated_so_it_is_rejected()
    {
        // A catalog entry the linter would reject never loads; and even a world that holds the item does not enumerate a protected id.
        var denied = EntryFx.Startup("disable-defender", "windefend");
        using var rig = new Rig(entries: [denied, EntryFx.Startup("disable-teams", "teams")], world: new FakeSystemAdapter().SeedStartup("windefend", EnabledState.Enabled));
        Assert.Equal(ErrorCode.UnknownEntry, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-defender"]), Ct)));
    }

    [Fact]
    public void Undo_of_a_change_the_journal_never_recorded_is_rejected_and_a_malformed_id_never_reaches_the_journal()
    {
        using var rig = new Rig();
        Assert.Equal(ErrorCode.UnknownTarget, Rejected(() => rig.Handler.UndoChange(new UndoChangeBody { ChangeId = "nope:0", RestoreAnyway = false }, Ct)));
        foreach (var bad in new[] { "", "b1", "../x:0", "b1:0; calc", "C:\\x" })
            Assert.Equal(ErrorCode.Malformed, Rejected(() => rig.Handler.UndoChange(new UndoChangeBody { ChangeId = bad, RestoreAnyway = true }, Ct)));
        Assert.Empty(rig.World.Calls);
    }

    [Fact]
    public void A_full_status_list_keeps_what_needs_a_decision_or_can_be_undone_and_then_the_newest()
    {
        using var rig = new Rig();
        string Row(string batch, params ChangeState[] states)
        {
            var op = Ops.Svc("foo-svc");
            var id = rig.Journal.Plan(batch, 0, "entry-a", 0, op, Reversibility.Reversible, []).ChangeId;
            if (states.Length == 0) return id;
            rig.Journal.RecordOriginal(id, new StateSnapshot(OperationKind.SetServiceStartType, "foo-svc", "start:Automatic", "image:a1"));
            foreach (var state in states) rig.Journal.Transition(id, state);
            return id;
        }
        var conflict = Row("old-conflict", ChangeState.Conflict);
        var undoable = Row("old-applied", ChangeState.Applying, ChangeState.Applied, ChangeState.Verified);
        var interrupted = Row("old-interrupted");
        var filler = Enumerable.Range(0, IpcLimits.MaxStatusChanges).Select(i => Row($"b{i}", ChangeState.NotApplied)).ToList();

        var status = rig.Handler.GetStatus(new GetStatusBody());

        Assert.True(status.Truncated);
        Assert.Equal([conflict, undoable, interrupted, .. filler.Skip(3)], status.Changes.Select(c => c.ChangeId));
    }

    [Fact]
    public void Never_started_rows_cannot_push_an_older_undoable_change_off_the_list_and_one_revert_pass_is_bounded()
    {
        using var rig = new Rig();
        string Row(string batch, bool applied)
        {
            var id = rig.Journal.Plan(batch, 0, "entry-a", 0, Ops.Svc("foo-svc"), Reversibility.Reversible, []).ChangeId;
            if (!applied) return id;
            rig.Journal.RecordOriginal(id, new StateSnapshot(OperationKind.SetServiceStartType, "foo-svc", "start:Automatic", "image:a1"));
            foreach (var state in new[] { ChangeState.Applying, ChangeState.Applied, ChangeState.Verified }) rig.Journal.Transition(id, state);
            return id;
        }
        var oldest = Row("old-applied", applied: true);
        for (var i = 0; i < IpcLimits.MaxStatusChanges + 40; i++) Row($"p{i}", applied: false);
        Assert.Contains(rig.Handler.GetStatus(new GetStatusBody()).Changes, c => c.ChangeId == oldest);

        for (var i = 0; i < IpcLimits.MaxStatusChanges + 5; i++) Row($"v{i}", applied: true);
        var plan = rig.Handler.PlanRevertAll(new RevertAllBody { RequestId = "r1" }, Ct);
        Assert.Equal(IpcLimits.MaxStatusChanges, plan.Items.Count);
        Assert.Equal(IpcLimits.MaxStatusChanges + 6, plan.RestoredCount + plan.AlreadyCleanCount + plan.SkippedOrUnchangedCount + plan.FailedCount);
        Assert.False(plan.AllClean);
        Assert.True(IpcJson.Serialize(new IpcReply { Kind = ReplyKind.PlanRevertAll, Seq = 1, PlanRevertAll = plan }).Length < IpcLimits.MaxReplyBytes / 2);
    }

    [Fact]
    public void Shape_violations_are_rejected_by_the_handler_itself()
    {
        using var rig = new Rig();
        Assert.Equal(ErrorCode.Malformed, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"], ["disable-foo-svc"]), Ct)));   // approved is not in the batch
        Assert.Equal(ErrorCode.Malformed, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["../../windows"]), Ct)));
        Assert.Equal(ErrorCode.Malformed, Rejected(() => rig.Handler.ApplyBatch(Batch("bad id", ["disable-foo-helper-startup"]), Ct)));
        Assert.Equal(ErrorCode.Malformed, Rejected(() => rig.Handler.GetStatus(new GetStatusBody { BatchId = "x y" })));
        Assert.Empty(rig.World.Calls);
    }

    [Fact]
    public void A_batch_id_cannot_be_reused()
    {
        using var rig = new Rig();
        rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct);
        Assert.Equal(ErrorCode.DuplicateBatch, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct)));
    }

    [Fact]
    public void A_needs_ok_entry_the_user_did_not_tick_is_skipped_not_run()
    {
        using var rig = new Rig();
        var reply = rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-svc"]), Ct);
        Assert.Equal(WireDisposition.Skipped, Assert.Single(reply.Entries).Disposition);
        reply = rig.Handler.ApplyBatch(Batch("b2", ["disable-foo-svc"], ["disable-foo-svc"]), Ct);
        Assert.Equal(WireDisposition.Planned, Assert.Single(reply.Entries).Disposition);
    }

    // ------------------------------------------------------------ parameters

    [Fact]
    public void A_numeric_parameter_inside_the_engine_range_is_applied_to_the_plan()
    {
        using var rig = new Rig();
        var reply = rig.Handler.ApplyBatch(Batch("b1", ["set-display-timeout"], ["set-display-timeout"], new ParameterValue { EntryId = "set-display-timeout", OpIndex = 0, Value = 900 }), Ct);
        var planned = Assert.Single(reply.Entries);
        Assert.True(planned.Disposition == WireDisposition.Planned, planned.Reason);
        var change = Assert.Single(planned.Changes);
        Assert.Equal("dword:900", change.Target);   // the catalog said 300; the typed override says 900 (engine range 0..86400)
        Assert.Equal("dword:600", change.Current);
    }

    [Theory]
    [InlineData(2u)]
    [InlineData(100u)]
    [InlineData(uint.MaxValue)]
    public void A_parameter_outside_the_engine_range_is_rejected(uint value)
    {
        using var rig = new Rig();
        Assert.Equal(ErrorCode.InvalidParameter, Rejected(() => rig.Handler.ApplyBatch(
            Batch("b1", ["set-transparency"], ["set-transparency"], new ParameterValue { EntryId = "set-transparency", OpIndex = 0, Value = value }), Ct)));
        Assert.Empty(rig.Journal.Changes());
    }

    [Fact]
    public void Parameters_that_do_not_fit_the_entry_schema_are_rejected()
    {
        using var rig = new Rig();
        // a value for an operation that takes none (startup entry), an index past the apply step, an entry that is not in the batch, a duplicate
        Assert.Equal(ErrorCode.InvalidParameter, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"], null, new ParameterValue { EntryId = "disable-foo-helper-startup", OpIndex = 0, Value = 1 }), Ct)));
        Assert.Equal(ErrorCode.InvalidParameter, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["set-transparency"], ["set-transparency"], new ParameterValue { EntryId = "set-transparency", OpIndex = 1, Value = 1 }), Ct)));
        Assert.Equal(ErrorCode.InvalidParameter, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["set-transparency"], ["set-transparency"], new ParameterValue { EntryId = "disable-foo-svc", OpIndex = 0, Value = 1 }), Ct)));
        Assert.Equal(ErrorCode.InvalidParameter, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["set-transparency"], ["set-transparency"],
            new ParameterValue { EntryId = "set-transparency", OpIndex = 0, Value = 1 }, new ParameterValue { EntryId = "set-transparency", OpIndex = 0, Value = 0 }), Ct)));
        Assert.Empty(rig.Journal.Changes());
    }

    // ------------------------------------------------------------ cancel, busy, journal integrity, status

    /// <summary>Holds the handler inside <see cref="Find"/> so a test can act while a request is in its pre-execution phase.</summary>
    private sealed class GatedTargets(ITargetEnumerator inner) : ITargetEnumerator
    {
        public readonly ManualResetEventSlim Entered = new();
        public readonly ManualResetEventSlim Release = new();
        public EnumeratedTarget? Find(OperationKind kind, string target)
        {
            Entered.Set();
            Assert.True(Release.Wait(TimeSpan.FromSeconds(10)));
            return inner.Find(kind, target);
        }
    }

    [Fact]
    public async Task Cancel_before_execution_starts_stops_the_batch_with_nothing_journalled_or_changed()
    {
        var world = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var gate = new GatedTargets(world);
        using var rig = new Rig(targets: gate, world: world);
        var run = Task.Run(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct), TestContext.Current.CancellationToken);
        Assert.True(gate.Entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        Assert.Equal(CancelOutcome.NothingToCancel, rig.Handler.Cancel(new CancelBody { BatchId = "other" }).Outcome);   // another batch's id: never reveals or cancels it
        Assert.Equal(CancelOutcome.Cancelled, rig.Handler.Cancel(new CancelBody { BatchId = "b1" }).Outcome);
        gate.Release.Set();

        var ex = await Assert.ThrowsAsync<RequestRejectedException>(() => run);
        Assert.Equal(ErrorCode.Cancelled, ex.Code);
        Assert.Empty(rig.Journal.Changes());
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
        Assert.Equal(CancelOutcome.NothingToCancel, rig.Handler.Cancel(new CancelBody { BatchId = "b1" }).Outcome);   // nothing in flight any more
    }

    private sealed class BlockingPreflight : IPreflight
    {
        public readonly ManualResetEventSlim Entered = new();
        public readonly ManualResetEventSlim Release = new();

        public PreflightResult Check(PreflightRequest request)
        {
            Entered.Set();
            Assert.True(Release.Wait(TimeSpan.FromSeconds(10)));
            return new Preflight(new Space(), new Battery()).Check(request);
        }
    }

    [Fact]
    public async Task Cancel_after_execution_started_is_too_late_and_a_second_request_is_busy()
    {
        var preflight = new BlockingPreflight();
        using var rig = new Rig(preflight: preflight);
        var run = Task.Run(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct), TestContext.Current.CancellationToken);
        Assert.True(preflight.Entered.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        Assert.Equal(CancelOutcome.TooLate, rig.Handler.Cancel(new CancelBody { BatchId = "b1" }).Outcome);
        Assert.Equal(ErrorCode.Busy, Rejected(() => rig.Handler.ApplyBatch(Batch("b2", ["disable-foo-helper-startup"]), Ct)));
        Assert.Equal(ErrorCode.Busy, Rejected(() => rig.Handler.UndoChange(new UndoChangeBody { ChangeId = "b1:0", RestoreAnyway = false }, Ct)));
        Assert.Equal(ErrorCode.Busy, Rejected(() => rig.Handler.GetStatus(new GetStatusBody())));   // one SQLite connection: no read during a write
        preflight.Release.Set();
        Assert.Equal(WireDisposition.Planned, Assert.Single((await run).Entries).Disposition);   // the running batch was not disturbed
    }

    [Fact]
    public void A_journal_that_fails_its_integrity_check_makes_every_request_unavailable()
    {
        using var dir = new TempDataDirectory();
        using (var j = ChangeJournal.Open(dir))
        {
            using var first = new Rig(journal: j);
            first.Handler.ApplyBatch(Batch("b0", ["disable-foo-helper-startup"]), Ct);
        }
        Raw.Exec(dir.JournalPath, "UPDATE events SET batch_id='forged' WHERE seq=1");

        using var tampered = ChangeJournal.Open(dir);
        Assert.False(tampered.Integrity.Ok);
        using var rig = new Rig(journal: tampered);
        Assert.Equal(ErrorCode.EngineUnavailable, Rejected(() => rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct)));
        Assert.Equal(ErrorCode.EngineUnavailable, Rejected(() => rig.Handler.UndoChange(new UndoChangeBody { ChangeId = "b0:0", RestoreAnyway = true }, Ct)));
        Assert.Equal(ErrorCode.EngineUnavailable, Rejected(() => rig.Handler.GetStatus(new GetStatusBody())));
        Assert.Empty(rig.World.Calls);
    }

    [Fact]
    public void Status_lists_the_journal_for_a_batch_or_everything_and_is_capped()
    {
        using var rig = new Rig();
        rig.Handler.ApplyBatch(Batch("b1", ["disable-foo-helper-startup"]), Ct);
        var status = rig.Handler.GetStatus(new GetStatusBody { BatchId = "b1" });
        var change = Assert.Single(status.Changes);
        Assert.Equal("b1:0", change.ChangeId);
        Assert.Equal("disable-foo-helper-startup", change.EntryId);
        Assert.True(status.DryRun);
        Assert.Empty(rig.Handler.GetStatus(new GetStatusBody { BatchId = "unknown" }).Changes);
        Assert.Single(rig.Handler.GetStatus(new GetStatusBody()).Changes);
    }

    // ------------------------------------------------------------ wiring facts

    [Fact]
    public void The_wire_enums_mirror_the_engine_enums_exactly()
    {
        Assert.Equal(Enum.GetNames<ChangeState>(), Enum.GetNames<WireChangeState>());
        Assert.Equal(Enum.GetNames<UndoVerdict>(), Enum.GetNames<WireUndoVerdict>());
        Assert.Equal(Enum.GetNames<EntryDisposition>(), Enum.GetNames<WireDisposition>());
        Assert.Equal(Enum.GetNames<Tier>(), Enum.GetNames<WireTier>());
        Assert.Equal(Enum.GetNames<Reversibility>(), Enum.GetNames<WireReversibility>());
    }

    [Fact]
    public void The_engine_catalog_loads_only_entries_that_lint_clean_with_unique_slug_ids()
    {
        var bad = EntryFx.Startup("disable-defender", "windefend");
        var dup1 = EntryFx.Startup("same-id", "foo-helper");
        var dup2 = EntryFx.Startup("same-id", "foo-helper");
        var notSlug = EntryFx.Startup("Not_A_Slug", "foo-helper");
        var catalog = new InMemoryEngineCatalog([EntryFx.Startup(), bad, dup1, dup2, notSlug]);
        Assert.NotNull(catalog.Find("disable-foo-helper-startup"));
        Assert.Null(catalog.Find("disable-defender"));
        Assert.Null(catalog.Find("same-id"));
        Assert.Null(catalog.Find("Not_A_Slug"));
        Assert.Null(catalog.Find("../x"));
    }

    [Fact]
    public void There_is_no_command_line_entry_point_in_the_engine_or_ipc_assemblies()
    {
        // T18: neither is launchable; nothing non-interactive can drive the elevated engine.
        Assert.Null(typeof(RequestHandler).Assembly.EntryPoint);
        Assert.Null(typeof(IpcSession).Assembly.EntryPoint);
    }

    // ------------------------------------------------------------ hostile requests straight at the handler

    [Fact]
    public void Seeded_random_requests_either_succeed_or_are_rejected_with_a_closed_code_and_never_change_a_dry_run_world()
    {
        var rng = new Random(424242);
        using var rig = new Rig();
        string[] entryPool = ["disable-foo-helper-startup", "disable-foo-svc", "set-transparency", "remove-bloat", "nope", "../../windows", "A", "", "disable-defender", "x--y", new string('a', 70)];
        string[] batchPool = ["b1", "b2", "x", "bad id", "", "../b", "b1:0", new string('b', 70)];
        string[] changePool = ["b1:0", "b2:0", "b1:1", "x", "", "b1:0\n", "../../x:0", "b9:9"];
        var calls = 0;
        for (var i = 0; i < 800; i++)
        {
            string Pick(string[] pool) => pool[rng.Next(pool.Length)];
            try
            {
                switch (rng.Next(4))
                {
                    case 0:
                        var entries = Enumerable.Range(0, rng.Next(0, 4)).Select(_ => Pick(entryPool)).ToList();
                        var approved = rng.Next(2) == 0 ? entries.Take(rng.Next(0, 3)).ToList() : [Pick(entryPool)];
                        var ps = Enumerable.Range(0, rng.Next(0, 3)).Select(_ => new ParameterValue { EntryId = Pick(entryPool), OpIndex = rng.Next(-2, 70), Value = (uint)rng.NextInt64(0, uint.MaxValue) }).ToList();
                        rig.Handler.ApplyBatch(new ApplyBatchBody { BatchId = Pick(batchPool), EntryIds = entries, ApprovedEntryIds = approved, Parameters = ps }, Ct);
                        break;
                    case 1: rig.Handler.UndoChange(new UndoChangeBody { ChangeId = Pick(changePool), RestoreAnyway = rng.Next(2) == 0 }, Ct); break;
                    case 2: rig.Handler.GetStatus(new GetStatusBody { BatchId = rng.Next(2) == 0 ? null : Pick(batchPool) }); break;
                    default: rig.Handler.Cancel(new CancelBody { BatchId = Pick(batchPool) }); break;
                }
            }
            catch (RequestRejectedException) { /* the only acceptable failure */ }
            calls++;
        }
        Assert.Equal(800, calls);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Undo));
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), rig.World.ValueOf(Ops.Startup()));
        Assert.Equal(Vocabulary.Start(ServiceStartType.Automatic), rig.World.ValueOf(Ops.Svc()));
    }

    // ------------------------------------------------------------ end to end over a real (ephemeral, in-process) named pipe

    [Fact]
    public async Task End_to_end_over_a_real_pipe_with_the_real_handler_and_the_fake_world()
    {
        using var rig = new Rig();
        var me = WindowsIdentity.GetCurrent().User!;
        var name = "revifox-e2e-" + Guid.NewGuid().ToString("N");
        var options = new PipeServerOptions
        {
            PipeName = name, LaunchingUserSid = me.Value, LaunchingSessionId = Process.GetCurrentProcess().SessionId,
            AllowedImageRoots = [Path.GetDirectoryName(Environment.ProcessPath)!], ServerIdleTimeout = TimeSpan.FromSeconds(30),
        };
        var server = new NamedPipeIpcServer(options, rig.Handler, new WindowsCallerIdentityProvider(), new AllowAll());
        var run = Task.Run(() => server.RunAsync(CancellationToken.None), TestContext.Current.CancellationToken);

        await using (var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await pipe.ConnectAsync(10_000, TestContext.Current.CancellationToken);
            using var client = await IpcClientSession.ConnectAsync(pipe, CancellationToken.None);

            var reply = await client.ApplyBatchAsync(Batch("e2e", ["disable-foo-helper-startup"]), CancellationToken.None);
            Assert.True(reply.DryRun);
            Assert.Equal(WireDisposition.Planned, Assert.Single(reply.Entries).Disposition);

            var unknown = await Assert.ThrowsAsync<IpcClientException>(() => client.ApplyBatchAsync(Batch("e2e2", ["no-such-entry"]), CancellationToken.None));
            Assert.Equal(ErrorCode.UnknownEntry, unknown.Code);
            Assert.Equal("e2e:0", Assert.Single((await client.GetStatusAsync("e2e", CancellationToken.None)).Changes).ChangeId);
        }
        Assert.Equal(ServerEnd.SessionEnded, await run.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    private sealed class AllowAll : ISignatureVerifier { public bool IsSignedByUs(string imagePath) => true; }
}
