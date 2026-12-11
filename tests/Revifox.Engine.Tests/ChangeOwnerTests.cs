using Revifox.Catalog;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Engine.Tests;

/// <summary>The journal is shared by every account on the PC: one account's per-user change is never read, restored or closed by another.</summary>
public class ChangeOwnerTests
{
    private const string Alice = "S-1-5-21-1-2-3-1001";
    private const string Bob = "S-1-5-21-1-2-3-1002";

    /// <summary>One account's view: every service stands for a per-user setting, every other kind for a machine one.</summary>
    private sealed class Session(FakeSystemAdapter hive, string account) : ISystemAdapter
    {
        public string? UserAccount => account;
        public bool IsPerUser(Operation op) => op is SetServiceStartType;
        public StateSnapshot Detect(Operation op) => hive.Detect(op);
        public AdapterResult Apply(Operation op, MutationPrecondition precondition) => hive.Apply(op, precondition);
        public AdapterResult Verify(Operation op, StateSnapshot? expectedOrigin = null) => hive.Verify(op, expectedOrigin);
        public AdapterResult Undo(Operation op, StateSnapshot restore, MutationPrecondition precondition) => hive.Undo(op, restore, precondition);
    }

    private static FakeSystemAdapter Hive(string value) => new FakeSystemAdapter().Put(OperationKind.SetServiceStartType, "foo-svc", value, "image:a1");

    [Fact]
    public void Another_account_cannot_undo_keep_or_revert_a_per_user_change_and_its_owner_still_undoes_it_exactly()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var aliceHive = Hive("start:Automatic");
        var row = Assert.Single(new ChangeRunner(journal, new Session(aliceHive, Alice)).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]).Changes);
        Assert.Equal(Alice, journal.Get(row.ChangeId)!.Account);

        // Bob's own setting already holds Alice's original: the old code called that "already reverted" and closed Alice's change.
        var bobHive = Hive("start:Automatic");
        var bob = new UndoService(journal, new Session(bobHive, Bob));
        Assert.Equal(UndoVerdict.NotUndoable, bob.Undo(row.ChangeId, UndoOptions.Live).Verdict);
        Assert.Equal(UndoVerdict.NotUndoable, bob.KeepCurrent(row.ChangeId).Verdict);
        Assert.Equal(UndoVerdict.NotUndoable, Assert.Single(bob.RevertAll(dryRun: false)).Verdict);
        Assert.False(bob.RevertForUninstall(dryRun: false).Clean);
        Assert.Equal(ChangeState.Verified, journal.Get(row.ChangeId)!.State);
        Assert.Equal(0, bobHive.CallCount(AdapterCall.Detect));

        Assert.Equal(ChangeState.Reverted, new UndoService(journal, new Session(aliceHive, Alice)).Undo(row.ChangeId, UndoOptions.Live).State);
        Assert.Equal("start:Automatic", aliceHive.ValueOf(Ops.Svc("foo-svc")));

        // The account is under the journal's hash: handing the change to someone else is tampering.
        Raw.Exec(dir.GetFilePath(ChangeJournal.FileName), $"UPDATE change_accounts SET account='{Bob}'");
        Assert.False(journal.Recheck().Ok);
    }

    [Fact]
    public void Another_accounts_unfinished_change_waits_for_its_owner_and_does_not_block_this_account()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var aliceHive = Hive("start:Automatic").FailOn(AdapterCall.Verify, 1).FailOn(AdapterCall.Detect, 2, FaultMode.Throw);
        var row = Assert.Single(new ChangeRunner(journal, new Session(aliceHive, Alice)).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]).Changes);
        Assert.Equal(ChangeState.VerifyFailed, row.State);
        aliceHive.ClearInjections();

        var bobHive = Hive("start:Manual");
        Assert.Empty(Recovery.Run(journal, new Session(bobHive, Bob)).Changes);
        var handler = new RequestHandler(journal, new Session(bobHive, Bob), bobHive, new Preflight(new Space(), new Battery()), new InMemoryEngineCatalog([EntryFx.Service()]),
            new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true });
        var status = handler.GetStatus(new GetStatusBody());
        // another account's change is not serialized at all, so neither its ids nor its note nor the total reach this account.
        Assert.Empty(status.Changes);
        Assert.Equal(0, status.TotalCount);
        Assert.False(status.HasUnresolvedRecovery);
        Assert.Equal(0, status.NeedsDecisionCount);
        Assert.Equal(ErrorCode.UnknownTarget, Assert.Throws<RequestRejectedException>(() => handler.KeepCurrent(new KeepCurrentBody { ChangeId = row.ChangeId }, TestContext.Current.CancellationToken)).Code);
        Assert.Equal(ChangeState.VerifyFailed, journal.Get(row.ChangeId)!.State);
        Assert.Equal(0, bobHive.CallCount(AdapterCall.Detect));

        Assert.Single(Recovery.Run(journal, new Session(aliceHive, Alice)).Changes);
        Assert.Equal(ChangeState.Conflict, journal.Get(row.ChangeId)!.State);
    }

    [Fact]
    public void An_earlier_releases_row_has_no_account_so_a_per_user_one_is_left_alone_and_a_machine_one_is_still_undone()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var hive = Hive("start:Disabled");
        var session = new Session(hive, Alice);
        var op = Ops.Svc("foo-svc");
        // Exactly what 1.0.0 wrote: no account.
        var legacy = journal.Plan("old", 0, "entry-a", 0, op, Reversibility.Reversible, []).ChangeId;
        journal.RecordOriginal(legacy, new StateSnapshot(OperationKind.SetServiceStartType, "foo-svc", "start:Automatic", "image:a1"));
        journal.Transition(legacy, ChangeState.Applying);
        journal.Transition(legacy, ChangeState.Applied);
        journal.Transition(legacy, ChangeState.Verified);

        Assert.Equal(UndoVerdict.NotUndoable, new UndoService(journal, session).Undo(legacy, UndoOptions.Live).Verdict);
        Assert.Equal("start:Disabled", hive.ValueOf(op));
        // The same row for a machine-wide setting (here: an adapter for which this kind is not per-user).
        Assert.Equal(ChangeState.Reverted, new UndoService(journal, hive).Undo(legacy, UndoOptions.Live).State);
        Assert.Equal("start:Automatic", hive.ValueOf(op));
    }

    private sealed class Space : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Battery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }
    [Fact]
    public void Status_batch_filter_undo_and_revert_plan_never_describe_another_accounts_change_but_machine_rows_stay_visible()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var aliceHive = Hive("start:Automatic").Put(OperationKind.SetRegistryValue, "visual-effects.transparency", Vocabulary.Dword(1));
        var alice = new Session(aliceHive, Alice);
        var perUser = Assert.Single(new ChangeRunner(journal, alice).Run("alice-b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]).Changes);
        var machine = Assert.Single(new ChangeRunner(journal, alice).Run("alice-b2", [Ops.Spec(new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 }, "entry-m")]).Changes);
        Assert.Equal(ChangeOwner.Machine, journal.Get(machine.ChangeId)!.Account);

        var bobHive = Hive("start:Manual").Put(OperationKind.SetRegistryValue, "visual-effects.transparency", Vocabulary.Dword(0));
        var bob = new RequestHandler(journal, new Session(bobHive, Bob), bobHive, new Preflight(new Space(), new Battery()), new InMemoryEngineCatalog([EntryFx.Service()]),
            new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true });

        var status = bob.GetStatus(new GetStatusBody());
        Assert.Empty(status.OwnResults);
        var own = new RequestHandler(journal, alice, aliceHive, new Preflight(new Space(), new Battery()), new InMemoryEngineCatalog([EntryFx.Service()]),
            new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true }).GetStatus(new GetStatusBody()).OwnResults;
        Assert.Equal(perUser.ChangeId, Assert.Single(own).ChangeId);   // the owner's per-user result travels only to the owner; the machine row is in the shared export
        Assert.Equal(machine.ChangeId, Assert.Single(status.Changes).ChangeId);   // machine-scoped history is shared
        Assert.Equal(1, status.TotalCount);
        Assert.DoesNotContain(status.Changes, c => c.ChangeId == perUser.ChangeId);

        // A known foreign batch id yields nothing, exactly like an unknown one.
        Assert.Empty(bob.GetStatus(new GetStatusBody { BatchId = "alice-b1" }).Changes);
        Assert.Empty(bob.GetStatus(new GetStatusBody { BatchId = "no-such-batch" }).Changes);

        // A known foreign change id answers like an id that does not exist, so state and notes are not an oracle.
        var unknown = Assert.Throws<RequestRejectedException>(() => bob.UndoChange(new UndoChangeBody { ChangeId = perUser.ChangeId, RestoreAnyway = false }, TestContext.Current.CancellationToken));
        Assert.Equal(ErrorCode.UnknownTarget, unknown.Code);

        // The revert plan lists only what this account may see; the foreign change is not named.
        var plan = bob.PlanRevertAll(new RevertAllBody { RequestId = "plan-revert-1" }, TestContext.Current.CancellationToken);
        Assert.DoesNotContain(plan.Items, i => i.ChangeId == perUser.ChangeId);
        Assert.Equal(ChangeState.Verified, journal.Get(perUser.ChangeId)!.State);
    }
}
