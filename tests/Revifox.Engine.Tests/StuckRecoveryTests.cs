using Revifox.Catalog;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Engine.Tests;

/// <summary>N1: a failed verification whose rollback could not finish must never leave new changes blocked with no way out.</summary>
public class StuckRecoveryTests
{
    private sealed class Space : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Battery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    private const string Original = "start:Automatic";
    private const string Target = "start:Disabled";

    private static FakeSystemAdapter World() => new FakeSystemAdapter().Put(OperationKind.SetServiceStartType, "foo-svc", Original, "image:a1");

    /// <summary>Apply succeeds, verification fails, and the rollback cannot read the system: the row stays VerifyFailed.</summary>
    private static (ChangeJournal Journal, FakeSystemAdapter World, string Id) Stuck(TempDataDirectory dir)
    {
        var journal = ChangeJournal.Open(dir);
        var world = World().FailOn(AdapterCall.Verify, 1).FailOn(AdapterCall.Detect, 2, FaultMode.Throw);
        var row = Assert.Single(new ChangeRunner(journal, world).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]).Changes);
        Assert.Equal(ChangeState.VerifyFailed, row.State);
        Assert.Equal(Target, world.ValueOf(Ops.Svc("foo-svc")));
        world.ClearInjections();
        return (journal, world, row.ChangeId);
    }

    private static RequestHandler Handler(ChangeJournal journal, FakeSystemAdapter world) => new(
        journal, world, world, new Preflight(new Space(), new Battery()), new InMemoryEngineCatalog([EntryFx.Service()]),
        new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true });

    private static ApplyBatchBody Batch(string id) => new() { BatchId = id, EntryIds = [EntryFx.Service().Id], ApprovedEntryIds = [EntryFx.Service().Id], Parameters = [] };

    [Fact]
    public void Restart_turns_the_stuck_change_into_a_conflict_that_Undo_resolves_to_the_exact_original_and_apply_works_again()
    {
        using var dir = new TempDataDirectory();
        var (journal, world, id) = Stuck(dir);
        journal.Dispose();
        using var reopened = ChangeJournal.Open(dir);

        var report = Recovery.Run(reopened, world);

        Assert.Equal(ChangeState.Conflict, reopened.Get(id)!.State);
        Assert.Equal(1, report.NeedsDecision);
        Assert.Equal(0, world.CallCount(AdapterCall.Undo));
        var undone = new UndoService(reopened, world).Undo(id, UndoOptions.Live);
        Assert.Equal(ChangeState.Reverted, undone.State);
        Assert.Equal(Original, world.ValueOf(Ops.Svc("foo-svc")));
        var again = new ChangeRunner(reopened, world).Run("b2", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]);
        Assert.Equal(ChangeState.Verified, Assert.Single(again.Changes).State);
    }

    [Fact]
    public void While_another_session_is_running_changes_nothing_here_recovers_or_writes()
    {
        using var dir = new TempDataDirectory();
        var (journal, world, id) = Stuck(dir);
        using var _ = journal;
        using var otherSession = ChangeJournal.Open(dir);
        using (var busy = otherSession.TryAcquireWriter())
        {
            Assert.NotNull(busy);
            Assert.Empty(Recovery.Run(journal, world).Changes);
            var handler = Handler(journal, world);
            Assert.True(handler.GetStatus(new GetStatusBody()).HasUnresolvedRecovery);
            Assert.Equal(ErrorCode.Busy, Assert.Throws<RequestRejectedException>(() => handler.KeepCurrent(new KeepCurrentBody { ChangeId = id }, TestContext.Current.CancellationToken)).Code);
            Assert.Equal(ErrorCode.Busy, Assert.Throws<RequestRejectedException>(() => handler.ApplyBatch(Batch("b2"), TestContext.Current.CancellationToken)).Code);
            Assert.Equal(ChangeState.VerifyFailed, journal.Get(id)!.State);
        }
        Assert.Single(Recovery.Run(journal, world).Changes);
        Assert.Equal(ChangeState.Conflict, journal.Get(id)!.State);
    }

    [Fact]
    public void Reading_the_status_resolves_it_without_a_restart_and_unblocks_new_changes()
    {
        using var dir = new TempDataDirectory();
        var (journal, world, id) = Stuck(dir);
        using var _ = journal;
        var handler = Handler(journal, world);
        Assert.Equal(ErrorCode.UnresolvedRecovery, Assert.Throws<RequestRejectedException>(() => handler.ApplyBatch(Batch("b2"), TestContext.Current.CancellationToken)).Code);

        var status = handler.GetStatus(new GetStatusBody());

        Assert.False(status.HasUnresolvedRecovery);
        Assert.Equal(WireChangeState.Conflict, Assert.Single(status.Changes).State);
        var kept = handler.KeepCurrent(new KeepCurrentBody { ChangeId = id }, TestContext.Current.CancellationToken);
        Assert.Equal(WireChangeState.Kept, kept.State);
        Assert.Equal(Target, world.ValueOf(Ops.Svc("foo-svc")));
        Assert.Equal(Original, journal.Get(id)!.Original!.Value);
        // No longer blocked: the next refusal is the ordinary "preview first" one.
        Assert.Equal(ErrorCode.PreviewChanged, Assert.Throws<RequestRejectedException>(() => handler.ApplyBatch(Batch("b3"), TestContext.Current.CancellationToken)).Code);
    }

    [Fact]
    public void While_the_system_cannot_be_read_Retry_leaves_it_and_Keep_current_is_the_way_out_without_touching_the_system()
    {
        using var dir = new TempDataDirectory();
        var (journal, world, id) = Stuck(dir);
        using var _ = journal;
        for (var n = 1; n <= 20; n++) world.FailOn(AdapterCall.Detect, world.CallCount(AdapterCall.Detect) + n, FaultMode.Throw);
        var handler = Handler(journal, world);

        var status = handler.GetStatus(new GetStatusBody());

        Assert.True(status.HasUnresolvedRecovery);
        Assert.Equal(WireChangeState.VerifyFailed, Assert.Single(status.Changes).State);
        Assert.Equal(WireChangeState.Kept, handler.KeepCurrent(new KeepCurrentBody { ChangeId = id }, TestContext.Current.CancellationToken).State);
        Assert.False(handler.GetStatus(new GetStatusBody()).HasUnresolvedRecovery);
        Assert.Equal(0, world.CallCount(AdapterCall.Undo));
        Assert.Equal(Original, journal.Get(id)!.Original!.Value);
    }

    [Fact]
    public void A_value_changed_by_someone_else_is_still_protected_after_recovery()
    {
        using var dir = new TempDataDirectory();
        var (journal, world, id) = Stuck(dir);
        using var _ = journal;
        world.Put(OperationKind.SetServiceStartType, "foo-svc", "start:Manual", "image:a1");

        Recovery.Run(journal, world);
        var undo = new UndoService(journal, world).Undo(id, UndoOptions.Live);

        Assert.Equal(UndoVerdict.Conflict, undo.Verdict);
        Assert.Equal("start:Manual", world.ValueOf(Ops.Svc("foo-svc")));
    }

    [Fact]
    public void Revert_everything_includes_a_change_that_was_stuck()
    {
        using var dir = new TempDataDirectory();
        var (journal, world, id) = Stuck(dir);
        using var _ = journal;

        var reply = Handler(journal, world).RevertAll(new RevertAllBody { RequestId = "r1" }, TestContext.Current.CancellationToken);

        Assert.True(reply.AllClean);
        Assert.Equal(1, reply.RestoredCount);
        Assert.Equal(ChangeState.Reverted, journal.Get(id)!.State);
        Assert.Equal(Original, world.ValueOf(Ops.Svc("foo-svc")));
    }

    [Fact]
    public void An_interrupted_change_that_cannot_be_verified_becomes_a_conflict_that_can_be_undone()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = World();
        Assert.Throws<SimulatedCrash>(() => new ChangeRunner(journal, world, new ScriptedKill(p => { if (p is { Step: Step.Apply, Phase: Phase.After }) throw new SimulatedCrash(p); })).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]));
        world.FailOn(AdapterCall.Verify, world.CallCount(AdapterCall.Verify) + 1, FaultMode.Throw);

        Recovery.Run(journal, world);
        var row = Assert.Single(journal.Changes());

        Assert.Equal(ChangeState.Conflict, row.State);
        Assert.Equal(ChangeState.Reverted, new UndoService(journal, world).Undo(row.ChangeId, UndoOptions.Live).State);
        Assert.Equal(Original, world.ValueOf(Ops.Svc("foo-svc")));
    }
}
