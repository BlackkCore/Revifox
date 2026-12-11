using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>
/// Kill-point sweeps for UNDO and RE-APPLY (the change runner has its own sweep in CrashSweepTests). For every boundary the operation announces
/// (every adapter call and every durable journal write, Before / Mid / After), the "process" dies there; the same on-disk journal is reopened in a fresh
/// instance against the same world, Recovery runs, and the invariants below must hold. No harness changes: the existing <see cref="ScriptedKill"/> and
/// <see cref="SimulatedCrash"/>, plus the Undo* steps the undo service now announces.
/// </summary>
public class UndoCrashTests
{
    private static readonly Operation Op = Ops.Svc();

    /// <summary>"foo-svc" Manual to Disabled, verified, in a fresh journal.</summary>
    private static (ChangeJournal Journal, FakeSystemAdapter World, string Id) Applied(TempDataDirectory dir)
    {
        var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().Put(UndoFx.Svc, "foo-svc", "start:Manual", "image:a1");
        var id = new ChangeRunner(j, w).Run("b1", [Ops.Spec(Op, "entry-a")]).Changes[0].ChangeId;
        return (j, w, id);
    }

    private static int CountBoundaries(Action<IKillPoints> run)
    {
        var n = 0;
        run(new ScriptedKill(_ => n++));
        return n;
    }

    private static IKillPoints KillAt(int index, List<KillPoint> trace)
    {
        var n = 0;
        return new ScriptedKill(p =>
        {
            trace.Add(p);
            if (n++ == index) throw new SimulatedCrash(p);
        });
    }

    [Fact]
    public void Undo_killed_at_every_boundary_never_claims_reverted_while_the_world_holds_the_fix_and_a_second_undo_converges()
    {
        int boundaries;
        using (var d0 = new TempDataDirectory())
        {
            var (j0, w0, id0) = Applied(d0);
            using var _ = j0;
            boundaries = CountBoundaries(k => new UndoService(j0, w0, k).Undo(id0, UndoOptions.Live));
        }
        Assert.True(boundaries >= 9, $"expected the undo path to announce many boundaries, saw {boundaries}");

        var killedSteps = new HashSet<Step>();
        for (var n = 0; n < boundaries; n++)
        {
            using var dir = new TempDataDirectory();
            var (j1, w, id) = Applied(dir);
            using var _1 = j1;
            var trace = new List<KillPoint>();
            try { new UndoService(j1, w, KillAt(n, trace)).Undo(id, UndoOptions.Live); }
            catch (SimulatedCrash c) { killedSteps.Add(c.Point.Step); }
            Assert.Equal(n + 1, trace.Count); // it really died at boundary n

            using var j2 = ChangeJournal.Open(dir);
            Assert.True(j2.Recheck().Ok, $"journal intact after a crash at boundary {n}: {trace[^1]}");
            var row = j2.Get(id)!;
            if (row.State == ChangeState.Reverted) Assert.Equal("start:Manual", w.ValueOf(Op)); // never "reverted" while the fix is still in the world

            var recovery = Recovery.Run(j2, w);
            Assert.Equal(0, recovery.Undetermined);

            var again = new UndoService(j2, w).Undo(id, UndoOptions.Live);
            Assert.Equal("start:Manual", w.ValueOf(Op));
            Assert.Equal(ChangeState.Reverted, j2.Get(id)!.State);
            Assert.True(again.Verdict is UndoVerdict.Restore or UndoVerdict.AlreadyReverted or UndoVerdict.NotUndoable, $"boundary {n} ({trace[^1]}): {again.Verdict}");
        }

        // the sweep really crossed the interesting places
        Assert.Contains(Step.UndoRestore, killedSteps);
        Assert.Contains(Step.UndoRestoreSucceeded, killedSteps);
        Assert.Contains(Step.UndoDetectAfter, killedSteps);
        Assert.Contains(Step.UndoWrite, killedSteps);
    }

    [Fact]
    public void Failed_adapter_does_not_reach_the_successful_undo_interruption_point()
    {
        using var dir = new TempDataDirectory();
        var (journal, world, id) = Applied(dir);
        using var _ = journal;
        world.FailOn(AdapterCall.Undo, 1);
        var trace = new List<KillPoint>();

        Assert.Equal(UndoVerdict.Failed, new UndoService(journal, world, new ScriptedKill(trace.Add)).Undo(id, UndoOptions.Live).Verdict);

        Assert.Contains(trace, point => point is { Step: Step.UndoRestore, Phase: Phase.After });
        Assert.DoesNotContain(trace, point => point.Step == Step.UndoRestoreSucceeded);
    }

    [Fact]
    public void Undo_killed_after_the_world_was_restored_but_before_the_journal_write_says_already_reverted_next_time()
    {
        using var dir = new TempDataDirectory();
        var (j1, w, id) = Applied(dir);
        using var _ = j1;
        var trace = new List<KillPoint>();
        // kill at the final UndoWrite boundary: MarkUndoing was already persisted and the adapter has already restored the original
        var kill = new ScriptedKill(p =>
        {
            trace.Add(p);
            if (p is { Step: Step.UndoWrite, Phase: Phase.Before }) throw new SimulatedCrash(p);
        });
        Assert.Throws<SimulatedCrash>(() => new UndoService(j1, w, kill).Undo(id, UndoOptions.Live));
        Assert.Equal("start:Manual", w.ValueOf(Op));
        using var j2 = ChangeJournal.Open(dir);
        Assert.Equal(ChangeState.Undoing, j2.Get(id)!.State); // /durable Undoing was persisted before adapter.Undo

        // Catalog-independent recovery reconciles Undoing -> Reverted without calling adapter.Undo a second time.
        var rec = Recovery.RunClassified(j2, w);
        Assert.Equal(JournalRecoveryStatus.Recovered, rec.Status);
        Assert.Equal(ChangeState.Reverted, j2.Get(id)!.State);
        Assert.Equal(1, w.CallCount(AdapterCall.Undo)); // the restore was not done twice
    }

    [Fact]
    public void Re_apply_killed_at_every_boundary_never_loses_the_fix_and_everything_can_still_be_undone()
    {
        static (ChangeJournal J, FakeSystemAdapter W, string Id) Reverted(TempDataDirectory dir)
        {
            var (j, w, id) = Applied(dir);
            w.Put(UndoFx.Svc, "foo-svc", "start:Manual", "image:a1"); // Windows reverted the fix
            return (j, w, id);
        }

        int boundaries;
        using (var d0 = new TempDataDirectory())
        {
            var (j0, w0, id0) = Reverted(d0);
            using var _ = j0;
            boundaries = CountBoundaries(k => new UndoService(j0, w0, k, pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey).ReApply(id0, EntryFx.Checks(w0), dryRun: false));
        }
        Assert.True(boundaries >= 26, $"expected the re-apply path to announce the runner's boundaries too, saw {boundaries}");

        for (var n = 0; n < boundaries; n++)
        {
            using var dir = new TempDataDirectory();
            var (j1, w, id) = Reverted(dir);
            using var _1 = j1;
            var trace = new List<KillPoint>();
            try { new UndoService(j1, w, KillAt(n, trace), pinnedRootPublicKey: EntryFx.DefaultTestRootPublicKey).ReApply(id, EntryFx.Checks(w), dryRun: false); }
            catch (SimulatedCrash) { /* died here */ }

            using var j2 = ChangeJournal.Open(dir);
            Assert.True(j2.Recheck().Ok);
            Recovery.Run(j2, w);

            var rows = j2.Changes();
            Assert.DoesNotContain(rows, r => r.State is ChangeState.Applying or ChangeState.Applied); // nothing left in flight after recovery
            var tag = $"boundary {n} ({trace[^1]})";
            var old = j2.Get(id)!;
            var created = rows.Where(r => r.ChangeId != id).ToList();
            // an old row is only ever marked Reverted once a replacement is Verified
            if (old.State == ChangeState.Reverted) Assert.Contains(created, r => r.State == ChangeState.Verified);
            // the fix is never in the world without a Verified row recording it (so it stays undoable)
            if (w.ValueOf(Op) == "start:Disabled") Assert.True(rows.Any(r => r.State == ChangeState.Verified), tag);

            var revert = new UndoService(j2, w).RevertAll(dryRun: false);
            Assert.Equal("start:Manual", w.ValueOf(Op));
            Assert.DoesNotContain(j2.Changes(), r => r.State == ChangeState.Verified);
            Assert.DoesNotContain(revert, r => r.Verdict is UndoVerdict.Failed or UndoVerdict.Conflict);
        }
    }
}
