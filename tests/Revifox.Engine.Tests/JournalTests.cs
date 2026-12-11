using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

public class StateMachineTests
{
    private static readonly (ChangeState From, ChangeState To)[] Legal =
    [
        (ChangeState.Planned, ChangeState.OriginalRecorded), (ChangeState.Planned, ChangeState.NotApplied),
        (ChangeState.OriginalRecorded, ChangeState.Applying), (ChangeState.OriginalRecorded, ChangeState.NotApplied),
        (ChangeState.OriginalRecorded, ChangeState.Verified), (ChangeState.OriginalRecorded, ChangeState.VerifyFailed), (ChangeState.OriginalRecorded, ChangeState.Conflict),
        (ChangeState.Applying, ChangeState.Applied), (ChangeState.Applying, ChangeState.NotApplied),
        (ChangeState.Applying, ChangeState.Verified), (ChangeState.Applying, ChangeState.VerifyFailed), (ChangeState.Applying, ChangeState.Conflict),
        (ChangeState.Applied, ChangeState.Verified), (ChangeState.Applied, ChangeState.VerifyFailed), (ChangeState.Applied, ChangeState.NotApplied), (ChangeState.Applied, ChangeState.Conflict),
        (ChangeState.VerifyFailed, ChangeState.RolledBack), (ChangeState.VerifyFailed, ChangeState.Conflict),
        // undo edges (durable Undoing state)
        (ChangeState.Verified, ChangeState.Undoing), (ChangeState.Verified, ChangeState.Reverted), (ChangeState.Verified, ChangeState.Conflict), (ChangeState.Verified, ChangeState.NoLongerApplicable),
        (ChangeState.Conflict, ChangeState.Undoing), (ChangeState.Conflict, ChangeState.Reverted), (ChangeState.Conflict, ChangeState.NoLongerApplicable), (ChangeState.Conflict, ChangeState.Kept),
        (ChangeState.Undoing, ChangeState.Reverted), (ChangeState.Undoing, ChangeState.Conflict), (ChangeState.Undoing, ChangeState.NoLongerApplicable), (ChangeState.Undoing, ChangeState.Verified),
    ];

    [Fact]
    public void The_transition_table_is_exactly_the_documented_set()
    {
        var all = Enum.GetValues<ChangeState>();
        foreach (var from in all)
            foreach (var to in all)
                Assert.Equal(Legal.Contains((from, to)), ChangeStates.CanTransition(from, to));
    }

    [Fact]
    public void Terminal_states_have_no_recovery_edges_only_undo_edges_Conflict_waits_for_the_user()
    {
        Assert.All([ChangeState.Verified, ChangeState.RolledBack, ChangeState.NotApplied, ChangeState.Reverted, ChangeState.NoLongerApplicable, ChangeState.Kept],
            s => Assert.True(ChangeStates.IsTerminal(s)));
        Assert.False(ChangeStates.IsTerminal(ChangeState.Conflict));
        // the only edges out of a terminal state are the undo edges leaving Verified (nothing leaves the others)
        Assert.All(Enum.GetValues<ChangeState>().Where(ChangeStates.IsTerminal).Where(s => s != ChangeState.Verified), s => Assert.DoesNotContain(Legal, e => e.From == s));
        Assert.All(Legal.Where(e => e.From == ChangeState.Verified), e => Assert.Contains(e.To, new[] { ChangeState.Undoing, ChangeState.Reverted, ChangeState.Conflict, ChangeState.NoLongerApplicable }));
        Assert.Equal([ChangeState.OriginalRecorded, ChangeState.Applying, ChangeState.Applied, ChangeState.VerifyFailed, ChangeState.Undoing],
            Enum.GetValues<ChangeState>().Where(ChangeStates.NeedsRecovery));
    }

    [Theory]
    [InlineData(ChangeState.Verified, ChangeState.Applied)]
    [InlineData(ChangeState.Verified, ChangeState.NotApplied)]
    [InlineData(ChangeState.Verified, ChangeState.Kept)]
    [InlineData(ChangeState.Reverted, ChangeState.Verified)]
    [InlineData(ChangeState.Kept, ChangeState.Reverted)]
    [InlineData(ChangeState.RolledBack, ChangeState.Verified)]
    [InlineData(ChangeState.Conflict, ChangeState.Verified)]
    [InlineData(ChangeState.Applied, ChangeState.Applying)]
    [InlineData(ChangeState.Planned, ChangeState.Applying)]
    [InlineData(ChangeState.Planned, ChangeState.Verified)]
    [InlineData(ChangeState.Applying, ChangeState.RolledBack)]
    [InlineData(ChangeState.VerifyFailed, ChangeState.Verified)]
    public void The_journal_throws_on_an_illegal_transition_and_writes_nothing(ChangeState from, ChangeState to)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var id = Reach(j, from);
        var head = j.HeadSeq;
        Assert.Throws<IllegalTransitionException>(() => j.Transition(id, to));
        Assert.Equal(head, j.HeadSeq);
        Assert.Equal(from, j.Get(id)!.State);
    }

    [Fact]
    public void Planned_and_OriginalRecorded_can_only_be_written_by_Plan_and_RecordOriginal()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var id = Reach(j, ChangeState.Planned);
        Assert.Throws<IllegalTransitionException>(() => j.Transition(id, ChangeState.OriginalRecorded));
        Assert.Throws<IllegalTransitionException>(() => j.Transition(id, ChangeState.Planned));
    }

    /// <summary>Drives a fresh change to <paramref name="state"/> through legal edges.</summary>
    internal static string Reach(ChangeJournal j, ChangeState state, Operation? op = null, string batch = "b1", int index = 0)
    {
        op ??= Ops.Svc();
        var row = j.Plan(batch, index, "entry-a", 0, op, Reversibility.Reversible);
        var id = row.ChangeId;
        if (state == ChangeState.Planned) return id;
        var original = new StateSnapshot(OperationInfo.KindOf(op), OperationInfo.TargetOf(op), "start:Automatic", "image:a1");
        if (state == ChangeState.NotApplied) { j.Transition(id, state); return id; }
        j.RecordOriginal(id, original);
        if (state == ChangeState.OriginalRecorded) return id;
        if (state is ChangeState.Conflict or ChangeState.Kept)
        {
            j.Transition(id, ChangeState.Conflict, "x", original);
            if (state == ChangeState.Kept) j.Transition(id, ChangeState.Kept);
            return id;
        }
        j.Transition(id, ChangeState.Applying);
        if (state == ChangeState.Applying) return id;
        if (state is ChangeState.VerifyFailed or ChangeState.RolledBack)
        {
            j.Transition(id, ChangeState.Applied);
            j.Transition(id, ChangeState.VerifyFailed);
            if (state == ChangeState.RolledBack) j.Transition(id, ChangeState.RolledBack);
            return id;
        }
        j.Transition(id, ChangeState.Applied);
        if (state == ChangeState.Applied) return id;
        j.Transition(id, ChangeState.Verified);
        if (state is ChangeState.Reverted or ChangeState.NoLongerApplicable) j.Transition(id, state);
        return id;
    }
}

public class JournalBasicsTests
{
    [Fact]
    public void The_journal_is_WAL_with_synchronous_FULL_on_every_open()
    {
        using var dir = new TempDataDirectory();
        for (var i = 0; i < 2; i++)
        {
            using var j = ChangeJournal.Open(dir);
            Assert.Equal(("wal", 2L), j.Pragmas());
        }
    }

    [Fact]
    public void Plan_writes_a_Planned_row_whose_target_is_a_pure_function_of_the_operation()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var row = j.Plan("batch-1", 0, "entry-a", 2, Ops.Svc("foo-svc", ServiceStartType.Disabled), Reversibility.PartlyReversible);
        Assert.Equal("batch-1:0", row.ChangeId);
        Assert.Equal(ChangeState.Planned, row.State);
        Assert.Null(row.Original);
        Assert.Equal("start:Disabled", row.Target.Value);
        Assert.Equal(2, row.OpIndex);
        Assert.Equal(Reversibility.PartlyReversible, row.Reversibility);
        Assert.Equal(Ops.Svc(), row.Operation);
        Assert.Equal(row.CreatedUtc, row.UpdatedUtc);
    }

    [Fact]
    public void Plan_refuses_unsafe_ids_duplicates_and_operations_the_engine_would_never_run()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        Assert.Throws<ArgumentException>(() => j.Plan("bad id", 0, "entry-a", 0, Ops.Svc(), Reversibility.Reversible));
        Assert.Throws<ArgumentException>(() => j.Plan("b1", 0, "entry|a", 0, Ops.Svc(), Reversibility.Reversible));
        Assert.Throws<ArgumentException>(() => j.Plan("b1", 0, "entry-a", 0, Ops.Svc("WinDefend"), Reversibility.Reversible));
        Assert.Throws<ArgumentException>(() => j.Plan("b1", 0, "entry-a", 0, Ops.Reg(v: 9), Reversibility.Reversible));
        Assert.Throws<ArgumentException>(() => j.Plan("b1", 0, "entry-a", 0, Ops.Svc(), (Reversibility)9));
        Assert.Equal(0, j.HeadSeq);
        j.Plan("b1", 0, "entry-a", 0, Ops.Svc(), Reversibility.Reversible);
        Assert.Throws<InvalidOperationException>(() => j.Plan("b1", 0, "entry-a", 0, Ops.Svc(), Reversibility.Reversible));
    }

    [Fact]
    public void Every_state_change_is_appended_and_the_history_keeps_all_of_them_in_order()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var id = StateMachineTests.Reach(j, ChangeState.Verified);
        Assert.Equal([ChangeState.Planned, ChangeState.OriginalRecorded, ChangeState.Applying, ChangeState.Applied, ChangeState.Verified], j.History(id).Select(r => r.State));
        Assert.Equal(5, j.HeadSeq);
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State);
        Assert.Single(j.Changes());
        Assert.Null(j.Get("nope"));
    }

    [Fact]
    public void RecordOriginal_keeps_the_snapshot_and_dependency_fingerprint_and_rejects_another_targets_snapshot()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var id = StateMachineTests.Reach(j, ChangeState.Planned);
        Assert.Throws<ArgumentException>(() => j.RecordOriginal(id, new StateSnapshot(OperationKind.SetServiceStartType, "other", "start:Manual")));
        var row = j.RecordOriginal(id, new StateSnapshot(OperationKind.SetServiceStartType, "foo-svc", "start:Manual", "image:zz"));
        Assert.Equal("start:Manual", row.Original!.Value);
        Assert.Equal("image:zz", row.Fingerprint);
    }

    [Fact]
    public void State_survives_closing_and_reopening_the_file()
    {
        using var dir = new TempDataDirectory();
        string id;
        using (var j = ChangeJournal.Open(dir)) id = StateMachineTests.Reach(j, ChangeState.Applying);
        using var again = ChangeJournal.Open(dir);
        Assert.True(again.Integrity.Ok);
        Assert.Equal(ChangeState.Applying, again.Get(id)!.State);
        Assert.Equal(3, again.HeadSeq);
    }

    [Fact]
    public void A_write_that_dies_before_COMMIT_leaves_the_previous_durable_state()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var id = StateMachineTests.Reach(j, ChangeState.OriginalRecorded);
        j.BeforeCommit = () => throw new SimulatedCrash(new KillPoint(0, Step.MarkApplying, Phase.Mid));
        Assert.Throws<SimulatedCrash>(() => j.Transition(id, ChangeState.Applying));
        j.BeforeCommit = null;
        Assert.Equal(ChangeState.OriginalRecorded, Raw.StateOf(dir.JournalPath, id));
        Assert.True(j.Recheck().Ok);
        j.Transition(id, ChangeState.Applying); // and the journal is still usable
        Assert.Equal(ChangeState.Applying, Raw.StateOf(dir.JournalPath, id));
    }

    [Fact]
    public void Notes_must_be_short_plain_text()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var id = StateMachineTests.Reach(j, ChangeState.Planned);
        Assert.Throws<ArgumentException>(() => j.Transition(id, ChangeState.NotApplied, "bad\nnote"));
        Assert.Throws<ArgumentException>(() => j.Transition(id, ChangeState.NotApplied, new string('x', 501)));
    }

    [Fact]
    public void Changes_lists_one_row_per_change_in_creation_order_and_filters_by_batch()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        StateMachineTests.Reach(j, ChangeState.Applied, Ops.Svc("svc-a"), "b1", 0);
        StateMachineTests.Reach(j, ChangeState.Planned, Ops.Svc("svc-b"), "b1", 1);
        StateMachineTests.Reach(j, ChangeState.Planned, Ops.Svc("svc-c"), "b2", 0);
        Assert.Equal(["b1:0", "b1:1", "b2:0"], j.Changes().Select(r => r.ChangeId));
        Assert.Equal(["b1:0", "b1:1"], j.Changes("b1").Select(r => r.ChangeId));
    }
}

/// <summary>Durability ordering: at EVERY boundary of a full run, what a separate connection sees on disk is exactly what the ordering contract promises.</summary>
public class DurabilityOrderingTests
{
    private static ChangeState? Expected(Step step, Phase phase) => step switch
    {
        Step.Plan => phase == Phase.After ? ChangeState.Planned : null,
        Step.DetectOriginal => ChangeState.Planned,
        Step.RecordOriginal => phase == Phase.After ? ChangeState.OriginalRecorded : ChangeState.Planned,
        Step.MarkApplying => phase == Phase.After ? ChangeState.Applying : ChangeState.OriginalRecorded,
        Step.Apply => ChangeState.Applying,
        Step.MarkApplied => phase == Phase.After ? ChangeState.Applied : ChangeState.Applying,
        Step.Verify => ChangeState.Applied,
        Step.MarkVerified => phase == Phase.After ? ChangeState.Verified : ChangeState.Applied,
        _ => throw new InvalidOperationException("unexpected step in a happy run: " + step),
    };

    [Fact]
    public void The_durable_row_matches_the_ordering_contract_at_every_boundary_of_a_three_change_batch()
    {
        using var dir = new TempDataDirectory();
        var sc = Gen.Fixed(3, 0, "happy");
        var world = new FakeSystemAdapter();
        sc.Seed(world);
        var seenOriginalBeforeApply = 0;
        var boundaries = 0;
        using var j = ChangeJournal.Open(dir);
        var kill = new ScriptedKill(p =>
        {
            boundaries++;
            var id = $"batch-1:{p.Change}";
            Assert.Equal(Expected(p.Step, p.Phase), Raw.StateOf(dir.JournalPath, id)); // reading from a SECOND connection: only committed data is visible
            var spec = sc.Specs[p.Change];
            if (p is { Step: Step.Apply, Phase: Phase.Before })
            {
                // the original is durable BEFORE the world is touched
                var row = j.Get(id)!;
                Assert.Equal(world.ValueOf(spec.Operation), row.Original!.Value);
                Assert.NotEqual(OperationInfo.ExpectedValue(spec.Operation), world.ValueOf(spec.Operation));
                seenOriginalBeforeApply++;
            }
            if (p is { Step: Step.Apply, Phase: Phase.After }) Assert.Equal(OperationInfo.ExpectedValue(spec.Operation), world.ValueOf(spec.Operation));
        });
        var result = new ChangeRunner(j, world, kill).Run("batch-1", sc.Specs);
        Assert.False(result.Halted);
        Assert.Equal(63, boundaries);
        Assert.Equal(3, seenOriginalBeforeApply);
        Assert.All(result.Changes, r => Assert.Equal(ChangeState.Verified, r.State));
    }

    [Fact]
    public void Applying_is_committed_before_the_adapter_is_asked_to_apply()
    {
        using var dir = new TempDataDirectory();
        var world = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic);
        ChangeState? seen = null;
        world.ChangeBefore(AdapterCall.Apply, 1, _ => seen = Raw.StateOf(dir.JournalPath, "b1:0"));
        using var j = ChangeJournal.Open(dir);
        new ChangeRunner(j, world).Run("b1", [Ops.Spec(Ops.Svc())]);
        Assert.Equal(ChangeState.Applying, seen);
    }

    [Fact]
    public void A_journal_write_that_fails_means_the_change_is_never_applied()
    {
        using var dir = new TempDataDirectory();
        var world = new FakeSystemAdapter().SeedService("foo-svc", ServiceStartType.Automatic);
        using var j = ChangeJournal.Open(dir);
        var kill = new ScriptedKill(p => { if (p is { Step: Step.MarkApplying, Phase: Phase.Mid }) throw new IOException("disk full"); });
        Assert.Throws<IOException>(() => new ChangeRunner(j, world, kill).Run("b1", [Ops.Spec(Ops.Svc())]));
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Automatic", world.ValueOf(Ops.Svc()));
        Assert.Equal(ChangeState.OriginalRecorded, Raw.StateOf(dir.JournalPath, "b1:0"));
    }
}
