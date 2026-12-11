using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>Shared sweep driver: runs every boundary of every scenario and fails with the violated invariants (100% must pass).</summary>
internal static class Sweep
{
    public static (int Runs, int Failures) KillEveryBoundary(IEnumerable<Scenario> scenarios, out List<string> violations)
    {
        violations = [];
        var runs = 0;
        foreach (var sc in scenarios)
        {
            var trace = CrashHarness.Trace(sc);
            for (var k = -1; k < trace.Count; k++) // -1 = no crash at all
            {
                var o = CrashHarness.Execute(sc, k < 0 ? null : k);
                runs++;
                violations.AddRange(Invariants.Check(o));
            }
        }
        return (runs, violations.Count);
    }

    public static IEnumerable<Scenario> Fixed(int n, int[] offsets) =>
        from variant in Gen.Variants from offset in offsets select Gen.Fixed(n, offset, variant);
}

public class ExhaustiveSweepSize1(ITestOutputHelper output)
{
    [Fact]
    public void Every_kill_point_of_a_one_change_batch_recovers_correctly_for_all_seven_kinds()
    {
        var (runs, failures) = Sweep.KillEveryBoundary(Sweep.Fixed(1, [0, 1, 2, 3, 4, 5, 6]), out var violations);
        output.WriteLine($"size 1: {runs} kill runs, {failures} violations");
        Assert.True(failures == 0, string.Join(Environment.NewLine, violations.Take(10)));
        Assert.True(runs >= 7 * 5 * 15);
    }
}

public class ExhaustiveSweepSize2(ITestOutputHelper output)
{
    [Fact]
    public void Every_kill_point_of_a_two_change_batch_recovers_correctly()
    {
        var (runs, failures) = Sweep.KillEveryBoundary(Sweep.Fixed(2, [0, 3, 5]), out var violations);
        output.WriteLine($"size 2: {runs} kill runs, {failures} violations");
        Assert.True(failures == 0, string.Join(Environment.NewLine, violations.Take(10)));
        Assert.True(runs >= 3 * 5 * 30);
    }
}

public class ExhaustiveSweepSize3(ITestOutputHelper output)
{
    [Fact]
    public void Every_kill_point_of_a_three_change_batch_recovers_correctly()
    {
        var (runs, failures) = Sweep.KillEveryBoundary(Sweep.Fixed(3, [0, 4]), out var violations);
        output.WriteLine($"size 3: {runs} kill runs, {failures} violations");
        Assert.True(failures == 0, string.Join(Environment.NewLine, violations.Take(10)));
        Assert.True(runs >= 2 * 5 * 45);
    }
}

public class RecoveryCrashSweep(ITestOutputHelper output)
{
    /// <summary>Recovery can die too: for every runner kill point AND every recovery boundary, a second recovery must still end correct.</summary>
    [Fact]
    public void Killing_recovery_itself_at_every_boundary_still_ends_correct()
    {
        var scenarios = new[] { Gen.Fixed(1, 0, "happy"), Gen.Fixed(1, 1, "verify-fails"), Gen.Fixed(1, 4, "verify-fails"), Gen.Fixed(2, 0, "happy"), Gen.Fixed(2, 2, "verify-fails"), Gen.Fixed(3, 0, "happy") };
        var runs = 0;
        var violations = new List<string>();
        foreach (var sc in scenarios)
        {
            var trace = CrashHarness.Trace(sc);
            for (var k = 0; k < trace.Count; k++)
            {
                var recoveryBoundaries = CrashHarness.Execute(sc, k).RecoveryBoundaries;
                for (var r = 0; r < recoveryBoundaries; r++)
                {
                    violations.AddRange(Invariants.Check(CrashHarness.Execute(sc, k, r)));
                    runs++;
                }
            }
        }
        output.WriteLine($"recovery-crash sweep: {runs} double-crash runs, {violations.Count} violations");
        Assert.True(violations.Count == 0, string.Join(Environment.NewLine, violations.Take(10)));
        Assert.True(runs > 300);
    }
}

public class RandomisedCrashRuns(ITestOutputHelper output)
{
    [Fact]
    public void Hundred_and_fifty_seeded_random_batches_with_random_kills_and_external_changes_all_recover_correctly()
    {
        var violations = new List<string>();
        var crashed = 0;
        var mutated = 0;
        var states = new Dictionary<ChangeState, int>();
        var failedVerifications = 0;
        for (var seed = 1; seed <= 150; seed++)
        {
            var sc = Gen.Random(seed);
            var rnd = new Random(seed * 7919);
            var trace = CrashHarness.Trace(sc);
            int? kill = rnd.Next(10) == 0 ? null : rnd.Next(trace.Count);
            int? recoveryKill = rnd.Next(3) == 0 ? rnd.Next(8) : null;
            var o = CrashHarness.Execute(sc, kill, recoveryKill);
            violations.AddRange(Invariants.Check(o));
            if (o.KilledPoint is not null) crashed++;
            if (!sc.Strong) mutated++;
            foreach (var r in o.Rows) states[r.Final.State] = states.GetValueOrDefault(r.Final.State) + 1;
            failedVerifications += o.Rows.Count(r => r.History.Any(h => h.State == ChangeState.VerifyFailed));
            Assert.InRange(sc.Specs.Count, 3, 8);
        }
        output.WriteLine($"random: 150 batches, {crashed} crashed, {mutated} with external changes, final states: {string.Join(", ", states.OrderBy(p => p.Key).Select(p => $"{p.Key}={p.Value}"))}, {violations.Count} violations");
        Assert.True(violations.Count == 0, string.Join(Environment.NewLine, violations.Take(10)));
        Assert.True(crashed >= 100);
        Assert.True(mutated >= 60);
        Assert.True(states.ContainsKey(ChangeState.Conflict), "the random mix must exercise the Conflict path");
        Assert.True(states.ContainsKey(ChangeState.RolledBack) && states.ContainsKey(ChangeState.NotApplied) && states.ContainsKey(ChangeState.Verified));
        Assert.True(failedVerifications > 0, "the random mix must exercise failed verification");
        Assert.False(states.ContainsKey(ChangeState.VerifyFailed), "recovery must not leave a readable change stuck in VerifyFailed (N1)");
    }

    [Fact]
    public void The_random_generator_is_deterministic_for_a_seed()
    {
        var a = Gen.Random(42);
        var b = Gen.Random(42);
        Assert.Equal(a.Specs.Select(CrashHarness.ChangeKey), b.Specs.Select(CrashHarness.ChangeKey));
        Assert.Equal(CrashHarness.Trace(a).Count, CrashHarness.Trace(b).Count);
    }
}

public class KillPointEnumeration
{
    [Theory]
    [InlineData(1, 21)]
    [InlineData(2, 42)]
    [InlineData(3, 63)]
    public void A_clean_batch_of_N_changes_passes_21N_boundaries(int n, int expected)
    {
        // per change: Plan 3 (before/mid/after) + DetectOriginal 2 + RecordOriginal 3 + MarkApplying 3 + Apply 2 + MarkApplied 3 + Verify 2 + MarkVerified 3
        var trace = CrashHarness.Trace(Gen.Fixed(n, 0, "happy"));
        Assert.Equal(expected, trace.Count);
        Assert.Equal(3 * n, trace.Count(p => p.Step == Step.Plan));
        Assert.Equal(2 * n, trace.Count(p => p.Step == Step.Apply));
        Assert.Equal(3 * n, trace.Count(p => p.Step == Step.MarkApplying));
        Assert.DoesNotContain(trace, p => p.Phase == Phase.Mid && p.Step is Step.Apply or Step.Verify or Step.DetectOriginal);
    }

    [Fact]
    public void A_verify_failure_adds_the_rollback_boundaries()
    {
        var steps = CrashHarness.Trace(Gen.Fixed(1, 0, "verify-fails")).Select(p => p.Step).ToHashSet();
        Assert.Contains(Step.MarkVerifyFailed, steps);
        Assert.Contains(Step.Undo, steps);
        Assert.Contains(Step.MarkRolledBack, steps);
    }
}

public class PowerLossVariants
{
    private static int IndexOf(Scenario sc, int change, Step step, Phase phase) => CrashHarness.Trace(sc).ToList().IndexOf(new KillPoint(change, step, phase));

    private static RunOutcome KillAt(Scenario sc, Step step, Phase phase)
    {
        var i = IndexOf(sc, 0, step, phase);
        Assert.True(i >= 0);
        var o = CrashHarness.Execute(sc, i);
        Assert.Empty(Invariants.Check(o));
        return o;
    }

    private static Scenario One(string variant = "happy") => Gen.Fixed(1, 1, variant); // a service

    [Fact]
    public void Power_loss_after_the_Applying_write_but_before_the_adapter_call_leaves_the_world_untouched_and_recovers_as_NotApplied()
    {
        var o = KillAt(One(), Step.MarkApplying, Phase.After);
        Assert.Equal(ChangeState.Applying, o.Rows[0].Pre.State);
        Assert.Equal(0, o.World.CallCount(AdapterCall.Apply));
        Assert.Equal(ChangeState.NotApplied, o.Rows[0].Final.State);
    }

    [Fact]
    public void Power_loss_after_the_adapter_applied_but_before_the_Applied_write_recovers_as_Verified()
    {
        var o = KillAt(One(), Step.Apply, Phase.After);
        Assert.Equal(ChangeState.Applying, o.Rows[0].Pre.State);
        Assert.Equal(1, o.World.CallCount(AdapterCall.Apply));
        Assert.Equal(ChangeState.Verified, o.Rows[0].Final.State);
        Assert.Equal("1 change completed, 0 need your decision.", o.Report.Summary);
    }

    [Fact]
    public void Power_loss_right_before_the_adapter_call_with_Applying_durable_never_calls_Apply_after_restart()
    {
        var o = KillAt(One(), Step.Apply, Phase.Before);
        Assert.Equal(0, o.World.CallCount(AdapterCall.Apply));
        Assert.Equal(ChangeState.NotApplied, o.Rows[0].Final.State);
    }

    [Fact]
    public void Power_loss_between_the_Applied_write_and_Verify_recovers_as_Verified_through_a_fresh_Verify()
    {
        var o = KillAt(One(), Step.MarkApplied, Phase.After);
        Assert.Equal(ChangeState.Applied, o.Rows[0].Pre.State);
        Assert.Equal(ChangeState.Verified, o.Rows[0].Final.State);
        Assert.Equal(1, o.World.CallCount(AdapterCall.Verify));
    }

    [Fact]
    public void A_kill_inside_the_write_transaction_leaves_the_previous_state_not_a_half_write()
    {
        var o = KillAt(One(), Step.MarkApplying, Phase.Mid);
        Assert.Equal(ChangeState.OriginalRecorded, o.Rows[0].Pre.State);
        Assert.Equal(ChangeState.NotApplied, o.Rows[0].Final.State);
    }

    [Fact]
    public void Failed_verification_is_rolled_back_and_a_crash_in_the_middle_of_the_rollback_still_ends_correct()
    {
        var sc = One("verify-fails");
        var clean = CrashHarness.Execute(sc, null);
        Assert.Equal(ChangeState.RolledBack, clean.Rows[0].Final.State);
        var after = KillAt(sc, Step.Undo, Phase.After); // world restored, RolledBack not yet written
        Assert.Equal(ChangeState.VerifyFailed, after.Rows[0].Pre.State);
        Assert.Equal(ChangeState.RolledBack, after.Rows[0].Final.State);
        var before = KillAt(sc, Step.Undo, Phase.Before); // world still holds the target
        Assert.Equal(ChangeState.Conflict, before.Rows[0].Final.State); // N1: never left stuck in VerifyFailed
        Assert.Equal(1, before.Report.NeedsDecision);
    }

    [Fact]
    public void An_adapter_failure_mid_batch_halts_it_and_the_remaining_planned_changes_are_never_resumed()
    {
        var sc = Gen.Fixed(3, 0, "apply-fails");
        var o = CrashHarness.Execute(sc, null);
        Assert.Equal([ChangeState.NotApplied, ChangeState.Planned, ChangeState.Planned], o.Rows.Select(r => r.Final.State));
        Assert.Equal(1, o.World.CallCount(AdapterCall.Apply));
        Assert.Equal(2, o.Report.Interrupted);
        Assert.Empty(Invariants.Check(o));
    }

    [Fact]
    public void The_invariant_checker_is_not_vacuous_it_flags_a_Verified_row_while_the_world_holds_the_original()
    {
        var o = CrashHarness.Execute(Gen.Fixed(1, 1, "apply-fails"), null);
        Assert.Empty(Invariants.Check(o));
        var r = o.Rows[0];
        Assert.Equal(ChangeState.NotApplied, r.Final.State);
        var forged = o with { Rows = [new RowOutcome(r.Pre, r.Final with { State = ChangeState.Verified }, r.History)] };
        Assert.Contains(Invariants.Check(forged), v => v.Contains("is Verified but the world holds"));
        var forgedApplied = o with { Rows = [new RowOutcome(r.Pre, r.Final with { State = ChangeState.Conflict, ObservedText = null }, r.History)] };
        Assert.NotEmpty(Invariants.Check(forgedApplied));
    }
}
