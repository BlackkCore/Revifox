using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>A deterministic batch: what to run, how to seed the world, which faults to inject and which external changes happen at which boundary.</summary>
internal sealed record Scenario(
    string Name,
    IReadOnlyList<ChangeSpec> Specs,
    Action<FakeSystemAdapter> Seed,
    Action<FakeSystemAdapter> Faults,
    IReadOnlyDictionary<int, Action<FakeSystemAdapter>> Mutations,
    Action<FakeSystemAdapter>? RestartMutation)
{
    /// <summary>With no external changes every row can be checked against the world; with them only rows that recovery decided.</summary>
    public bool Strong => Mutations.Count == 0 && RestartMutation is null;
}

internal sealed record RowOutcome(JournalRow Pre, JournalRow Final, IReadOnlyList<JournalRow> History);

internal sealed record RunOutcome(
    Scenario Scenario, int? KilledAt, KillPoint? KilledPoint, int Boundaries, int RecoveryBoundaries,
    IReadOnlyList<RowOutcome> Rows, RecoveryReport Report, FakeSystemAdapter World, int ApplyCallsDuringRecovery,
    bool IntegrityOk, bool SecondRecoveryChangedNothing, IReadOnlyList<KillPoint> Trace, IReadOnlyDictionary<string, string> SeededValues);

/// <summary>
/// The crash-injection harness. Run the batch against the fake world; kill the "process" (throw <see cref="SimulatedCrash"/>) at one boundary;
/// drop the engine; reopen the SAME on-disk journal in a fresh instance against the SAME world; run Recovery (optionally killing it too and
/// recovering again); then hand everything to <see cref="Invariants"/>.
/// </summary>
internal static class CrashHarness
{
    /// <param name="killAt">Global boundary index (the runner's boundaries, in the order the trace lists them) at which to crash, or null for no crash.</param>
    /// <param name="recoveryKillAt">Boundary index inside the FIRST recovery at which to crash it too (a second recovery then finishes the job).</param>
    public static RunOutcome Execute(Scenario sc, int? killAt, int? recoveryKillAt = null)
    {
        using var dir = new TempDataDirectory();
        var world = new FakeSystemAdapter();
        sc.Seed(world);
        var seeded = sc.Specs.ToDictionary(s => ChangeKey(s), s => world.ValueOf(s.Operation), StringComparer.Ordinal);
        sc.Faults(world);

        var trace = new List<KillPoint>();
        KillPoint? killed = null;
        var count = 0;
        var kill = new ScriptedKill(p =>
        {
            var n = count++;
            trace.Add(p);
            if (sc.Mutations.TryGetValue(n, out var mutate)) mutate(world);
            if (n == killAt)
            {
                killed = p;
                throw new SimulatedCrash(p);
            }
        });

        var journals = new List<ChangeJournal>();
        try
        {
            var j1 = Track(journals, ChangeJournal.Open(dir));
            try { new ChangeRunner(j1, world, kill).Run("batch-1", sc.Specs); }
            catch (SimulatedCrash) { /* the process died; j1 stays open and is never used again, like an abandoned handle */ }

            // ---- restart: same on-disk file, fresh instance, same world; the test's fault plan is gone, calls stay recorded ----
            world.ClearInjections();
            sc.RestartMutation?.Invoke(world);
            var j2 = Track(journals, ChangeJournal.Open(dir));
            var pre = j2.Changes().ToDictionary(r => r.ChangeId, StringComparer.Ordinal);
            var applyBefore = world.CallCount(AdapterCall.Apply);

            var recoveryCount = 0;
            var recoveryKill = new ScriptedKill(p =>
            {
                if (recoveryCount++ == recoveryKillAt) throw new SimulatedCrash(p);
            });
            var live = j2;
            RecoveryReport report;
            try { report = Recovery.Run(j2, world, recoveryKill); }
            catch (SimulatedCrash) // recovery itself died: a fresh instance finishes the job
            {
                live = Track(journals, ChangeJournal.Open(dir));
                report = Recovery.Run(live, world);
            }
            var recoveryBoundaries = recoveryCount;
            var head = live.HeadSeq;
            Recovery.Run(live, world); // a pass over an already-recovered journal must write nothing
            var idempotent = live.HeadSeq == head;
            var rows = live.Changes().Select(f => new RowOutcome(pre.GetValueOrDefault(f.ChangeId) ?? f, f, live.History(f.ChangeId))).ToList();
            return new RunOutcome(sc, killAt, killed, count, recoveryBoundaries, rows, report, world, world.CallCount(AdapterCall.Apply) - applyBefore,
                live.Recheck().Ok, idempotent, trace, seeded);
        }
        finally
        {
            foreach (var j in journals) j.Dispose();
        }
    }

    private static ChangeJournal Track(List<ChangeJournal> list, ChangeJournal j)
    {
        list.Add(j);
        return j;
    }

    public static string ChangeKey(ChangeSpec s) => OperationInfo.KindOf(s.Operation) + ":" + OperationInfo.TargetOf(s.Operation);

    /// <summary>The boundaries a clean run of the scenario passes (also its mutation-aware length).</summary>
    public static IReadOnlyList<KillPoint> Trace(Scenario sc) => Execute(sc, killAt: null).Trace;
}

/// <summary>The invariants every run must satisfy (M4 acceptance 3).</summary>
internal static class Invariants
{
    private static readonly HashSet<ChangeState> Settled =
        [ChangeState.Planned, ChangeState.Verified, ChangeState.NotApplied, ChangeState.RolledBack, ChangeState.Conflict, ChangeState.VerifyFailed];

    /// <summary>Returns the list of violated invariants (empty = pass).</summary>
    public static List<string> Check(RunOutcome o)
    {
        var bad = new List<string>();
        var where = $"[{o.Scenario.Name} kill={o.KilledAt} ({o.KilledPoint})]";
        void Fail(string msg) => bad.Add($"{where} {msg}");

        if (!o.IntegrityOk) Fail("journal integrity check failed after recovery");
        if (!o.SecondRecoveryChangedNothing) Fail("a second recovery pass wrote to the journal (not idempotent)");
        if (o.ApplyCallsDuringRecovery != 0) Fail("Recovery called Apply");

        foreach (var spec in o.Scenario.Specs)
        {
            var applies = o.World.Calls.Count(c => c.Call == AdapterCall.Apply && OperationInfo.TargetOf(c.Operation) == OperationInfo.TargetOf(spec.Operation)
                && OperationInfo.KindOf(c.Operation) == OperationInfo.KindOf(spec.Operation));
            if (applies > 1) Fail($"{CrashHarness.ChangeKey(spec)} was applied {applies} times");
            var row = o.Rows.FirstOrDefault(r => CrashHarness.ChangeKey(Ops.Spec(r.Final.Operation)) == CrashHarness.ChangeKey(spec));
            var everApplying = row?.History.Any(h => h.State == ChangeState.Applying) ?? false;
            if (applies > 0 && !everApplying) Fail($"{CrashHarness.ChangeKey(spec)} reached the adapter's Apply without a durable Applying row");
        }

        foreach (var r in o.Rows)
        {
            var f = r.Final;
            var id = f.ChangeId;
            if (!Settled.Contains(f.State)) Fail($"{id} ended in non-settled state {f.State}");

            // no Applied-without-original: every row past Planned has the original, preceded in history by OriginalRecorded
            if (f.State != ChangeState.Planned && f.OriginalText is null && !r.History.Any(h => h.State == ChangeState.Planned && f.State == ChangeState.NotApplied))
                Fail($"{id} is {f.State} without an original snapshot");
            foreach (var (h, i) in r.History.Select((h, i) => (h, i)))
                if (h.State is ChangeState.Applying or ChangeState.Applied && !(r.History.Take(i).Any(p => p.State == ChangeState.OriginalRecorded && p.OriginalText is { Length: > 0 })))
                    Fail($"{id}: {h.State} without a prior OriginalRecorded");

            // zero data loss: the recorded original is exactly what the first Detect read
            if (f.OriginalText is not null)
            {
                var op = f.Operation;
                var firstDetect = o.World.Calls.First(c => c.Call == AdapterCall.Detect && OperationInfo.TargetOf(c.Operation) == OperationInfo.TargetOf(op)
                    && OperationInfo.KindOf(c.Operation) == OperationInfo.KindOf(op)).Returned;
                if (firstDetect?.Serialize() != f.OriginalText) Fail($"{id} original snapshot differs from what Detect read first");
            }

            // terminal rows are never rewritten by recovery
            if (ChangeStates.IsTerminal(r.Pre.State) && r.Pre.State != f.State) Fail($"{id} was {r.Pre.State} before recovery and became {f.State}");

            // consistency with the world
            var check = o.Scenario.Strong || ChangeStates.NeedsRecovery(r.Pre.State);
            if (!check) continue;
            var world = o.World.ValueOf(f.Operation);
            var original = f.Original;
            var target = f.Target;
            switch (f.State)
            {
                case ChangeState.Verified:
                    if (world != target.Value) Fail($"{id} is Verified but the world holds '{world}' not the target '{target.Value}'");
                    break;
                case ChangeState.NotApplied:
                    if (original is not null && world != original.Value) Fail($"{id} is NotApplied but the world holds '{world}' not the original '{original.Value}'");
                    if (original is not null && original.Value != target.Value && world == target.Value) Fail($"{id} is NotApplied while the world holds the target");
                    break;
                case ChangeState.RolledBack:
                    if (world != original!.Value) Fail($"{id} is RolledBack but the world holds '{world}' not the original '{original.Value}'");
                    break;
                case ChangeState.VerifyFailed:
                    if (world != target.Value) Fail($"{id} is VerifyFailed but the world holds '{world}' not the target");
                    break;
                case ChangeState.Conflict:
                    // A failed verification with the target still in place is also a conflict: the user chooses Undo or Keep current.
                    var failedVerification = r.History.Any(h => h.State == ChangeState.VerifyFailed) && world == target.Value;
                    if (!failedVerification && (world == original!.Value || world == target.Value)) Fail($"{id} is Conflict although the world holds the original or the target ('{world}')");
                    if (f.Observed?.Value != world) Fail($"{id} Conflict did not record the observed snapshot ('{f.Observed?.Value}' vs world '{world}')");
                    break;
                case ChangeState.Planned:
                    if (o.Scenario.Strong && world != o.SeededValues[CrashHarness.ChangeKey(Spec(o, f))])
                        Fail($"{id} is still Planned but the world changed");
                    break;
            }
            if (o.Scenario.Strong && f.State == ChangeState.Conflict && !r.History.Any(h => h.State == ChangeState.VerifyFailed)) Fail($"{id}: Conflict in a scenario without external changes");
        }
        return bad;
    }

    private static ChangeSpec Spec(RunOutcome o, JournalRow row) =>
        o.Scenario.Specs.First(s => OperationInfo.KindOf(s.Operation) == OperationInfo.KindOf(row.Operation) && OperationInfo.TargetOf(s.Operation) == OperationInfo.TargetOf(row.Operation));
}

/// <summary>Deterministic batch generators (seeded; mix of all seven operation kinds).</summary>
internal static class Gen
{
    private static readonly string[] RegistryKeys = [.. EngineSettings.RegistrySettingKeys.Order(StringComparer.Ordinal)];
    /// <summary>A value inside the range that differs from <paramref name="v"/> (every engine range has Max &gt; Min).</summary>
    private static uint Different(uint v, ValueRange range, Random rnd) =>
        v > range.Min ? v - 1 - (uint)rnd.Next((int)Math.Min(v - range.Min, 50)) : v + 1 + (uint)rnd.Next((int)Math.Min(range.Max - v, 50));

    /// <summary>Builds one change of the given kind (0..6) in slot <paramref name="slot"/>; returns null when the picked target is already used.</summary>
    private static (ChangeSpec Spec, Action<FakeSystemAdapter> Seed)? Make(int kind, int slot, Random rnd, bool noop, HashSet<string> used)
    {
        string entry = $"entry-{slot}";
        Operation op;
        Action<FakeSystemAdapter> seed;
        var rev = Reversibility.Reversible;
        switch (kind % 7)
        {
            case 0:
            {
                var key = RegistryKeys[rnd.Next(RegistryKeys.Length)];
                EngineSettings.TryGetRegistryRange(new EngineTargetId(key), out var range);
                var v = range.Min + (uint)rnd.Next((int)Math.Min(range.Max - range.Min, 50) + 1);
                op = Ops.Reg(key, v);
                var orig = noop ? v : Different(v, range, rnd);
                var absent = !noop && rnd.Next(4) == 0;
                seed = w => { if (absent) w.Remove(OperationKind.SetRegistryValue, key); else w.SeedRegistry(key, orig); };
                break;
            }
            case 1:
            {
                var name = $"foo-svc-{slot}";
                var t = (ServiceStartType)rnd.Next(4);
                var o = noop ? t : (ServiceStartType)(((int)t + 1 + rnd.Next(3)) % 4);
                op = Ops.Svc(name, t);
                seed = w => w.SeedService(name, o, "image:" + slot);
                break;
            }
            case 2:
            {
                var id = $"foo-task-{slot}";
                var t = (EnabledState)rnd.Next(2);
                op = Ops.Task(id, t);
                var o = noop ? t : (EnabledState)(1 - (int)t);
                seed = w => w.SeedTask(id, o);
                break;
            }
            case 3:
            {
                var id = $"foo-startup-{slot}";
                var t = (EnabledState)rnd.Next(2);
                op = Ops.Startup(id, t);
                var o = noop ? t : (EnabledState)(1 - (int)t);
                seed = w => w.SeedStartup(id, o);
                break;
            }
            case 4:
            {
                var id = $"Contoso.Bloat{slot}_1a2b";
                op = Ops.Pkg(id);
                rev = Reversibility.NotReversible;
                seed = w => { if (!noop) w.SeedPackage(id, "1." + slot); };
                break;
            }
            case 5:
            {
                var loc = (RegenerableLocation)rnd.Next(5);
                op = Ops.Clean(loc);
                rev = Reversibility.NotReversible;
                var bytes = noop ? 0 : 1000L + rnd.Next(100000);
                seed = w => w.SeedLocation(loc, bytes);
                break;
            }
            default:
            {
                var key = (PowerSettingKey)rnd.Next(5);
                var src = (PowerSource)rnd.Next(2);
                var range = EngineSettings.PowerRange(key);
                var v = range.Min + (uint)rnd.Next((int)Math.Min(range.Max - range.Min, 100) + 1);
                op = Ops.Power(key, src, v);
                var orig = noop ? v : Different(v, range, rnd);
                seed = w => w.SeedPower(key, src, orig);
                break;
            }
        }
        return used.Add(CrashHarness.ChangeKey(Ops.Spec(op))) ? (new ChangeSpec(entry, 0, op, rev, DependencyChecks: []), seed) : null;
    }

    /// <summary>Strong (no external change) scenario of <paramref name="n"/> changes with kinds cycling from <paramref name="offset"/>.</summary>
    public static Scenario Fixed(int n, int offset, string variant)
    {
        var rnd = new Random(1000 * n + 10 * offset + variant.Length);
        var used = new HashSet<string>();
        var specs = new List<ChangeSpec>();
        var seeds = new List<Action<FakeSystemAdapter>>();
        for (var i = 0; i < n; i++)
        {
            var m = Make(offset + i, i, rnd, noop: variant == "noop-first" && i == 0, used) ?? throw new InvalidOperationException("duplicate target in fixed scenario");
            specs.Add(m.Spec);
            seeds.Add(m.Seed);
        }
        Action<FakeSystemAdapter> faults = variant switch
        {
            "verify-fails" => w => w.FailOn(AdapterCall.Verify, 1),
            "apply-fails" => w => w.FailOn(AdapterCall.Apply, 1),
            "apply-throws" => w => w.FailOn(AdapterCall.Apply, 1, FaultMode.Throw),
            _ => _ => { },
        };
        return new Scenario($"fixed n={n} off={offset} {variant}", specs, w => seeds.ForEach(s => s(w)), faults, NoMutationsPlan, null);
    }

    public static readonly string[] Variants = ["happy", "verify-fails", "apply-fails", "apply-throws", "noop-first"];

    private static readonly IReadOnlyDictionary<int, Action<FakeSystemAdapter>> NoMutationsPlan = new Dictionary<int, Action<FakeSystemAdapter>>();

    /// <summary>Randomised scenario: 3-8 changes, mixed kinds, occasional no-op / verify failure / apply failure, and external changes at random boundaries.</summary>
    public static Scenario Random(int seed)
    {
        var rnd = new Random(seed);
        var n = rnd.Next(3, 9);
        var used = new HashSet<string>();
        var specs = new List<ChangeSpec>();
        var seeds = new List<Action<FakeSystemAdapter>>();
        for (var i = 0; i < n; i++)
        {
            (ChangeSpec, Action<FakeSystemAdapter>)? m = null;
            for (var tries = 0; m is null && tries < 50; tries++) m = Make(rnd.Next(7), i, rnd, noop: rnd.Next(12) == 0, used);
            if (m is null) break;
            specs.Add(m.Value.Item1);
            seeds.Add(m.Value.Item2);
        }

        var verifyFail = rnd.Next(100) < 25 ? rnd.Next(1, specs.Count + 1) : 0;
        var applyFail = rnd.Next(100) < 15 ? rnd.Next(1, specs.Count + 1) : 0;
        var applyThrows = rnd.Next(2) == 0;
        Action<FakeSystemAdapter> faults = w =>
        {
            if (verifyFail > 0) w.FailOn(AdapterCall.Verify, verifyFail);
            if (applyFail > 0) w.FailOn(AdapterCall.Apply, applyFail, applyThrows ? FaultMode.Throw : FaultMode.ReturnFailed);
        };

        var mutations = new Dictionary<int, Action<FakeSystemAdapter>>();
        if (rnd.Next(100) < 70)
            for (var k = rnd.Next(1, 4); k > 0; k--) mutations[rnd.Next(0, 6 + 18 * specs.Count)] = MutationOf(specs[rnd.Next(specs.Count)], rnd.Next());
        Action<FakeSystemAdapter>? restart = rnd.Next(100) < 30 ? MutationOf(specs[rnd.Next(specs.Count)], rnd.Next()) : null;
        return new Scenario($"random seed={seed}", specs, w => seeds.ForEach(s => s(w)), faults, mutations, restart);
    }

    /// <summary>An external change of one item: back to its original, to the intended value, deleted, or to something unexpected.</summary>
    private static Action<FakeSystemAdapter> MutationOf(ChangeSpec spec, int pick) => w =>
    {
        var kind = OperationInfo.KindOf(spec.Operation);
        var target = OperationInfo.TargetOf(spec.Operation);
        switch (Math.Abs(pick) % 4)
        {
            case 0: w.Put(kind, target, OperationInfo.ExpectedValue(spec.Operation)); break;
            case 1: w.Remove(kind, target); break;
            case 2: w.Put(kind, target, "dword:99999"); break;
            default: w.Put(kind, target, "ext:" + (Math.Abs(pick) % 1000)); break;
        }
    };
}
