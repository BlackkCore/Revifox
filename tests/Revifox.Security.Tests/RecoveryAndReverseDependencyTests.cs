using Microsoft.Data.Sqlite;
using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Xunit;

namespace Revifox.Security.Tests;

/// <summary>
/// Catalog-independent crash recovery (interrupted Apply &amp; Undo), reverse dependency graph
/// (A→B→C blocking standalone A/B undo, offering C→B→A, preserving external D), multi-user isolation,
/// protected authenticated backups, blocked recovery states, and UninstallRevertCoordinator preservation.
/// </summary>
public sealed class RecoveryAndReverseDependencyTests
{
    private const string UserASid = "S-1-5-21-1000-2000-3000-1001";
    private const string UserBSid = "S-1-5-21-1000-2000-3000-2002";

    private static SetServiceStartType SvcOp(string name, ServiceStartType start = ServiceStartType.Disabled) =>
        new() { Service = new EngineTargetId(name), StartType = start };

    private static SetRegistryValue RegOp(string setting, uint value) =>
        new() { Setting = new EngineTargetId(setting), Value = value };

    [Fact]
    public void Reverse_dependency_chain_A_B_C_blocks_standalone_undo_offers_C_B_A_and_preserves_external_D()
    {
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(new AdminDataDirectory(dir.Path, enforceAdminAcl: false));
        var world = new FakeSystemAdapter()
            .Put(OperationKind.SetServiceStartType, "svc-a", "start:Manual", "image:a1,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-b", "start:Manual", "image:b1,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-c", "start:Manual", "image:c1,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-d-external", "start:Automatic", "image:d1,policy:none");

        var opA = SvcOp("svc-a");
        var opB = SvcOp("svc-b");
        var opC = SvcOp("svc-c");
        var opD = SvcOp("svc-d-external");

        var batch = new ChangeRunner(journal, world).Run("b-chain", [
            new ChangeSpec("entry-a", 0, opA, Reversibility.Reversible),
            new ChangeSpec("entry-b", 0, opB, Reversibility.Reversible),
            new ChangeSpec("entry-c", 0, opC, Reversibility.Reversible),
        ]);
        var idA = batch.Changes[0].ChangeId;
        var idB = batch.Changes[1].ChangeId;
        var idC = batch.Changes[2].ChangeId;

        // A → B → C (B depends on A; C depends on B).
        var graph = new UndoDependencyGraph()
            .AddDependency(idB, idA, "B depends on A")
            .AddDependency(idC, idB, "C depends on B");

        var undo = new UndoService(journal, world, targets: world);

        // 1. Standalone Undo of A or B or {A, B} MUST be blocked with zero writes, offering C→B→A.
        var blockA = undo.Undo(idA, new UndoOptions { DryRun = false, DependencyGraph = graph });
        Assert.Equal(UndoVerdict.Conflict, blockA.Verdict);
        Assert.Equal(ChangeState.Verified, blockA.State); // prerequisite remains Verified, not corrupted
        Assert.Equal(0, world.CallCount(AdapterCall.Undo));

        var blockAB = undo.UndoWithDependencies([idA, idB], graph, UndoOptions.Live);
        Assert.True(blockAB.Blocked);
        Assert.Equal([idC], blockAB.BlockingChangeIds);
        Assert.Equal([idC, idB, idA], blockAB.OfferedReverseChain);
        Assert.Empty(blockAB.Results);
        Assert.Equal(0, world.CallCount(AdapterCall.Undo));

        // 2. Authorizing the offered reverse chain C→B→A executes in exact reverse order and preserves external D.
        var executed = undo.UndoWithDependencies(blockAB.OfferedReverseChain, graph, UndoOptions.Live);
        Assert.False(executed.Blocked);
        Assert.Equal([idC, idB, idA], executed.Results.Select(r => r.ChangeId).ToArray());
        Assert.All(executed.Results, r => Assert.Equal(UndoVerdict.Restore, r.Verdict));
        Assert.Equal("start:Manual", world.ValueOf(opA));
        Assert.Equal("start:Manual", world.ValueOf(opB));
        Assert.Equal("start:Manual", world.ValueOf(opC));
        Assert.Equal("start:Automatic", world.ValueOf(opD)); // External D untouched!
    }

    [Fact]
    public void External_edit_on_dependent_C_halts_chain_and_preserves_external_state_without_undoing_B_or_A()
    {
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(new AdminDataDirectory(dir.Path, enforceAdminAcl: false));
        var world = new FakeSystemAdapter()
            .Put(OperationKind.SetServiceStartType, "svc-a", "start:Manual", "image:a1,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-b", "start:Manual", "image:b1,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-c", "start:Manual", "image:c1,policy:none");

        var opA = SvcOp("svc-a");
        var opB = SvcOp("svc-b");
        var opC = SvcOp("svc-c");

        var batch = new ChangeRunner(journal, world).Run("b-ext", [
            new ChangeSpec("entry-a", 0, opA, Reversibility.Reversible),
            new ChangeSpec("entry-b", 0, opB, Reversibility.Reversible),
            new ChangeSpec("entry-c", 0, opC, Reversibility.Reversible),
        ]);
        var idA = batch.Changes[0].ChangeId;
        var idB = batch.Changes[1].ChangeId;
        var idC = batch.Changes[2].ChangeId;

        // External tool edits svc-c to Automatic (conflict).
        world.Put(OperationKind.SetServiceStartType, "svc-c", "start:Automatic", "image:c1,policy:none");

        var graph = new UndoDependencyGraph()
            .AddDependency(idB, idA)
            .AddDependency(idC, idB);

        var report = new UndoService(journal, world, targets: world).UndoWithDependencies([idC, idB, idA], graph, UndoOptions.Live);
        Assert.False(report.Blocked);
        Assert.Equal(UndoVerdict.Conflict, report.Results[0].Verdict);
        Assert.Equal(UndoVerdict.Conflict, report.Results[1].Verdict);
        Assert.Equal(UndoVerdict.Conflict, report.Results[2].Verdict);
        Assert.Equal(0, world.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Automatic", world.ValueOf(opC)); // external edit preserved
        Assert.Equal("start:Disabled", world.ValueOf(opB));
        Assert.Equal("start:Disabled", world.ValueOf(opA));
    }

    [Fact]
    public void Cycle_in_dependency_graph_fails_closed_with_zero_writes()
    {
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(new AdminDataDirectory(dir.Path, enforceAdminAcl: false));
        var world = new FakeSystemAdapter()
            .Put(OperationKind.SetServiceStartType, "svc-a", "start:Manual", "image:a1,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-b", "start:Manual", "image:b1,policy:none");

        var batch = new ChangeRunner(journal, world).Run("b-cyc", [
            new ChangeSpec("entry-a", 0, SvcOp("svc-a"), Reversibility.Reversible),
            new ChangeSpec("entry-b", 0, SvcOp("svc-b"), Reversibility.Reversible),
        ]);
        var idA = batch.Changes[0].ChangeId;
        var idB = batch.Changes[1].ChangeId;

        var cyclic = new UndoDependencyGraph()
            .AddDependency(idA, idB)
            .AddDependency(idB, idA);

        var rep = new UndoService(journal, world, targets: world).UndoWithDependencies([idA, idB], cyclic, UndoOptions.Live);
        Assert.True(rep.Blocked);
        Assert.Contains("cycle", rep.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, world.CallCount(AdapterCall.Undo));
    }

    [Fact]
    public void Interrupted_apply_and_interrupted_undo_recover_without_any_active_catalog()
    {
        // 1. Interrupted Apply: crash right after adapter.Apply (before MarkApplied).
        using var dirApply = new TempDir();
        var dataApply = new AdminDataDirectory(dirApply.Path, enforceAdminAcl: false);
        var worldApply = new FakeSystemAdapter().Put(OperationKind.SetServiceStartType, "svc-crash-a", "start:Manual", "image:a1,policy:none");
        var opApply = SvcOp("svc-crash-a");

        using (var j1 = ChangeJournal.Open(dataApply))
        {
            var kill = new LocalKill(p => { if (p is { Step: Step.Apply, Phase: Phase.After }) throw new SimulatedCrash(p); });
            Assert.Throws<SimulatedCrash>(() => _ = new ChangeRunner(j1, worldApply, kill).Run("b-apply", [new ChangeSpec("e1", 0, opApply, Reversibility.Reversible)]));
        }

        // Reopen with NO catalog at all and reconcile.
        using (var j2 = ChangeJournal.Open(dataApply))
        {
            var rowBefore = Assert.Single(j2.Changes());
            Assert.Equal(ChangeState.Applying, rowBefore.State);
            var rec = Recovery.RunClassified(j2, worldApply);
            Assert.Equal(JournalRecoveryStatus.Recovered, rec.Status);
            Assert.Equal(ChangeState.Verified, j2.Get(rowBefore.ChangeId)!.State);
        }

        // 2. Interrupted Undo: crash right after MarkUndoing (before adapter.Undo) AND right after adapter.Undo (before UndoWrite).
        foreach (var killStep in new[] { Step.UndoRestore, Step.UndoWrite })
        {
            using var dirUndo = new TempDir();
            var dataUndo = new AdminDataDirectory(dirUndo.Path, enforceAdminAcl: false);
            var worldUndo = new FakeSystemAdapter().Put(OperationKind.SetServiceStartType, "svc-crash-u", "start:Manual", "image:u1,policy:none");
            var opUndo = SvcOp("svc-crash-u");
            string changeId;

            using (var j1 = ChangeJournal.Open(dataUndo))
            {
                changeId = new ChangeRunner(j1, worldUndo).Run("b-undo", [new ChangeSpec("e2", 0, opUndo, Reversibility.Reversible)]).Changes[0].ChangeId;
                var kill = new LocalKill(p => { if (p.Step == killStep && p.Phase == Phase.Before) throw new SimulatedCrash(p); });
                Assert.Throws<SimulatedCrash>(() => _ = new UndoService(j1, worldUndo, kill).Undo(changeId, UndoOptions.Live));
            }

            // Reopen with NO catalog and reconcile interrupted Undoing.
            using (var j2 = ChangeJournal.Open(dataUndo))
            {
                Assert.Equal(ChangeState.Undoing, j2.Get(changeId)!.State);
                var rec = Recovery.RunClassified(j2, worldUndo);
                Assert.Equal(JournalRecoveryStatus.Recovered, rec.Status);
                var expected = killStep == Step.UndoRestore ? ChangeState.Verified : ChangeState.Reverted;
                Assert.Equal(expected, j2.Get(changeId)!.State);
            }
        }
    }

    [Fact]
    public void Two_user_isolation_and_uninstall_preserve_other_users_records_and_decoder()
    {
        using var dir = new TempDir();
        var data = new AdminDataDirectory(dir.Path, enforceAdminAcl: false);
        using var journal = ChangeJournal.Open(data);

        var innerA = new FakeSystemAdapter().Put(OperationKind.SetRegistryValue, "visual-effects.transparency", "dword:1", "policy:none");
        var innerB = new FakeSystemAdapter().Put(OperationKind.SetRegistryValue, "visual-effects.transparency", "dword:1", "policy:none");
        var worldA = new UserScopedFakeAdapter(innerA, UserASid);
        var worldB = new UserScopedFakeAdapter(innerB, UserBSid);

        var opUserA = RegOp("visual-effects.transparency", 0);
        var opUserB = RegOp("visual-effects.transparency", 0);

        var idA = new ChangeRunner(journal, worldA).Run("b-user-a", [new ChangeSpec("e-a", 0, opUserA, Reversibility.Reversible)]).Changes[0].ChangeId;
        var idB = new ChangeRunner(journal, worldB).Run("b-user-b", [new ChangeSpec("e-b", 0, opUserB, Reversibility.Reversible)]).Changes[0].ChangeId;

        Assert.Equal(UserASid, journal.Get(idA)!.Account);
        Assert.Equal(UserBSid, journal.Get(idB)!.Account);

        // User A runs UninstallRevertCoordinator: User A's change reverts cleanly, User B's change is NOT touched,
        // and PreserveJournalAndDecoder is TRUE so authenticated records & decoder stay intact for User B.
        var summary = UninstallRevertCoordinator.Execute(journal, worldA, worldA, dryRun: false, userConfirmedRevert: true);
        Assert.True(summary.ExecutedLive);
        Assert.False(summary.AllRevertedCleanly);
        Assert.True(summary.PreserveJournalAndDecoder);
        Assert.Equal(1, summary.OtherAccountOrPendingRecoveryCount);
        Assert.Equal(ChangeState.Reverted, journal.Get(idA)!.State);
        Assert.Equal(ChangeState.Verified, journal.Get(idB)!.State);
        Assert.Equal("dword:1", innerA.ValueOf(opUserA));
        Assert.Equal("dword:0", innerB.ValueOf(opUserB));

        // Now User B runs UninstallRevertCoordinator: User B's change reverts cleanly and PreserveJournalAndDecoder becomes FALSE.
        var summaryB = UninstallRevertCoordinator.Execute(journal, worldB, worldB, dryRun: false, userConfirmedRevert: true);
        Assert.True(summaryB.AllRevertedCleanly);
        Assert.False(summaryB.PreserveJournalAndDecoder);
        Assert.Equal(0, summaryB.OtherAccountOrPendingRecoveryCount);
        Assert.Equal(ChangeState.Reverted, journal.Get(idB)!.State);
        Assert.Equal("dword:1", innerB.ValueOf(opUserB));
    }

    [Fact]
    public void Blocked_recovery_states_and_verified_backup_downgrade_refusal_hold()
    {
        using var dir = new TempDir();
        var data = new AdminDataDirectory(dir.Path, enforceAdminAcl: false);
        var macKey = data.GetOrCreateJournalMacKey();
        var world = new FakeSystemAdapter().Put(OperationKind.SetServiceStartType, "svc-bk", "start:Manual", "image:k1,policy:none");

        using var journal = ChangeJournal.Open(data, time: null, macKey: macKey);
        new ChangeRunner(journal, world).Run("b-bk", [new ChangeSpec("e-bk", 0, SvcOp("svc-bk"), Reversibility.Reversible)]);

        // NothingPending when all changes are Verified.
        Assert.Equal(JournalRecoveryStatus.NothingPending, Recovery.RunClassified(journal, world).Status);

        // Busy when another writer holds the lock.
        using (var held = journal.TryAcquireWriter())
        {
            Assert.NotNull(held);
            Assert.Equal(JournalRecoveryStatus.Busy, Recovery.RunClassified(journal, world).Status);
        }

        // Verified MAC-authenticated backup succeeds.
        Assert.True(data.CreateVerifiedJournalBackup(journal, "backup-v2.db"));
        Assert.True(data.VerifyJournalBackup("backup-v2.db").Ok);

        // Downgrade backup refusal: attempting to overwrite backup-v2.db (HeadSeq > 0) with a lower-HeadSeq journal is refused.
        using (var lowerDir = new TempDir())
        {
            var lowerData = new AdminDataDirectory(lowerDir.Path, enforceAdminAcl: false);
            using var emptyJournal = ChangeJournal.Open(lowerData, time: null, macKey: macKey);
            var ex = Assert.Throws<InvalidOperationException>(() => data.CreateVerifiedJournalBackup(emptyJournal, "backup-v2.db"));
            Assert.Contains("downgrade", ex.Message, StringComparison.OrdinalIgnoreCase);
        }

        // UnsupportedDecoder when minimum decoder version exceeds current reader (simulated newer release schema).
        journal.Dispose();
        var dbPath = data.GetFilePath(ChangeJournal.FileName);
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO meta(key,value) VALUES('min_decoder_version','99') ON CONFLICT(key) DO UPDATE SET value='99';";
            cmd.ExecuteNonQuery();
        }
        using var jForward = data.OpenAuthenticatedJournal();
        Assert.Equal(JournalRecoveryStatus.UnsupportedDecoder, Recovery.RunClassified(jForward, world).Status);
    }

    private sealed class UserScopedFakeAdapter(FakeSystemAdapter inner, string userAccount) : ISystemAdapter, ITargetEnumerator
    {
        public string? UserAccount => userAccount;
        public bool IsPerUser(Operation op) => true;
        public StateSnapshot Detect(Operation op) => inner.Detect(op);
        public AdapterResult Apply(Operation op, MutationPrecondition precondition) => inner.Apply(op, precondition);
        public AdapterResult Verify(Operation op, StateSnapshot? expectedOrigin = null) => inner.Verify(op, expectedOrigin);
        public AdapterResult Undo(Operation op, StateSnapshot restore, MutationPrecondition precondition) => inner.Undo(op, restore, precondition);
        public EnumeratedTarget? Find(OperationKind kind, string target) => inner.Find(kind, target);
    }

    private sealed class LocalKill(Action<KillPoint> onPoint) : IKillPoints
    {
        public void Reached(KillPoint point) => onPoint(point);
    }

    private sealed class TempDir : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "revifox-exec03-" + Guid.NewGuid().ToString("N")[..10]);
        public TempDir() => Directory.CreateDirectory(Path);
        public void Dispose() { try { Directory.Delete(Path, recursive: true); } catch { } }
    }
}
