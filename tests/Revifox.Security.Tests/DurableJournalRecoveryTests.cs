using Microsoft.Data.Sqlite;
using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Security.Tests;

/// <summary>
/// acceptance tests: Busy/Corrupt/UnsupportedDecoder/NothingPending classification,
/// durable single-use transaction consumption, crash before/after durable commit, interrupted Undo recovery
/// with no active catalog, verified journal backups with downgrade refusal, and protected journal export.
/// </summary>
public sealed class DurableJournalRecoveryTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-exec01-" + Guid.NewGuid().ToString("N"));
    private readonly string _engineDir;
    private readonly string _exportDir;

    public DurableJournalRecoveryTests()
    {
        _engineDir = Path.Combine(_tempRoot, "engine");
        _exportDir = Path.Combine(_tempRoot, "export");
        Directory.CreateDirectory(_engineDir);
        Directory.CreateDirectory(_exportDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best effort */ }
    }

    [Fact]
    public void Recovery_RunClassified_differentiates_NothingPending_Busy_UnsupportedDecoder_Corrupt_and_Recovered()
    {
        var adminDir = new AdminDataDirectory(_engineDir, enforceAdminAcl: false);
        var adapter = new FakeSystemAdapter();
        adapter.SeedRegistry("visual-effects.transparency", 1);

        // 1. NothingPending on a clean authenticated journal.
        using (var j = adminDir.OpenAuthenticatedJournal())
        {
            var nothing = Recovery.RunClassified(j, adapter);
            Assert.Equal(JournalRecoveryStatus.NothingPending, nothing.Status);

            // 2. Busy when another writer holds the exclusive writer lock.
            using (var held = j.TryAcquireWriter())
            {
                Assert.NotNull(held);
                var busy = Recovery.RunClassified(j, adapter);
                Assert.Equal(JournalRecoveryStatus.Busy, busy.Status);
            }

            // 3. Interrupted Undo (Undoing) reconciles to Reverted with NO active catalog when original is restored.
            var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
            var row = j.Plan("b1", 0, "disable-transparency", 0, op, Reversibility.Reversible, [], transactionId: "tx-001", decoderVersion: 2);
            var orig = adapter.Detect(op);
            j.RecordOriginal(row.ChangeId, orig);
            j.Transition(row.ChangeId, ChangeState.Applying);
            Assert.True(adapter.Apply(op, MutationPrecondition.Expecting(orig)).IsOk);
            j.Transition(row.ChangeId, ChangeState.Applied);
            j.Transition(row.ChangeId, ChangeState.Verified);

            // Start Undo, restore world, simulate crash before Reverted commit.
            j.Transition(row.ChangeId, ChangeState.Undoing);
            Assert.True(adapter.Undo(op, orig, MutationPrecondition.Expecting(adapter.Detect(op))).IsOk);

            var recovered = Recovery.RunClassified(j, adapter);
            Assert.Equal(JournalRecoveryStatus.Recovered, recovered.Status);
            Assert.Equal(ChangeState.Reverted, j.Get(row.ChangeId)!.State);
        }

        // 4. Forward UnsupportedDecoder version in meta is classified distinctly (never treated as Corrupt or overwritten).
        var dbPath = adminDir.GetFilePath(ChangeJournal.FileName);
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO meta(key,value) VALUES('min_decoder_version','99') ON CONFLICT(key) DO UPDATE SET value='99';";
            cmd.ExecuteNonQuery();
        }

        using (var jForward = adminDir.OpenAuthenticatedJournal())
        {
            Assert.False(jForward.Integrity.Ok);
            Assert.Equal(JournalIntegrityStatus.UnsupportedDecoder, jForward.Integrity.Status);
            var unsup = Recovery.RunClassified(jForward, adapter);
            Assert.Equal(JournalRecoveryStatus.UnsupportedDecoder, unsup.Status);
            Assert.Throws<UnsupportedJournalDecoderException>(() => jForward.EnsureIntact());
        }

        // Reset min_decoder_version back to 2, then tamper an event row -> Corrupt.
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM meta WHERE key='min_decoder_version'; UPDATE events SET note='tampered' WHERE seq=1;";
            cmd.ExecuteNonQuery();
        }

        using (var jTampered = adminDir.OpenAuthenticatedJournal())
        {
            Assert.False(jTampered.Integrity.Ok);
            Assert.Equal(JournalIntegrityStatus.Corrupt, jTampered.Integrity.Status);
            var corrupt = Recovery.RunClassified(jTampered, adapter);
            Assert.Equal(JournalRecoveryStatus.Corrupt, corrupt.Status);
            Assert.Throws<JournalTamperedException>(() => jTampered.EnsureIntact());
        }
    }

    [Fact]
    public void Consumed_transaction_persists_atomically_blocks_replay_and_detects_tampering()
    {
        var adminDir = new AdminDataDirectory(_engineDir, enforceAdminAcl: false);

        using (var j = adminDir.OpenAuthenticatedJournal())
        {
            // Durable commit succeeds once and blocks every replay.
            Assert.True(j.TryConsumeTransaction("tx-atomic-1", "digest-aaa"));
            Assert.False(j.TryConsumeTransaction("tx-atomic-1", "digest-aaa"));
            Assert.False(j.TryConsumeTransaction("tx-atomic-1", "digest-different"));
            Assert.True(j.IsTransactionConsumed("tx-atomic-1", out var recordedDigest));
            Assert.Equal("digest-aaa", recordedDigest);
        }

        // Reopen: consumed transaction survives restart and still blocks replay.
        using (var j2 = adminDir.OpenAuthenticatedJournal())
        {
            Assert.True(j2.Integrity.Ok);
            Assert.False(j2.TryConsumeTransaction("tx-atomic-1", "digest-aaa"));
        }

        // Tampering plan_digest in consumed_transactions fails MAC check.
        var dbPath = adminDir.GetFilePath(ChangeJournal.FileName);
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE consumed_transactions SET plan_digest='digest-forged' WHERE transaction_id='tx-atomic-1';";
            cmd.ExecuteNonQuery();
        }

        using (var j3 = adminDir.OpenAuthenticatedJournal())
        {
            Assert.False(j3.Integrity.Ok);
            Assert.Equal(JournalIntegrityStatus.Corrupt, j3.Integrity.Status);
        }
    }

    [Fact]
    public void Interrupted_undo_reconciles_to_Verified_when_unapplied_and_Conflict_when_externally_edited()
    {
        var adminDir = new AdminDataDirectory(_engineDir, enforceAdminAcl: false);
        var adapter = new FakeSystemAdapter();
        adapter.SeedRegistry("visual-effects.transparency", 1);
        adapter.SeedRegistry("game-mode.auto-mode", 1);

        var op1 = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var op2 = new SetRegistryValue { Setting = new EngineTargetId("game-mode.auto-mode"), Value = 0 };

        using var j = adminDir.OpenAuthenticatedJournal();
        // Change 1: crash during Undoing BEFORE world changed -> Verified (safe retry).
        var r1 = j.Plan("b1", 0, "disable-transparency", 0, op1, Reversibility.Reversible, [], transactionId: "tx-u1", decoderVersion: 2);
        var o1 = adapter.Detect(op1);
        j.RecordOriginal(r1.ChangeId, o1);
        j.Transition(r1.ChangeId, ChangeState.Applying);
        Assert.True(adapter.Apply(op1, MutationPrecondition.Expecting(o1)).IsOk);
        j.Transition(r1.ChangeId, ChangeState.Applied);
        j.Transition(r1.ChangeId, ChangeState.Verified);
        j.Transition(r1.ChangeId, ChangeState.Undoing);

        // Change 2: crash during Undoing while external program wrote a third value -> Conflict (preserves external edit).
        var r2 = j.Plan("b1", 1, "disable-game-mode", 0, op2, Reversibility.Reversible, [], transactionId: "tx-u2", decoderVersion: 2);
        var o2 = adapter.Detect(op2);
        j.RecordOriginal(r2.ChangeId, o2);
        j.Transition(r2.ChangeId, ChangeState.Applying);
        Assert.True(adapter.Apply(op2, MutationPrecondition.Expecting(o2)).IsOk);
        j.Transition(r2.ChangeId, ChangeState.Applied);
        j.Transition(r2.ChangeId, ChangeState.Verified);
        j.Transition(r2.ChangeId, ChangeState.Undoing);
        adapter.Put(OperationKind.SetRegistryValue, "game-mode.auto-mode", Vocabulary.Dword(2), "policy:none");

        // Export excludes in-flight Undoing rows.
        Assert.True(AppliedChangesExporter.TryExport(j, _exportDir, catalog: null, enforceAdminAcl: false));
        var exportedBefore = AppliedChangesExporter.BuildDocument(j);
        Assert.Empty(exportedBefore.Changes);

        // Recovery reconciles both without mutating the external edit!
        var res = Recovery.RunClassified(j, adapter);
        Assert.Equal(JournalRecoveryStatus.Recovered, res.Status);
        Assert.Equal(ChangeState.Verified, j.Get(r1.ChangeId)!.State);
        Assert.Equal(ChangeState.Conflict, j.Get(r2.ChangeId)!.State);
        Assert.Equal(Vocabulary.Dword(2), adapter.Detect(op2).Value);
    }

    [Fact]
    public void Journal_backup_authenticates_written_copy_and_refuses_downgrade_over_newer_backup()
    {
        var adminDir = new AdminDataDirectory(_engineDir, enforceAdminAcl: false);
        var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };

        using (var j = adminDir.OpenAuthenticatedJournal())
        {
            var r = j.Plan("b1", 0, "disable-transparency", 0, op, Reversibility.Reversible, []);
            j.RecordOriginal(r.ChangeId, new StateSnapshot(OperationKind.SetRegistryValue, "visual-effects.transparency", Vocabulary.Dword(1), "policy:none"));
            j.Transition(r.ChangeId, ChangeState.Applying);
            j.Transition(r.ChangeId, ChangeState.Applied);
            j.Transition(r.ChangeId, ChangeState.Verified);

            Assert.True(adminDir.CreateVerifiedJournalBackup(j));
            Assert.True(adminDir.VerifyJournalBackup().Ok);
        }

        // Attempt to back up an older/empty journal over the newer intact backup -> refused as downgrade!
        var olderEngineDir = Path.Combine(_tempRoot, "older-engine");
        Directory.CreateDirectory(olderEngineDir);
        File.Copy(adminDir.GetFilePath(Revifox.Core.AppPaths.JournalMacKeyFileName), Path.Combine(olderEngineDir, Revifox.Core.AppPaths.JournalMacKeyFileName));
        File.Copy(adminDir.GetFilePath(AdminDataDirectory.DefaultJournalBackupFileName), Path.Combine(olderEngineDir, AdminDataDirectory.DefaultJournalBackupFileName));

        var olderAdmin = new AdminDataDirectory(olderEngineDir, enforceAdminAcl: false);
        using (var emptyJournal = olderAdmin.OpenAuthenticatedJournal())
        {
            Assert.Equal(0, emptyJournal.HeadSeq);
            Assert.Throws<InvalidOperationException>(() => olderAdmin.CreateVerifiedJournalBackup(emptyJournal));
        }
    }
}
