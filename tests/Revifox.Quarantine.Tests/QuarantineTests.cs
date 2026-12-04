using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;

namespace Revifox.Quarantine;

public sealed class QuarantineTests
{
    private const string Root = @"C:\Users\Demo\AppData\Local\Revifox\Quarantine";
    private static readonly DateTimeOffset T0 = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    private static (FakeFileSystem Fs, QuarantineStore Store, Func<DateTimeOffset> GetNow, Action<TimeSpan> Advance) Create(
        long freeBytesC = 100L * 1024 * 1024,
        long freeBytesD = 100L * 1024 * 1024,
        long safetyMargin = 1024)
    {
        var now = T0;
        var seq = 0;
        var fs = new FakeFileSystem()
            .SetFreeBytes("C:", freeBytesC)
            .SetFreeBytes("D:", freeBytesD);
        var store = new QuarantineStore(
            fs,
            Root,
            retention: TimeSpan.FromDays(7),
            safetyMarginBytes: safetyMargin,
            clock: () => now,
            idGenerator: () => $"item-{++seq:D4}");
        return (fs, store, () => now, delta => now += delta);
    }

    // ---- Same-volume & cross-volume quarantine ----

    [Fact]
    public void Same_volume_quarantine_writes_manifest_before_atomic_move_and_accounts_bytes()
    {
        var (fs, store, _, _) = Create();
        var data = Encoding.UTF8.GetBytes("temporary cache file content");
        var src = @"C:\Users\Demo\Temp\junk.tmp";
        fs.AddFile(src, data);

        var ops = new List<FsOp>();
        fs.OnBeforeOp = (op, _) =>
        {
            if (op is FsOp.WriteAllBytesAtomic or FsOp.AtomicMove or FsOp.CopyFile or FsOp.DeleteFile)
                ops.Add(op);
        };

        var r = store.Quarantine(src);

        Assert.Equal(QuarantineOutcome.Quarantined, r.Outcome);
        Assert.NotNull(r.Entry);
        Assert.False(r.Entry.CrossVolume);
        Assert.Equal(QuarantineState.Quarantined, r.Entry.State);
        Assert.Equal(T0.AddDays(7), r.Entry.ExpiresAtUtc);
        Assert.False(fs.FileExistsRaw(src));
        Assert.Equal(data, fs.ReadRawOrNull(r.Entry.StoredPath));

        // Manifest written first (Pending), then AtomicMove, then manifest finalized (Quarantined); no CopyFile/DeleteFile.
        Assert.Equal([FsOp.WriteAllBytesAtomic, FsOp.AtomicMove, FsOp.WriteAllBytesAtomic], ops);

        // Accounting: nothing freed now, all bytes "after quarantine".
        var acc = store.GetAccounting();
        Assert.Equal(0, acc.FreedNowBytes);
        Assert.Equal(data.Length, acc.AfterQuarantineBytes);
        Assert.Equal(1, acc.ActiveItemCount);
        Assert.Equal(0, acc.ExpiredItemCount);
    }

    [Fact]
    public void Cross_volume_quarantine_uses_copy_hash_verify_then_delete_source()
    {
        var (fs, store, _, _) = Create();
        var data = Encoding.UTF8.GetBytes("large dump on D drive");
        var src = @"D:\Cache\old.dmp";
        fs.AddFile(src, data);

        var ops = new List<FsOp>();
        fs.OnBeforeOp = (op, _) =>
        {
            if (op is FsOp.WriteAllBytesAtomic or FsOp.AtomicMove or FsOp.CopyFile or FsOp.ComputeSha256 or FsOp.DeleteFile)
                ops.Add(op);
        };

        var r = store.Quarantine(src);

        Assert.Equal(QuarantineOutcome.Quarantined, r.Outcome);
        Assert.NotNull(r.Entry);
        Assert.True(r.Entry.CrossVolume);
        Assert.False(fs.FileExistsRaw(src));
        Assert.Equal(data, fs.ReadRawOrNull(r.Entry.StoredPath));

        // ComputeSha256(src) -> WriteManifest(Pending) -> CopyFile(staging) -> ComputeSha256(staging)
        // -> ComputeSha256(src re-verify) -> AtomicMove(staging->stored) -> WriteManifest(StoredFileId)
        // -> DeleteFile(src identity-checked) -> WriteManifest(Quarantined)
        Assert.Equal([
            FsOp.ComputeSha256,
            FsOp.WriteAllBytesAtomic,
            FsOp.CopyFile,
            FsOp.ComputeSha256,
            FsOp.ComputeSha256,
            FsOp.AtomicMove,
            FsOp.WriteAllBytesAtomic,
            FsOp.DeleteFile,
            FsOp.WriteAllBytesAtomic,
        ], ops);
    }

    [Fact]
    public void Cross_volume_quarantine_refuses_when_free_space_below_file_plus_margin()
    {
        var (fs, store, _, _) = Create(freeBytesC: 2000, safetyMargin: 1500);
        var src = @"D:\Cache\big.bin";
        fs.AddFile(src, new byte[1000]); // needs 1000 + 1500 = 2500 > 2000

        var r = store.Quarantine(src);

        Assert.Equal(QuarantineOutcome.RefusedInsufficientSpace, r.Outcome);
        Assert.True(fs.FileExistsRaw(src));
        Assert.Empty(store.ListEntries());
    }

    [Fact]
    public void Cross_volume_copy_corruption_preserves_source_and_cleans_destination()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Cache\file.bin";
        var original = Encoding.UTF8.GetBytes("original intact bytes");
        fs.AddFile(src, original);

        // Corrupt the destination right after CopyFile finishes.
        fs.OnAfterOp = (op, detail) =>
        {
            if (op == FsOp.CopyFile)
            {
                var dst = detail.Split("->")[1];
                fs.TamperRawFile(dst, Encoding.UTF8.GetBytes("corrupted copy bytes!"));
            }
        };

        var r = store.Quarantine(src);

        Assert.Equal(QuarantineOutcome.Failed, r.Outcome);
        Assert.Equal(original, fs.ReadRawOrNull(src));
        Assert.Empty(store.ListEntries());
    }

    // ---- Reparse points, junctions, symlinks (spec §21, T14) ----

    [Fact]
    public void Quarantining_a_symlink_or_junction_is_refused()
    {
        var (fs, store, _, _) = Create();
        var link = @"C:\Users\Demo\Temp\evil-link.tmp";
        fs.AddReparsePoint(link, @"C:\Windows\System32\cmd.exe");

        var r = store.Quarantine(link);

        Assert.Equal(QuarantineOutcome.RefusedReparsePoint, r.Outcome);
        Assert.Empty(store.ListEntries());
    }

    [Fact]
    public void Quarantining_file_under_junction_ancestor_is_refused()
    {
        var (fs, store, _, _) = Create();
        fs.AddReparsePoint(@"C:\Users\Demo\Temp\JunctionDir", @"C:\Windows\System32");
        // Even if a test puts a file entry under that path, ancestor check must refuse it.
        var r = store.Quarantine(@"C:\Users\Demo\Temp\JunctionDir\target.dll");

        Assert.Equal(QuarantineOutcome.RefusedReparsePoint, r.Outcome);
    }

    [Fact]
    public void Restore_refuses_when_target_became_a_junction_or_symlink()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\a.tmp";
        fs.AddFile(src, Encoding.UTF8.GetBytes("hello"));
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        // Attacker replaces the original path with a symlink/junction.
        fs.AddReparsePoint(src, @"C:\Windows\System32\drivers\etc\hosts");

        var r = store.Restore(q.Entry!.Id, overwriteExisting: true);

        Assert.Equal(RestoreOutcome.RefusedReparsePoint, r.Outcome);
        Assert.True(fs.FileExistsRaw(q.Entry.StoredPath));
        Assert.Equal(QuarantineState.Quarantined, store.ListEntries().Single().State);
    }

    [Fact]
    public void Restore_refuses_when_ancestor_directory_became_a_junction()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\Sub\a.tmp";
        fs.AddFile(src, Encoding.UTF8.GetBytes("hello"));
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        // Attacker turns ancestor directory into a junction pointing to System32.
        fs.AddReparsePoint(@"C:\Users\Demo\Temp\Sub", @"C:\Windows\System32");

        var r = store.Restore(q.Entry!.Id, overwriteExisting: true);

        Assert.Equal(RestoreOutcome.RefusedReparsePoint, r.Outcome);
        Assert.True(fs.FileExistsRaw(q.Entry.StoredPath));
    }

    // ---- Restore over existing file, hash mismatch, happy paths ----

    [Fact]
    public void Restore_refuses_overwriting_existing_file_by_default_and_succeeds_when_explicitly_confirmed()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\doc.tmp";
        var origBytes = Encoding.UTF8.GetBytes("original content");
        var newerBytes = Encoding.UTF8.GetBytes("user created a new file here");
        fs.AddFile(src, origBytes);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        fs.AddFile(src, newerBytes);

        // Default: refuse overwrite
        var refused = store.Restore(q.Entry!.Id);
        Assert.Equal(RestoreOutcome.RefusedTargetExists, refused.Outcome);
        Assert.Equal(newerBytes, fs.ReadRawOrNull(src));

        // Explicit overwrite confirmation: succeeds
        var ok = store.Restore(q.Entry.Id, overwriteExisting: true);
        Assert.Equal(RestoreOutcome.Restored, ok.Outcome);
        Assert.Equal(origBytes, fs.ReadRawOrNull(src));
        Assert.False(fs.FileExistsRaw(q.Entry.StoredPath));
    }

    [Fact]
    public void Restore_cross_volume_succeeds_and_verifies_hash()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Logs\app.log";
        var origBytes = Encoding.UTF8.GetBytes("diagnostic log payload");
        fs.AddFile(src, origBytes);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        var r = store.Restore(q.Entry!.Id);
        Assert.Equal(RestoreOutcome.Restored, r.Outcome);
        Assert.Equal(origBytes, fs.ReadRawOrNull(src));
        Assert.False(fs.FileExistsRaw(q.Entry.StoredPath));
    }

    [Fact]
    public void Restore_refuses_when_quarantined_payload_was_tampered()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\x.tmp";
        fs.AddFile(src, Encoding.UTF8.GetBytes("trusted bytes"));
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        fs.TamperRawFile(q.Entry!.StoredPath, Encoding.UTF8.GetBytes("attacker payload"));

        var r = store.Restore(q.Entry.Id);
        Assert.Equal(RestoreOutcome.RefusedHashMismatch, r.Outcome);
        Assert.False(fs.FileExistsRaw(src));
    }

    // ---- Manifest tampering (spec §21) ----

    [Fact]
    public void Manifest_tampering_fails_closed_across_all_operations()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\a.tmp";
        fs.AddFile(src, Encoding.UTF8.GetBytes("abc"));
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        // Tamper manifest: change originalPath inside JSON without valid integrity hash.
        var raw = Encoding.UTF8.GetString(fs.ReadRawOrNull(store.ManifestPath)!);
        var tampered = raw.Replace(@"a.tmp", @"b.tmp", StringComparison.Ordinal);
        fs.TamperRawFile(store.ManifestPath, Encoding.UTF8.GetBytes(tampered));

        Assert.Equal(QuarantineOutcome.RefusedManifestTampered, store.Quarantine(@"C:\Users\Demo\Temp\other.tmp").Outcome);
        Assert.Equal(RestoreOutcome.RefusedManifestTampered, store.Restore(q.Entry!.Id).Outcome);
        Assert.True(store.Recover().ManifestTampered);
        Assert.True(store.PurgeExpired().ManifestTampered);
        Assert.True(store.DeletePermanently(q.Entry.Id).ManifestTampered);
        Assert.Throws<ManifestTamperedException>(() => store.ListEntries());
        Assert.Throws<ManifestTamperedException>(() => store.GetAccounting());
    }

    [Theory]
    [InlineData("{not valid json")]
    [InlineData("{\"payload\":null,\"integrityHash\":\"\"}")]
    [InlineData("{\"payload\":{\"schemaVersion\":99,\"permanentlyFreedBytes\":0,\"entries\":[]},\"integrityHash\":\"0000\"}")]
    [InlineData("{\"payload\":{\"schemaVersion\":1,\"permanentlyFreedBytes\":0,\"entries\":[],\"extraField\":1},\"integrityHash\":\"0000\"}")]
    public void Corrupt_or_unknown_field_manifest_fails_closed(string badJson)
    {
        var (fs, store, _, _) = Create();
        fs.AddFile(store.ManifestPath, Encoding.UTF8.GetBytes(badJson));

        Assert.Throws<ManifestTamperedException>(() => store.ListEntries());
        Assert.Equal(QuarantineOutcome.RefusedManifestTampered, store.Quarantine(@"C:\Users\Demo\Temp\a.tmp").Outcome);
    }

    // ---- 7-day retention & "freed now" vs "after quarantine" accounting ----

    [Fact]
    public void Seven_day_retention_and_delete_permanently_update_accounting_accurately()
    {
        var (fs, store, _, advance) = Create();
        fs.AddFile(@"C:\Users\Demo\Temp\f1.tmp", new byte[1000]);
        fs.AddFile(@"C:\Users\Demo\Temp\f2.tmp", new byte[2500]);

        var q1 = store.Quarantine(@"C:\Users\Demo\Temp\f1.tmp");
        advance(TimeSpan.FromDays(2));
        var q2 = store.Quarantine(@"C:\Users\Demo\Temp\f2.tmp");

        var a0 = store.GetAccounting();
        Assert.Equal(0, a0.FreedNowBytes);
        Assert.Equal(3500, a0.AfterQuarantineBytes);
        Assert.Equal(2, a0.ActiveItemCount);
        Assert.Equal(0, a0.ExpiredItemCount);

        // Day 6: neither expired
        advance(TimeSpan.FromDays(4));
        var p0 = store.PurgeExpired();
        Assert.Equal(0, p0.PurgedCount);
        Assert.Equal(0, p0.BytesFreed);

        // Day 7: f1 expired, f2 still within 7-day retention
        advance(TimeSpan.FromDays(1));
        Assert.Equal(1, store.GetAccounting().ExpiredItemCount);
        var p1 = store.PurgeExpired();
        Assert.Equal(1, p1.PurgedCount);
        Assert.Equal(1000, p1.BytesFreed);
        Assert.False(fs.FileExistsRaw(q1.Entry!.StoredPath));
        Assert.True(fs.FileExistsRaw(q2.Entry!.StoredPath));

        var a1 = store.GetAccounting();
        Assert.Equal(1000, a1.FreedNowBytes);
        Assert.Equal(2500, a1.AfterQuarantineBytes);
        Assert.Equal(1, a1.ActiveItemCount);

        // "Delete permanently now" on f2
        var del = store.DeletePermanently(q2.Entry.Id);
        Assert.Equal(1, del.PurgedCount);
        Assert.Equal(2500, del.BytesFreed);
        Assert.False(fs.FileExistsRaw(q2.Entry.StoredPath));

        var a2 = store.GetAccounting();
        Assert.Equal(3500, a2.FreedNowBytes);
        Assert.Equal(0, a2.AfterQuarantineBytes);
        Assert.Equal(0, a2.ActiveItemCount);
    }

    // ---- Crash recovery (spec §17) ----

    [Fact]
    public void Recovery_reverts_when_crash_happens_before_same_volume_move()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\c1.tmp";
        var bytes = Encoding.UTF8.GetBytes("intact");
        fs.AddFile(src, bytes);
        fs.InjectCrashOnNext(FsOp.AtomicMove);

        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        Assert.Equal(QuarantineState.Pending, store.ListEntries().Single().State);

        var rec = store.Recover();
        Assert.False(rec.ManifestTampered);
        Assert.Equal(1, rec.RevertedMoves);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.Empty(store.ListEntries());
    }

    [Fact]
    public void Recovery_completes_when_crash_happens_after_move_before_manifest_finalize()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\c2.tmp";
        var bytes = Encoding.UTF8.GetBytes("moved-before-crash");
        fs.AddFile(src, bytes);

        var writes = 0;
        fs.OnBeforeOp = (op, _) =>
        {
            if (op == FsOp.WriteAllBytesAtomic && ++writes == 2)
                throw new SimulatedFsCrash("crash before finalize");
        };

        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        fs.OnBeforeOp = null;

        var rec = store.Recover();
        Assert.Equal(1, rec.CompletedMoves);
        Assert.False(fs.FileExistsRaw(src));
        var entry = store.ListEntries().Single();
        Assert.Equal(QuarantineState.Quarantined, entry.State);
        Assert.Equal(bytes, fs.ReadRawOrNull(entry.StoredPath));
    }

    [Fact]
    public void Recovery_completes_cross_volume_move_when_crash_happens_after_valid_copy_before_delete()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Temp\c3.tmp";
        var bytes = Encoding.UTF8.GetBytes("cross-volume-data");
        fs.AddFile(src, bytes);
        fs.InjectCrashOnNext(FsOp.DeleteFile);

        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        Assert.True(fs.FileExistsRaw(src));
        var pending = store.ListEntries().Single();
        Assert.True(fs.FileExistsRaw(pending.StoredPath));

        var rec = store.Recover();
        Assert.Equal(1, rec.CompletedMoves);
        Assert.False(fs.FileExistsRaw(src));
        Assert.Equal(QuarantineState.Quarantined, store.ListEntries().Single().State);
        Assert.Equal(bytes, fs.ReadRawOrNull(pending.StoredPath));
    }

    [Fact]
    public void Recovery_reverts_cross_volume_move_when_destination_copy_is_partial_or_corrupt()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Temp\c4.tmp";
        var bytes = Encoding.UTF8.GetBytes("full-good-source");
        fs.AddFile(src, bytes);

        fs.OnAfterOp = (op, detail) =>
        {
            if (op == FsOp.CopyFile)
            {
                var dst = detail.Split("->")[1];
                fs.TamperRawFile(dst, Encoding.UTF8.GetBytes("truncated"));
                throw new SimulatedFsCrash("power loss mid-copy");
            }
        };

        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        fs.OnAfterOp = null;
        var pending = store.ListEntries().Single();

        var rec = store.Recover();
        Assert.Equal(1, rec.RevertedMoves);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.False(fs.FileExistsRaw(pending.StoredPath));
        Assert.Empty(store.ListEntries());
    }

    [Fact]
    public void Recovery_handles_interrupted_restore_before_and_after_move()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\r1.tmp";
        var bytes = Encoding.UTF8.GetBytes("restore-me");
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);

        // Crash before move during restore -> reverts to Quarantined
        fs.InjectCrashOnNext(FsOp.AtomicMove);
        Assert.Throws<SimulatedFsCrash>(() => store.Restore(q.Entry!.Id));
        var rec1 = store.Recover();
        Assert.Equal(1, rec1.RevertedRestores);
        Assert.Equal(QuarantineState.Quarantined, store.ListEntries().Single().State);

        // Crash after move during restore, before finalize -> completes to Restored
        var writes = 0;
        fs.OnBeforeOp = (op, _) =>
        {
            if (op == FsOp.WriteAllBytesAtomic && ++writes == 2)
                throw new SimulatedFsCrash("crash before restore finalize");
        };
        Assert.Throws<SimulatedFsCrash>(() => store.Restore(q.Entry!.Id));
        fs.OnBeforeOp = null;

        var rec2 = store.Recover();
        Assert.Equal(1, rec2.CompletedRestores);
        Assert.Equal(QuarantineState.Restored, store.ListEntries().Single().State);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
    }

    // ---- Critical Quarantine Recovery Safety Regressions (never delete/overwrite user files on ambiguous ownership) ----

    [Fact]
    public void Recovery_after_interrupted_restore_never_deletes_newly_created_user_file_with_different_content()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\userdoc.txt";
        var oldBytes = Encoding.UTF8.GetBytes("old quarantined version");
        var newUserBytes = Encoding.UTF8.GetBytes("brand new user file created after crash");
        fs.AddFile(src, oldBytes);
        var q = store.Quarantine(src);

        // Interrupt restore BEFORE the move even runs (manifest is Restoring).
        fs.InjectCrashOnNext(FsOp.AtomicMove);
        Assert.Throws<SimulatedFsCrash>(() => store.Restore(q.Entry!.Id));

        // User creates a brand-new file at OriginalPath before recovery runs.
        fs.AddFile(src, newUserBytes);

        var rec = store.Recover();
        Assert.Equal(0, rec.CompletedRestores);
        Assert.Equal(0, rec.RevertedRestores);
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        // BOTH copies must be preserved completely intact!
        Assert.Equal(newUserBytes, fs.ReadRawOrNull(src));
        Assert.Equal(oldBytes, fs.ReadRawOrNull(q.Entry!.StoredPath));
    }

    [Fact]
    public void Recovery_after_interrupted_restore_treats_unrelated_file_with_identical_content_as_conflict()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\identical.txt";
        var sameContent = Encoding.UTF8.GetBytes("same bytes, different file identity");
        fs.AddFile(src, sameContent);
        var q = store.Quarantine(src);

        // Interrupt restore BEFORE the move runs.
        fs.InjectCrashOnNext(FsOp.AtomicMove);
        Assert.Throws<SimulatedFsCrash>(() => store.Restore(q.Entry!.Id));

        // Unrelated file with identical bytes (new FileId) created at OriginalPath.
        fs.AddFile(src, sameContent);

        var rec = store.Recover();
        Assert.Equal(0, rec.CompletedRestores);
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        // Hash equality alone must NOT prove transaction ownership: both copies preserved.
        Assert.Equal(sameContent, fs.ReadRawOrNull(src));
        Assert.Equal(sameContent, fs.ReadRawOrNull(q.Entry!.StoredPath));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Recovery_after_same_volume_quarantine_move_preserves_new_user_file_at_original_path(bool identicalContent)
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\recreated.tmp";
        var origBytes = Encoding.UTF8.GetBytes("original content");
        var newBytes = identicalContent ? origBytes : Encoding.UTF8.GetBytes("newly created user file");
        fs.AddFile(src, origBytes);

        // Crash AFTER same-volume AtomicMove, BEFORE manifest finalize.
        var writes = 0;
        fs.OnBeforeOp = (op, _) =>
        {
            if (op == FsOp.WriteAllBytesAtomic && ++writes == 2)
                throw new SimulatedFsCrash("crash before finalize");
        };
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        fs.OnBeforeOp = null;

        // Before recovery runs, user creates a new file at OriginalPath.
        fs.AddFile(src, newBytes);
        var pending = store.ListEntries().Single();

        var rec = store.Recover();
        Assert.Equal(0, rec.CompletedMoves);
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(newBytes, fs.ReadRawOrNull(src));
        Assert.Equal(origBytes, fs.ReadRawOrNull(pending.StoredPath));
    }

    [Fact]
    public void Recovery_after_cross_volume_quarantine_preserves_replaced_original_even_with_identical_content()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Temp\replaced.tmp";
        var bytes = Encoding.UTF8.GetBytes("exact same bytes");
        fs.AddFile(src, bytes);

        // Crash right before DeleteFile(src) on cross-volume quarantine.
        fs.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        var pending = store.ListEntries().Single();

        // Replace OriginalPath with a brand-new file (new FileId) containing identical bytes.
        fs.AddFile(src, bytes);

        var rec = store.Recover();
        Assert.Equal(0, rec.CompletedMoves);
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.Equal(bytes, fs.ReadRawOrNull(pending.StoredPath));
    }

    [Fact]
    public void Recovery_after_cross_volume_quarantine_preserves_modified_in_place_original()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Temp\modified.tmp";
        var origBytes = Encoding.UTF8.GetBytes("before edit");
        var editedBytes = Encoding.UTF8.GetBytes("user edited this file after crash!");
        fs.AddFile(src, origBytes);

        fs.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        var pending = store.ListEntries().Single();

        // In-place edit (same FileId, incremented WriteGeneration).
        fs.ModifyFileInPlace(src, editedBytes);

        var rec = store.Recover();
        Assert.Equal(0, rec.CompletedMoves);
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(editedBytes, fs.ReadRawOrNull(src));
        Assert.Equal(origBytes, fs.ReadRawOrNull(pending.StoredPath));
    }

    [Fact]
    public void Recovery_protects_against_toctou_change_between_inspection_and_delete()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Temp\toctou.tmp";
        var origBytes = Encoding.UTF8.GetBytes("original");
        var swappedBytes = Encoding.UTF8.GetBytes("swapped right before delete!");
        fs.AddFile(src, origBytes);

        fs.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        var pending = store.ListEntries().Single();

        // Race: right as Recover() calls DeleteFileIfIdentityMatches, replace OriginalPath with a new file.
        var swapped = false;
        fs.OnBeforeOp = (op, detail) =>
        {
            if (!swapped && op == FsOp.DeleteFile && string.Equals(detail, src, StringComparison.OrdinalIgnoreCase))
            {
                swapped = true;
                fs.AddFile(src, swappedBytes);
            }
        };

        var rec = store.Recover();
        fs.OnBeforeOp = null;

        Assert.True(swapped);
        Assert.Equal(0, rec.CompletedMoves);
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(swappedBytes, fs.ReadRawOrNull(src));
        Assert.Equal(origBytes, fs.ReadRawOrNull(pending.StoredPath));
    }

    [Fact]
    public void Cross_volume_restore_crash_recovery_completes_only_when_owned_and_conflicts_on_intervening_change()
    {
        // Case 1: Clean crash right after Phase 1 recorded RestoreTargetFileId -> recovery completes cleanly.
        var (fs1, store1, _, _) = Create();
        var src1 = @"D:\Logs\clean-restore.log";
        var bytes = Encoding.UTF8.GetBytes("cross-volume-restore-payload");
        fs1.AddFile(src1, bytes);
        var q1 = store1.Quarantine(src1);
        Assert.Equal(QuarantineOutcome.Quarantined, q1.Outcome);

        fs1.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store1.Restore(q1.Entry!.Id));
        var rec1 = store1.Recover();
        Assert.Equal(1, rec1.CompletedRestores);
        Assert.Equal(0, rec1.Conflicts);
        Assert.Equal(QuarantineState.Restored, store1.ListEntries().Single().State);
        Assert.Equal(bytes, fs1.ReadRawOrNull(src1));
        Assert.False(fs1.FileExistsRaw(q1.Entry!.StoredPath));

        // Case 2: Crash before Phase 1 recorded RestoreTargetFileId (mid-copy) -> preserves both as Conflict!
        var (fs2, store2, _, _) = Create();
        var src2 = @"D:\Logs\mid-copy.log";
        fs2.AddFile(src2, bytes);
        var q2 = store2.Quarantine(src2);
        var writes = 0;
        fs2.OnBeforeOp = (op, _) =>
        {
            if (op == FsOp.WriteAllBytesAtomic && ++writes == 2)
                throw new SimulatedFsCrash("crash before recording RestoreTargetFileId");
        };
        Assert.Throws<SimulatedFsCrash>(() => store2.Restore(q2.Entry!.Id));
        fs2.OnBeforeOp = null;

        var rec2 = store2.Recover();
        Assert.Equal(0, rec2.CompletedRestores);
        Assert.Equal(1, rec2.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store2.ListEntries().Single().State);
        Assert.Equal(bytes, fs2.ReadRawOrNull(src2));
        Assert.Equal(bytes, fs2.ReadRawOrNull(q2.Entry!.StoredPath));

        // Case 3: Crash after Phase 1, then user modifies OriginalPath before recovery -> Conflict, both preserved!
        var (fs3, store3, _, _) = Create();
        var src3 = @"D:\Logs\edited-after-copy.log";
        fs3.AddFile(src3, bytes);
        var q3 = store3.Quarantine(src3);
        fs3.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store3.Restore(q3.Entry!.Id));
        var userEdit = Encoding.UTF8.GetBytes("user edited restored file");
        fs3.ModifyFileInPlace(src3, userEdit);

        var rec3 = store3.Recover();
        Assert.Equal(0, rec3.CompletedRestores);
        Assert.Equal(1, rec3.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store3.ListEntries().Single().State);
        Assert.Equal(userEdit, fs3.ReadRawOrNull(src3));
        Assert.Equal(bytes, fs3.ReadRawOrNull(q3.Entry!.StoredPath));
    }

    [Fact]
    public void Recovery_conflicts_and_preserves_files_when_reparse_point_appears_after_crash()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\rp.tmp";
        var bytes = Encoding.UTF8.GetBytes("keep me safe");
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);

        fs.InjectCrashOnNext(FsOp.AtomicMove);
        Assert.Throws<SimulatedFsCrash>(() => store.Restore(q.Entry!.Id));

        fs.AddReparsePoint(src, @"C:\Windows\System32\drivers\etc\hosts");

        var rec = store.Recover();
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(bytes, fs.ReadRawOrNull(q.Entry!.StoredPath));
    }

    [Fact]
    public void Cross_volume_quarantine_fails_closed_when_filesystem_lacks_file_identity()
    {
        var (fs, store, _, _) = Create();
        fs.SupportFileIdentity = false;
        var src = @"D:\Temp\no-id.tmp";
        var bytes = Encoding.UTF8.GetBytes("cannot prove identity");
        fs.AddFile(src, bytes);

        var r = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Conflict, r.Outcome);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.Empty(store.ListEntries());
    }

    [Fact]
    public void Recovery_with_unsupported_file_identity_preserves_both_copies_as_conflict()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Temp\no-id-rec.tmp";
        var bytes = Encoding.UTF8.GetBytes("identical bytes without identity");
        fs.AddFile(src, bytes);

        // Crash right before DeleteFile(src) on cross-volume quarantine.
        fs.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        var pending = store.ListEntries().Single();

        // Simulate recovery running on a filesystem/volume that does not expose FileId.
        fs.SupportFileIdentity = false;
        var rec = store.Recover();
        Assert.Equal(0, rec.CompletedMoves);
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.Equal(bytes, fs.ReadRawOrNull(pending.StoredPath));
    }

    [Fact]
    public void Same_volume_quarantine_aborts_cleanly_on_toctou_replacement_before_move()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\swap.tmp";
        var origBytes = Encoding.UTF8.GetBytes("original");
        var replacedBytes = Encoding.UTF8.GetBytes("replaced before move");
        fs.AddFile(src, origBytes);

        var swapped = false;
        fs.OnBeforeOp = (op, _) =>
        {
            if (!swapped && op == FsOp.AtomicMove)
            {
                swapped = true;
                fs.AddFile(src, replacedBytes);
            }
        };

        var r = store.Quarantine(src);
        fs.OnBeforeOp = null;

        Assert.Equal(QuarantineOutcome.Conflict, r.Outcome);
        Assert.Equal(replacedBytes, fs.ReadRawOrNull(src));
        Assert.Empty(store.ListEntries());
    }

    // ---- Path validation ----

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("relative\\file.txt")]
    [InlineData(@"C:\Users\Demo\..\Windows\win.ini")]
    [InlineData(@"\\server\share\file.txt")]
    [InlineData(@"\\?\C:\Users\Demo\file.txt")]
    public void Invalid_or_traversal_paths_are_refused(string badPath)
    {
        var (_, store, _, _) = Create();
        var r = store.Quarantine(badPath);
        Assert.Equal(QuarantineOutcome.RefusedInvalidPath, r.Outcome);
    }

    [Fact]
    public void Quarantining_file_inside_quarantine_root_is_refused()
    {
        var (fs, store, _, _) = Create();
        var inside = Root + @"\items\nested.bin";
        fs.AddFile(inside, [1, 2, 3]);
        Assert.Equal(QuarantineOutcome.RefusedAlreadyInQuarantine, store.Quarantine(inside).Outcome);
    }

    // ---- Layering & no-real-FS-IO isolation pin (M4 hard rule + T14) ----

    [Fact]
    public void Quarantine_assembly_has_no_real_file_io_and_no_engine_or_windows_references()
    {
        var asm = typeof(QuarantineStore).Assembly;
        var refs = asm.GetReferencedAssemblies().Select(a => a.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);

        Assert.DoesNotContain("Revifox.Engine", refs);
        Assert.DoesNotContain("Revifox.Catalog", refs);
        Assert.DoesNotContain("Revifox.Ipc", refs);
        Assert.DoesNotContain("Revifox.Windows", refs);
        Assert.DoesNotContain("Revifox.Storage", refs);

        // Verify no TypeRef to System.IO.File, System.IO.Directory, or System.IO.FileStream in Revifox.Quarantine.dll
        using var stream = File.OpenRead(asm.Location);
        using var pe = new PEReader(stream);
        var md = pe.GetMetadataReader();
        var typeRefs = md.TypeReferences
            .Select(h => md.GetTypeReference(h))
            .Select(tr => md.GetString(tr.Namespace) + "." + md.GetString(tr.Name))
            .ToHashSet(StringComparer.Ordinal);

        Assert.DoesNotContain("System.IO.File", typeRefs);
        Assert.DoesNotContain("System.IO.Directory", typeRefs);
        Assert.DoesNotContain("System.IO.FileStream", typeRefs);
    }
}
