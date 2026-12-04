using System.Text;

namespace Revifox.Quarantine;

/// <summary>
/// Adversarial regression tests for M4 Quarantine data-loss prevention:
/// identity-bound creation/copy, elimination of post-copy path lookup, peer-protected deletion (never deleting the last
/// verified good copy), safe atomic overwrite (same-volume & cross-volume), identity-bound staging cleanup,
/// failed conditional deletion handling, missing file identity refusal, and concurrency-safe CAS manifest transactions.
/// </summary>
public sealed class QuarantineHardeningTests
{
    private const string Root = @"C:\Users\Demo\AppData\Local\Revifox\Quarantine";
    private static readonly DateTimeOffset T0 = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    private static (FakeFileSystem Fs, QuarantineStore Store, Func<DateTimeOffset> GetNow, Action<TimeSpan> Advance) Create(
        string? idPrefix = null)
    {
        var now = T0;
        var seq = 0;
        var prefix = idPrefix ?? "item";
        var fs = new FakeFileSystem()
            .SetFreeBytes("C:", 100L * 1024 * 1024)
            .SetFreeBytes("D:", 100L * 1024 * 1024);
        var store = new QuarantineStore(
            fs,
            Root,
            retention: TimeSpan.FromDays(7),
            safetyMarginBytes: 1024,
            clock: () => now,
            idGenerator: () => $"{prefix}-{Interlocked.Increment(ref seq):D4}");
        return (fs, store, () => now, delta => now += delta);
    }

    // ---- 1. Contract pin: no path-only mutation fallbacks on IFileSystem ----

    [Fact]
    public void IFileSystem_exposes_no_unguarded_path_only_delete_move_or_copy_methods()
    {
        var methods = typeof(IFileSystem).GetMethods().Select(m => m.Name).ToHashSet(StringComparer.Ordinal);
        Assert.DoesNotContain("DeleteFile", methods);
        Assert.DoesNotContain("AtomicMove", methods);
        Assert.DoesNotContain("CopyFile", methods);
        Assert.DoesNotContain("WriteAllBytesAtomic", methods);
        Assert.Contains(nameof(IFileSystem.DeleteFileIfIdentityMatches), methods);
        Assert.Contains(nameof(IFileSystem.DeleteFileIfIdentityAndPeerMatch), methods);
        Assert.Contains(nameof(IFileSystem.AtomicMoveIfIdentityMatches), methods);
        Assert.Contains(nameof(IFileSystem.AtomicReplaceIfIdentitiesMatch), methods);
        Assert.Contains(nameof(IFileSystem.CopyFileIfSourceIdentityMatches), methods);
        Assert.Contains(nameof(IFileSystem.WriteAllBytesAtomicConditional), methods);
    }

    // ---- 2. Missing file identity fails closed everywhere (same-volume & cross-volume) ----

    [Fact]
    public void Same_volume_quarantine_fails_closed_when_file_identity_is_unavailable()
    {
        var (fs, store, _, _) = Create();
        fs.SupportFileIdentity = false;
        var src = @"C:\Users\Demo\Temp\no-id-same-vol.tmp";
        var bytes = Encoding.UTF8.GetBytes("cannot prove identity on same volume");
        fs.AddFile(src, bytes);

        var r = store.Quarantine(src);

        Assert.Equal(QuarantineOutcome.Conflict, r.Outcome);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.Empty(store.ListEntries());
    }

    [Fact]
    public void Restore_and_purge_fail_closed_when_file_identity_becomes_unavailable()
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\id-later-lost.tmp";
        var bytes = Encoding.UTF8.GetBytes("must stay safe");
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        fs.SupportFileIdentity = false;

        // Restore must refuse rather than fall back to unguarded move/delete.
        var res = store.Restore(q.Entry!.Id);
        Assert.Equal(RestoreOutcome.RefusedHashMismatch, res.Outcome);
        Assert.True(fs.FileExistsRaw(q.Entry.StoredPath));
        Assert.False(fs.FileExistsRaw(src));

        // DeletePermanently must refuse rather than fall back to path-only delete.
        var del = store.DeletePermanently(q.Entry.Id);
        Assert.Equal(0, del.PurgedCount);
        Assert.Equal(0, del.BytesFreed);
        Assert.True(fs.FileExistsRaw(q.Entry.StoredPath));

        // PurgeExpired must refuse rather than fall back to path-only delete.
        advance(TimeSpan.FromDays(8));
        var purge = store.PurgeExpired();
        Assert.Equal(0, purge.PurgedCount);
        Assert.Equal(0, purge.BytesFreed);
        Assert.True(fs.FileExistsRaw(q.Entry.StoredPath));
    }

    // ---- 3. Source modification during cross-volume transfer ----

    [Fact]
    public void Cross_volume_quarantine_refuses_when_source_is_modified_before_copy_or_during_transfer()
    {
        // Case A: source modified in place right before CopyFile executes.
        var (fs1, store1, _, _) = Create();
        var src1 = @"D:\Data\doc1.tmp";
        var v1 = Encoding.UTF8.GetBytes("version 1");
        var v2 = Encoding.UTF8.GetBytes("version 2 edited before copy");
        fs1.AddFile(src1, v1);

        var mutated = false;
        fs1.OnBeforeOp = (op, _) =>
        {
            if (!mutated && op == FsOp.CopyFile)
            {
                mutated = true;
                fs1.ModifyFileInPlace(src1, v2);
            }
        };

        var r1 = store1.Quarantine(src1);
        fs1.OnBeforeOp = null;

        Assert.True(mutated);
        Assert.Equal(QuarantineOutcome.Conflict, r1.Outcome);
        Assert.Equal(v2, fs1.ReadRawOrNull(src1));
        Assert.Empty(store1.ListEntries());

        // Case B: source replaced with identical-content unrelated file right after CopyFile finishes (during transfer).
        var (fs2, store2, _, _) = Create();
        var src2 = @"D:\Data\doc2.tmp";
        var sameBytes = Encoding.UTF8.GetBytes("identical content, brand new file");
        fs2.AddFile(src2, sameBytes);

        var replaced = false;
        fs2.OnAfterOp = (op, _) =>
        {
            if (!replaced && op == FsOp.CopyFile)
            {
                replaced = true;
                fs2.AddFile(src2, sameBytes); // brand-new FileId!
            }
        };

        var r2 = store2.Quarantine(src2);
        fs2.OnAfterOp = null;

        Assert.True(replaced);
        Assert.Equal(QuarantineOutcome.Conflict, r2.Outcome);
        Assert.Equal(sameBytes, fs2.ReadRawOrNull(src2));
        Assert.Empty(store2.ListEntries());
        Assert.False(fs2.FileExistsRaw(store2.StagingPathOf("item-0001")));
    }

    // ---- 4. Peer protection: NEVER delete the last verified good copy ----

    [Fact]
    public void Cross_volume_quarantine_refuses_to_delete_source_if_stored_peer_was_deleted_or_corrupted()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Important\data.bin";
        var bytes = Encoding.UTF8.GetBytes("only good copy if stored disappears");
        fs.AddFile(src, bytes);

        // Right before DeleteFile(src), stored copy disappears!
        var deletedPeer = false;
        fs.OnBeforeOp = (op, detail) =>
        {
            if (!deletedPeer && op == FsOp.DeleteFile && string.Equals(detail, src, StringComparison.OrdinalIgnoreCase))
            {
                deletedPeer = true;
                var pending = store.ListEntries().Single();
                fs.RemoveFileRaw(pending.StoredPath);
            }
        };

        var r = store.Quarantine(src);
        fs.OnBeforeOp = null;

        Assert.True(deletedPeer);
        Assert.Equal(QuarantineOutcome.Conflict, r.Outcome);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        // CRITICAL: source file MUST still exist untouched because stored peer was gone!
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
    }

    [Theory]
    [InlineData("deleted")]
    [InlineData("modified")]
    [InlineData("replaced-identical")]
    [InlineData("reparse")]
    public void Cross_volume_restore_refuses_to_delete_stored_copy_if_destination_changed_after_verification(string mutation)
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Docs\report.bin";
        var origBytes = Encoding.UTF8.GetBytes("verified quarantined bytes");
        var userEdit = Encoding.UTF8.GetBytes("user edited destination right after verify");
        fs.AddFile(src, origBytes);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        // Right before Phase 2 DeleteFile(StoredPath), destination changes or disappears!
        var injected = false;
        fs.OnBeforeOp = (op, detail) =>
        {
            if (!injected && op == FsOp.DeleteFile && string.Equals(detail, q.Entry!.StoredPath, StringComparison.OrdinalIgnoreCase))
            {
                injected = true;
                switch (mutation)
                {
                    case "deleted": fs.RemoveFileRaw(src); break;
                    case "modified": fs.ModifyFileInPlace(src, userEdit); break;
                    case "replaced-identical": fs.AddFile(src, origBytes); break;
                    case "reparse": fs.AddReparsePoint(src, @"C:\Windows\System32"); break;
                }
            }
        };

        var res = store.Restore(q.Entry!.Id);
        fs.OnBeforeOp = null;

        Assert.True(injected);
        Assert.Equal(RestoreOutcome.Conflict, res.Outcome);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        // CRITICAL: StoredPath MUST still exist intact (never deleted when peer changed, never marked Restored)!
        Assert.Equal(origBytes, fs.ReadRawOrNull(q.Entry.StoredPath));
        if (mutation == "modified")
            Assert.Equal(userEdit, fs.ReadRawOrNull(src));
        else if (mutation == "replaced-identical")
            Assert.Equal(origBytes, fs.ReadRawOrNull(src));
    }

    [Fact]
    public void Cross_volume_restore_does_not_trust_post_copy_path_lookup_when_destination_is_replaced_after_copy()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Docs\post-copy-race.bin";
        var origBytes = Encoding.UTF8.GetBytes("identical bytes for post-copy race");
        fs.AddFile(src, origBytes);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        // Immediately after CopyFile creates src, another process replaces src with a brand-new file (new FileId)
        // holding IDENTICAL bytes. A post-copy Stat() would wrongly adopt the unrelated file as ours and delete StoredPath!
        var replaced = false;
        FileIdentity? unrelatedId = null;
        fs.OnAfterOp = (op, detail) =>
        {
            if (!replaced && op == FsOp.CopyFile && detail.EndsWith(src, StringComparison.OrdinalIgnoreCase))
            {
                replaced = true;
                fs.AddFile(src, origBytes);
                unrelatedId = fs.ReadIdentityRawOrNull(src);
            }
        };

        var res = store.Restore(q.Entry!.Id);
        fs.OnAfterOp = null;

        Assert.True(replaced);
        Assert.Equal(RestoreOutcome.Conflict, res.Outcome);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        // BOTH the unrelated user file (exact FileId!) AND our quarantined copy must be preserved!
        Assert.Equal(unrelatedId, fs.ReadIdentityRawOrNull(src));
        Assert.Equal(origBytes, fs.ReadRawOrNull(src));
        Assert.Equal(origBytes, fs.ReadRawOrNull(q.Entry.StoredPath));
    }

    // ---- 5. Identity-bound staging cleanup ----

    [Fact]
    public void Staging_cleanup_never_deletes_unrelated_file_swapped_into_staging_path()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Data\stage-race.tmp";
        var origBytes = Encoding.UTF8.GetBytes("original bytes");
        var unrelatedBytes = Encoding.UTF8.GetBytes("unrelated file planted at staging path");
        fs.AddFile(src, origBytes);

        // Right after CopyFile creates stagingPath, replace stagingPath with an unrelated file (new FileId).
        string? capturedStage = null;
        FileIdentity? unrelatedStageId = null;
        fs.OnAfterOp = (op, detail) =>
        {
            if (capturedStage is null && op == FsOp.CopyFile)
            {
                capturedStage = detail.Split("->")[1];
                fs.AddFile(capturedStage, unrelatedBytes);
                unrelatedStageId = fs.ReadIdentityRawOrNull(capturedStage);
            }
        };

        var r = store.Quarantine(src);
        fs.OnAfterOp = null;

        Assert.NotNull(capturedStage);
        Assert.Equal(QuarantineOutcome.Failed, r.Outcome);
        // Original preserved AND unrelated file at staging path was NOT deleted via path-only fallback!
        Assert.Equal(origBytes, fs.ReadRawOrNull(src));
        Assert.Equal(unrelatedStageId, fs.ReadIdentityRawOrNull(capturedStage!));
        Assert.Equal(unrelatedBytes, fs.ReadRawOrNull(capturedStage!));
    }

    // ---- 6. Failed conditional deletions in DeletePermanently & PurgeExpired ----

    [Fact]
    public void DeletePermanently_and_PurgeExpired_refuse_in_place_modified_or_replaced_stored_file()
    {
        var (fs, store, _, advance) = Create();
        var s1 = @"C:\Users\Demo\Temp\m1.tmp";
        var s2 = @"C:\Users\Demo\Temp\m2.tmp";
        fs.AddFile(s1, Encoding.UTF8.GetBytes("orig-1"));
        fs.AddFile(s2, Encoding.UTF8.GetBytes("orig-2"));
        var q1 = store.Quarantine(s1);
        var q2 = store.Quarantine(s2);

        // Modify q1 in-place (SAME FileId, incremented WriteGeneration) and replace q2 (NEW FileId, same content!).
        var edited = Encoding.UTF8.GetBytes("edited-in-place");
        fs.ModifyFileInPlace(q1.Entry!.StoredPath, edited);
        fs.AddFile(q2.Entry!.StoredPath, Encoding.UTF8.GetBytes("orig-2"));

        var del1 = store.DeletePermanently(q1.Entry.Id);
        Assert.Equal(0, del1.PurgedCount);
        Assert.Equal(0, del1.BytesFreed);
        Assert.Equal(edited, fs.ReadRawOrNull(q1.Entry.StoredPath));

        advance(TimeSpan.FromDays(8));
        var purge = store.PurgeExpired();
        Assert.Equal(0, purge.PurgedCount);
        Assert.Equal(0, purge.BytesFreed);
        Assert.Equal(edited, fs.ReadRawOrNull(q1.Entry.StoredPath));
        Assert.Equal(Encoding.UTF8.GetBytes("orig-2"), fs.ReadRawOrNull(q2.Entry.StoredPath));
        Assert.Equal(0, store.GetAccounting().FreedNowBytes);
    }

    // ---- 7. Safe overwrite semantics (same-volume & cross-volume, interrupted & raced) ----

    [Fact]
    public void Same_volume_overwrite_preserves_existing_file_on_crash_before_replace_and_completes_on_crash_after_replace()
    {
        // Case A: crash right before AtomicReplace -> existing user file is NEVER deleted; Recover reverts to Quarantined.
        var (fs1, store1, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\doc.txt";
        var oldBytes = Encoding.UTF8.GetBytes("quarantined version");
        var existingBytes = Encoding.UTF8.GetBytes("user's existing newer file");
        fs1.AddFile(src, oldBytes);
        var q1 = store1.Quarantine(src);
        fs1.AddFile(src, existingBytes);

        fs1.InjectCrashOnNext(FsOp.AtomicReplace);
        Assert.Throws<SimulatedFsCrash>(() => store1.Restore(q1.Entry!.Id, overwriteExisting: true));

        // Existing destination AND quarantined copy are BOTH completely intact!
        Assert.Equal(existingBytes, fs1.ReadRawOrNull(src));
        Assert.Equal(oldBytes, fs1.ReadRawOrNull(q1.Entry!.StoredPath));

        var rec1 = store1.Recover();
        Assert.Equal(1, rec1.RevertedRestores);
        Assert.Equal(0, rec1.Conflicts);
        Assert.Equal(QuarantineState.Quarantined, store1.ListEntries().Single().State);
        Assert.Equal(existingBytes, fs1.ReadRawOrNull(src));
        Assert.Equal(oldBytes, fs1.ReadRawOrNull(q1.Entry.StoredPath));

        // Case B: crash right after AtomicReplace before manifest finalize -> Recover completes cleanly to Restored.
        var writes = 0;
        fs1.OnBeforeOp = (op, _) =>
        {
            if (op == FsOp.WriteAllBytesAtomic && ++writes == 2)
                throw new SimulatedFsCrash("crash after atomic replace before finalize");
        };
        Assert.Throws<SimulatedFsCrash>(() => store1.Restore(q1.Entry.Id, overwriteExisting: true));
        fs1.OnBeforeOp = null;

        var rec2 = store1.Recover();
        Assert.Equal(1, rec2.CompletedRestores);
        Assert.Equal(QuarantineState.Restored, store1.ListEntries().Single().State);
        Assert.Equal(oldBytes, fs1.ReadRawOrNull(src));
        Assert.False(fs1.FileExistsRaw(q1.Entry.StoredPath));
    }

    [Fact]
    public void Same_volume_overwrite_aborts_without_losing_data_when_destination_changes_before_replace()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\race-overwrite.txt";
        var oldBytes = Encoding.UTF8.GetBytes("quarantined version");
        var existingV1 = Encoding.UTF8.GetBytes("existing v1 user agreed to overwrite");
        var existingV2 = Encoding.UTF8.GetBytes("existing v2 modified right before replace!");
        fs.AddFile(src, oldBytes);
        var q = store.Quarantine(src);
        fs.AddFile(src, existingV1);

        var raced = false;
        fs.OnBeforeOp = (op, _) =>
        {
            if (!raced && op == FsOp.AtomicReplace)
            {
                raced = true;
                fs.ModifyFileInPlace(src, existingV2);
            }
        };

        var res = store.Restore(q.Entry!.Id, overwriteExisting: true);
        fs.OnBeforeOp = null;

        Assert.True(raced);
        Assert.Equal(RestoreOutcome.Conflict, res.Outcome);
        Assert.Equal(QuarantineState.Quarantined, store.ListEntries().Single().State);
        // Existing V2 AND quarantined copy are BOTH preserved untouched!
        Assert.Equal(existingV2, fs.ReadRawOrNull(src));
        Assert.Equal(oldBytes, fs.ReadRawOrNull(q.Entry.StoredPath));
    }

    [Fact]
    public void Cross_volume_overwrite_preserves_existing_file_across_crashes_and_succeeds_cleanly()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Work\notes.txt";
        var oldBytes = Encoding.UTF8.GetBytes("quarantined D-drive version");
        var existingBytes = Encoding.UTF8.GetBytes("existing D-drive file");
        fs.AddFile(src, oldBytes);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);
        fs.AddFile(src, existingBytes);

        // 1. Crash before AtomicReplace (after staging file copied and recorded in manifest)
        fs.InjectCrashOnNext(FsOp.AtomicReplace);
        Assert.Throws<SimulatedFsCrash>(() => store.Restore(q.Entry!.Id, overwriteExisting: true));
        Assert.Equal(existingBytes, fs.ReadRawOrNull(src)); // existing file untouched!
        Assert.Equal(oldBytes, fs.ReadRawOrNull(q.Entry!.StoredPath));

        var stagePath = QuarantineStore.BuildRestoreStagingPath(src, q.Entry.Id);
        Assert.True(fs.FileExistsRaw(stagePath));

        var rec1 = store.Recover();
        Assert.Equal(1, rec1.RevertedRestores);
        Assert.Equal(QuarantineState.Quarantined, store.ListEntries().Single().State);
        Assert.Equal(existingBytes, fs.ReadRawOrNull(src));
        Assert.Equal(oldBytes, fs.ReadRawOrNull(q.Entry.StoredPath));
        Assert.False(fs.FileExistsRaw(stagePath)); // identity-bound staging cleanup succeeded!

        // 2. Crash AFTER AtomicReplace, BEFORE deleting StoredPath -> recovery completes cleanly!
        fs.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store.Restore(q.Entry.Id, overwriteExisting: true));
        Assert.Equal(oldBytes, fs.ReadRawOrNull(src)); // replaced atomically!
        Assert.Equal(oldBytes, fs.ReadRawOrNull(q.Entry.StoredPath));

        var rec2 = store.Recover();
        Assert.Equal(1, rec2.CompletedRestores);
        Assert.Equal(QuarantineState.Restored, store.ListEntries().Single().State);
        Assert.Equal(oldBytes, fs.ReadRawOrNull(src));
        Assert.False(fs.FileExistsRaw(q.Entry.StoredPath));
    }

    // ---- 8. Crash recovery peer protection ----

    [Fact]
    public void Recovery_refuses_to_delete_last_good_copy_when_peer_is_deleted_before_delete_step()
    {
        // Pending cross-volume recovery: StoredPath deleted right before DeleteFile(OriginalPath) -> OriginalPath preserved!
        var (fs1, store1, _, _) = Create();
        var src1 = @"D:\Temp\rec-pending-peer.tmp";
        var bytes = Encoding.UTF8.GetBytes("must not lose last copy");
        fs1.AddFile(src1, bytes);
        fs1.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store1.Quarantine(src1));
        var pending = store1.ListEntries().Single();

        var removed = false;
        fs1.OnBeforeOp = (op, detail) =>
        {
            if (!removed && op == FsOp.DeleteFile && string.Equals(detail, src1, StringComparison.OrdinalIgnoreCase))
            {
                removed = true;
                fs1.RemoveFileRaw(pending.StoredPath);
            }
        };
        var r1 = store1.Recover();
        fs1.OnBeforeOp = null;

        Assert.True(removed);
        Assert.Equal(0, r1.CompletedMoves);
        Assert.Equal(1, r1.Conflicts);
        Assert.Equal(bytes, fs1.ReadRawOrNull(src1));

        // Restoring cross-volume recovery: OriginalPath deleted right before DeleteFile(StoredPath) -> StoredPath preserved!
        var (fs2, store2, _, _) = Create();
        var src2 = @"D:\Temp\rec-restore-peer.tmp";
        fs2.AddFile(src2, bytes);
        var q2 = store2.Quarantine(src2);
        Assert.NotNull(q2.Entry);
        var q2Entry = q2.Entry;
        fs2.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store2.Restore(q2Entry.Id));

        var removed2 = false;
        fs2.OnBeforeOp = (op, detail) =>
        {
            if (!removed2 && op == FsOp.DeleteFile && string.Equals(detail, q2Entry.StoredPath, StringComparison.OrdinalIgnoreCase))
            {
                removed2 = true;
                fs2.RemoveFileRaw(src2);
            }
        };
        var r2 = store2.Recover();
        fs2.OnBeforeOp = null;

        Assert.True(removed2);
        Assert.Equal(0, r2.CompletedRestores);
        Assert.Equal(1, r2.Conflicts);
        Assert.Equal(bytes, fs2.ReadRawOrNull(q2Entry.StoredPath));
    }

    // ---- 9. Concurrency-safe & CAS manifest transactions ----

    [Fact]
    public void Concurrent_manifest_updates_across_two_store_instances_preserve_all_entries_via_cas()
    {
        var (fs, storeA, getNow, _) = Create("storeA");
        var seqB = 0;
        var storeB = new QuarantineStore(
            fs, Root, TimeSpan.FromDays(7), 1024, getNow, () => $"storeB-{++seqB:D4}");

        var fileA = @"C:\Users\Demo\Temp\a.tmp";
        var fileB = @"C:\Users\Demo\Temp\b.tmp";
        var bytesA = Encoding.UTF8.GetBytes("payload-A");
        var bytesB = Encoding.UTF8.GetBytes("payload-B");
        fs.AddFile(fileA, bytesA);
        fs.AddFile(fileB, bytesB);

        // Deterministic interleaving: right as storeA is about to write the manifest for fileA,
        // storeB runs a full Quarantine(fileB) and commits its own manifest entry first!
        var interleaved = false;
        QuarantineResult? resultB = null;
        fs.OnBeforeOp = (op, detail) =>
        {
            if (!interleaved && op == FsOp.WriteAllBytesAtomic && string.Equals(detail, storeA.ManifestPath, StringComparison.OrdinalIgnoreCase))
            {
                interleaved = true;
                resultB = storeB.Quarantine(fileB);
            }
        };

        var resultA = storeA.Quarantine(fileA);
        fs.OnBeforeOp = null;

        Assert.True(interleaved);
        Assert.NotNull(resultB);
        Assert.Equal(QuarantineOutcome.Quarantined, resultA.Outcome);
        Assert.Equal(QuarantineOutcome.Quarantined, resultB.Outcome);

        // BOTH entries MUST be durably present in the manifest — zero lost updates!
        var entries = storeA.ListEntries();
        Assert.Equal(2, entries.Count);
        Assert.Contains(entries, e => e.Id == resultA.Entry!.Id && e.State == QuarantineState.Quarantined);
        Assert.Contains(entries, e => e.Id == resultB.Entry!.Id && e.State == QuarantineState.Quarantined);
        Assert.Equal(bytesA.Length + bytesB.Length, storeA.GetAccounting().AfterQuarantineBytes);
    }

    [Fact]
    public async Task Parallel_multi_threaded_quarantine_and_restore_preserve_manifest_integrity()
    {
        var (fs, store, _, _) = Create("par");
        const int count = 16;
        var paths = new string[count];
        for (var i = 0; i < count; i++)
        {
            paths[i] = $@"C:\Users\Demo\Temp\p{i:D2}.tmp";
            fs.AddFile(paths[i], Encoding.UTF8.GetBytes($"parallel-file-{i}"));
        }

        var results = await Task.WhenAll(paths.Select(p => Task.Run(() => store.Quarantine(p))));

        Assert.All(results, r => Assert.Equal(QuarantineOutcome.Quarantined, r.Outcome));
        var entries = store.ListEntries();
        Assert.Equal(count, entries.Count);
        Assert.All(entries, e => Assert.Equal(QuarantineState.Quarantined, e.State));

        // Restore half concurrently while checking accounting
        var restoreResults = await Task.WhenAll(results.Take(count / 2).Select(r => Task.Run(() => store.Restore(r.Entry!.Id))));
        Assert.All(restoreResults, r => Assert.Equal(RestoreOutcome.Restored, r.Outcome));
        Assert.Equal(count / 2, store.GetAccounting().ActiveItemCount);
    }

    // ---- 10. Finding 1 (Critical): Automatic staging cleanup NEVER deletes the last verified good copy ----

    [Theory]
    [InlineData("deleted")]
    [InlineData("modified")]
    [InlineData("reparse")]
    public void Cross_volume_quarantine_preserves_verified_staging_copy_when_source_disappears_changes_or_becomes_reparse(string sourceMutation)
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Data\last-good-stage.bin";
        var origBytes = Encoding.UTF8.GetBytes("verified payload that must not be lost");
        var editedBytes = Encoding.UTF8.GetBytes("different user content after copy");
        fs.AddFile(src, origBytes);

        string? capturedStage = null;
        var mutated = false;
        fs.OnAfterOp = (op, detail) =>
        {
            if (!mutated && op == FsOp.CopyFile)
            {
                mutated = true;
                capturedStage = detail.Split("->")[1];
                switch (sourceMutation)
                {
                    case "deleted": fs.RemoveFileRaw(src); break;
                    case "modified": fs.ModifyFileInPlace(src, editedBytes); break;
                    case "reparse": fs.AddReparsePoint(src, @"C:\Windows\System32"); break;
                }
            }
        };

        var r = store.Quarantine(src);
        fs.OnAfterOp = null;

        Assert.True(mutated);
        Assert.NotNull(capturedStage);
        Assert.Equal(QuarantineOutcome.Conflict, r.Outcome);
        var entry = Assert.Single(store.ListEntries());
        Assert.Equal(QuarantineState.Conflict, entry.State);
        Assert.False(string.IsNullOrEmpty(entry.StagingFileId));
        // CRITICAL: staging copy holds the LAST verified good copy of origBytes and MUST still exist!
        Assert.Equal(origBytes, fs.ReadRawOrNull(capturedStage!));
        if (sourceMutation == "modified")
            Assert.Equal(editedBytes, fs.ReadRawOrNull(src));
    }

    [Theory]
    [InlineData("stored-deleted")]
    [InlineData("stored-corrupted")]
    [InlineData("both-deleted")]
    public void Restore_overwrite_recovery_preserves_staging_copy_when_stored_payload_is_missing_or_corrupted(string scenario)
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Work\overwrite-last-good.bin";
        var origBytes = Encoding.UTF8.GetBytes("quarantined payload only surviving in staging");
        var existingBytes = Encoding.UTF8.GetBytes("pre-overwrite file at original path");
        fs.AddFile(src, origBytes);
        var q = store.Quarantine(src);
        Assert.NotNull(q.Entry);
        var qEntry = q.Entry;
        fs.AddFile(src, existingBytes);

        // Crash right before AtomicReplace (RestoreStagingPath has verified origBytes and is recorded in manifest).
        fs.InjectCrashOnNext(FsOp.AtomicReplace);
        Assert.Throws<SimulatedFsCrash>(() => store.Restore(qEntry.Id, overwriteExisting: true));

        var stagePath = QuarantineStore.BuildRestoreStagingPath(src, qEntry.Id);
        Assert.Equal(origBytes, fs.ReadRawOrNull(stagePath));

        switch (scenario)
        {
            case "stored-deleted":
                fs.RemoveFileRaw(qEntry.StoredPath);
                break;
            case "stored-corrupted":
                fs.TamperRawFile(qEntry.StoredPath, Encoding.UTF8.GetBytes("corrupted stored payload"));
                break;
            case "both-deleted":
                fs.RemoveFileRaw(qEntry.StoredPath);
                fs.RemoveFileRaw(src);
                break;
        }

        var rec = store.Recover();
        Assert.Equal(0, rec.CompletedRestores);
        Assert.Equal(0, rec.RevertedRestores);
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(0, rec.CorruptedEntries);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        // CRITICAL: RestoreStagingPath is the LAST verified good copy of origBytes and MUST NOT be deleted!
        Assert.Equal(origBytes, fs.ReadRawOrNull(stagePath));
        if (scenario != "both-deleted")
            Assert.Equal(existingBytes, fs.ReadRawOrNull(src));
    }

    [Fact]
    public void Restore_overwrite_preserves_staging_when_replace_fails_and_stored_peer_disappeared()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Work\overwrite-peer-lost.bin";
        var origBytes = Encoding.UTF8.GetBytes("quarantined payload");
        var existingV1 = Encoding.UTF8.GetBytes("existing v1");
        var existingV2 = Encoding.UTF8.GetBytes("existing v2");
        fs.AddFile(src, origBytes);
        var q = store.Quarantine(src);
        fs.AddFile(src, existingV1);

        // Right before AtomicReplace: destination changes (causing replace to fail) AND StoredPath disappears!
        var injected = false;
        fs.OnBeforeOp = (op, _) =>
        {
            if (!injected && op == FsOp.AtomicReplace)
            {
                injected = true;
                fs.ModifyFileInPlace(src, existingV2);
                fs.RemoveFileRaw(q.Entry!.StoredPath);
            }
        };

        var res = store.Restore(q.Entry!.Id, overwriteExisting: true);
        fs.OnBeforeOp = null;

        Assert.True(injected);
        Assert.Equal(RestoreOutcome.Conflict, res.Outcome);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        var stagePath = QuarantineStore.BuildRestoreStagingPath(src, q.Entry.Id);
        // BOTH user's existingV2 AND verified staging copy (last good copy of origBytes) MUST be preserved!
        Assert.Equal(existingV2, fs.ReadRawOrNull(src));
        Assert.Equal(origBytes, fs.ReadRawOrNull(stagePath));
    }

    [Fact]
    public void Pending_recovery_preserves_staging_when_source_and_stored_are_missing_or_source_modified()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Work\pending-stage-only.bin";
        var origBytes = Encoding.UTF8.GetBytes("verified staging copy");
        fs.AddFile(src, origBytes);

        // Simulate a Pending entry whose source disappeared after staging copy was created and recorded,
        // by triggering a crash right after CopyFile and verifying staging is preserved when source vanishes.
        string? stagePath = null;
        fs.OnAfterOp = (op, detail) =>
        {
            if (stagePath is null && op == FsOp.CopyFile)
            {
                stagePath = detail.Split("->")[1];
                throw new SimulatedFsCrash("crash after staging copy");
            }
        };
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        fs.OnAfterOp = null;

        // Source disappears before recovery runs (neither source nor stored exists, only staging exists!).
        fs.RemoveFileRaw(src);
        var rec = store.Recover();
        Assert.Equal(1, rec.Conflicts);
        Assert.Equal(0, rec.CorruptedEntries);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(origBytes, fs.ReadRawOrNull(stagePath!));
    }

    // ---- 11. Finding 2 (Important): Active transaction isolation across multiple QuarantineStore instances ----

    [Fact]
    public void Recovery_on_second_store_instance_does_not_remove_or_corrupt_active_pending_quarantine()
    {
        var (fs, storeA, getNow, _) = Create("txA");
        var seqB = 0;
        var storeB = new QuarantineStore(fs, Root, TimeSpan.FromDays(7), 1024, getNow, () => $"txB-{++seqB:D4}");

        var src = @"C:\Users\Demo\Temp\active-tx.tmp";
        var bytes = Encoding.UTF8.GetBytes("active transaction payload");
        fs.AddFile(src, bytes);

        // Pause Store A right AFTER it writes Pending and BEFORE AtomicMove, and run Store B's Recover() on the same root!
        RecoveryReport? recB = null;
        fs.OnBeforeOp = (op, _) =>
        {
            if (recB is null && op == FsOp.AtomicMove)
                recB = storeB.Recover();
        };

        var resultA = storeA.Quarantine(src);
        fs.OnBeforeOp = null;

        Assert.NotNull(recB);
        // Store B MUST skip Store A's active Pending transaction without removing it!
        Assert.Equal(0, recB.RevertedMoves);
        Assert.Equal(0, recB.CompletedMoves);
        Assert.Equal(1, recB.SkippedActiveTransactions);

        // Store A MUST complete cleanly and its entry MUST be durably Quarantined in the manifest!
        Assert.Equal(QuarantineOutcome.Quarantined, resultA.Outcome);
        Assert.NotNull(resultA.Entry);
        var entry = Assert.Single(storeA.ListEntries());
        Assert.Equal(resultA.Entry.Id, entry.Id);
        Assert.Equal(QuarantineState.Quarantined, entry.State);
        Assert.Equal(bytes, fs.ReadRawOrNull(entry.StoredPath));
        Assert.False(fs.FileExistsRaw(src));
    }

    [Fact]
    public void Active_restore_and_quarantine_leases_block_conflicting_operations_and_release_on_crash_for_recovery()
    {
        var (fs, storeA, getNow, _) = Create("isoA");
        var seqB = 0;
        var storeB = new QuarantineStore(fs, Root, TimeSpan.FromDays(7), 1024, getNow, () => $"isoB-{++seqB:D4}");

        var src = @"C:\Users\Demo\Temp\leased.tmp";
        var bytes = Encoding.UTF8.GetBytes("leased payload");
        fs.AddFile(src, bytes);

        // 1. Overlapping Quarantine on the SAME source path from Store B while Store A is active -> Store B refused!
        QuarantineResult? overlapQ = null;
        fs.OnBeforeOp = (op, _) =>
        {
            if (overlapQ is null && op == FsOp.AtomicMove)
                overlapQ = storeB.Quarantine(src);
        };
        var qA = storeA.Quarantine(src);
        fs.OnBeforeOp = null;

        Assert.NotNull(overlapQ);
        Assert.Equal(QuarantineOutcome.Conflict, overlapQ.Outcome);
        Assert.Equal(QuarantineOutcome.Quarantined, qA.Outcome);

        // 2. Overlapping Recover, Restore, and DeletePermanently on Store B while Store A is mid-Restore -> all blocked!
        RecoveryReport? recDuringRestore = null;
        RestoreResult? dupRestore = null;
        PurgeReport? delDuringRestore = null;
        fs.OnBeforeOp = (op, _) =>
        {
            if (recDuringRestore is null && op == FsOp.AtomicMove)
            {
                recDuringRestore = storeB.Recover();
                dupRestore = storeB.Restore(qA.Entry!.Id);
                delDuringRestore = storeB.DeletePermanently(qA.Entry.Id);
            }
        };
        var rA = storeA.Restore(qA.Entry!.Id);
        fs.OnBeforeOp = null;

        Assert.NotNull(recDuringRestore);
        Assert.Equal(1, recDuringRestore.SkippedActiveTransactions);
        Assert.Equal(RestoreOutcome.Conflict, dupRestore!.Outcome);
        Assert.Equal(0, delDuringRestore!.PurgedCount);
        Assert.Equal(RestoreOutcome.Restored, rA.Outcome);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));

        // 3. When Store A genuinely crashes mid-transaction, the lease is released and Store B CAN recover!
        fs.InjectCrashOnNext(FsOp.AtomicMove);
        Assert.Throws<SimulatedFsCrash>(() => storeA.Quarantine(src));
        var recAfterCrash = storeB.Recover();
        Assert.Equal(0, recAfterCrash.SkippedActiveTransactions);
        Assert.Equal(1, recAfterCrash.RevertedMoves);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
    }

    [Fact]
    public void Quarantine_refuses_history_rollback_at_final_commit_and_preserves_the_moved_file()
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\missing-manifest-entry.tmp";
        var bytes = Encoding.UTF8.GetBytes("must not report Quarantined without manifest commit");
        fs.AddFile(src, bytes);

        // Simulate out-of-band loss of the manifest right after AtomicMove, before final commit reads the manifest.
        string? storedPath = null;
        fs.OnAfterOp = (op, _) =>
        {
            if (storedPath is null && op == FsOp.AtomicMove)
            {
                storedPath = Assert.Single(store.ListEntries()).StoredPath;
                fs.RemoveFileRaw(store.ManifestPath);
            }
        };

        var res = store.Quarantine(src);
        fs.OnAfterOp = null;

        Assert.NotNull(storedPath);
        Assert.Equal(QuarantineOutcome.RefusedManifestTampered, res.Outcome);
        Assert.Null(res.Entry);
        Assert.Equal(bytes, fs.ReadRawOrNull(storedPath));
        Assert.False(fs.FileExistsRaw(store.ManifestPathForGeneration(1)));
    }

    // ---- 14. Blocker 1: Recovery preserves manifest ownership for Pending & uncommitted staging ----

    [Fact]
    public void Recovery_pending_preserves_staging_and_manifest_as_conflict_on_missing_original()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Data\missing-orig.tmp";
        var bytes = Encoding.UTF8.GetBytes("valuable-cross-vol-data");
        fs.AddFile(src, bytes);

        // Crash immediately after staging copy is created, before staging identity is committed to manifest.
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.CopyFile) throw new SimulatedFsCrash("crash right after staging creation");
        };
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        fs.OnAfterOp = null;

        var pending = store.ListEntries().Single();
        var stagingPath = store.StagingPathOf(pending.Id);
        Assert.Equal(QuarantineState.Pending, pending.State);
        Assert.Null(pending.StagingFileId);
        Assert.True(fs.FileExistsRaw(stagingPath));

        // Original disappears before recovery runs -> staging is the last verified good copy!
        fs.RemoveFileRaw(src);

        var rec1 = store.Recover();
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(0, rec1.RevertedMoves);
        var entry1 = store.ListEntries().Single();
        Assert.Equal(QuarantineState.Conflict, entry1.State);
        Assert.Equal(bytes, fs.ReadRawOrNull(stagingPath));

        // Repeated recovery after conflict must be idempotent and keep manifest + staging intact.
        var rec2 = store.Recover();
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(0, rec2.RevertedMoves);
        Assert.Equal(0, rec2.CompletedMoves);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(bytes, fs.ReadRawOrNull(stagingPath));
    }

    [Fact]
    public void Recovery_pending_preserves_staging_and_manifest_as_conflict_on_replaced_original()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Data\replaced-orig.tmp";
        var origBytes = Encoding.UTF8.GetBytes("original-important-data");
        var replacementBytes = Encoding.UTF8.GetBytes("brand-new-unrelated-user-file");
        fs.AddFile(src, origBytes);

        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.CopyFile) throw new SimulatedFsCrash("crash right after staging creation");
        };
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        fs.OnAfterOp = null;

        var pending = store.ListEntries().Single();
        var stagingPath = store.StagingPathOf(pending.Id);

        // Original is replaced by a different file before recovery runs.
        fs.RemoveFileRaw(src);
        fs.AddFile(src, replacementBytes);

        var rec1 = store.Recover();
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(0, rec1.RevertedMoves);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(replacementBytes, fs.ReadRawOrNull(src));
        Assert.Equal(origBytes, fs.ReadRawOrNull(stagingPath));

        // Repeated recovery is idempotent.
        var rec2 = store.Recover();
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(origBytes, fs.ReadRawOrNull(stagingPath));
    }

    [Fact]
    public void Recovery_pending_preserves_staging_and_manifest_as_conflict_on_modified_original()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Data\modified-orig.tmp";
        var origBytes = Encoding.UTF8.GetBytes("original-v1");
        var modifiedBytes = Encoding.UTF8.GetBytes("modified-v2");
        fs.AddFile(src, origBytes);

        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.CopyFile) throw new SimulatedFsCrash("crash right after staging creation");
        };
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        fs.OnAfterOp = null;

        var pending = store.ListEntries().Single();
        var stagingPath = store.StagingPathOf(pending.Id);

        // Original is modified in-place (same FileId, bumped WriteGeneration and different content).
        fs.TamperRawFile(src, modifiedBytes);

        var rec1 = store.Recover();
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(0, rec1.RevertedMoves);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(modifiedBytes, fs.ReadRawOrNull(src));
        Assert.Equal(origBytes, fs.ReadRawOrNull(stagingPath));

        var rec2 = store.Recover();
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(origBytes, fs.ReadRawOrNull(stagingPath));
    }

    [Fact]
    public void Recovery_pending_preserves_manifest_as_conflict_on_unrelated_identical_content_original()
    {
        // Case A: Cross-volume crash right after staging creation, original replaced with identical bytes (new FileId).
        var (fs1, store1, _, _) = Create();
        var src1 = @"D:\Data\identical-replacement.tmp";
        var bytes = Encoding.UTF8.GetBytes("identical-bytes-different-inode");
        fs1.AddFile(src1, bytes);

        fs1.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.CopyFile) throw new SimulatedFsCrash("crash right after staging creation");
        };
        Assert.Throws<SimulatedFsCrash>(() => store1.Quarantine(src1));
        fs1.OnAfterOp = null;

        var pending1 = store1.ListEntries().Single();
        var staging1 = store1.StagingPathOf(pending1.Id);
        fs1.RemoveFileRaw(src1);
        fs1.AddFile(src1, bytes); // Same bytes, brand new FileId!

        var rec1 = store1.Recover();
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(0, rec1.RevertedMoves);
        Assert.Equal(QuarantineState.Conflict, store1.ListEntries().Single().State);
        Assert.Equal(bytes, fs1.ReadRawOrNull(src1));
        Assert.Equal(bytes, fs1.ReadRawOrNull(staging1));

        // Repeated recovery is idempotent.
        var rec1b = store1.Recover();
        Assert.Equal(0, rec1b.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store1.ListEntries().Single().State);

        // Case B: Same-volume crash before move, original replaced with identical bytes (new FileId) -> Conflict, not removed!
        var (fs2, store2, _, _) = Create();
        var src2 = @"C:\Users\Demo\Temp\same-vol-identical.tmp";
        fs2.AddFile(src2, bytes);
        fs2.InjectCrashOnNext(FsOp.AtomicMove);
        Assert.Throws<SimulatedFsCrash>(() => store2.Quarantine(src2));

        fs2.RemoveFileRaw(src2);
        fs2.AddFile(src2, bytes); // Same bytes, brand new FileId!

        var rec2 = store2.Recover();
        Assert.Equal(1, rec2.Conflicts);
        Assert.Equal(0, rec2.RevertedMoves);
        Assert.Equal(QuarantineState.Conflict, store2.ListEntries().Single().State);
        Assert.Equal(bytes, fs2.ReadRawOrNull(src2));
    }

    [Fact]
    public void Recovery_pending_preserves_valid_uncommitted_staging_copy_when_crash_follows_staging_creation()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Data\crash-after-stage-intact-orig.tmp";
        var bytes = Encoding.UTF8.GetBytes("valid-uncommitted-staging-payload");
        fs.AddFile(src, bytes);

        // Crash immediately after CopyFile creates staging, before manifest records StagingFileId.
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.CopyFile) throw new SimulatedFsCrash("crash right after staging creation");
        };
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(src));
        fs.OnAfterOp = null;

        var pending = store.ListEntries().Single();
        var stagingPath = store.StagingPathOf(pending.Id);
        Assert.Equal(QuarantineState.Pending, pending.State);
        Assert.Null(pending.StagingFileId);
        Assert.Equal(bytes, fs.ReadRawOrNull(stagingPath));
        Assert.Equal(bytes, fs.ReadRawOrNull(src));

        // Recovery must NOT remove Pending and orphan the valid staging copy; it must preserve ownership as Conflict!
        var rec1 = store.Recover();
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(0, rec1.RevertedMoves);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.Equal(bytes, fs.ReadRawOrNull(stagingPath));

        // Repeated recovery after conflict is idempotent.
        var rec2 = store.Recover();
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(0, rec2.RevertedMoves);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(bytes, fs.ReadRawOrNull(stagingPath));
    }

    [Fact]
    public void Quarantine_io_exception_after_staging_creation_preserves_manifest_ownership_as_conflict()
    {
        var (fs, store, _, _) = Create();
        var src = @"D:\Data\io-after-stage.tmp";
        var bytes = Encoding.UTF8.GetBytes("must-not-orphan-on-io-error");
        fs.AddFile(src, bytes);

        // Non-crash IOException after CopyFile creates staging, before CopyFileIfSourceIdentityMatches returns CreatedIdentity.
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.CopyFile) throw new IOException("transient I/O error after copy");
        };
        var res = store.Quarantine(src);
        fs.OnAfterOp = null;

        Assert.Equal(QuarantineOutcome.Failed, res.Outcome);
        var entry = store.ListEntries().Single();
        Assert.Equal(QuarantineState.Conflict, entry.State);
        Assert.Equal(bytes, fs.ReadRawOrNull(store.StagingPathOf(entry.Id)));
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
    }

    // ---- 15. Blocker 2: Exception-safe transaction leases ----

    [Fact]
    public void FakeFileSystem_TryAcquireTransactionLease_releases_lease_on_exception_or_crash_after_registration()
    {
        var fs = new FakeFileSystem();
        var lockPath = @"C:\Users\Demo\AppData\Local\Revifox\quarantine\locks\entry.lock";

        // 1. Crash before lease registration.
        fs.InjectCrashOnNext(FsOp.AcquireLease);
        Assert.Throws<SimulatedFsCrash>(() => fs.TryAcquireTransactionLease(lockPath, out _));
        Assert.Equal(0, fs.ActiveLeaseCount);

        // 2. SimulatedFsCrash AFTER lease registration (in OnAfterOp).
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.AcquireLease) throw new SimulatedFsCrash("crash after lease registered");
        };
        IDisposable? leaked1 = null;
        Assert.Throws<SimulatedFsCrash>(() => fs.TryAcquireTransactionLease(lockPath, out leaked1));
        fs.OnAfterOp = null;
        Assert.Null(leaked1);
        Assert.Equal(0, fs.ActiveLeaseCount);

        // 3. Regular IOException AFTER lease registration (in OnAfterOp).
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.AcquireLease) throw new IOException("error after lease registered");
        };
        IDisposable? leaked2 = null;
        Assert.Throws<IOException>(() => fs.TryAcquireTransactionLease(lockPath, out leaked2));
        fs.OnAfterOp = null;
        Assert.Null(leaked2);
        Assert.Equal(0, fs.ActiveLeaseCount);

        // 4. Subsequent acquisition succeeds cleanly and disposal releases it.
        Assert.True(fs.TryAcquireTransactionLease(lockPath, out var acquired));
        Assert.NotNull(acquired);
        Assert.Equal(1, fs.ActiveLeaseCount);
        Assert.False(fs.TryAcquireTransactionLease(lockPath, out _));
        acquired.Dispose();
        Assert.Equal(0, fs.ActiveLeaseCount);
    }

    [Fact]
    public void Lease_acquisition_crashes_at_every_boundary_never_strand_leases_and_allow_second_store_recovery()
    {
        var (fs, storeA, _, advance) = Create();
        var storeB = new QuarantineStore(fs, Root, clock: () => new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        var src = @"C:\Users\Demo\Temp\lease-boundary.tmp";
        var bytes = Encoding.UTF8.GetBytes("lease-safety-payload");
        fs.AddFile(src, bytes);

        // Boundary 1: Crash in OnAfterOp on 1st AcquireLease (source path lease) during Quarantine.
        var leaseHit = 0;
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.AcquireLease && ++leaseHit == 1)
                throw new SimulatedFsCrash("crash after source lease registration");
        };
        Assert.Throws<SimulatedFsCrash>(() => storeA.Quarantine(src));
        fs.OnAfterOp = null;
        Assert.Equal(0, fs.ActiveLeaseCount);

        // Boundary 2: Crash in OnAfterOp on 2nd AcquireLease (entry lease) during Quarantine.
        leaseHit = 0;
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.AcquireLease && ++leaseHit == 2)
                throw new SimulatedFsCrash("crash after entry lease registration");
        };
        Assert.Throws<SimulatedFsCrash>(() => storeA.Quarantine(src));
        fs.OnAfterOp = null;
        Assert.Equal(0, fs.ActiveLeaseCount);

        // Store B can immediately quarantine the same file without any stranded lease!
        var q = storeB.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);
        Assert.NotNull(q.Entry);
        Assert.Equal(0, fs.ActiveLeaseCount);

        // Boundary 3: Crash in OnAfterOp on AcquireLease during Restore -> Store B can still restore!
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.AcquireLease) throw new SimulatedFsCrash("crash after restore lease");
        };
        Assert.Throws<SimulatedFsCrash>(() => storeA.Restore(q.Entry.Id));
        fs.OnAfterOp = null;
        Assert.Equal(0, fs.ActiveLeaseCount);

        // Boundary 4: Crash in OnAfterOp on AcquireLease during DeletePermanently -> Store B can still operate!
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.AcquireLease) throw new SimulatedFsCrash("crash after delete lease");
        };
        Assert.Throws<SimulatedFsCrash>(() => storeA.DeletePermanently(q.Entry.Id));
        fs.OnAfterOp = null;
        Assert.Equal(0, fs.ActiveLeaseCount);

        // Boundary 5: Crash in OnAfterOp on AcquireLease during PurgeExpired -> Store B can still restore/purge!
        advance(TimeSpan.FromDays(8));
        var storeBExpired = new QuarantineStore(fs, Root, clock: () => new DateTimeOffset(2026, 6, 10, 0, 0, 0, TimeSpan.Zero));
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.AcquireLease) throw new SimulatedFsCrash("crash after purge lease");
        };
        Assert.Throws<SimulatedFsCrash>(() => storeA.PurgeExpired());
        fs.OnAfterOp = null;
        Assert.Equal(0, fs.ActiveLeaseCount);

        // Store B can cleanly restore the item.
        var restored = storeBExpired.Restore(q.Entry.Id);
        Assert.Equal(RestoreOutcome.Restored, restored.Outcome);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.Equal(0, fs.ActiveLeaseCount);

        // Boundary 6: Create a genuinely interrupted Pending entry, then crash Store A on Recover's AcquireLease -> Store B recovers it!
        fs.InjectCrashOnNext(FsOp.AtomicMove);
        Assert.Throws<SimulatedFsCrash>(() => storeA.Quarantine(src));
        Assert.Equal(0, fs.ActiveLeaseCount);

        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.AcquireLease) throw new SimulatedFsCrash("crash after recover lease");
        };
        Assert.Throws<SimulatedFsCrash>(() => storeA.Recover());
        fs.OnAfterOp = null;
        Assert.Equal(0, fs.ActiveLeaseCount);

        var rec = storeBExpired.Recover();
        Assert.Equal(0, rec.SkippedActiveTransactions);
        Assert.Equal(1, rec.RevertedMoves);
        Assert.Equal(bytes, fs.ReadRawOrNull(src));
        Assert.Equal(0, fs.ActiveLeaseCount);
    }

    // ---- 16. Blocker 3: Crash-consistent permanent deletion & PurgeExpired ----

    [Theory]
    [InlineData(false)] // DeletePermanently
    [InlineData(true)]  // PurgeExpired
    public void Permanent_deletion_crash_before_purging_intent_leaves_entry_quarantined_and_retryable(bool usePurgeExpired)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\purge-before-intent.tmp";
        var bytes = new byte[1234];
        Array.Fill(bytes, (byte)'A');
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        // Crash BEFORE writing the durable Purging intent transition.
        fs.InjectCrashOnNext(FsOp.WriteAllBytesAtomic);
        Assert.Throws<SimulatedFsCrash>(() =>
        {
            if (usePurgeExpired) _ = store.PurgeExpired();
            else _ = store.DeletePermanently(entry.Id);
        });

        // Entry stays Quarantined, payload still intact, recoverable bytes accurate.
        Assert.Equal(QuarantineState.Quarantined, store.ListEntries().Single().State);
        Assert.True(fs.FileExistsRaw(entry.StoredPath));
        var acctBefore = store.GetAccounting();
        Assert.Equal(1234, acctBefore.AfterQuarantineBytes);
        Assert.Equal(0, acctBefore.FreedNowBytes);

        // Recovery does not touch a healthy Quarantined entry.
        var rec = store.Recover();
        Assert.Equal(0, rec.CompletedPurges);
        Assert.Equal(QuarantineState.Quarantined, store.ListEntries().Single().State);

        // Retry completes deletion cleanly.
        var report = usePurgeExpired ? store.PurgeExpired() : store.DeletePermanently(entry.Id);
        Assert.Equal(1, report.PurgedCount);
        Assert.Equal(1234, report.BytesFreed);
        Assert.False(fs.FileExistsRaw(entry.StoredPath));
        Assert.Equal(QuarantineState.Purged, store.ListEntries().Single().State);
        var acctAfter = store.GetAccounting();
        Assert.Equal(0, acctAfter.AfterQuarantineBytes);
        Assert.Equal(1234, acctAfter.FreedNowBytes);
    }

    [Theory]
    [InlineData(false)] // DeletePermanently
    [InlineData(true)]  // PurgeExpired
    public void Permanent_deletion_crash_after_purging_intent_before_delete_is_recoverable_and_idempotent(bool usePurgeExpired)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\purge-before-delete.tmp";
        var bytes = new byte[2048];
        Array.Fill(bytes, (byte)'B');
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        // Crash AFTER committing Purging intent, BEFORE DeleteFile executes.
        fs.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() =>
        {
            if (usePurgeExpired) _ = store.PurgeExpired();
            else _ = store.DeletePermanently(entry.Id);
        });

        // Manifest reflects Purging; payload still exists; NOT counted as recoverable bytes!
        Assert.Equal(QuarantineState.Purging, store.ListEntries().Single().State);
        Assert.True(fs.FileExistsRaw(entry.StoredPath));
        var acctMid = store.GetAccounting();
        Assert.Equal(0, acctMid.AfterQuarantineBytes);
        Assert.Equal(0, acctMid.FreedNowBytes);

        // A second store instance recovers the interrupted Purging entry -> deletes verified payload & finalizes Purged.
        var store2 = new QuarantineStore(fs, Root);
        var rec1 = store2.Recover();
        Assert.Equal(1, rec1.CompletedPurges);
        Assert.Equal(0, rec1.Conflicts);
        Assert.False(fs.FileExistsRaw(entry.StoredPath));
        Assert.Equal(QuarantineState.Purged, store2.ListEntries().Single().State);
        var acctAfter = store2.GetAccounting();
        Assert.Equal(0, acctAfter.AfterQuarantineBytes);
        Assert.Equal(2048, acctAfter.FreedNowBytes);

        // Repeated recovery is strictly idempotent (no double-counting FreedNowBytes).
        var rec2 = store2.Recover();
        Assert.Equal(0, rec2.CompletedPurges);
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(2048, store2.GetAccounting().FreedNowBytes);
    }

    [Theory]
    [InlineData(false)] // DeletePermanently
    [InlineData(true)]  // PurgeExpired
    public void Permanent_deletion_crash_after_delete_before_purged_commit_does_not_count_missing_bytes_and_recovers(bool usePurgeExpired)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\purge-after-delete.tmp";
        var bytes = new byte[3072];
        Array.Fill(bytes, (byte)'C');
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        // Crash AFTER DeleteFile removed payload, BEFORE final Purged manifest commit.
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.DeleteFile) throw new SimulatedFsCrash("crash right after payload delete");
        };
        Assert.Throws<SimulatedFsCrash>(() =>
        {
            if (usePurgeExpired) _ = store.PurgeExpired();
            else _ = store.DeletePermanently(entry.Id);
        });
        fs.OnAfterOp = null;

        // Payload is gone; manifest is Purging (NOT Quarantined); missing payload is NOT counted as recoverable bytes!
        Assert.False(fs.FileExistsRaw(entry.StoredPath));
        Assert.Equal(QuarantineState.Purging, store.ListEntries().Single().State);
        var acctMid = store.GetAccounting();
        Assert.Equal(0, acctMid.AfterQuarantineBytes);
        Assert.Equal(0, acctMid.ActiveItemCount);
        Assert.Equal(0, acctMid.FreedNowBytes);

        // Recovery finalizes Purging -> Purged cleanly.
        var rec1 = store.Recover();
        Assert.Equal(1, rec1.CompletedPurges);
        Assert.Equal(0, rec1.Conflicts);
        Assert.Equal(QuarantineState.Purged, store.ListEntries().Single().State);
        var acctAfter = store.GetAccounting();
        Assert.Equal(0, acctAfter.AfterQuarantineBytes);
        Assert.Equal(3072, acctAfter.FreedNowBytes);

        // Repeated recovery is strictly idempotent.
        var rec2 = store.Recover();
        Assert.Equal(0, rec2.CompletedPurges);
        Assert.Equal(3072, store.GetAccounting().FreedNowBytes);
    }

    [Theory]
    [InlineData(false, false)] // DeletePermanently, different-content replacement
    [InlineData(false, true)]  // DeletePermanently, identical-content unrelated replacement (different FileId)
    [InlineData(true, false)]  // PurgeExpired, different-content replacement
    [InlineData(true, true)]   // PurgeExpired, identical-content unrelated replacement (different FileId)
    public void Purging_recovery_never_deletes_unrelated_replacement_file_and_records_conflict(bool usePurgeExpired, bool identicalContent)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\purge-replaced.tmp";
        var bytes = Encoding.UTF8.GetBytes("original-quarantined-payload");
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        // Crash after Purging intent, before DeleteFile executes.
        fs.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() =>
        {
            if (usePurgeExpired) _ = store.PurgeExpired();
            else _ = store.DeletePermanently(entry.Id);
        });
        Assert.Equal(QuarantineState.Purging, store.ListEntries().Single().State);

        // Plant an unrelated replacement file at StoredPath (different FileId!).
        var replacementBytes = identicalContent ? bytes : Encoding.UTF8.GetBytes("unrelated-replacement-data");
        fs.RemoveFileRaw(entry.StoredPath);
        fs.AddFile(entry.StoredPath, replacementBytes);

        // Recovery must NOT delete the unrelated replacement file and must mark Conflict!
        var rec1 = store.Recover();
        Assert.Equal(0, rec1.CompletedPurges);
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(replacementBytes, fs.ReadRawOrNull(entry.StoredPath));
        var acct = store.GetAccounting();
        Assert.Equal(0, acct.AfterQuarantineBytes);
        Assert.Equal(0, acct.FreedNowBytes);

        // Repeated recovery is idempotent and leaves the unrelated replacement intact.
        var rec2 = store.Recover();
        Assert.Equal(0, rec2.CompletedPurges);
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(replacementBytes, fs.ReadRawOrNull(entry.StoredPath));
    }

    [Theory]
    [InlineData(false)] // DeletePermanently
    [InlineData(true)]  // PurgeExpired
    public void Permanent_deletion_marks_already_missing_payload_corrupted_with_zero_recoverable_or_freed_bytes(bool usePurgeExpired)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\already-gone.tmp";
        var bytes = new byte[1500];
        Array.Fill(bytes, (byte)'Z');
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        // Out-of-band removal of payload before deletion runs.
        fs.RemoveFileRaw(entry.StoredPath);

        var report = usePurgeExpired ? store.PurgeExpired() : store.DeletePermanently(entry.Id);
        Assert.Equal(0, report.PurgedCount);
        Assert.Equal(0, report.BytesFreed);
        Assert.Equal(QuarantineState.Corrupted, store.ListEntries().Single().State);
        var acct = store.GetAccounting();
        Assert.Equal(0, acct.AfterQuarantineBytes);
        Assert.Equal(0, acct.FreedNowBytes);
    }

    [Fact]
    public void Purging_recovery_refuses_reparse_point_and_skips_active_leased_purge()
    {
        // Case A: Reparse point planted at StoredPath while Purging -> Conflict, not deleted.
        var (fs1, store1, _, _) = Create();
        var src1 = @"C:\Users\Demo\Temp\purge-reparse.tmp";
        fs1.AddFile(src1, Encoding.UTF8.GetBytes("reparse-test"));
        var q1 = store1.Quarantine(src1);
        var entry1 = q1.Entry!;

        fs1.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() => store1.DeletePermanently(entry1.Id));
        Assert.Equal(QuarantineState.Purging, store1.ListEntries().Single().State);

        fs1.AddReparsePoint(entry1.StoredPath, @"C:\Windows\System32");
        var rec1 = store1.Recover();
        Assert.Equal(0, rec1.CompletedPurges);
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store1.ListEntries().Single().State);
        Assert.True(fs1.HasReparsePointInPath(entry1.StoredPath));

        // Case B: Store B runs Recover() while Store A is actively between Purging write and DeleteFile -> skipped!
        var (fs2, storeA, _, _) = Create();
        var storeB = new QuarantineStore(fs2, Root);
        var src2 = @"C:\Users\Demo\Temp\purge-active-lease.tmp";
        fs2.AddFile(src2, Encoding.UTF8.GetBytes("active-purge-bytes"));
        var q2 = storeA.Quarantine(src2);
        var entry2 = q2.Entry!;

        RecoveryReport? recDuringPurge = null;
        fs2.OnBeforeOp = (op, _) =>
        {
            if (recDuringPurge is null && op == FsOp.DeleteFile)
                recDuringPurge = storeB.Recover();
        };
        var del = storeA.DeletePermanently(entry2.Id);
        fs2.OnBeforeOp = null;

        Assert.NotNull(recDuringPurge);
        Assert.Equal(1, recDuringPurge.SkippedActiveTransactions);
        Assert.Equal(0, recDuringPurge.CompletedPurges);
        Assert.Equal(1, del.PurgedCount);
        Assert.Equal(QuarantineState.Purged, storeA.ListEntries().Single().State);
        Assert.Equal(entry2.SizeBytes, storeA.GetAccounting().FreedNowBytes);
    }

    // ---- 17. Blocker 2 (Final): Purge accounting requires atomic proof of deletion ----

    [Theory]
    [InlineData(false, "renamed-same-dir")]
    [InlineData(false, "moved-same-volume")]
    [InlineData(false, "externally-removed")]
    [InlineData(true, "renamed-same-dir")]
    [InlineData(true, "moved-same-volume")]
    [InlineData(true, "externally-removed")]
    public void Purging_recovery_never_credits_freed_bytes_when_payload_is_renamed_moved_or_externally_removed_without_receipt(
        bool usePurgeExpired,
        string disappearanceMode)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\purge-no-receipt.tmp";
        var bytes = new byte[4096];
        Array.Fill(bytes, (byte)'R');
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        // Crash AFTER Purging intent commits, BEFORE conditional DeleteFile runs (so NO deletion receipt exists!).
        fs.InjectCrashOnNext(FsOp.DeleteFile);
        Assert.Throws<SimulatedFsCrash>(() =>
        {
            if (usePurgeExpired) _ = store.PurgeExpired();
            else _ = store.DeletePermanently(entry.Id);
        });

        var purging = store.ListEntries().Single();
        Assert.Equal(QuarantineState.Purging, purging.State);
        Assert.NotNull(purging.OwnerTransactionId);
        var receiptPath = store.ReceiptPathOf(purging.Id, purging.OwnerTransactionId!);
        Assert.False(fs.HasReceiptRaw(receiptPath));

        string? relocatedPath = null;
        var freeBefore = fs.GetAvailableFreeBytes(entry.StoredPath);
        switch (disappearanceMode)
        {
            case "renamed-same-dir":
                relocatedPath = entry.StoredPath + ".kept";
                fs.RenameFileRaw(entry.StoredPath, relocatedPath);
                Assert.Equal(freeBefore, fs.GetAvailableFreeBytes(entry.StoredPath)); // Disk space NOT freed!
                break;
            case "moved-same-volume":
                relocatedPath = @"C:\Users\Demo\Kept\still-occupying-space.bin";
                fs.RenameFileRaw(entry.StoredPath, relocatedPath);
                Assert.Equal(freeBefore, fs.GetAvailableFreeBytes(entry.StoredPath)); // Disk space NOT freed!
                break;
            case "externally-removed":
                fs.RemoveFileRaw(entry.StoredPath);
                break;
        }
        Assert.False(fs.FileExistsRaw(entry.StoredPath));

        // Recovery sees StoredPath missing WITHOUT a deletion receipt -> MUST NOT credit FreedNowBytes!
        var store2 = new QuarantineStore(fs, Root);
        var rec1 = store2.Recover();
        Assert.Equal(0, rec1.CompletedPurges);
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store2.ListEntries().Single().State);
        var acct1 = store2.GetAccounting();
        Assert.Equal(0, acct1.FreedNowBytes);
        Assert.Equal(0, acct1.AfterQuarantineBytes);
        if (relocatedPath is not null)
            Assert.Equal(bytes, fs.ReadRawOrNull(relocatedPath));

        // Repeated recovery is strictly idempotent and still credits 0 freed bytes.
        var rec2 = store2.Recover();
        Assert.Equal(0, rec2.CompletedPurges);
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(0, store2.GetAccounting().FreedNowBytes);
    }

    [Theory]
    [InlineData(false)] // DeletePermanently
    [InlineData(true)]  // PurgeExpired
    public void Purging_recovery_credits_bytes_from_atomic_deletion_receipt_once_and_prevents_duplicate_receipt_accounting(bool usePurgeExpired)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\purge-with-receipt.tmp";
        var bytes = new byte[5120];
        Array.Fill(bytes, (byte)'D');
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        // Crash immediately AFTER atomic receipted DeleteFile, BEFORE final Purged manifest commit.
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.DeleteFile) throw new SimulatedFsCrash("crash right after receipted delete");
        };
        Assert.Throws<SimulatedFsCrash>(() =>
        {
            if (usePurgeExpired) _ = store.PurgeExpired();
            else _ = store.DeletePermanently(entry.Id);
        });
        fs.OnAfterOp = null;

        var purging = store.ListEntries().Single();
        Assert.Equal(QuarantineState.Purging, purging.State);
        Assert.False(fs.FileExistsRaw(entry.StoredPath));
        var receiptPath = store.ReceiptPathOf(purging.Id, purging.OwnerTransactionId!);
        Assert.True(fs.HasReceiptRaw(receiptPath));
        Assert.True(fs.TryReadDeletionReceipt(receiptPath, out var savedReceipt));
        Assert.NotNull(savedReceipt);

        // Recovery from a second store instance verifies the durable receipt and credits FreedNowBytes exactly once!
        var store2 = new QuarantineStore(fs, Root);
        var rec1 = store2.Recover();
        Assert.Equal(1, rec1.CompletedPurges);
        Assert.Equal(0, rec1.Conflicts);
        Assert.Equal(QuarantineState.Purged, store2.ListEntries().Single().State);
        Assert.Equal(5120, store2.GetAccounting().FreedNowBytes);
        Assert.False(fs.HasReceiptRaw(receiptPath)); // Consumed receipt cleaned up.

        // Even if a duplicate receipt is re-planted, repeated recovery MUST NOT double-count freed bytes!
        fs.PlantReceiptRaw(receiptPath, savedReceipt);
        var rec2 = store2.Recover();
        Assert.Equal(0, rec2.CompletedPurges);
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(5120, store2.GetAccounting().FreedNowBytes);
    }

    [Theory]
    [InlineData("missing-receipt")]
    [InlineData("wrong-entry-id")]
    [InlineData("wrong-tx-id")]
    [InlineData("wrong-target-path")]
    [InlineData("wrong-file-id")]
    [InlineData("wrong-write-gen")]
    [InlineData("wrong-size")]
    [InlineData("wrong-hash")]
    public void Purging_recovery_rejects_missing_or_mismatched_deletion_receipt_without_crediting_bytes(string tamperMode)
    {
        var (fs, store, _, _) = Create();
        var src = @"C:\Users\Demo\Temp\purge-bad-receipt.tmp";
        var bytes = new byte[2560];
        Array.Fill(bytes, (byte)'M');
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;

        // Crash after receipted deletion so the genuine receipt is created.
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.DeleteFile) throw new SimulatedFsCrash("crash after delete");
        };
        Assert.Throws<SimulatedFsCrash>(() => store.DeletePermanently(entry.Id));
        fs.OnAfterOp = null;

        var purging = store.ListEntries().Single();
        var receiptPath = store.ReceiptPathOf(purging.Id, purging.OwnerTransactionId!);
        Assert.True(fs.TryReadDeletionReceipt(receiptPath, out var realReceipt));
        Assert.NotNull(realReceipt);

        switch (tamperMode)
        {
            case "missing-receipt":
                fs.RemoveReceiptRaw(receiptPath);
                break;
            case "wrong-entry-id":
                fs.PlantReceiptRaw(receiptPath, realReceipt with { EntryId = "other-entry" });
                break;
            case "wrong-tx-id":
                fs.PlantReceiptRaw(receiptPath, realReceipt with { TransactionId = "other-tx-id" });
                break;
            case "wrong-target-path":
                fs.PlantReceiptRaw(receiptPath, realReceipt with { TargetPath = @"C:\Users\Demo\Temp\other.bin" });
                break;
            case "wrong-file-id":
                fs.PlantReceiptRaw(receiptPath, realReceipt with { DeletedIdentity = realReceipt.DeletedIdentity with { FileId = "C:999999" } });
                break;
            case "wrong-write-gen":
                fs.PlantReceiptRaw(receiptPath, realReceipt with { DeletedIdentity = realReceipt.DeletedIdentity with { WriteGeneration = realReceipt.DeletedIdentity.WriteGeneration + 1 } });
                break;
            case "wrong-size":
                fs.PlantReceiptRaw(receiptPath, realReceipt with { VerifiedSizeBytes = realReceipt.VerifiedSizeBytes + 1 });
                break;
            case "wrong-hash":
                fs.PlantReceiptRaw(receiptPath, realReceipt with { VerifiedSha256Hex = new string('0', 64) });
                break;
        }

        var rec1 = store.Recover();
        Assert.Equal(0, rec1.CompletedPurges);
        Assert.Equal(1, rec1.Conflicts);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(0, store.GetAccounting().FreedNowBytes);
        Assert.Equal(0, store.GetAccounting().AfterQuarantineBytes);

        // Repeated recovery is idempotent and still credits 0 bytes.
        var rec2 = store.Recover();
        Assert.Equal(0, rec2.CompletedPurges);
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(0, store.GetAccounting().FreedNowBytes);
    }

    [Theory]
    [InlineData(false)] // DeletePermanently
    [InlineData(true)]  // PurgeExpired
    public void Live_permanent_deletion_refuses_to_credit_bytes_if_payload_is_renamed_between_intent_and_delete(bool usePurgeExpired)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\purge-live-rename.tmp";
        var bytes = new byte[3333];
        Array.Fill(bytes, (byte)'L');
        fs.AddFile(src, bytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        var movedPath = @"C:\Users\Demo\Kept\raced-away.bin";
        fs.OnBeforeOp = (op, _) =>
        {
            if (op == FsOp.DeleteFile && fs.FileExistsRaw(entry.StoredPath))
                fs.RenameFileRaw(entry.StoredPath, movedPath);
        };

        var report = usePurgeExpired ? store.PurgeExpired() : store.DeletePermanently(entry.Id);
        fs.OnBeforeOp = null;

        Assert.Equal(0, report.PurgedCount);
        Assert.Equal(0, report.BytesFreed);
        Assert.Equal(QuarantineState.Conflict, store.ListEntries().Single().State);
        Assert.Equal(0, store.GetAccounting().FreedNowBytes);
        Assert.Equal(0, store.GetAccounting().AfterQuarantineBytes);
        Assert.Equal(bytes, fs.ReadRawOrNull(movedPath));
    }

    // ---- 18. Finding 3: Receipt-driven purge recovery independent of path occupancy ----

    [Theory]
    [InlineData(false)] // DeletePermanently
    [InlineData(true)]  // PurgeExpired
    public void Purging_recovery_honors_valid_receipt_and_preserves_replacement_when_unrelated_file_occupies_vacated_path(bool usePurgeExpired)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\purge-replaced-after-delete.tmp";
        var origBytes = new byte[4096];
        Array.Fill(origBytes, (byte)'O');
        fs.AddFile(src, origBytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        // Crash immediately AFTER atomic receipted deletion, BEFORE final Purged manifest commit.
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.DeleteFile) throw new SimulatedFsCrash("crash after atomic receipted delete");
        };
        Assert.Throws<SimulatedFsCrash>(() =>
        {
            if (usePurgeExpired) _ = store.PurgeExpired();
            else _ = store.DeletePermanently(entry.Id);
        });
        fs.OnAfterOp = null;

        var purging = store.ListEntries().Single();
        Assert.Equal(QuarantineState.Purging, purging.State);
        var receiptPath = store.ReceiptPathOf(purging.Id, purging.OwnerTransactionId!);
        Assert.True(fs.TryReadDeletionReceipt(receiptPath, out var savedReceipt));
        Assert.NotNull(savedReceipt);
        Assert.False(fs.FileExistsRaw(entry.StoredPath));

        // Rename an unrelated file on the same volume into the vacated StoredPath.
        var unrelatedSrc = @"C:\Users\Demo\Other\unrelated.bin";
        var unrelatedBytes = Encoding.UTF8.GetBytes("unrelated replacement file occupying vacated path");
        fs.AddFile(unrelatedSrc, unrelatedBytes);
        var unrelatedId = fs.ReadIdentityRawOrNull(unrelatedSrc);
        fs.RenameFileRaw(unrelatedSrc, entry.StoredPath);
        Assert.Equal(unrelatedId, fs.ReadIdentityRawOrNull(entry.StoredPath));

        // Recovery MUST validate the receipt independently of current path occupancy,
        // account for the original file's verified freed bytes ONCE, and leave the replacement untouched.
        var store2 = new QuarantineStore(fs, Root);
        var rec1 = store2.Recover();
        Assert.Equal(1, rec1.CompletedPurges);
        Assert.Equal(0, rec1.Conflicts);
        Assert.Equal(QuarantineState.Purged, store2.ListEntries().Single().State);
        Assert.Equal(4096, store2.GetAccounting().FreedNowBytes);
        Assert.Equal(0, store2.GetAccounting().AfterQuarantineBytes);
        Assert.Equal(unrelatedBytes, fs.ReadRawOrNull(entry.StoredPath));
        Assert.Equal(unrelatedId, fs.ReadIdentityRawOrNull(entry.StoredPath));
        Assert.False(fs.HasReceiptRaw(receiptPath));

        // Repeated recovery (even if the receipt is re-planted) MUST be strictly idempotent and keep replacement intact.
        fs.PlantReceiptRaw(receiptPath, savedReceipt);
        var rec2 = store2.Recover();
        Assert.Equal(0, rec2.CompletedPurges);
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(4096, store2.GetAccounting().FreedNowBytes);
        Assert.Equal(unrelatedBytes, fs.ReadRawOrNull(entry.StoredPath));
        Assert.Equal(unrelatedId, fs.ReadIdentityRawOrNull(entry.StoredPath));
    }

    [Theory]
    [InlineData(false, "after-delete", "valid", "missing", true)]
    [InlineData(false, "after-delete", "valid", "renamed-unrelated", true)]
    [InlineData(false, "after-delete", "valid", "created-identical", true)]
    [InlineData(false, "after-delete", "valid", "directory", true)]
    [InlineData(false, "after-delete", "valid", "reparse", true)]
    [InlineData(true, "after-delete", "valid", "renamed-unrelated", true)]
    [InlineData(true, "after-delete", "valid", "created-identical", true)]
    [InlineData(true, "after-delete", "valid", "directory", true)]
    [InlineData(true, "after-delete", "valid", "reparse", true)]
    [InlineData(false, "after-delete", "missing-receipt", "renamed-unrelated", false)]
    [InlineData(false, "after-delete", "tampered-receipt", "renamed-unrelated", false)]
    [InlineData(false, "after-delete", "receipt-reparse", "missing", false)]
    [InlineData(false, "before-delete", "none", "unchanged", true)]
    [InlineData(true, "before-delete", "none", "unchanged", true)]
    [InlineData(false, "before-delete", "none", "renamed-away", false)]
    [InlineData(false, "before-delete", "none", "replaced-unrelated", false)]
    [InlineData(false, "before-delete", "none", "modified-in-place", false)]
    [InlineData(false, "before-delete", "forged-matching-receipt", "unchanged", false)]
    public void Purge_state_machine_invariant_matrix_depends_on_validated_receipt_not_path_occupancy(
        bool usePurgeExpired,
        string crashTiming,
        string receiptState,
        string pathOccupancy,
        bool expectPurged)
    {
        var (fs, store, _, advance) = Create();
        var src = @"C:\Users\Demo\Temp\matrix-item.tmp";
        var origBytes = new byte[3456];
        Array.Fill(origBytes, (byte)'Q');
        fs.AddFile(src, origBytes);
        var q = store.Quarantine(src);
        var entry = q.Entry!;
        var origStoredId = fs.ReadIdentityRawOrNull(entry.StoredPath)!.Value;
        if (usePurgeExpired) advance(TimeSpan.FromDays(8));

        if (crashTiming == "before-delete")
        {
            fs.InjectCrashOnNext(FsOp.DeleteFile);
        }
        else
        {
            fs.OnAfterOp = (op, _) =>
            {
                if (op == FsOp.DeleteFile) throw new SimulatedFsCrash("crash after atomic receipted delete");
            };
        }

        Assert.Throws<SimulatedFsCrash>(() =>
        {
            if (usePurgeExpired) _ = store.PurgeExpired();
            else _ = store.DeletePermanently(entry.Id);
        });
        fs.OnAfterOp = null;

        var purging = store.ListEntries().Single();
        Assert.Equal(QuarantineState.Purging, purging.State);
        var txId = purging.OwnerTransactionId!;
        var receiptPath = store.ReceiptPathOf(purging.Id, txId);

        // Configure receipt state
        DeletionReceipt? savedReceipt = null;
        if (fs.TryReadDeletionReceipt(receiptPath, out var existing)) savedReceipt = existing;
        switch (receiptState)
        {
            case "missing-receipt":
                fs.RemoveReceiptRaw(receiptPath);
                break;
            case "tampered-receipt":
                fs.PlantReceiptRaw(receiptPath, savedReceipt! with { VerifiedSizeBytes = savedReceipt.VerifiedSizeBytes + 1 });
                break;
            case "receipt-reparse":
                fs.AddReparsePoint(receiptPath, @"C:\Windows\System32");
                break;
            case "forged-matching-receipt":
                fs.PlantReceiptRaw(receiptPath, new DeletionReceipt(
                    EntryId: entry.Id,
                    TransactionId: txId,
                    TargetPath: entry.StoredPath,
                    DeletedIdentity: origStoredId,
                    VerifiedSizeBytes: entry.SizeBytes,
                    VerifiedSha256Hex: entry.Sha256Hex));
                break;
        }

        // Configure StoredPath occupancy
        byte[]? expectedOccupantBytes = null;
        FileIdentity? expectedOccupantId = null;
        switch (pathOccupancy)
        {
            case "renamed-unrelated":
            {
                var other = @"C:\Users\Demo\Other\renamed-in.bin";
                expectedOccupantBytes = Encoding.UTF8.GetBytes("renamed unrelated file");
                fs.AddFile(other, expectedOccupantBytes);
                expectedOccupantId = fs.ReadIdentityRawOrNull(other);
                fs.RenameFileRaw(other, entry.StoredPath);
                break;
            }
            case "created-identical":
                expectedOccupantBytes = (byte[])origBytes.Clone();
                fs.AddFile(entry.StoredPath, expectedOccupantBytes);
                expectedOccupantId = fs.ReadIdentityRawOrNull(entry.StoredPath);
                break;
            case "directory":
                fs.AddDirectory(entry.StoredPath);
                break;
            case "reparse":
                fs.AddReparsePoint(entry.StoredPath, @"C:\Windows\System32");
                break;
            case "renamed-away":
                fs.RenameFileRaw(entry.StoredPath, @"C:\Users\Demo\Kept\moved-out.bin");
                break;
            case "replaced-unrelated":
                expectedOccupantBytes = Encoding.UTF8.GetBytes("replaced before delete");
                fs.RemoveFileRaw(entry.StoredPath);
                fs.AddFile(entry.StoredPath, expectedOccupantBytes);
                expectedOccupantId = fs.ReadIdentityRawOrNull(entry.StoredPath);
                break;
            case "modified-in-place":
                expectedOccupantBytes = Encoding.UTF8.GetBytes("edited in place before delete");
                fs.ModifyFileInPlace(entry.StoredPath, expectedOccupantBytes);
                expectedOccupantId = fs.ReadIdentityRawOrNull(entry.StoredPath);
                break;
            case "unchanged" when receiptState == "forged-matching-receipt":
                expectedOccupantBytes = origBytes;
                expectedOccupantId = origStoredId;
                break;
        }

        // Run recovery from a fresh store instance
        var store2 = new QuarantineStore(fs, Root);
        var rec1 = store2.Recover();

        if (expectPurged)
        {
            Assert.Equal(1, rec1.CompletedPurges);
            Assert.Equal(0, rec1.Conflicts);
            Assert.Equal(QuarantineState.Purged, store2.ListEntries().Single().State);
            Assert.Equal(origBytes.Length, store2.GetAccounting().FreedNowBytes);
            Assert.False(fs.HasReceiptRaw(receiptPath));
        }
        else
        {
            Assert.Equal(0, rec1.CompletedPurges);
            Assert.Equal(1, rec1.Conflicts);
            Assert.Equal(QuarantineState.Conflict, store2.ListEntries().Single().State);
            Assert.Equal(0, store2.GetAccounting().FreedNowBytes);
        }

        Assert.Equal(0, store2.GetAccounting().AfterQuarantineBytes);

        // Verify replacement / directory / reparse / surviving file was left completely untouched!
        if (expectedOccupantBytes is not null)
        {
            Assert.Equal(expectedOccupantBytes, fs.ReadRawOrNull(entry.StoredPath));
            Assert.Equal(expectedOccupantId, fs.ReadIdentityRawOrNull(entry.StoredPath));
        }
        else if (pathOccupancy == "directory")
        {
            Assert.Equal(FsEntryKind.Directory, fs.Stat(entry.StoredPath).Kind);
        }
        else if (pathOccupancy == "reparse")
        {
            Assert.True(fs.HasReparsePointInPath(entry.StoredPath));
        }

        // Repeated recovery (even if a valid receipt is re-planted) MUST be strictly idempotent!
        if (savedReceipt is not null && receiptState != "receipt-reparse")
            fs.PlantReceiptRaw(receiptPath, savedReceipt);
        var expectedFreed = expectPurged ? origBytes.Length : 0;
        var rec2 = store2.Recover();
        Assert.Equal(0, rec2.CompletedPurges);
        Assert.Equal(0, rec2.Conflicts);
        Assert.Equal(expectedFreed, store2.GetAccounting().FreedNowBytes);
        if (expectedOccupantBytes is not null)
        {
            Assert.Equal(expectedOccupantBytes, fs.ReadRawOrNull(entry.StoredPath));
            Assert.Equal(expectedOccupantId, fs.ReadIdentityRawOrNull(entry.StoredPath));
        }
    }
}
