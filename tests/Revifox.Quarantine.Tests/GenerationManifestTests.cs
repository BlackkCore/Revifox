using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Revifox.Quarantine;

/// <summary>
/// Focused tests for M6-3 create-new, generation-numbered immutable manifests:
/// monotonic no-pruning generations, create-new-only writes (never overwriting),
/// concurrent writer reload + re-evaluation (both non-conflicting and conflicting),
/// crash recovery across generations, corrupt/gapped/invalid manifest history,
/// and fail-closed preservation of legacy manifest.json and its files.
/// </summary>
public sealed class GenerationManifestTests
{
    private const string Root = @"C:\Users\Demo\AppData\Local\Revifox\Quarantine";
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

    private static (FakeFileSystem Fs, QuarantineStore Store, Func<DateTimeOffset> GetNow, Action<TimeSpan> Advance) Create(
        string prefix = "gen")
    {
        var now = T0;
        var seq = 0;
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

    // ---- 1. Create-new only, monotonic generations, zero automatic pruning ----

    [Fact]
    public void Lifecycle_operations_only_use_create_new_manifests_and_never_prune_generations()
    {
        var inner = new FakeFileSystem()
            .SetFreeBytes("C:", 100L * 1024 * 1024)
            .SetFreeBytes("D:", 100L * 1024 * 1024);
        var createNewOnlyFs = new CreateNewOnlyFileSystem(inner);
        var now = T0;
        var seq = 0;
        var store = new QuarantineStore(
            createNewOnlyFs,
            Root,
            TimeSpan.FromDays(7),
            1024,
            () => now,
            () => $"cn-{++seq:D4}");

        var f1 = @"C:\Users\Demo\Temp\one.tmp";
        var f2 = @"D:\Data\two.tmp";
        var f3 = @"C:\Users\Demo\Temp\three.tmp";
        inner.AddFile(f1, Encoding.UTF8.GetBytes("payload-1"));
        inner.AddFile(f2, Encoding.UTF8.GetBytes("payload-2-cross-volume"));
        inner.AddFile(f3, Encoding.UTF8.GetBytes("payload-3-expiring"));

        var q1 = store.Quarantine(f1);
        Assert.Equal(QuarantineOutcome.Quarantined, q1.Outcome);
        var q2 = store.Quarantine(f2);
        Assert.Equal(QuarantineOutcome.Quarantined, q2.Outcome);
        var q3 = store.Quarantine(f3);
        Assert.Equal(QuarantineOutcome.Quarantined, q3.Outcome);

        var r1 = store.Restore(q1.Entry!.Id);
        Assert.Equal(RestoreOutcome.Restored, r1.Outcome);

        var d2 = store.DeletePermanently(q2.Entry!.Id);
        Assert.Equal(1, d2.PurgedCount);

        now += TimeSpan.FromDays(8);
        var p3 = store.PurgeExpired();
        Assert.Equal(1, p3.PurgedCount);

        var rec = store.Recover();
        Assert.False(rec.ManifestTampered);

        // Zero overwrite calls occurred across the entire lifecycle.
        Assert.Equal(0, createNewOnlyFs.OverwriteAttempts);
        Assert.True(createNewOnlyFs.CreateNewCommits > 0);

        // Every single generation from 1..G_max is preserved on disk (no pruning).
        var maxGen = store.GetCurrentManifestGeneration();
        Assert.Equal(createNewOnlyFs.CreateNewCommits, maxGen);
        for (long g = 1; g <= maxGen; g++)
            Assert.True(inner.FileExistsRaw(store.ManifestPathForGeneration(g)), $"Missing generation {g}.");
    }

    // ---- 2. Concurrent writers: reload latest committed manifest and re-evaluate ----

    [Fact]
    public void Concurrent_writer_winning_generation_causes_loser_to_reload_and_reevaluate_without_losing_updates()
    {
        var (fs, storeA, getNow, _) = Create("writerA");
        var seqB = 0;
        var storeB = new QuarantineStore(
            fs, Root, TimeSpan.FromDays(7), 1024, getNow, () => $"writerB-{++seqB:D4}");

        var fileA = @"C:\Users\Demo\Temp\a.tmp";
        var fileB = @"C:\Users\Demo\Temp\b.tmp";
        fs.AddFile(fileA, Encoding.UTF8.GetBytes("alpha"));
        fs.AddFile(fileB, Encoding.UTF8.GetBytes("bravo"));

        var gen1Path = storeA.ManifestPathForGeneration(1);
        var injected = false;
        QuarantineResult? resB = null;
        fs.OnBeforeOp = (op, detail) =>
        {
            if (!injected && op == FsOp.WriteAllBytesAtomic && string.Equals(detail, gen1Path, StringComparison.OrdinalIgnoreCase))
            {
                injected = true;
                resB = storeB.Quarantine(fileB);
            }
        };

        var resA = storeA.Quarantine(fileA);
        fs.OnBeforeOp = null;

        Assert.True(injected);
        Assert.Equal(QuarantineOutcome.Quarantined, resB!.Outcome);
        Assert.Equal(QuarantineOutcome.Quarantined, resA.Outcome);

        // B won gen 1 (Pending) & gen 2 (Quarantined); A reloaded gen 2 and committed gen 3 (Pending) & gen 4 (Quarantined).
        Assert.Equal(4, storeA.GetCurrentManifestGeneration());
        for (long g = 1; g <= 4; g++)
            Assert.True(fs.FileExistsRaw(storeA.ManifestPathForGeneration(g)));

        var entries = storeA.ListEntries();
        Assert.Equal(2, entries.Count);
        Assert.Contains(entries, e => e.Id == resA.Entry!.Id && e.State == QuarantineState.Quarantined);
        Assert.Contains(entries, e => e.Id == resB.Entry!.Id && e.State == QuarantineState.Quarantined);
    }

    [Fact]
    public void Concurrent_writer_invalidating_precondition_causes_loser_to_abort_on_reevaluation_without_writing_next_generation()
    {
        var (fs2, s1, getNow2, _) = Create("race");
        var s2 = new QuarantineStore(fs2, Root, TimeSpan.FromDays(7), 1024, getNow2, () => "race-other");
        var src = @"C:\Users\Demo\Temp\target.tmp";
        var data = Encoding.UTF8.GetBytes("original-file-bytes");
        fs2.AddFile(src, data);
        var q = s1.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);
        var genBeforeRace = s1.GetCurrentManifestGeneration(); // 2

        // Simulate Writer B winning gen 3 (marking entry as Conflict) right before s1's Restore writes gen 3.
        var nextGenPath = s1.ManifestPathForGeneration(genBeforeRace + 1);
        var raced = false;
        fs2.OnBeforeOp = (op, detail) =>
        {
            if (!raced && op == FsOp.WriteAllBytesAtomic && string.Equals(detail, nextGenPath, StringComparison.OrdinalIgnoreCase))
            {
                raced = true;
                var updatedEntry = q.Entry! with { State = QuarantineState.Conflict, ConflictReason = "concurrent writer transitioned entry" };
                WriteSignedGenerationRaw(fs2, s1, genBeforeRace + 1, permanentlyFreedBytes: 0, [updatedEntry]);
            }
        };

        var restoreRes = s1.Restore(q.Entry!.Id);
        fs2.OnBeforeOp = null;

        Assert.True(raced);
        Assert.Equal(RestoreOutcome.Conflict, restoreRes.Outcome);
        // s1 reloaded gen 3, saw entry was no longer Quarantined, and refused WITHOUT creating gen 4!
        Assert.Equal(genBeforeRace + 1, s2.GetCurrentManifestGeneration());
        Assert.False(fs2.FileExistsRaw(s1.ManifestPathForGeneration(genBeforeRace + 2)));
        Assert.False(fs2.FileExistsRaw(src));
        Assert.Equal(data, fs2.ReadRawOrNull(q.Entry.StoredPath));
    }

    [Fact]
    public void Concurrent_permanent_deletions_preserve_both_freed_byte_increments_on_reload()
    {
        var (fs, storeA, getNow, _) = Create("del");
        var storeB = new QuarantineStore(fs, Root, TimeSpan.FromDays(7), 1024, getNow, () => "del-b");

        var f1 = @"C:\Users\Demo\Temp\f1.tmp";
        var f2 = @"C:\Users\Demo\Temp\f2.tmp";
        fs.AddFile(f1, new byte[100]);
        fs.AddFile(f2, new byte[250]);
        var q1 = storeA.Quarantine(f1);
        var q2 = storeA.Quarantine(f2);
        Assert.Equal(QuarantineOutcome.Quarantined, q1.Outcome);
        Assert.Equal(QuarantineOutcome.Quarantined, q2.Outcome);

        // Quarantine(f1) = gen 1,2; Quarantine(f2) = gen 3,4.
        // DeletePermanently(q1): gen 5 (Purging), then DeleteFileWithReceipt, then gen 6 (Purged).
        // Right before storeA writes gen 6 (finalizing Purged), storeB runs full DeletePermanently(q2)
        // winning gen 6 (Purging q2) & gen 7 (Purged q2, PermanentlyFreedBytes = 250).
        // storeA must reload gen 7, re-evaluate TryFinalizePurgedStrict, and commit gen 8 with PermanentlyFreedBytes = 350!
        var gen6Path = storeA.ManifestPathForGeneration(6);
        var interleaved = false;
        PurgeReport? reportB = null;
        fs.OnBeforeOp = (op, detail) =>
        {
            if (!interleaved && op == FsOp.WriteAllBytesAtomic && string.Equals(detail, gen6Path, StringComparison.OrdinalIgnoreCase))
            {
                interleaved = true;
                reportB = storeB.DeletePermanently(q2.Entry!.Id);
            }
        };

        var reportA = storeA.DeletePermanently(q1.Entry!.Id);
        fs.OnBeforeOp = null;

        Assert.True(interleaved);
        Assert.Equal(1, reportB!.PurgedCount);
        Assert.Equal(1, reportA.PurgedCount);
        Assert.Equal(8, storeA.GetCurrentManifestGeneration());

        var acc = storeA.GetAccounting();
        Assert.Equal(350, acc.FreedNowBytes);
        Assert.Equal(0, acc.AfterQuarantineBytes);
        Assert.Equal(0, acc.ActiveItemCount);
    }

    [Fact]
    public async Task Multiple_store_instances_running_concurrently_produce_contiguous_verified_history()
    {
        var fs = new FakeFileSystem()
            .SetFreeBytes("C:", 100L * 1024 * 1024)
            .SetFreeBytes("D:", 100L * 1024 * 1024);
        var seq = 0;
        var stores = Enumerable.Range(0, 4)
            .Select(i => new QuarantineStore(
                fs, Root, TimeSpan.FromDays(7), 1024, () => T0, () => $"inst{i}-{Interlocked.Increment(ref seq):D4}"))
            .ToArray();

        const int total = 12;
        var files = new string[total];
        for (var i = 0; i < total; i++)
        {
            files[i] = $@"C:\Users\Demo\Temp\multi-{i:D2}.tmp";
            fs.AddFile(files[i], Encoding.UTF8.GetBytes($"multi-payload-{i}"));
        }

        var results = await Task.WhenAll(
            Enumerable.Range(0, total).Select(i => Task.Run(() => stores[i % stores.Length].Quarantine(files[i]))));

        Assert.All(results, r => Assert.Equal(QuarantineOutcome.Quarantined, r.Outcome));
        var entries = stores[0].ListEntries();
        Assert.Equal(total, entries.Count);
        Assert.Equal(total * 2, stores[0].GetCurrentManifestGeneration());
    }

    // ---- 3. Crash recovery across generations ----

    [Fact]
    public void Crash_before_generation_commit_and_stray_temp_file_recover_cleanly_without_reusing_generations()
    {
        var (fs, store, _, _) = Create("crash");
        var f1 = @"C:\Users\Demo\Temp\f1.tmp";
        var f2 = @"C:\Users\Demo\Temp\f2.tmp";
        var b1 = Encoding.UTF8.GetBytes("first-file");
        var b2 = Encoding.UTF8.GetBytes("second-file");
        fs.AddFile(f1, b1);
        fs.AddFile(f2, b2);

        var q1 = store.Quarantine(f1);
        Assert.Equal(QuarantineOutcome.Quarantined, q1.Outcome);
        Assert.Equal(2, store.GetCurrentManifestGeneration());

        // Simulate crash right before creating gen 3 (and leave behind an uncommitted staging temp file in root).
        fs.AddFile(Root + @"\.revifox-new-deadbeef.tmp", Encoding.UTF8.GetBytes("partial garbage"));
        fs.InjectCrashOnNext(FsOp.WriteAllBytesAtomic, "power loss before gen 3 link");
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(f2));

        // Gen 2 remains intact and authoritative; stray temp file does not poison verification.
        Assert.Equal(2, store.GetCurrentManifestGeneration());
        Assert.Single(store.ListEntries());
        Assert.Equal(b2, fs.ReadRawOrNull(f2));

        // Now crash mid-move AFTER gen 3 (Pending) was committed.
        fs.InjectCrashOnNext(FsOp.AtomicMove, "crash after pending gen 3");
        Assert.Throws<SimulatedFsCrash>(() => store.Quarantine(f2));
        Assert.Equal(3, store.GetCurrentManifestGeneration());

        // Recover reverts Pending f2 by advancing to gen 4 (never overwriting or deleting gen 3!).
        var rec = store.Recover();
        Assert.False(rec.ManifestTampered);
        Assert.Equal(1, rec.RevertedMoves);
        Assert.Equal(4, store.GetCurrentManifestGeneration());
        for (long g = 1; g <= 4; g++)
            Assert.True(fs.FileExistsRaw(store.ManifestPathForGeneration(g)));
        Assert.Equal(b2, fs.ReadRawOrNull(f2));
    }

    [Fact]
    public void Crash_after_receipt_backed_permanent_deletion_recovers_via_next_generation_and_credits_bytes()
    {
        var (fs, store, _, _) = Create("purgecrash");
        var src = @"C:\Users\Demo\Temp\purge-me.tmp";
        var data = new byte[4096];
        fs.AddFile(src, data);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        // Crash right after DeleteFileWithReceipt succeeds, before Purged manifest generation is committed.
        fs.OnAfterOp = (op, _) =>
        {
            if (op == FsOp.DeleteFile)
                throw new SimulatedFsCrash("crash between receipt-backed unlink and Purged manifest commit");
        };
        Assert.Throws<SimulatedFsCrash>(() => store.DeletePermanently(q.Entry!.Id));
        fs.OnAfterOp = null;

        Assert.Equal(3, store.GetCurrentManifestGeneration()); // gen 1 Pending, gen 2 Quarantined, gen 3 Purging
        Assert.False(fs.FileExistsRaw(q.Entry!.StoredPath));
        Assert.Equal(0, store.GetAccounting().FreedNowBytes);

        // Recovery validates the durable receipt, advances to gen 4 (Purged), credits 4096 bytes, and removes the receipt.
        var rec = store.Recover();
        Assert.False(rec.ManifestTampered);
        Assert.Equal(1, rec.CompletedPurges);
        Assert.Equal(4, store.GetCurrentManifestGeneration());
        Assert.Equal(4096, store.GetAccounting().FreedNowBytes);
    }

    // ---- 4. Corrupt manifest history, unexplained gaps, invalid generations ----

    [Fact]
    public void Tampering_earlier_generation_in_history_fails_closed_even_when_latest_generation_is_intact()
    {
        var (fs, store, _, _) = Create("hist");
        var src = @"C:\Users\Demo\Temp\a.tmp";
        fs.AddFile(src, Encoding.UTF8.GetBytes("abc"));
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);
        Assert.Equal(2, store.GetCurrentManifestGeneration());

        // Corrupt generation 1 while leaving generation 2 completely untouched.
        var gen1Path = store.ManifestPathForGeneration(1);
        var raw1 = Encoding.UTF8.GetString(fs.ReadRawOrNull(gen1Path)!);
        fs.TamperRawFile(gen1Path, Encoding.UTF8.GetBytes(raw1.Replace("a.tmp", "x.tmp", StringComparison.Ordinal)));

        AssertAllOperationsFailClosed(store, q.Entry!.Id);
    }

    [Fact]
    public void Unexplained_middle_gap_in_generation_history_fails_closed()
    {
        var (fs, store, _, _) = Create("gap");
        var f1 = @"C:\Users\Demo\Temp\f1.tmp";
        var f2 = @"C:\Users\Demo\Temp\f2.tmp";
        fs.AddFile(f1, Encoding.UTF8.GetBytes("one"));
        fs.AddFile(f2, Encoding.UTF8.GetBytes("two"));
        var q1 = store.Quarantine(f1);
        var q2 = store.Quarantine(f2);
        Assert.Equal(QuarantineOutcome.Quarantined, q1.Outcome);
        Assert.Equal(QuarantineOutcome.Quarantined, q2.Outcome);
        Assert.Equal(4, store.GetCurrentManifestGeneration());

        // Delete generation 2 leaving 1, 3, 4.
        fs.RemoveFileRaw(store.ManifestPathForGeneration(2));

        AssertAllOperationsFailClosed(store, q1.Entry!.Id);
    }

    [Fact]
    public void Missing_initial_generation_one_fails_closed()
    {
        var (fs, store, _, _) = Create("noone");
        var src = @"C:\Users\Demo\Temp\f1.tmp";
        fs.AddFile(src, Encoding.UTF8.GetBytes("one"));
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        // Delete generation 1 leaving only generation 2.
        fs.RemoveFileRaw(store.ManifestPathForGeneration(1));

        AssertAllOperationsFailClosed(store, q.Entry!.Id);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void History_regression_fails_closed_after_commit_or_verified_read(bool removeAllGenerations)
    {
        var (fs, writer, _, _) = Create("regression");
        var src = @"C:\Users\Demo\Temp\a.tmp";
        var other = @"C:\Users\Demo\Temp\other.tmp";
        var payload = Encoding.UTF8.GetBytes("quarantined payload");
        var otherPayload = Encoding.UTF8.GetBytes("fresh source");
        fs.AddFile(src, payload);
        fs.AddFile(other, otherPayload);
        var q = writer.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);
        var entry = Assert.IsType<QuarantineEntry>(q.Entry);

        var observer = new QuarantineStore(fs, Root);
        Assert.Equal(2, observer.GetCurrentManifestGeneration());
        var firstPath = writer.ManifestPathForGeneration(1);
        var latestPath = writer.ManifestPathForGeneration(2);
        var firstBytes = fs.ReadRawOrNull(firstPath);
        fs.RemoveFileRaw(latestPath);
        if (removeAllGenerations)
            fs.RemoveFileRaw(firstPath);

        AssertAllOperationsFailClosed(writer, entry.Id);
        AssertAllOperationsFailClosed(observer, entry.Id);
        Assert.Equal(latestPath, writer.ManifestPath);
        Assert.Equal(latestPath, observer.ManifestPath);
        Assert.False(fs.FileExistsRaw(latestPath));
        Assert.Equal(removeAllGenerations ? null : firstBytes, fs.ReadRawOrNull(firstPath));
        Assert.Equal(payload, fs.ReadRawOrNull(entry.StoredPath));
        Assert.Equal(otherPayload, fs.ReadRawOrNull(other));
    }

    [Theory]
    [InlineData("manifest.00000000000000000000.json")]
    [InlineData("manifest.1.json")]
    [InlineData("manifest.bad.json")]
    [InlineData("manifest.99999999999999999999.json")]
    [InlineData("manifest.00000000000000000001.json.bak")]
    [InlineData("MANIFEST.00000000000000000001.JSON")]
    [InlineData("manifest-extra.json")]
    public void Invalid_manifest_generation_filename_fails_closed(string badName)
    {
        var (fs, store, _, _) = Create("badname");
        fs.AddFile(Root + @"\" + badName, Encoding.UTF8.GetBytes("{}"));

        Assert.Throws<ManifestTamperedException>(() => store.ListEntries());
        Assert.Equal(QuarantineOutcome.RefusedManifestTampered, store.Quarantine(@"C:\Users\Demo\Temp\x.tmp").Outcome);
        Assert.True(store.Recover().ManifestTampered);
    }

    [Fact]
    public void Swapped_or_mismatched_payload_generation_fails_closed_even_with_valid_sha256()
    {
        var (fs, store, _, _) = Create("swap");
        var src = @"C:\Users\Demo\Temp\a.tmp";
        fs.AddFile(src, Encoding.UTF8.GetBytes("abc"));
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        // Copy genuine gen 1 bytes (valid SHA-256, but Payload.Generation == 1) into gen 2 path.
        var gen1Bytes = fs.ReadRawOrNull(store.ManifestPathForGeneration(1))!;
        fs.TamperRawFile(store.ManifestPathForGeneration(2), gen1Bytes);

        AssertAllOperationsFailClosed(store, q.Entry!.Id);
    }

    [Fact]
    public void Regressed_permanently_freed_bytes_between_generations_fails_closed()
    {
        var (fs, store, _, _) = Create("regress");
        var src = @"C:\Users\Demo\Temp\a.tmp";
        fs.AddFile(src, new byte[512]);
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);
        var del = store.DeletePermanently(q.Entry!.Id);
        Assert.Equal(1, del.PurgedCount);
        var maxGen = store.GetCurrentManifestGeneration(); // 4, PermanentlyFreedBytes = 512

        // Append gen 5 with valid SHA-256 and Payload.Generation == 5, but PermanentlyFreedBytes regressed to 0.
        WriteSignedGenerationRaw(fs, store, maxGen + 1, permanentlyFreedBytes: 0, store.ListEntries());

        AssertAllOperationsFailClosed(store, q.Entry.Id);
    }

    [Fact]
    public void Reparse_point_or_directory_at_manifest_generation_path_fails_closed()
    {
        var (fs1, store1, _, _) = Create("rp");
        fs1.AddReparsePoint(store1.ManifestPathForGeneration(1), @"C:\Windows\System32");
        Assert.Throws<ManifestTamperedException>(() => store1.ListEntries());
        Assert.Equal(QuarantineOutcome.RefusedManifestTampered, store1.Quarantine(@"C:\Users\Demo\Temp\a.tmp").Outcome);

        var (fs2, store2, _, _) = Create("dir");
        fs2.AddDirectory(store2.ManifestPathForGeneration(1));
        Assert.Throws<ManifestTamperedException>(() => store2.ListEntries());
        Assert.Equal(QuarantineOutcome.RefusedManifestTampered, store2.Quarantine(@"C:\Users\Demo\Temp\a.tmp").Outcome);
    }

    // ---- 5. Legacy manifest.json preservation ----

    [Fact]
    public void Existing_legacy_manifest_json_and_its_files_are_preserved_untouched_across_all_operations()
    {
        var (fs, store, _, _) = Create("legacy");
        var legacyManifestBytes = Encoding.UTF8.GetBytes("{\"payload\":{\"schemaVersion\":1,\"permanentlyFreedBytes\":0,\"entries\":[]},\"integrityHash\":\"legacy\"}");
        var legacyItemPath = Root + @"\items\legacy-0001.bin";
        var legacyItemBytes = Encoding.UTF8.GetBytes("precious-legacy-quarantined-file");
        var newSourcePath = @"C:\Users\Demo\Temp\new-file.tmp";
        var newSourceBytes = Encoding.UTF8.GetBytes("new-user-file");

        fs.AddFile(store.LegacyManifestPath, legacyManifestBytes);
        fs.AddFile(legacyItemPath, legacyItemBytes);
        fs.AddFile(newSourcePath, newSourceBytes);

        // Every single operation must fail closed.
        Assert.Equal(QuarantineOutcome.RefusedManifestTampered, store.Quarantine(newSourcePath).Outcome);
        Assert.Equal(RestoreOutcome.RefusedManifestTampered, store.Restore("legacy-0001").Outcome);
        Assert.True(store.Recover().ManifestTampered);
        Assert.True(store.PurgeExpired().ManifestTampered);
        Assert.True(store.DeletePermanently("legacy-0001").ManifestTampered);
        Assert.Throws<ManifestTamperedException>(() => store.ListEntries());
        Assert.Throws<ManifestTamperedException>(() => store.GetAccounting());
        Assert.Throws<ManifestTamperedException>(() => store.GetCurrentManifestGeneration());

        // Legacy manifest, legacy quarantined file, and new source file are all preserved byte-for-byte untouched.
        Assert.Equal(legacyManifestBytes, fs.ReadRawOrNull(store.LegacyManifestPath));
        Assert.Equal(legacyItemBytes, fs.ReadRawOrNull(legacyItemPath));
        Assert.Equal(newSourceBytes, fs.ReadRawOrNull(newSourcePath));
        // Zero new generation files were created.
        Assert.False(fs.FileExistsRaw(store.ManifestPathForGeneration(1)));
    }

    [Fact]
    public void Legacy_manifest_json_alongside_generation_files_also_refuses_and_preserves_everything()
    {
        var (fs, store, _, _) = Create("mixed");
        var src = @"C:\Users\Demo\Temp\a.tmp";
        fs.AddFile(src, Encoding.UTF8.GetBytes("abc"));
        var q = store.Quarantine(src);
        Assert.Equal(QuarantineOutcome.Quarantined, q.Outcome);

        var legacyBytes = Encoding.UTF8.GetBytes("{\"legacy\":true}");
        fs.AddFile(store.LegacyManifestPath, legacyBytes);

        AssertAllOperationsFailClosed(store, q.Entry!.Id);
        Assert.Equal(legacyBytes, fs.ReadRawOrNull(store.LegacyManifestPath));
        Assert.True(fs.FileExistsRaw(store.ManifestPathForGeneration(1)));
        Assert.True(fs.FileExistsRaw(store.ManifestPathForGeneration(2)));
        Assert.True(fs.FileExistsRaw(q.Entry.StoredPath));
    }

    // ---- Helpers ----

    private static void AssertAllOperationsFailClosed(QuarantineStore store, string existingId)
    {
        Assert.Equal(QuarantineOutcome.RefusedManifestTampered, store.Quarantine(@"C:\Users\Demo\Temp\other.tmp").Outcome);
        Assert.Equal(RestoreOutcome.RefusedManifestTampered, store.Restore(existingId).Outcome);
        Assert.True(store.Recover().ManifestTampered);
        Assert.True(store.PurgeExpired().ManifestTampered);
        Assert.True(store.DeletePermanently(existingId).ManifestTampered);
        Assert.Throws<ManifestTamperedException>(() => store.ListEntries());
        Assert.Throws<ManifestTamperedException>(() => store.GetAccounting());
        Assert.Throws<ManifestTamperedException>(() => store.GetCurrentManifestGeneration());
    }

    private static void WriteSignedGenerationRaw(
        FakeFileSystem fs,
        QuarantineStore store,
        long generation,
        long permanentlyFreedBytes,
        IReadOnlyList<QuarantineEntry> entries)
    {
        var payload = new QuarantineManifestPayload(
            QuarantineStore.CurrentSchemaVersion,
            generation,
            permanentlyFreedBytes,
            entries);
        var canonical = JsonSerializer.SerializeToUtf8Bytes(payload, QuarantineJsonContext.Default.QuarantineManifestPayload);
        var hash = Convert.ToHexStringLower(SHA256.HashData(canonical));
        var envelope = new QuarantineManifestEnvelope(payload, hash);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(envelope, QuarantineJsonContext.Default.QuarantineManifestEnvelope);
        fs.AddFile(store.ManifestPathForGeneration(generation), bytes);
    }

    /// <summary>
    /// Wrapper mirroring <c>WindowsFileSystem</c>'s create-new-only manifest contract:
    /// refuses any call to <see cref="WriteAllBytesAtomicConditional"/> with non-null <c>expectedIdentity</c>.
    /// </summary>
    private sealed class CreateNewOnlyFileSystem(IFileSystem inner) : IFileSystem
    {
        public int CreateNewCommits { get; private set; }
        public int OverwriteAttempts { get; private set; }

        public string NormalizePath(string path) => inner.NormalizePath(path);
        public string GetVolumeId(string path) => inner.GetVolumeId(path);
        public FsEntryInfo Stat(string path) => inner.Stat(path);
        public bool HasReparsePointInPath(string path) => inner.HasReparsePointInPath(path);
        public long GetAvailableFreeBytes(string path) => inner.GetAvailableFreeBytes(path);
        public void EnsureDirectory(string path) => inner.EnsureDirectory(path);
        public IReadOnlyList<string> ListEntryNames(string directoryPath) => inner.ListEntryNames(directoryPath);
        public FileSnapshot StatAndHash(string path) => inner.StatAndHash(path);
        public bool TryReadAllBytesWithIdentity(string path, out byte[] data, out FileIdentity identity) =>
            inner.TryReadAllBytesWithIdentity(path, out data, out identity);

        public bool WriteAllBytesAtomicConditional(string path, byte[] data, FileIdentity? expectedIdentity, out FileIdentity newIdentity)
        {
            if (expectedIdentity is not null)
            {
                OverwriteAttempts++;
                newIdentity = default;
                return false;
            }

            var ok = inner.WriteAllBytesAtomicConditional(path, data, null, out newIdentity);
            if (ok) CreateNewCommits++;
            return ok;
        }

        public ConditionalFsResult AtomicMoveIfIdentityMatches(string sourcePath, string destPath, FileIdentity expectedSource, string? expectedSha256Hex = null) =>
            inner.AtomicMoveIfIdentityMatches(sourcePath, destPath, expectedSource, expectedSha256Hex);
        public ConditionalFsResult AtomicReplaceIfIdentitiesMatch(string sourcePath, FileIdentity expectedSource, string destPath, FileIdentity expectedDest, string? expectedSourceSha256Hex = null) =>
            inner.AtomicReplaceIfIdentitiesMatch(sourcePath, expectedSource, destPath, expectedDest, expectedSourceSha256Hex);
        public CopyFileResult CopyFileIfSourceIdentityMatches(string sourcePath, FileIdentity expectedSource, string expectedSha256Hex, string destPath) =>
            inner.CopyFileIfSourceIdentityMatches(sourcePath, expectedSource, expectedSha256Hex, destPath);
        public ConditionalFsResult DeleteFileIfIdentityMatches(string path, FileIdentity expectedIdentity, string? expectedSha256Hex = null) =>
            inner.DeleteFileIfIdentityMatches(path, expectedIdentity, expectedSha256Hex);
        public ConditionalFsResult DeleteFileWithReceiptIfIdentityMatches(string path, FileIdentity expectedIdentity, long expectedSizeBytes, string expectedSha256Hex, string receiptPath, string entryId, string transactionId) =>
            inner.DeleteFileWithReceiptIfIdentityMatches(path, expectedIdentity, expectedSizeBytes, expectedSha256Hex, receiptPath, entryId, transactionId);
        public bool TryReadDeletionReceipt(string receiptPath, out DeletionReceipt? receipt) =>
            inner.TryReadDeletionReceipt(receiptPath, out receipt);
        public bool TryDeleteDeletionReceipt(string receiptPath) => inner.TryDeleteDeletionReceipt(receiptPath);
        public bool TryAcquireTransactionLease(string lockPath, out IDisposable? lease) =>
            inner.TryAcquireTransactionLease(lockPath, out lease);
        public ConditionalFsResult DeleteFileIfIdentityAndPeerMatch(string deletePath, FileIdentity expectedDeleteIdentity, string? expectedDeleteSha256Hex, string peerPath, FileIdentity expectedPeerIdentity, string expectedPeerSha256Hex) =>
            inner.DeleteFileIfIdentityAndPeerMatch(deletePath, expectedDeleteIdentity, expectedDeleteSha256Hex, peerPath, expectedPeerIdentity, expectedPeerSha256Hex);
    }
}
