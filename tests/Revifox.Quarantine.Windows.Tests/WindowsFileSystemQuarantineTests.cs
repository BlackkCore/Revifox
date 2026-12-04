using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Revifox.Quarantine;
using Revifox.Quarantine.Windows;

namespace Revifox.Quarantine.Windows.Tests;

/// <summary>
/// Non-elevated real-NTFS tests for <see cref="WindowsFileSystem"/> (M6-3 incomplete/gated; spec §17/§21).
/// Covers all kernel-enforced non-overwriting NTFS primitives (handle-bound relative moves, staging, unlinks, receipts,
/// exclusive leases, reparse-point refusal, and mid-flight destination/parent regressions) AND verifies fail-closed refusal
/// of conditional overwrites (<see cref="WindowsFileSystem.WriteAllBytesAtomicConditional"/> with non-null identity and
/// <see cref="WindowsFileSystem.AtomicReplaceIfIdentitiesMatch"/>) while real user-file quarantine stays unavailable.
/// </summary>
public sealed class WindowsFileSystemQuarantineTests : IDisposable
{
    private readonly string _root = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), "revifox-qwin-" + Guid.NewGuid().ToString("N"))).FullName;

    private string WorkDir => Directory.CreateDirectory(Path.Combine(_root, "work")).FullName;

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void Delete_with_receipt_and_peer_verified_delete_work_on_real_NTFS_without_admin()
    {
        var fs = new WindowsFileSystem();
        var src = Path.Combine(WorkDir, "purge-me.bin");
        var peer = Path.Combine(WorkDir, "peer-copy.bin");
        var receiptPath = Path.Combine(WorkDir, "receipts", "entry-1.receipt.json");
        var payload = new byte[4096];
        Random.Shared.NextBytes(payload);
        File.WriteAllBytes(src, payload);

        var srcSnap = fs.StatAndHash(src);
        var copyRes = fs.CopyFileIfSourceIdentityMatches(src, srcSnap.Identity, srcSnap.Sha256Hex, peer);
        Assert.True(copyRes.Succeeded, copyRes.Reason);
        Assert.True(copyRes.CreatedIdentity.IsValid);
        Assert.Equal(srcSnap.Sha256Hex, copyRes.CreatedSha256Hex);

        // Peer-verified delete removes src only when both src and peer match identity + hash.
        var peerDel = fs.DeleteFileIfIdentityAndPeerMatch(
            src, srcSnap.Identity, srcSnap.Sha256Hex,
            peer, copyRes.CreatedIdentity, copyRes.CreatedSha256Hex);
        Assert.True(peerDel.Succeeded, peerDel.Reason);
        Assert.False(File.Exists(src));
        Assert.True(File.Exists(peer));

        // Delete peer with durable DeletionReceipt (written via expectedIdentity: null atomic create-new).
        var purgeRes = fs.DeleteFileWithReceiptIfIdentityMatches(
            peer, copyRes.CreatedIdentity, payload.Length, copyRes.CreatedSha256Hex,
            receiptPath, "entry-1", "tx-1");
        Assert.True(purgeRes.Succeeded, purgeRes.Reason);
        Assert.False(File.Exists(peer));
        Assert.True(fs.TryReadDeletionReceipt(receiptPath, out var receipt));
        Assert.NotNull(receipt);
        Assert.Equal("entry-1", receipt!.EntryId);
        Assert.Equal("tx-1", receipt.TransactionId);
        Assert.Equal(copyRes.CreatedIdentity, receipt.DeletedIdentity);
        Assert.Equal(payload.Length, receipt.VerifiedSizeBytes);
        Assert.Equal(copyRes.CreatedSha256Hex, receipt.VerifiedSha256Hex);

        Assert.True(fs.TryDeleteDeletionReceipt(receiptPath));
        Assert.False(File.Exists(receiptPath));
    }

    [Fact]
    public void Refuses_directory_junction_in_source_and_destination_without_admin()
    {
        var fs = new WindowsFileSystem();
        var realDir = Directory.CreateDirectory(Path.Combine(_root, "real-target")).FullName;
        var insideReal = Path.Combine(realDir, "secret.txt");
        File.WriteAllText(insideReal, "do not touch");

        var junctionDir = Path.Combine(_root, "junction-dir");
        CreateJunction(junctionDir, realDir);

        var viaJunction = Path.Combine(junctionDir, "secret.txt");
        Assert.True(fs.HasReparsePointInPath(viaJunction));
        Assert.False(fs.WriteAllBytesAtomicConditional(Path.Combine(junctionDir, "new.json"), Encoding.UTF8.GetBytes("{}"), null, out _));

        var localSrc = Path.Combine(WorkDir, "local.txt");
        File.WriteAllText(localSrc, "local-data");
        var localSnap = fs.StatAndHash(localSrc);

        Assert.False(fs.AtomicMoveIfIdentityMatches(localSrc, Path.Combine(junctionDir, "escape.txt"), localSnap.Identity, localSnap.Sha256Hex).Succeeded);
        Assert.False(fs.CopyFileIfSourceIdentityMatches(localSrc, localSnap.Identity, localSnap.Sha256Hex, Path.Combine(junctionDir, "escape2.txt")).Succeeded);
        Assert.False(fs.DeleteFileIfIdentityMatches(viaJunction, localSnap.Identity).Succeeded);
        Assert.True(File.Exists(insideReal));
        Assert.True(File.Exists(localSrc));
    }

    [Fact]
    public void Transaction_lease_is_exclusive_across_instances_and_releases_on_dispose()
    {
        var fs = new WindowsFileSystem();
        var lockPath = Path.Combine(_root, "locks", "tx.lock");
        Assert.True(fs.TryAcquireTransactionLease(lockPath, out var lease1));
        Assert.NotNull(lease1);
        Assert.False(fs.TryAcquireTransactionLease(lockPath, out var lease2));
        Assert.Null(lease2);
        lease1!.Dispose();

        Assert.True(fs.TryAcquireTransactionLease(lockPath, out var lease3));
        Assert.NotNull(lease3);
        lease3!.Dispose();
    }

    [Fact]
    public void AtomicMove_refuses_changed_source_file_and_existing_destination_without_mutating_either()
    {
        var fs = new WindowsFileSystem();
        var src = Path.Combine(WorkDir, "move-src.txt");
        var dst = Path.Combine(WorkDir, "move-dst.txt");
        File.WriteAllText(src, "version-1");
        var snap1 = fs.StatAndHash(src);
        Assert.True(snap1.Identity.IsValid);

        // 1. Source replaced with a different file instance -> identity mismatch refused.
        File.Delete(src);
        File.WriteAllText(src, "version-2-replaced");
        var movedSwapped = fs.AtomicMoveIfIdentityMatches(src, dst, snap1.Identity, snap1.Sha256Hex);
        Assert.False(movedSwapped.Succeeded);
        Assert.False(File.Exists(dst));
        Assert.Equal("version-2-replaced", File.ReadAllText(src));

        // 2. Source modified IN-PLACE (same FileId, updated content) -> NTFS USN identity mismatch refused even without hash.
        var snap2 = fs.StatAndHash(src);
        using (var modifyInPlace = new FileStream(src, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            var payload = Encoding.UTF8.GetBytes("version-2-in-place");
            modifyInPlace.Write(payload, 0, payload.Length);
            modifyInPlace.SetLength(payload.Length);
            modifyInPlace.Flush(flushToDisk: true);
        }
        var movedInPlace = fs.AtomicMoveIfIdentityMatches(src, dst, snap2.Identity, expectedSha256Hex: null);
        Assert.False(movedInPlace.Succeeded);
        Assert.False(File.Exists(dst));
        Assert.Equal("version-2-in-place", File.ReadAllText(src));

        // 3. Wrong hash with current identity -> refused.
        var snap2b = fs.StatAndHash(src);
        var movedWrongHash = fs.AtomicMoveIfIdentityMatches(src, dst, snap2b.Identity, snap1.Sha256Hex);
        Assert.False(movedWrongHash.Succeeded);
        Assert.False(File.Exists(dst));

        // 4. Destination already exists -> atomically refused by NTFS without overwriting destination.
        File.WriteAllText(dst, "existing-destination-data");
        var movedToExisting = fs.AtomicMoveIfIdentityMatches(src, dst, snap2b.Identity, snap2b.Sha256Hex);
        Assert.False(movedToExisting.Succeeded);
        Assert.Equal("existing-destination-data", File.ReadAllText(dst));
        Assert.Equal("version-2-in-place", File.ReadAllText(src));

        // 5. Destination missing + matching identity & hash -> handle-bound move succeeds cleanly.
        File.Delete(dst);
        var movedOk = fs.AtomicMoveIfIdentityMatches(src, dst, snap2b.Identity, snap2b.Sha256Hex);
        Assert.True(movedOk.Succeeded, movedOk.Reason);
        Assert.True(movedOk.ResultingIdentity.IsValid);
        Assert.False(File.Exists(src));
        Assert.Equal("version-2-in-place", File.ReadAllText(dst));
    }

    [Fact]
    public void AtomicReplace_always_refuses_fail_closed_preserving_source_and_destination()
    {
        var fs = new WindowsFileSystem();
        var src = Path.Combine(WorkDir, "rep-src.txt");
        var dst = Path.Combine(WorkDir, "rep-dst.txt");
        File.WriteAllText(src, "replacement");
        File.WriteAllText(dst, "existing-precious");
        var srcSnap = fs.StatAndHash(src);
        var dstSnap = fs.StatAndHash(dst);

        var res = fs.AtomicReplaceIfIdentitiesMatch(src, srcSnap.Identity, dst, dstSnap.Identity, srcSnap.Sha256Hex);
        Assert.False(res.Succeeded);
        Assert.Contains("NTFS", res.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("replacement", File.ReadAllText(src));
        Assert.Equal("existing-precious", File.ReadAllText(dst));
    }

    [Fact]
    public void WriteAllBytesAtomicConditional_supports_atomic_create_new_and_refuses_conditional_overwrite_fail_closed()
    {
        var fs = new WindowsFileSystem();
        var parent = Directory.CreateDirectory(Path.Combine(_root, "cas-fail-closed")).FullName;
        var manifest = Path.Combine(parent, "manifest.json");

        // 1. Create-if-missing (expectedIdentity == null) succeeds atomically when absent and fails when already present.
        Assert.True(fs.WriteAllBytesAtomicConditional(manifest, Encoding.UTF8.GetBytes("{\"v\":1}"), null, out var id1));
        Assert.True(id1.IsValid);
        Assert.False(fs.WriteAllBytesAtomicConditional(manifest, Encoding.UTF8.GetBytes("{\"v\":999}"), null, out _));
        Assert.Equal("{\"v\":1}", File.ReadAllText(manifest));

        // 2. Conditional overwrite (expectedIdentity != null) ALWAYS refuses fail-closed on real NTFS
        //    (no check-then-overwrite sequence), preserving existing file untouched and leaving zero temp files.
        Assert.False(fs.WriteAllBytesAtomicConditional(manifest, Encoding.UTF8.GetBytes("{\"v\":2}"), id1, out var outId));
        Assert.False(outId.IsValid);
        Assert.Equal("{\"v\":1}", File.ReadAllText(manifest));
        Assert.DoesNotContain(Directory.GetFiles(parent), f => f.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Manifest_flush_failure_preserves_committed_generation_and_discards_unpublished_file()
    {
        var fs = new WindowsFileSystem();
        var dir = WorkDir;
        var previous = Path.Combine(dir, "manifest.00000000000000000001.json");
        var next = Path.Combine(dir, "manifest.00000000000000000002.json");
        var previousBytes = Encoding.UTF8.GetBytes("committed generation");
        var nextBytes = Encoding.UTF8.GetBytes("next generation");
        Assert.True(fs.WriteAllBytesAtomicConditional(previous, previousBytes, null, out _));
        var flushAttempts = 0;
        var failing = new WindowsFileSystem { FlushFile = _ => FailFlush(ref flushAttempts) };

        Assert.False(failing.WriteAllBytesAtomicConditional(next, nextBytes, null, out var identity));
        Assert.Equal(1, flushAttempts);
        Assert.False(identity.IsValid);
        Assert.Equal(previous, Assert.Single(Directory.GetFiles(dir)));
        Assert.Equal(previousBytes, File.ReadAllBytes(previous));
        Assert.True(fs.WriteAllBytesAtomicConditional(next, nextBytes, null, out _));
        Assert.Equal(nextBytes, File.ReadAllBytes(next));
    }

    [Fact]
    public void Receipt_flush_failure_preserves_payload_and_discards_unpublished_receipt()
    {
        var fs = new WindowsFileSystem();
        var payloadPath = Path.Combine(WorkDir, "payload.bin");
        var receiptDir = Directory.CreateDirectory(Path.Combine(WorkDir, "receipts")).FullName;
        var receiptPath = Path.Combine(receiptDir, "entry-1.receipt.json");
        var payload = Encoding.UTF8.GetBytes("last verified copy");
        File.WriteAllBytes(payloadPath, payload);
        var snap = fs.StatAndHash(payloadPath);
        var flushAttempts = 0;
        var failing = new WindowsFileSystem { FlushFile = _ => FailFlush(ref flushAttempts) };

        var failed = failing.DeleteFileWithReceiptIfIdentityMatches(
            payloadPath, snap.Identity, snap.Length, snap.Sha256Hex, receiptPath, "entry-1", "tx-1");

        Assert.Equal(1, flushAttempts);
        Assert.False(failed.Succeeded);
        Assert.Equal(snap.Identity, fs.StatAndHash(payloadPath).Identity);
        Assert.Equal(payload, File.ReadAllBytes(payloadPath));
        Assert.Empty(Directory.GetFileSystemEntries(receiptDir));

        var retried = fs.DeleteFileWithReceiptIfIdentityMatches(
            payloadPath, snap.Identity, snap.Length, snap.Sha256Hex, receiptPath, "entry-1", "tx-1");
        Assert.True(retried.Succeeded, retried.Reason);
        Assert.False(File.Exists(payloadPath));
        Assert.True(fs.TryReadDeletionReceipt(receiptPath, out var receipt));
        Assert.Equal(snap.Identity, receipt!.DeletedIdentity);
    }

    [Fact]
    public void Copy_flush_failure_preserves_source_and_discards_unpromoted_staging_file()
    {
        var fs = new WindowsFileSystem();
        var src = Path.Combine(WorkDir, "source.bin");
        var dstDir = Directory.CreateDirectory(Path.Combine(WorkDir, "destination")).FullName;
        var dst = Path.Combine(dstDir, "copy.bin");
        var payload = Encoding.UTF8.GetBytes("last verified copy");
        File.WriteAllBytes(src, payload);
        var snap = fs.StatAndHash(src);
        var flushAttempts = 0;
        var failing = new WindowsFileSystem { FlushFile = _ => FailFlush(ref flushAttempts) };

        var failed = failing.CopyFileIfSourceIdentityMatches(src, snap.Identity, snap.Sha256Hex, dst);

        Assert.Equal(1, flushAttempts);
        Assert.False(failed.Succeeded);
        Assert.Contains("Win32 1117", failed.Reason, StringComparison.Ordinal);
        Assert.False(failed.CreatedIdentity.IsValid);
        Assert.Equal(payload, File.ReadAllBytes(src));
        Assert.Empty(Directory.GetFileSystemEntries(dstDir));

        var retried = fs.CopyFileIfSourceIdentityMatches(src, snap.Identity, snap.Sha256Hex, dst);
        Assert.True(retried.Succeeded, retried.Reason);
        Assert.Equal(payload, File.ReadAllBytes(dst));
    }

    [Fact]
    public void Copy_refuses_changed_source_or_existing_destination_and_leaves_no_orphan_staging_files()
    {
        var fs = new WindowsFileSystem();
        var src = Path.Combine(WorkDir, "copy-src.bin");
        var dstDir = Directory.CreateDirectory(Path.Combine(WorkDir, "copy-dst-dir")).FullName;
        var dst = Path.Combine(dstDir, "copy-dst.bin");
        File.WriteAllText(src, "copy-v1");
        var snap = fs.StatAndHash(src);

        // Wrong hash -> refused, no orphan staging files left in dstDir.
        var badHash = fs.CopyFileIfSourceIdentityMatches(src, snap.Identity, new string('0', 64), dst);
        Assert.False(badHash.Succeeded);
        Assert.Empty(Directory.GetFiles(dstDir));

        // Existing destination -> refused, destination preserved, no orphan staging files.
        File.WriteAllText(dst, "keep-dest");
        var exists = fs.CopyFileIfSourceIdentityMatches(src, snap.Identity, snap.Sha256Hex, dst);
        Assert.False(exists.Succeeded);
        Assert.Equal("keep-dest", File.ReadAllText(dst));
        Assert.Single(Directory.GetFiles(dstDir));
    }

    [Fact]
    public void AtomicMove_pins_destination_parent_and_refuses_concurrent_destination_file_between_verification_and_rename()
    {
        var fs = new WindowsFileSystem();
        var src = Path.Combine(WorkDir, "race-move-src.txt");
        var dstParent = Directory.CreateDirectory(Path.Combine(_root, "race-move-dst")).FullName;
        var movedAside = Path.Combine(_root, "race-move-dst-aside");
        var dst = Path.Combine(dstParent, "landed.txt");
        File.WriteAllText(src, "do-not-clobber-dest");
        var snap = fs.StatAndHash(src);

        bool parentRenameBlockedByKernel = false;
        fs.BeforeMutation = stage =>
        {
            if (stage == "move-before-rename")
            {
                try { Directory.Move(dstParent, movedAside); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { parentRenameBlockedByKernel = true; }

                File.WriteAllText(dst, "appeared-mid-flight");
            }
        };

        var res = fs.AtomicMoveIfIdentityMatches(src, dst, snap.Identity, snap.Sha256Hex);
        Assert.True(parentRenameBlockedByKernel);
        Assert.False(res.Succeeded);
        Assert.Equal("appeared-mid-flight", File.ReadAllText(dst));
        Assert.Equal("do-not-clobber-dest", File.ReadAllText(src));
        Assert.False(Directory.Exists(movedAside));
    }

    [Fact]
    public void Copy_staging_pins_destination_parent_and_refuses_concurrent_destination_file_between_stage_and_link()
    {
        var fs = new WindowsFileSystem();
        var src = Path.Combine(WorkDir, "race-copy-src.txt");
        var dstParent = Directory.CreateDirectory(Path.Combine(_root, "race-copy-dst")).FullName;
        var movedAside = Path.Combine(_root, "race-copy-aside");
        var dst = Path.Combine(dstParent, "out.txt");
        File.WriteAllText(src, "stage-payload");
        var snap = fs.StatAndHash(src);

        bool blockedBeforeStage = false;
        bool blockedBeforeLink = false;
        fs.BeforeMutation = stage =>
        {
            if (stage == "copy-before-stage")
            {
                try { Directory.Move(dstParent, movedAside); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { blockedBeforeStage = true; }
            }
            else if (stage == "copy-before-link")
            {
                try { Directory.Move(dstParent, movedAside); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { blockedBeforeLink = true; }

                File.WriteAllText(dst, "concurrent-dest-winner");
            }
        };

        var res = fs.CopyFileIfSourceIdentityMatches(src, snap.Identity, snap.Sha256Hex, dst);
        Assert.True(blockedBeforeStage);
        Assert.True(blockedBeforeLink);
        Assert.False(res.Succeeded);
        Assert.Equal("concurrent-dest-winner", File.ReadAllText(dst));
        Assert.Single(Directory.GetFiles(dstParent));
    }

    [Fact]
    public void Create_new_pins_parent_and_refuses_concurrent_file_appearing_before_link()
    {
        var fs = new WindowsFileSystem();
        var parent = Directory.CreateDirectory(Path.Combine(_root, "race-cas-new")).FullName;
        var movedAside = Path.Combine(_root, "race-cas-new-aside");
        var manifest = Path.Combine(parent, "manifest.json");
        bool parentRenameBlocked = false;

        fs.BeforeMutation = stage =>
        {
            if (stage == "cas-create-before-link")
            {
                try { Directory.Move(parent, movedAside); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { parentRenameBlocked = true; }
                File.WriteAllText(manifest, "{\"v\":\"appeared-first\"}");
            }
        };

        Assert.False(fs.WriteAllBytesAtomicConditional(manifest, Encoding.UTF8.GetBytes("{\"v\":1-loser}"), null, out _));
        Assert.True(parentRenameBlocked);
        Assert.Equal("{\"v\":\"appeared-first\"}", File.ReadAllText(manifest));
        Assert.DoesNotContain(Directory.GetFiles(parent), f => f.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ListEntryNames_lists_direct_entries_without_following_reparse_points_and_refuses_reparse_directory()
    {
        var fs = new WindowsFileSystem();
        var missingDir = Path.Combine(_root, "does-not-exist");
        Assert.Empty(fs.ListEntryNames(missingDir));

        var dir = Directory.CreateDirectory(Path.Combine(_root, "list-dir")).FullName;
        var file = Path.Combine(dir, "manifest.00000000000000000001.json");
        File.WriteAllText(file, "{}");
        var sub = Directory.CreateDirectory(Path.Combine(dir, "items")).FullName;
        var jTarget = Directory.CreateDirectory(Path.Combine(_root, "j-target-list")).FullName;
        var jChild = Path.Combine(dir, "j-child");
        CreateJunction(jChild, jTarget);

        var names = fs.ListEntryNames(dir);
        Assert.Contains("manifest.00000000000000000001.json", names);
        Assert.Contains("items", names);
        Assert.Contains("j-child", names);
        Assert.Equal(3, names.Count);

        // Regular file and reparse-point directory are refused.
        Assert.Throws<IOException>(() => fs.ListEntryNames(file));
        Assert.Throws<IOException>(() => fs.ListEntryNames(jChild));
        Assert.NotNull(sub);
    }

    [Fact]
    public void Elevated_engine_and_ipc_assemblies_never_reference_user_file_quarantine()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);

        // Spec §9/§17, threat model T14: user-file quarantine lives ONLY on the non-elevated App side;
        // elevated engine and IPC projects must NEVER reference Revifox.Quarantine or Revifox.Quarantine.Windows.
        string[] elevatedSideProjects =
        [
            Path.Combine(dir!.FullName, "src", "Revifox.Engine", "Revifox.Engine.csproj"),
            Path.Combine(dir.FullName, "src", "Revifox.Engine.Windows", "Revifox.Engine.Windows.csproj"),
            Path.Combine(dir.FullName, "src", "Revifox.Ipc", "Revifox.Ipc.csproj"),
        ];
        foreach (var proj in elevatedSideProjects)
        {
            var text = File.ReadAllText(proj);
            Assert.DoesNotContain("Revifox.Quarantine", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static bool FailFlush(ref int attempts)
    {
        attempts++;
        Marshal.SetLastPInvokeError(1117); // ERROR_IO_DEVICE
        return false;
    }

    private static void CreateJunction(string linkDir, string targetDir)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("/c");
        psi.ArgumentList.Add("mklink");
        psi.ArgumentList.Add("/J");
        psi.ArgumentList.Add(linkDir);
        psi.ArgumentList.Add(targetDir);
        using var proc = Process.Start(psi)!;
        proc.WaitForExit(10_000);
        Assert.Equal(0, proc.ExitCode);
    }
}
