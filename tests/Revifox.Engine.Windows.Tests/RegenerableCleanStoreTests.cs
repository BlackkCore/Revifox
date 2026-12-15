using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class RegenerableCleanStoreTests
{
    [Fact]
    public void Cat03A_thumbnail_cache_deletes_only_allowlisted_db_files_and_protects_user_files()
    {
        var root = Path.Combine(Path.GetTempPath(), "revifox-cat03a-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var thumb = Path.Combine(root, "thumbcache_256.db");
            var userDoc = Path.Combine(root, "important-notes.txt");
            var subDir = Path.Combine(root, "nested");
            Directory.CreateDirectory(subDir);
            var nestedThumb = Path.Combine(subDir, "thumbcache_96.db");

            File.WriteAllText(thumb, "cache-bytes");
            File.WriteAllText(userDoc, "do-not-delete");
            File.WriteAllText(nestedThumb, "nested-do-not-delete");

            var store = new WindowsRegenerableCleanStore(resolver: _ => root, wuPendingCheck: () => false);
            var res = store.Clean(RegenerableLocation.ThumbnailCache);

            Assert.True(res.Succeeded);
            Assert.Equal(1, res.FilesDeleted);
            Assert.False(File.Exists(thumb));
            Assert.True(File.Exists(userDoc));
            Assert.True(File.Exists(nestedThumb));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Cat03A_enforces_entry_bound_cancellation_locked_partial_outcomes_and_WU_pending_guard()
    {
        var root = Path.Combine(Path.GetTempPath(), "revifox-cat03a-bound-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            for (var i = 0; i < 5; i++)
                File.WriteAllText(Path.Combine(root, $"tmp-{i}.tmp"), "data");

            // 1. WU pending skips WuDownloadCache safely.
            var wuStore = new WindowsRegenerableCleanStore(resolver: _ => root, wuPendingCheck: () => true);
            Assert.False(wuStore.IsAvailable(RegenerableLocation.WuDownloadCache, out var skipReason));
            Assert.Contains("pending", skipReason!, StringComparison.OrdinalIgnoreCase);

            // 2. Cancellation before execution reports honest Partial/Cancelled with zero deletions.
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            var boundedStore = new WindowsRegenerableCleanStore(resolver: _ => root, wuPendingCheck: () => false, maxEntries: 2);
            var cancelled = boundedStore.CleanBounded(RegenerableLocation.TempSystem, cts.Token);
            Assert.True(cancelled.Cancelled);
            Assert.True(cancelled.Partial);
            Assert.Equal(0, cancelled.FilesDeleted);

            // 3. Entry bound stops cleanly at maxEntries and reports LimitReached + Partial.
            var bounded = boundedStore.Clean(RegenerableLocation.TempSystem);
            Assert.True(bounded.Succeeded);
            Assert.True(bounded.LimitReached);
            Assert.True(bounded.Partial);
            Assert.Equal(2, bounded.FilesDeleted);

            // 4. Locked file is skipped honestly without failing remaining files.
            var remaining = Directory.GetFiles(root);
            using var lockStream = new FileStream(remaining[0], FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            var fullStore = new WindowsRegenerableCleanStore(resolver: _ => root, wuPendingCheck: () => false);
            var partial = fullStore.Clean(RegenerableLocation.TempSystem);
            Assert.True(partial.Succeeded);
            Assert.True(partial.Partial);
            Assert.Equal(1, partial.LockedSkipped);
            Assert.Equal(remaining.Length - 1, partial.FilesDeleted);
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Cleanup_refuses_a_directory_junction_and_leaves_files_behind_it_alone()
    {
        var root = Path.Combine(Path.GetTempPath(), "revifox-junction-" + Guid.NewGuid().ToString("N"));
        var clean = Path.Combine(root, "clean");
        var outside = Path.Combine(root, "outside");
        Directory.CreateDirectory(clean);
        Directory.CreateDirectory(outside);
        try
        {
            var junk = Path.Combine(clean, "temp-junk.tmp");
            var sentinel = Path.Combine(outside, "critical.dll");
            File.WriteAllText(junk, "x");
            File.WriteAllText(sentinel, "MUST NEVER BE DELETED");
            using (var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Path.Combine(clean, "evil")}\" \"{outside}\"")
                { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true }))
                p!.WaitForExit(5000);
            Assert.True(Directory.Exists(Path.Combine(clean, "evil")));

            var res = new WindowsRegenerableCleanStore(resolver: _ => clean, wuPendingCheck: () => false).Clean(RegenerableLocation.TempSystem);

            Assert.True(res.Succeeded);
            Assert.True(res.ReparsePointsSkipped >= 1);
            Assert.False(File.Exists(junk));
            Assert.Equal("MUST NEVER BE DELETED", File.ReadAllText(sentinel));
        }
        finally
        {
            try { Directory.Delete(Path.Combine(clean, "evil"), false); } catch { }
            try { Directory.Delete(root, true); } catch { }
        }
    }
}
