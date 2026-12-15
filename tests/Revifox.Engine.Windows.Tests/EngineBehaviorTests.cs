using Revifox.Engine.Windows.V1;
using Xunit;

namespace Revifox.Engine.Windows.Tests;

public sealed class EngineBehaviorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-improv-" + Guid.NewGuid().ToString("N"));

    public EngineBehaviorTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void FormatBytes_formats_gibibytes_and_mebibytes_accurately_without_literal_digit_bug()
    {
        // Regression test for confirmed 4.11 GB -> "42 GB" bug caused by ":0.2" custom format string.
        const long fourPointElevenGb = 4_413_078_733L; // 4.11 GiB
        Assert.Equal("4.11 GB", WinUtilTweakEngine.FormatBytes(fourPointElevenGb));

        const long eightyFourPointOneMb = 88_185_241L; // 84.1 MiB
        Assert.Equal("84.1 MB", WinUtilTweakEngine.FormatBytes(eightyFourPointOneMb));

        Assert.Equal("512 B", WinUtilTweakEngine.FormatBytes(512));
        Assert.Equal("1.5 KB", WinUtilTweakEngine.FormatBytes(1536));
    }

    [Fact]
    public void CleanDirectorySafe_skips_locked_files_and_measure_matches_what_is_cleaned()
    {
        var sub = Path.Combine(_dir, "cache");
        Directory.CreateDirectory(sub);
        var f1 = Path.Combine(sub, "a.bin");
        var f2 = Path.Combine(sub, "locked.bin");
        File.WriteAllBytes(f1, new byte[4096]);
        File.WriteAllBytes(f2, new byte[8192]);

        Assert.Equal(12288, LiveWindowsBackend.MeasureDirectoryBytesExact(sub, TimeSpan.Zero));

        // Hold exclusive lock on f2; cleanup must delete f1 and safely skip f2 without throwing.
        using (var fs = new FileStream(f2, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var (freed, deleted, skipped) = LiveWindowsBackend.CleanDirectorySafe(sub, TimeSpan.Zero);
            Assert.Equal(4096, freed);
            Assert.Equal(1, deleted);
            Assert.Equal(1, skipped);
            Assert.False(File.Exists(f1));
            Assert.True(File.Exists(f2));
        }
    }

    [Fact]
    public void CleanDirectorySafe_keeps_files_younger_than_the_minimum_age()
    {
        var sub = Path.Combine(_dir, "aged");
        Directory.CreateDirectory(sub);
        var fresh = Path.Combine(sub, "fresh.tmp");
        var old = Path.Combine(sub, "old.tmp");
        File.WriteAllBytes(fresh, new byte[100]);
        File.WriteAllBytes(old, new byte[200]);
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddHours(-30));
        File.SetCreationTimeUtc(old, DateTime.UtcNow.AddHours(-30));

        Assert.Equal(200, LiveWindowsBackend.MeasureDirectoryBytesExact(sub)); // default is 24 h
        var (freed, deleted, _) = LiveWindowsBackend.CleanDirectorySafe(sub);
        Assert.Equal((200, 1), (freed, deleted));
        Assert.True(File.Exists(fresh));
        Assert.False(File.Exists(old));
    }

    [Fact]
    public void CleanDirectorySafe_never_follows_a_junction_out_of_the_root()
    {
        var outside = Path.Combine(_dir, "outside");
        Directory.CreateDirectory(outside);
        var victim = Path.Combine(outside, "victim.txt");
        File.WriteAllText(victim, "keep me");
        var root = Path.Combine(_dir, "root");
        Directory.CreateDirectory(root);
        var link = Path.Combine(root, "link");
        var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{outside}\"") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        mk.WaitForExit();
        Assert.True(Directory.Exists(link));

        LiveWindowsBackend.CleanDirectorySafe(root, TimeSpan.Zero);

        Assert.True(File.Exists(victim));
        // A junction used as the root itself is refused outright.
        Assert.Equal((0L, 0, 0), LiveWindowsBackend.CleanDirectorySafe(link, TimeSpan.Zero));
        Assert.True(File.Exists(victim));
    }

    [Fact]
    public void DxgiFrameTimeCapture_computes_real_fps_one_percent_low_and_stutter_and_reports_unavailable_when_insufficient()
    {
        // Insufficient frames -> Unavailable (never invented)
        var empty = DxgiFrameTimeCapture.ComputeMetricsFromFrameTimesMs("game.exe", [16.6, 16.6], 1.0);
        Assert.False(empty.IsAvailable);

        // 100 real frames: 98 at 10.0 ms (100 FPS), 2 stutter frames at 40.0 ms (25 FPS)
        var frames = Enumerable.Repeat(10.0, 98).Concat([40.0, 40.0]).ToList();
        var snap = DxgiFrameTimeCapture.ComputeMetricsFromFrameTimesMs("cs2", frames, 1.06);
        Assert.True(snap.IsAvailable);
        Assert.Equal("cs2", snap.ProcessName);
        Assert.Equal(100, snap.FrameCount);
        Assert.Equal(94.3, snap.AverageFps);
        Assert.Equal(25.0, snap.OnePercentLowFps);
        Assert.Equal(10.6, snap.AverageFrameTimeMs);
        Assert.Equal(2.0, snap.StutterPercent);
        Assert.Contains("over 1.1s", snap.StatusNote);
        Assert.DoesNotContain("over 11s", snap.StatusNote);
    }

    [Fact]
    public void PerformanceComparisonCalculator_formats_ram_disk_and_boot_without_literal_digit_bug()
    {
        // Regression tests for confirmed "RAM: 101 GB", "Disk: 3451 GB", and "Boot: 181 s" bugs caused by ":0.1".
        Assert.Equal("9.9 / 15.7 GB (63%)", PerformanceComparisonCalculator.FormatRamOfTotal(9.9, 15.7, 63));
        Assert.Equal("9.9 GB (62%)", PerformanceComparisonCalculator.FormatRam(9.9, 62));
        Assert.Equal("10.0 GB (63%)", PerformanceComparisonCalculator.FormatRam(10.0, 63));
        Assert.Equal("345.2 GB free", PerformanceComparisonCalculator.FormatDiskFree(345.2));
        Assert.Equal("18.4 s", PerformanceComparisonCalculator.FormatSeconds(18.4));
    }

    [Fact]
    public void PerformanceComparisonCalculator_reports_worse_unchanged_informational_and_unavailable_honestly()
    {
        // Regression for reported case: CPU 9% -> 11.1%, RAM 62% -> 63%, Processes 229 -> 235, Boot unchanged, 12.5 MB reclaimed
        var cpuWorse = PerformanceComparisonCalculator.CompareCpu(9.0, 11.1, "Unchanged");
        Assert.Equal("9.0%", cpuWorse.BeforeText);
        Assert.Equal("11.1%", cpuWorse.AfterText);
        Assert.Equal(ComparisonOutcome.Worse, cpuWorse.Outcome);
        Assert.Equal("+2.1%", cpuWorse.ChangeText);

        var cpuImproved = PerformanceComparisonCalculator.CompareCpu(30.0, 15.0, "Unchanged");
        Assert.Equal(ComparisonOutcome.Improved, cpuImproved.Outcome);
        Assert.Contains("-15.0%", cpuImproved.ChangeText);

        var cpuNoise = PerformanceComparisonCalculator.CompareCpu(10.0, 10.8, "Unchanged");
        Assert.Equal(ComparisonOutcome.Unchanged, cpuNoise.Outcome);
        Assert.Equal("Unchanged", cpuNoise.ChangeText);

        var ramNoise = PerformanceComparisonCalculator.CompareRam(9.9, 62, 10.0, 63, "Unchanged");
        Assert.Equal("9.9 GB (62%)", ramNoise.BeforeText);
        Assert.Equal("10.0 GB (63%)", ramNoise.AfterText);
        Assert.Equal(ComparisonOutcome.Unchanged, ramNoise.Outcome);

        var ramWorse = PerformanceComparisonCalculator.CompareRam(9.9, 62, 10.5, 67, "Unchanged");
        Assert.Equal(ComparisonOutcome.Worse, ramWorse.Outcome);

        var ramImproved = PerformanceComparisonCalculator.CompareRam(10.5, 67, 9.0, 57, "Unchanged");
        Assert.Equal(ComparisonOutcome.Improved, ramImproved.Outcome);

        // Process count alone must NEVER be treated as proof of performance improvement
        var procs = PerformanceComparisonCalculator.CompareProcessCount(229, 235, "Unchanged", "Info", "Unavailable");
        Assert.Equal(ComparisonOutcome.Informational, procs.Outcome);
        Assert.Equal("+6 (Info)", procs.ChangeText);
        Assert.DoesNotContain("%", procs.ChangeText);

        var procsSame = PerformanceComparisonCalculator.CompareProcessCount(229, 229, "Unchanged", "Info", "Unavailable");
        Assert.Equal(ComparisonOutcome.Unchanged, procsSame.Outcome);

        // Boot time unchanged & unavailable
        var bootSame = PerformanceComparisonCalculator.CompareBootTime(18.4, 18.4, "Unchanged", "Unavailable");
        Assert.Equal("18.4 s", bootSame.BeforeText);
        Assert.Equal("18.4 s", bootSame.AfterText);
        Assert.Equal(ComparisonOutcome.Unchanged, bootSame.Outcome);

        var bootMissing = PerformanceComparisonCalculator.CompareBootTime(null, null, "Unchanged", "Unavailable");
        Assert.Equal("Unavailable", bootMissing.BeforeText);
        Assert.Equal("Unavailable", bootMissing.AfterText);
        Assert.Equal(ComparisonOutcome.Unavailable, bootMissing.Outcome);

        // Storage recovery separated from performance
        var storage = PerformanceComparisonCalculator.CompareStorageRecovery(345.2, 345.2, 13_107_200, "Unchanged", "reclaimed");
        Assert.Equal("345.2 GB free", storage.BeforeText);
        Assert.Equal("345.2 GB free", storage.AfterText);
        Assert.Equal("+12.5 MB reclaimed", storage.ChangeText);
        Assert.Equal(ComparisonOutcome.Informational, storage.Outcome);
    }

    [Fact]
    public async Task ScanBoostEngine_classifies_operations_accurately_and_warns_for_lghub_prefetch_and_shader_cache()
    {
        var backend = new ClassificationFakeBackend();
        var dbPath = Path.Combine(_dir, "journal.db");
        using var journal = new RevifoxJournalStore(dbPath);
        var engine = new ScanBoostEngine(backend, journal);

        var snap = await engine.ScanAsync(ct: TestContext.Current.CancellationToken);

        var lghub = snap.Issues.Single(i => i.Title.Contains("LGHUB", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(OptimizationCategory.Performance, lghub.Category);
        Assert.Equal(ActionReversibility.Reversible, lghub.Reversibility);
        Assert.Contains("Logitech", lghub.Detail, StringComparison.OrdinalIgnoreCase);

        var idman = snap.Issues.Single(i => i.Title.Contains("IDMan", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(OptimizationCategory.Performance, idman.Category);
        Assert.Equal(ActionReversibility.Reversible, idman.Reversibility);

        var shader = snap.Issues.Single(i => i.ActionId == "scan.cleanup.d3d_cache");
        Assert.Equal(OptimizationCategory.StorageCleanup, shader.Category);
        Assert.Equal(ActionReversibility.NotReversible, shader.Reversibility);
        Assert.Contains("stuttering", shader.Detail, StringComparison.OrdinalIgnoreCase);

        var prefetch = snap.Issues.Single(i => i.ActionId == "scan.cleanup.windows_prefetch");
        Assert.Equal(OptimizationCategory.StorageCleanup, prefetch.Category);
        Assert.Equal(ActionReversibility.NotReversible, prefetch.Reversibility);
        Assert.Contains("Not recommended for routine clearing", prefetch.Detail, StringComparison.OrdinalIgnoreCase);

        var bloat = snap.Issues.First(i => i.AreaId == "bloat");
        Assert.Equal(OptimizationCategory.Debloating, bloat.Category);
        Assert.Equal(ActionReversibility.NotReversible, bloat.Reversibility);
        Assert.Contains("does not automatically increase gaming FPS", bloat.Detail, StringComparison.OrdinalIgnoreCase);

        var ceip = snap.Issues.First(i => i.Title.Contains("CEIP", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(OptimizationCategory.Debloating, ceip.Category);
        Assert.Equal(ActionReversibility.Reversible, ceip.Reversibility);
        Assert.Contains("does not produce meaningful gaming or FPS improvements", ceip.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Persistent_windows_and_gaming_baselines_survive_restart_and_never_silently_overwrite()
    {
        var dbPath = Path.Combine(_dir, "persist-baselines.db");
        var baseline1 = new PersistedWindowsSnapshot(DateTimeOffset.UtcNow.AddHours(-4), 18.0, 10.5, 16.0, 65.6, 120, 22.0, 300.0, 464.7);
        var baseline2 = new PersistedWindowsSnapshot(DateTimeOffset.UtcNow.AddHours(-1), 25.0, 12.0, 16.0, 75.0, 140, 22.0, 300.0, 464.7);
        var afterLater = new PersistedWindowsSnapshot(DateTimeOffset.UtcNow, 11.0, 9.2, 16.0, 57.5, 118, 19.5, 305.4, 464.7);
        var afterDifferentLoad = new PersistedWindowsSnapshot(DateTimeOffset.UtcNow, 11.0, 9.2, 16.0, 57.5, 220, 19.5, 305.4, 464.7);

        var gameBefore = DxgiFrameTimeCapture.ComputeMetricsFromFrameTimesMs("cs2", Enumerable.Repeat(10.0, 60).ToList(), 0.6);

        using (var j1 = new RevifoxJournalStore(dbPath))
        {
            Assert.True(j1.SaveWindowsBaselineIfMissing(baseline1));
            Assert.False(j1.SaveWindowsBaselineIfMissing(baseline2)); // Never silently overwrites existing baseline
            j1.SaveWindowsSnapshot(RevifoxJournalStore.WindowsAfterSlot, afterLater);
            j1.SaveGamingSnapshot(RevifoxJournalStore.GamingBaselineSlot, gameBefore);
        }

        // Reopen journal (simulates app close + Windows restart)
        using (var j2 = new RevifoxJournalStore(dbPath))
        {
            var loadedBase = j2.LoadWindowsSnapshot(RevifoxJournalStore.WindowsBaselineSlot);
            var loadedAfter = j2.LoadWindowsSnapshot(RevifoxJournalStore.WindowsAfterSlot);
            var loadedGame = j2.LoadGamingSnapshot(RevifoxJournalStore.GamingBaselineSlot);

            Assert.NotNull(loadedBase);
            Assert.NotNull(loadedAfter);
            Assert.NotNull(loadedGame);
            Assert.Equal(18.0, loadedBase!.CpuUsagePercent);
            Assert.Equal(11.0, loadedAfter!.CpuUsagePercent);
            Assert.Equal("cs2", loadedGame!.ProcessName);

            var cpuOk = PerformanceComparisonCalculator.CompareCpuWithConditions(loadedBase, loadedAfter, "Unchanged", "Inconclusive");
            Assert.Equal(ComparisonOutcome.Improved, cpuOk.Outcome);

            var cpuInconclusive = PerformanceComparisonCalculator.CompareCpuWithConditions(loadedBase, afterDifferentLoad, "Unchanged", "Inconclusive");
            Assert.Equal(ComparisonOutcome.Inconclusive, cpuInconclusive.Outcome);
        }
    }

    [Fact]
    public void Tweaks_presets_reference_only_approved_catalog_entries_with_strict_hierarchy()
    {
        var allIds = WinUtilTweakCatalog.All.Select(t => t.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);

        Assert.NotEmpty(WinUtilTweakCatalog.MinimalPresetIds);
        Assert.NotEmpty(WinUtilTweakCatalog.StandardPresetIds);
        Assert.NotEmpty(WinUtilTweakCatalog.AdvancedPresetIds);

        Assert.All(WinUtilTweakCatalog.MinimalPresetIds, id => Assert.Contains(id, allIds));
        Assert.All(WinUtilTweakCatalog.StandardPresetIds, id => Assert.Contains(id, allIds));
        Assert.All(WinUtilTweakCatalog.AdvancedPresetIds, id => Assert.Contains(id, allIds));

        Assert.True(WinUtilTweakCatalog.MinimalPresetIds.Count < WinUtilTweakCatalog.StandardPresetIds.Count);
        Assert.True(WinUtilTweakCatalog.StandardPresetIds.Count < WinUtilTweakCatalog.AdvancedPresetIds.Count);
    }

    [Fact]
    public void AppxRemovalCatalog_covers_all_34_apps_across_6_categories_and_protects_core_components()
    {
        Assert.Equal(34, AppxRemovalCatalog.All.Count);
        Assert.Equal(5, AppxRemovalCatalog.All.Count(e => e.Category == AppxRemovalCategory.MicrosoftApps));
        Assert.Equal(2, AppxRemovalCatalog.All.Count(e => e.Category == AppxRemovalCategory.MicrosoftEcosystem));
        Assert.Equal(14, AppxRemovalCatalog.All.Count(e => e.Category == AppxRemovalCategory.UtilitiesProductivity));
        Assert.Equal(5, AppxRemovalCatalog.All.Count(e => e.Category == AppxRemovalCategory.BingWebServices));
        Assert.Equal(2, AppxRemovalCatalog.All.Count(e => e.Category == AppxRemovalCategory.DeveloperTools));
        Assert.Equal(6, AppxRemovalCatalog.All.Count(e => e.Category == AppxRemovalCategory.XboxGaming));

        Assert.True(AppxRemovalCatalog.IsProtectedPackage("Microsoft.WindowsStore"));
        Assert.True(AppxRemovalCatalog.IsProtectedPackage("Microsoft.DesktopAppInstaller"));
        Assert.True(AppxRemovalCatalog.IsProtectedPackage("Microsoft.SecHealthUI"));
        Assert.True(AppxRemovalCatalog.IsProtectedPackage("Microsoft.GamingServices"));

        var backend = new ClassificationFakeBackend();
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "appx-journal.db"));
        var engine = new AppxRemovalEngine(backend, journal);

        var detected = engine.DetectAll();
        Assert.Equal(34, detected.Count);
        Assert.True(detected.Single(s => s.Entry.DisplayName == "Copilot").IsInstalledForUser);

        var startExp = AppxRemovalCatalog.All.Single(e => e.DisplayName == "Start Experiences App");
        Assert.True(startExp.HasInstallSource);
        Assert.Equal("9PC1H9VN18CM", startExp.InstallSourceId);

        var noSource = AppxRemovalCatalog.All.Single(e => e.DisplayName == "Mobile Devices");
        Assert.False(noSource.HasInstallSource);
        var installAttempt = engine.InstallPackage(noSource);
        Assert.False(installAttempt.Succeeded);
        Assert.Equal(AppxOperationOutcome.Unavailable, installAttempt.Outcome);
        Assert.Equal("Reinstallation Unavailable", installAttempt.Message);

        var copilot = AppxRemovalCatalog.All.Single(e => e.DisplayName == "Copilot");
        var removeRes = engine.RemovePackage(copilot);
        Assert.True(removeRes.Succeeded);
    }

    private sealed class ClassificationFakeBackend : INativeWindowsBackend
    {
        public InteractiveUserInfo InteractiveUser => new("TestUser", "S-1-5-21-0-0-0-1001", @"C:\Users\TestUser", false, 1);
        public RegistryValueSnapshot ReadRegistry(string hive, string path, string name) => new(hive, path, name, "DWord", null, false);
        public bool WriteRegistry(string hive, string path, string name, string valueKind, string? value, bool removeValue = false) => true;
        public ServiceStateSnapshot ReadService(string serviceName) => new(serviceName, 2, true);
        public bool SetServiceStartType(string serviceName, int startType, bool stopIfDisabling = false, bool startIfEnabling = false, bool? delayedAutoStart = null) => true;
        public TaskStateSnapshot ReadScheduledTask(string taskPath) => new(taskPath, true, true);
        public bool SetScheduledTaskEnabled(string taskPath, bool enabled) => true;
        public IReadOnlyList<StartupAppInfo> EnumerateStartupApps() =>
        [
            new("HKCU", "LGHUB", @"C:\Program Files\LGHUB\lghub.exe", true, false, "fp-lghub"),
            new("HKCU", "IDMan", @"C:\Program Files (x86)\Internet Download Manager\IDMan.exe", true, false, "fp-idman"),
        ];
        public StartupStateSnapshot ReadStartupState(string scope, string name) => new(scope, name, true, true);
        public bool SetStartupEnabled(string scope, string name, bool enabled) => true;
        public IReadOnlyList<InstalledAppxInfo> EnumerateAppxPackages() =>
        [
            new("Microsoft.Copilot", "Microsoft.Copilot_1.0", "CN=Microsoft"),
        ];
        public bool RemoveAppxPackage(string packageNamePattern) => true;
        public IReadOnlyList<CleanupCategoryInfo> MeasureCleanupCategories() =>
        [
            new("d3d_cache", "DirectX Shader Cache", @"C:\Users\Test\AppData\Local\D3DSCache", 4_413_078_733L),
            new("windows_prefetch", "Windows Prefetch", @"C:\Windows\Prefetch", 64_000_000L),
            new("windows_temp", "Windows Temp", @"C:\Windows\Temp", 12_000_000L),
            new("user_temp", "User Temp", @"C:\Users\Test\AppData\Local\Temp", 24_000_000L),
        ];
        public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanCleanupCategory(string categoryId) => (0, 0, 0);
        public long MeasureSafeTempAndCacheBytes(out IReadOnlyList<(string Label, string Path, long Bytes)> breakdown) { breakdown = []; return 0; }
        public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanSafeTempAndCaches() => (0, 0, 0);
        public (int ExitCode, string StdOut, string StdErr) RunSystemTool(string executableName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default) => (0, "", "");
        public string? ReadWindowsEdition() => "Pro";
        public bool? ReadOptionalFeatureEnabled(string featureName, CancellationToken ct = default) => false;
        public (bool Ok, bool RebootRequired, string Detail) SetOptionalFeatureEnabled(string featureName, bool enable, CancellationToken ct = default) => (true, false, "");
        public IReadOnlyList<RestorePointEntry> ListRestorePoints() => [];
        public RestorePointBatchDecision AttemptCreateRestorePoint(string description, bool enableProtectionIfOff) =>
            new(RestorePointOutcome.Created, true, 1, "Created", "Created", false);
        public bool DeleteRestorePoint(uint sequenceNumber) => true;
        public DiagnosticsSnapshot CollectDiagnostics() => new(9.0, 9.9, 15.7, 63, null, null, "C:\\ 345.2 GB free of 464.7 GB", 345.2, 464.7, "Healthy", 18.4, [], true, "Balanced", 229);
        public void BroadcastSettingsChange() { }
        public void RestartExplorer() { }
    }
}
