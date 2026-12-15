using System.Globalization;
using Revifox.Engine.Windows.V1;
using Xunit;

namespace Revifox.Engine.Windows.Tests;

public sealed class EngineRegressionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-qa-reg-" + Guid.NewGuid().ToString("N"));

    public EngineRegressionTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void StickyKeys_tweak_uses_REG_SZ_String_instead_of_DWord()
    {
        var sticky = WinUtilTweakCatalog.FindById("WPFToggleStickyKeys")!;
        Assert.Single(sticky.Registry);
        Assert.Equal("String", sticky.Registry[0].ValueKind);
    }

    [Fact]
    public void WindowsAI_tweak_snapshots_WSAIFabricSvc_for_undo()
    {
        var ai = WinUtilTweakCatalog.FindById("WPFTweaksWindowsAI")!;
        Assert.Contains(ai.Services, s => s.ServiceName.Equals("WSAIFabricSvc", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void IsTaskXmlDisabled_is_locale_independent_and_ignores_comments()
    {
        const string enabledWithComment = """
            <?xml version="1.0" encoding="UTF-16"?>
            <Task><RegistrationInfo><Description>Disabled by default on legacy systems</Description></RegistrationInfo>
            <Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries></Settings></Task>
            """;
        const string disabledXml = """
            <?xml version="1.0" encoding="UTF-16"?>
            <Task><Settings><Enabled>false</Enabled></Settings></Task>
            """;

        Assert.False(LiveWindowsBackend.IsTaskXmlDisabled(enabledWithComment));
        Assert.True(LiveWindowsBackend.IsTaskXmlDisabled(disabledXml));
    }

    [Fact]
    public void BitLocker_apply_reports_failure_when_off_fails_even_if_status_succeeded_and_undo_does_not_fake_success()
    {
        var backend = new ScriptableBackend
        {
            ToolHandler = (exe, args) =>
            {
                if (exe == "manage-bde.exe" && args.Contains("-status")) return (0, "Conversion Status: Fully Encrypted", "");
                if (exe == "manage-bde.exe" && args.Contains("-off")) return (1, "", "Access denied");
                return (0, "", "");
            }
        };
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "bl1.db"));
        var engine = new WinUtilTweakEngine(backend, journal);
        var bitlocker = WinUtilTweakCatalog.FindById("WPFTweaksDisableBitLocker")!;

        var failRes = engine.ApplyTweak(bitlocker);
        Assert.False(failRes.Succeeded);
        Assert.Equal(ActionRecordState.Failed, failRes.State);

        // When apply succeeds, Undo must NOT silently claim BitLocker was re-enabled.
        backend.ToolHandler = (exe, args) =>
        {
            if (exe == "manage-bde.exe" && args.Contains("-status")) return (0, "Conversion Status: Fully Encrypted", "");
            return (0, "Decryption started", "");
        };
        var okRes = engine.ApplyTweak(bitlocker);
        Assert.True(okRes.Succeeded);
        var undoRes = engine.UndoAction("tweak.WPFTweaksDisableBitLocker");
        Assert.False(undoRes.Restored);
        Assert.Equal(ActionRecordState.Failed, undoRes.NewState);
    }

    [Fact]
    public void Undo_does_not_silently_report_success_when_restoration_tool_fails()
    {
        var failUndo = false;
        var backend = new ScriptableBackend
        {
            ToolHandler = (exe, args) =>
            {
                if (exe == "powercfg.exe" && args.Contains("on") && failUndo)
                    return (5, "", "Access is denied");
                return (0, "", "");
            }
        };
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "hiber.db"));
        var engine = new WinUtilTweakEngine(backend, journal);
        var hiber = WinUtilTweakCatalog.FindById("WPFTweaksHiber")!;

        Assert.True(engine.ApplyTweak(hiber).Succeeded);

        failUndo = true;
        var undo = engine.UndoAction("tweak.WPFTweaksHiber");
        Assert.False(undo.Restored);
        Assert.Equal(ActionRecordState.Failed, undo.NewState);
        Assert.Contains("Restoring hibernation", undo.Message);
    }

    [Fact]
    public void RemoveEdge_undo_invokes_winget_reinstall_and_reports_honest_failure()
    {
        var wingetCalled = false;
        var backend = new ScriptableBackend
        {
            ToolHandler = (exe, args) =>
            {
                if (exe == "winget.exe" && args.Contains("Microsoft.Edge"))
                {
                    wingetCalled = true;
                    return (1, "", "Network unavailable");
                }
                return (0, "", "");
            }
        };
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "edge.db"));
        var engine = new WinUtilTweakEngine(backend, journal);
        var edge = WinUtilTweakCatalog.FindById("WPFTweaksRemoveEdge")!;

        Assert.True(engine.ApplyTweak(edge).Succeeded);
        var undo = engine.UndoAction("tweak.WPFTweaksRemoveEdge");
        Assert.True(wingetCalled);
        Assert.False(undo.Restored);
        Assert.Equal(ActionRecordState.Failed, undo.NewState);
    }

    [Fact]
    public void DetectIsApplied_returns_false_when_all_target_services_are_absent()
    {
        var backend = new ScriptableBackend { ServiceExists = false };
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "svc.db"));
        var engine = new WinUtilTweakEngine(backend, journal);

        var searchIdx = WinUtilTweakCatalog.FindById("WPFTweaksDisableSearchIndexing")!;
        Assert.False(engine.DetectIsApplied(searchIdx));
    }

    [Fact]
    public async Task ScanBoostEngine_rolls_back_partial_registry_writes_on_failure_and_formats_invariantly_under_fa_IR()
    {
        var prevCulture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("fa-IR");
            var backend = new ScriptableBackend();
            backend.WriteRegistry("HKCU", @"System\GameConfigStore", "GameDVR_Enabled", "DWord", "1");
            backend.WriteRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", "DWord", "1");
            backend.FailRegistryName = "AllowGameDVR"; // 3rd write fails

            using var journal = new RevifoxJournalStore(Path.Combine(_dir, "rollback.db"));
            var scanner = new ScanBoostEngine(backend, journal);

            var snap = await scanner.ScanAsync(ct: TestContext.Current.CancellationToken);
            var diagArea = snap.ScannedAreas.Single(a => a.AreaId == "diagnostics");
            Assert.Contains("9.9/15.7 GB", diagArea.Summary); // Western decimal '.', never Persian '/'

            var report = await scanner.ApplyChangesAsync(snap, ct: TestContext.Current.CancellationToken,
                selectedActionIds: new HashSet<string> { "scan.gaming.gamedvr" });

            Assert.Equal(1, report.FailedCount);
            Assert.Equal(0, report.SucceededCount);
            // Rolled back to original pre-apply values so no partial unjournaled writes remain!
            Assert.Equal("1", backend.ReadRegistry("HKCU", @"System\GameConfigStore", "GameDVR_Enabled").Value);
            Assert.Equal("1", backend.ReadRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled").Value);
            Assert.Null(journal.GetAction("scan.gaming.gamedvr"));
        }
        finally
        {
            CultureInfo.CurrentCulture = prevCulture;
        }
    }

    [Fact]
    public async Task ConfigUpdatesEngine_windowsupdate_repair_is_safe_in_non_live_backend_and_core_service_failure_fails_profile()
    {
        var backend = new ScriptableBackend { FailServiceName = "wuauserv" };
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "cfg.db"));
        var cfg = new ConfigUpdatesEngine(backend, journal);

        var (ok, _, msg) = await cfg.RunRepairAsync("windowsupdate", ct: TestContext.Current.CancellationToken);
        Assert.True(ok);
        Assert.Contains("simulated", msg, StringComparison.OrdinalIgnoreCase);

        var profRes = cfg.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.DisableUpdates);
        Assert.False(profRes.Succeeded);
        Assert.Equal(ActionRecordState.Failed, profRes.State);
    }

    [Fact]
    public void ConfigUpdatesEngine_preserves_Windows11_bits_auto_start_across_profile_switches_and_undoes_without_false_conflict()
    {
        var backend = new ScriptableBackend();
        backend.SetServiceStartType("bits", 2); // Windows 11 native Auto (Delayed Start)
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "bits.db"));
        var cfg = new ConfigUpdatesEngine(backend, journal);
        var tweaks = new WinUtilTweakEngine(backend, journal);

        Assert.True(cfg.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.RecommendedStable).Succeeded);
        Assert.Equal(2, backend.ReadService("bits").StartType);

        Assert.True(cfg.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.DisableUpdates).Succeeded);
        Assert.Equal(4, backend.ReadService("bits").StartType);

        Assert.True(cfg.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.WindowsDefault).Succeeded);
        Assert.Equal(2, backend.ReadService("bits").StartType); // restored to true original 2, not downgraded to 3

        var undo = tweaks.UndoAction("config.updateprofile");
        Assert.True(undo.Restored);
        Assert.False(undo.ConflictDetected);
        Assert.Equal(2, backend.ReadService("bits").StartType);

        // Even when bits starts at Manual (3) and Windows SCM bumps it to Auto Delayed (2) after WindowsDefault,
        // Undo must not falsely flag a conflict; conversely, an external disable (4) MUST still flag a conflict.
        var backend2 = new ScriptableBackend();
        backend2.SetServiceStartType("bits", 3);
        using var journal2 = new RevifoxJournalStore(Path.Combine(_dir, "bits2.db"));
        var cfg2 = new ConfigUpdatesEngine(backend2, journal2);
        var tweaks2 = new WinUtilTweakEngine(backend2, journal2);
        Assert.True(cfg2.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.WindowsDefault).Succeeded);
        backend2.SetServiceStartType("bits", 2); // Windows SCM transition 3 -> 2
        var undo2 = tweaks2.UndoAction("config.updateprofile");
        Assert.True(undo2.Restored);
        Assert.False(undo2.ConflictDetected);

        Assert.True(cfg2.ApplyWindowsUpdateProfile(WindowsUpdateProfileId.WindowsDefault).Succeeded);
        backend2.SetServiceStartType("bits", 4); // Real external user disable -> MUST conflict!
        var undo3 = tweaks2.UndoAction("config.updateprofile");
        Assert.False(undo3.Restored);
        Assert.True(undo3.ConflictDetected);
        Assert.Equal(4, backend2.ReadService("bits").StartType);
    }

    [Fact]
    public void AppxRemovalCatalog_all_34_entries_have_verified_sources_or_explicit_unavailable_state()
    {
        Assert.Equal(34, AppxRemovalCatalog.All.Count);
        Assert.Equal(6, AppxRemovalCatalog.All.Select(e => e.Category).Distinct().Count());

        var solitaire = AppxRemovalCatalog.All.Single(e => e.Id == "appx.solitaire");
        Assert.Equal("9WZDNCRFHWD2", solitaire.EffectiveStoreProductId);
        Assert.Equal("ms-windows-store://pdp/?productid=9WZDNCRFHWD2", solitaire.StoreUri);

        var startExp = AppxRemovalCatalog.All.Single(e => e.Id == "appx.startexperiences");
        Assert.Equal("9PC1H9VN18CM", startExp.InstallSourceId);
        Assert.Equal("msstore", startExp.InstallSourceName);

        var teams = AppxRemovalCatalog.All.Single(e => e.Id == "appx.teams");
        Assert.Equal("Microsoft.Teams", teams.InstallSourceId);
        Assert.Equal("winget", teams.InstallSourceName);
        Assert.Equal("ms-windows-store://pdp/?productid=XP8BT8DW290MPQ", teams.StoreUri);

        foreach (var unavailableId in new[] { "appx.devhome", "appx.mobiledevices", "appx.xboxspeech", "appx.xboxtcui" })
        {
            var e = AppxRemovalCatalog.All.Single(x => x.Id == unavailableId);
            Assert.False(e.HasInstallSource);
            Assert.Null(e.StoreUri);
        }

        // Every Store URI in the catalog must strictly use the official ms-windows-store product URI format.
        Assert.All(AppxRemovalCatalog.All.Where(e => e.StoreUri is not null), e =>
            Assert.StartsWith("ms-windows-store://pdp/?productid=", e.StoreUri!, StringComparison.Ordinal));
    }

    [Fact]
    public void AppxRemovalEngine_prechecks_WinGet_availability_and_uses_interactive_winget_delegate()
    {
        var calls = new List<string>();
        var backend = new ScriptableBackend();
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "appx.db"));
        var engine = new AppxRemovalEngine(backend, journal, args =>
        {
            var cmd = string.Join(" ", args);
            calls.Add(cmd);
            if (args[0] == "search")
                return (0, "Name               Id           Version\nWindows Calculator 9WZDNCRFHVN5 Unknown", "");
            return (0, "Successfully installed", "");
        });

        var calc = AppxRemovalCatalog.All.Single(e => e.Id == "appx.calculator");
        var res = engine.InstallPackage(calc);
        Assert.True(res.Succeeded);
        Assert.Equal(AppxOperationOutcome.Installed, res.Outcome);
        Assert.Equal(2, calls.Count);
        Assert.StartsWith("search --id 9WZDNCRFHVN5 --exact", calls[0]);
        Assert.StartsWith("install --id 9WZDNCRFHVN5 --exact", calls[1]);
    }

    [Fact]
    public void AppxRemovalEngine_falls_back_to_Store_URI_on_Solitaire_0x8A150014_without_reporting_install_success()
    {
        var calls = new List<string>();
        var backend = new ScriptableBackend();
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "appx-sol.db"));
        var engine = new AppxRemovalEngine(backend, journal, args =>
        {
            calls.Add(string.Join(" ", args));
            return (AppxRemovalEngine.WinGetNoApplicationsFound, "No package found matching input criteria.", "");
        });

        var solitaire = AppxRemovalCatalog.All.Single(e => e.Id == "appx.solitaire");
        var res = engine.InstallPackage(solitaire);

        // Must pre-check via search and NOT attempt doomed winget install.
        Assert.Single(calls);
        Assert.StartsWith("search --id 9WZDNCRFHWD2", calls[0]);
        Assert.False(res.Succeeded);
        Assert.Equal(AppxOperationOutcome.StoreFallbackAvailable, res.Outcome);
        Assert.Equal("ms-windows-store://pdp/?productid=9WZDNCRFHWD2", res.StoreUri);
        Assert.Contains("Microsoft Store", res.Message);
        Assert.Contains("0x8A150014", res.Message);
    }

    [Fact]
    public void AppxRemovalEngine_reports_Reinstallation_Unavailable_and_meaningful_install_errors()
    {
        var backend = new ScriptableBackend();
        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "appx-err.db"));
        var winGetCalled = false;
        var engine = new AppxRemovalEngine(backend, journal, args =>
        {
            winGetCalled = true;
            if (args[0] == "search")
                return (0, "Windows Camera 9WZDNCRFJBBG Unknown", "");
            return (unchecked((int)0x8A150008), "", "Download failed"); // official DOWNLOAD_FAILED (0x8A15002A is INVALID_MANIFEST)
        });

        var devHome = AppxRemovalCatalog.All.Single(e => e.Id == "appx.devhome");
        var unavail = engine.InstallPackage(devHome);
        Assert.False(winGetCalled);
        Assert.False(unavail.Succeeded);
        Assert.Equal(AppxOperationOutcome.Unavailable, unavail.Outcome);
        Assert.Equal("Reinstallation Unavailable", unavail.Message);
        Assert.Null(unavail.StoreUri);

        var camera = AppxRemovalCatalog.All.Single(e => e.Id == "appx.camera");
        var failed = engine.InstallPackage(camera);
        Assert.False(failed.Succeeded);
        Assert.Equal(AppxOperationOutcome.Failed, failed.Outcome);
        Assert.Contains("Download failed for Camera", failed.Message);
        Assert.Contains("0x8A150008", failed.Message);
        Assert.Contains("manifest", AppxRemovalEngine.ExplainWinGetFailure("X", unchecked((int)0x8A15002A), "d", false));
        Assert.Equal("ms-windows-store://pdp/?productid=9WZDNCRFJBBG", failed.StoreUri);
    }

    [Fact]
    public async Task ScanBoostEngine_assigns_accurate_statuses_and_recommends_GameDVR_only_when_background_recording_is_enabled()
    {
        var backend = new ScriptableBackend
        {
            AppxPackages = [new("Microsoft.Copilot", "Microsoft.Copilot_1.0_x64__8wekyb3d8bbwe", "CN=Microsoft")],
            StartupApps = [new("HKCU", "MyApp", @"C:\Program Files\MyApp\app.exe", true, false, "fp-myapp")],
            CleanupCategories =
            [
                new("user_temp", "User Temp", @"C:\Users\Test\AppData\Local\Temp", 20 * 1024 * 1024),
                new("windows_prefetch", "Windows Prefetch", @"C:\Windows\Prefetch", 10 * 1024 * 1024),
                new("d3d_cache", "DirectX Shader Cache", @"C:\Users\Test\AppData\Local\D3DSCache", 50 * 1024 * 1024),
            ],
        };
        // GameDVR_Enabled=1 alone (background AppCaptureEnabled=0 / absent) MUST NOT trigger Game DVR recommendation!
        backend.WriteRegistry("HKCU", @"System\GameConfigStore", "GameDVR_Enabled", "DWord", "1");
        backend.WriteRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", "DWord", "0");
        backend.WriteRegistry("HKCU", @"Software\Microsoft\GameBar", "AutoGameModeEnabled", "DWord", "1");
        backend.WriteRegistry("HKCU", @"Software\Microsoft\GameBar", "AllowAutoGameMode", "DWord", "1");

        using var journal = new RevifoxJournalStore(Path.Combine(_dir, "scan-accuracy.db"));
        var scanner = new ScanBoostEngine(backend, journal);

        var snap = await scanner.ScanAsync(ct: TestContext.Current.CancellationToken);

        // Game DVR not recommended when background recording is off -> gaming area is Healthy
        Assert.DoesNotContain(snap.Issues, i => i.ActionId == "scan.gaming.gamedvr");
        Assert.Equal(ScanAreaStatus.Healthy, snap.ScannedAreas.Single(a => a.AreaId == "gaming").Status);

        // Installed AppX apps -> Optional (not a system problem)
        var appxIssue = snap.Issues.Single(i => i.ActionId == "scan.appx.Microsoft.Copilot");
        Assert.Equal(ScanAreaStatus.Optional, appxIssue.Status);
        Assert.Equal(ScanAreaStatus.Optional, snap.ScannedAreas.Single(a => a.AreaId == "bloat").Status);

        // Startup apps -> Optional, never called "unnecessary"
        var startupIssue = snap.Issues.Single(i => i.AreaId == "startup");
        Assert.Equal(ScanAreaStatus.Optional, startupIssue.Status);
        Assert.DoesNotContain("unnecessary", startupIssue.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(ScanAreaStatus.Optional, snap.ScannedAreas.Single(a => a.AreaId == "startup").Status);
        Assert.DoesNotContain("unnecessary", snap.ScannedAreas.Single(a => a.AreaId == "startup").Summary, StringComparison.OrdinalIgnoreCase);

        // CEIP and Maps scheduled tasks -> Optional
        Assert.All(snap.Issues.Where(i => i.ActionId.StartsWith("scan.task.", StringComparison.Ordinal)),
            t => Assert.Equal(ScanAreaStatus.Optional, t.Status));

        // Temp cleanup -> Maintenance; Prefetch & DirectX Shader Cache -> Optional (still selectable, not routinely recommended)
        Assert.Equal(ScanAreaStatus.Maintenance, snap.Issues.Single(i => i.ActionId == "scan.cleanup.user_temp").Status);
        Assert.Equal(ScanAreaStatus.Optional, snap.Issues.Single(i => i.ActionId == "scan.cleanup.windows_prefetch").Status);
        Assert.Equal(ScanAreaStatus.Optional, snap.Issues.Single(i => i.ActionId == "scan.cleanup.d3d_cache").Status);
        Assert.Equal(ScanAreaStatus.Maintenance, snap.ScannedAreas.Single(a => a.AreaId == "cleanup").Status);

        // Informational areas stay Informational
        Assert.Equal(ScanAreaStatus.Informational, snap.ScannedAreas.Single(a => a.AreaId == "power").Status);
        Assert.Equal(ScanAreaStatus.Informational, snap.ScannedAreas.Single(a => a.AreaId == "diagnostics").Status);

        // Now enable background recording (AppCaptureEnabled=1) -> Game DVR IS Recommended
        backend.WriteRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", "DWord", "1");
        var snapWithRec = await scanner.ScanAsync(ct: TestContext.Current.CancellationToken);
        var dvrIssue = snapWithRec.Issues.Single(i => i.ActionId == "scan.gaming.gamedvr");
        Assert.Equal(ScanAreaStatus.Recommended, dvrIssue.Status);
        Assert.Equal(ScanAreaStatus.Recommended, snapWithRec.ScannedAreas.Single(a => a.AreaId == "gaming").Status);
    }

    private sealed class ScriptableBackend : INativeWindowsBackend
    {
        private readonly Dictionary<string, (string Kind, string? Value)> _reg = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> _svcs = new(StringComparer.OrdinalIgnoreCase);
        public Func<string, IReadOnlyList<string>, (int, string, string)>? ToolHandler { get; set; }
        public bool ServiceExists { get; set; } = true;
        public string? FailRegistryName { get; set; }
        public string? FailServiceName { get; set; }
        public IReadOnlyList<InstalledAppxInfo> AppxPackages { get; set; } = [];
        public IReadOnlyList<StartupAppInfo> StartupApps { get; set; } = [];
        public IReadOnlyList<CleanupCategoryInfo> CleanupCategories { get; set; } = [];

        public InteractiveUserInfo InteractiveUser => new("S-1-5-21-0-0-0-1001", @"C:\Users\Test", "S-1-5-21-0-0-0-1001", true, 1);
        private static string Key(string h, string p, string n) => $"{h}\\{p}\\{n}";

        public RegistryValueSnapshot ReadRegistry(string hive, string path, string name) =>
            _reg.TryGetValue(Key(hive, path, name), out var v)
                ? new(hive, path, name, v.Kind, v.Value, true)
                : new(hive, path, name, "None", null, false);

        public bool WriteRegistry(string hive, string path, string name, string valueKind, string? value, bool removeValue = false)
        {
            if (FailRegistryName is not null && name.Equals(FailRegistryName, StringComparison.OrdinalIgnoreCase))
                return false;
            var k = Key(hive, path, name);
            if (removeValue || value == "<RemoveEntry>" || valueKind == "Remove") _reg.Remove(k);
            else _reg[k] = (valueKind, value);
            return true;
        }

        public ServiceStateSnapshot ReadService(string serviceName) =>
            ServiceExists ? new(serviceName, _svcs.TryGetValue(serviceName, out var st) ? st : 3, true) : new(serviceName, -1, false);
        public bool SetServiceStartType(string serviceName, int startType, bool stopIfDisabling = false, bool startIfEnabling = false, bool? delayedAutoStart = null)
        {
            if (!ServiceExists || string.Equals(serviceName, FailServiceName, StringComparison.OrdinalIgnoreCase))
                return false;
            _svcs[serviceName] = startType;
            return true;
        }
        public TaskStateSnapshot ReadScheduledTask(string taskPath) => new(taskPath, true, true);
        public bool SetScheduledTaskEnabled(string taskPath, bool enabled) => true;
        public IReadOnlyList<StartupAppInfo> EnumerateStartupApps() => StartupApps;
        public StartupStateSnapshot ReadStartupState(string scope, string name) => new(scope, name, false, false);
        public bool SetStartupEnabled(string scope, string name, bool enabled) => true;
        public IReadOnlyList<InstalledAppxInfo> EnumerateAppxPackages() => AppxPackages;
        public bool RemoveAppxPackage(string packageNamePattern) => true;
        public IReadOnlyList<CleanupCategoryInfo> MeasureCleanupCategories() => CleanupCategories;
        public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanCleanupCategory(string categoryId) => (0, 0, 0);
        public long MeasureSafeTempAndCacheBytes(out IReadOnlyList<(string Label, string Path, long Bytes)> breakdown) { breakdown = []; return 0; }
        public (long BytesFreed, int FilesDeleted, int FilesSkipped) CleanSafeTempAndCaches() => (0, 0, 0);
        public (int ExitCode, string StdOut, string StdErr) RunSystemTool(string executableName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default) =>
            ToolHandler is not null ? ToolHandler(executableName, args) : (0, "", "");
        public string? ReadWindowsEdition() => "Professional";
        public bool? ReadOptionalFeatureEnabled(string featureName, CancellationToken ct = default) => false;
        public (bool Ok, bool RebootRequired, string Detail) SetOptionalFeatureEnabled(string featureName, bool enable, CancellationToken ct = default) => (true, false, "OK");
        public IReadOnlyList<RestorePointEntry> ListRestorePoints() => [];
        public RestorePointBatchDecision AttemptCreateRestorePoint(string description, bool enableProtectionIfOff) =>
            new(RestorePointOutcome.Created, true, 1, "Created", "Created", false);
        public bool DeleteRestorePoint(uint sequenceNumber) => true;
        public DiagnosticsSnapshot CollectDiagnostics() => new(9.0, 9.9, 15.7, 63, null, null, @"C:\ 345.2 GB free of 464.7 GB", 345.2, 464.7, "Healthy", 18.4, [], true, "Balanced", 120);
        public void BroadcastSettingsChange() { }
        public void RestartExplorer() { }
    }
}
