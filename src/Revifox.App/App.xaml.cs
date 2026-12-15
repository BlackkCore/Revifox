using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using Revifox.App.Data;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Windows.Security;

namespace Revifox.App;

public partial class App : Application
{
    private ShellHost? _host;

    /// <summary>Set only by tests: WPF queues OnStartup for any Application whose dispatcher runs, which would open the real window on this PC's profile.</summary>
    public bool SkipProductStartup { get; init; }

    protected override void OnStartup(StartupEventArgs e)
    {
        if (SkipProductStartup) return;
        NativeDllHardening.Apply();
        base.OnStartup(e);

#if !REVIFOX_PRODUCTION_RELEASE
        // Comprehensive live Windows Sandbox E2E verification for Revifox.
        if (TryGetArgValue(e.Args, "--verify-v1=", out var verifyV1OutPath))
        {
            // This applies and undoes real changes (temp files, registry, services), so it only runs where that cannot hurt: Windows Sandbox, or when explicitly allowed.
            if (!(string.Equals(Environment.UserName, "WDAGUtilityAccount", StringComparison.OrdinalIgnoreCase)
                  || Environment.GetEnvironmentVariable("REVIFOX_ALLOW_HOST_VERIFY") == "1"))
            {
                try { File.WriteAllText(verifyV1OutPath, "{\"refused\":\"--verify-v1 changes the machine it runs on; run it in Windows Sandbox, or set REVIFOX_ALLOW_HOST_VERIFY=1 if you accept that.\"}"); } catch { }
                Shutdown(2);
                return;
            }
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            _ = RunV1SandboxVerificationAsync(verifyV1OutPath);
            return;
        }

#endif

        // The product window. Production release builds ignore --fixture.
        var shellOptions = ShellOptions.Parse(e.Args);
#if REVIFOX_PRODUCTION_RELEASE
        shellOptions = shellOptions with { Fixture = null };
#endif
        try
        {
            _host = new ShellHost(shellOptions);
        }
        catch (UnauthorizedAccessException ex)
        {
            // The Undo history folder could not be made safe: refuse to change Windows rather than use a place any user can write to.
            System.Windows.MessageBox.Show(ex.Message, "Revifox", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            Shutdown(1);
            return;
        }
        MeasureOnFirstRender(_host.Start());
        // First launch only, once the main window is up; a startup measurement must see the product window alone.
        if (Environment.GetEnvironmentVariable("REVIFOX_MEASURE_STARTUP") is not { Length: > 0 })
        {
            Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.ContextIdle, _host.ShowWelcomeIfNeeded);
            Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, _host.StartAutomaticUpdateCheckIfEnabled);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _host?.Dispose();
        _host = null;
        base.OnExit(e);
    }

#if !REVIFOX_PRODUCTION_RELEASE
    private static bool TryGetArgValue(string[] args, string prefix, out string value)
    {
        foreach (var a in args)
        {
            if (a.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                value = a[prefix.Length..];
                return value.Length > 0;
            }
        }
        value = "";
        return false;
    }

    private async Task RunV1SandboxVerificationAsync(string outputJsonPath)
    {
        var exitCode = 1;
        var report = new Dictionary<string, object?>();
        var outDir = Path.GetDirectoryName(Path.GetFullPath(outputJsonPath)) ?? Path.GetTempPath();
        Directory.CreateDirectory(outDir);
        var tracePath = Path.Combine(outDir, "v1-trace.log");
        void Trace(string msg)
        {
            try { File.AppendAllText(tracePath, $"{DateTime.Now:HH:mm:ss.fff} {msg}{Environment.NewLine}"); } catch { }
        }
        void FlushReport()
        {
            try { File.WriteAllText(outputJsonPath, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true })); } catch { }
        }

        try
        {
            Trace("Starting RunV1SandboxVerificationAsync");
            var dbPath = Revifox.Engine.Windows.V1.RevifoxJournalStore.DefaultPath();
            using var runtime = Revifox.App.V1.RevifoxRuntime.CreateLive(dbPath);
            var backend = runtime.Backend;

            report["osVersion"] = Environment.OSVersion.VersionString;
            report["interactiveUserSid"] = backend.InteractiveUser.Sid;
            report["journalDbPath"] = runtime.Journal.DatabasePath;
            FlushReport();

            // 1. Scan & Boost live test: verify manual scan (no auto-scan), separate Windows Temp / User Temp / Prefetch categories,
            //    exact size calculation, and selective ApplyChanges (ONLY selected items applied!).
            Trace("Step 1: Scan & Boost + Separate Cleanup Categories + Selective Apply");
            var dummyUserTemp = Path.Combine(Path.GetTempPath(), $"revifox-utemp-{Guid.NewGuid():N}.tmp");
            var dummyWinTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp", $"revifox-wtemp-{Guid.NewGuid():N}.tmp");
            var dummyPrefetch = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch", $"REVIFOX-TEST-{Guid.NewGuid():N}.pf");
            File.WriteAllBytes(dummyUserTemp, new byte[6 * 1024 * 1024]);
            try { File.WriteAllBytes(dummyWinTemp, new byte[2 * 1024 * 1024]); } catch { }
            try { Directory.CreateDirectory(Path.GetDirectoryName(dummyPrefetch)!); File.WriteAllBytes(dummyPrefetch, new byte[512 * 1024]); } catch { }

            var before = await runtime.ScanBoost.ScanAsync();
            report["scanBeforeIssues"] = before.Issues.Count;
            report["scanBeforeAreas"] = before.ScannedAreas.Count;
            report["scanBeforeTempBytes"] = before.ReclaimableTempBytes;
            report["cleanupHasUserTempCategory"] = before.Issues.Any(i => i.ActionId == "scan.cleanup.user_temp");
            report["cleanupHasWindowsTempCategory"] = before.Issues.Any(i => i.ActionId == "scan.cleanup.windows_temp");
            report["cleanupHasPrefetchCategory"] = before.Issues.Any(i => i.ActionId == "scan.cleanup.windows_prefetch");
            report["formatBytes411Gb"] = Revifox.Engine.Windows.V1.WinUtilTweakEngine.FormatBytes(4_413_078_733L);
            report["diagCpuPct"] = before.Diagnostics.CpuUsagePercent;
            report["diagRamTotalGb"] = before.Diagnostics.RamTotalGb;
            report["diagBackgroundProcesses"] = before.Diagnostics.BackgroundProcessCount;
            report["diagDiskSummary"] = before.Diagnostics.SystemDriveSummary;
            report["diagActivePowerPlan"] = before.Diagnostics.ActivePowerPlanName;

            // Selective apply test: select ONLY the 3 cleanup categories first; verify other detected issues are skipped!
            var selectiveIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "scan.cleanup.user_temp", "scan.cleanup.windows_temp", "scan.cleanup.windows_prefetch"
            };
            var selectiveReport = await runtime.ScanBoost.ApplyChangesAsync(before, selectedActionIds: selectiveIds);
            report["selectiveApplySucceeded"] = selectiveReport.SucceededCount;
            report["selectiveApplySkipped"] = selectiveReport.SkippedCount;
            report["selectiveOnlySelectedAppliedOk"] = selectiveReport.SucceededCount >= 3 && selectiveReport.SkippedCount > 0;
            report["dummyUserTempDeleted"] = !File.Exists(dummyUserTemp);
            report["dummyWinTempDeleted"] = !File.Exists(dummyWinTemp);
            report["dummyPrefetchDeleted"] = !File.Exists(dummyPrefetch);
            report["selectiveDiskRecoveredBytes"] = selectiveReport.ActualDiskSpaceRecoveredBytes;

            // Now apply remaining detected items to verify full Scan & Boost + Before/After
            var baReport = await runtime.ScanBoost.ApplyChangesAsync(selectiveReport.After);
            report["scanApplySucceeded"] = baReport.SucceededCount;
            report["scanApplyFailed"] = baReport.FailedCount;
            report["scanDiskRecoveredBytes"] = selectiveReport.ActualDiskSpaceRecoveredBytes + baReport.ActualDiskSpaceRecoveredBytes;
            report["scanAfterIssues"] = baReport.After.Issues.Count;
            report["dummyTempDeleted"] = !File.Exists(dummyUserTemp);

            // Real App Icons + Websites + Genuine DXGI ETW Frame-Time Capture check
            report["realIconChromeLoaded"] = Screens.AppIconResolver.Resolve("Google.Chrome", "Google Chrome") is not null;
            report["realIconFirefoxLoaded"] = Screens.AppIconResolver.Resolve("Mozilla.Firefox", "Mozilla Firefox") is not null;
            report["realIcon7ZipLoaded"] = Screens.AppIconResolver.Resolve("7zip.7zip", "7-Zip") is not null;
            report["productWebsiteUrl"] = Shell.Branding.ProductWebsiteUrl;
            report["communityWebsiteUrl"] = Shell.Branding.CommunityWebsiteUrl;

            using (var dxgi = new Revifox.Engine.Windows.V1.DxgiFrameTimeCapture())
            {
                var started = dxgi.Start(out var dxgiMsg);
                if (started) await Task.Delay(500);
                var dxgiSnap = started ? dxgi.StopAndSummarize() : Revifox.Engine.Windows.V1.GamingBenchmarkSnapshot.Unavailable(dxgiMsg);
                report["dxgiEtwSessionStarted"] = started;
                report["dxgiNoGameReportsUnavailable"] = !dxgiSnap.IsAvailable;
                report["dxgiStatusNote"] = dxgiSnap.StatusNote;
            }
            Trace($"Step 1 done: before={before.Issues.Count} selectiveOk={selectiveReport.SucceededCount} skipped={selectiveReport.SkippedCount} after={baReport.After.Issues.Count}");
            FlushReport();

            // 2. WinUtil 69 Tweaks catalog + real Windows Registry apply + deduplication check
            Trace("Step 2: WinUtil 69 Tweaks");
            report["tweaksCatalogTotal"] = Revifox.Engine.Windows.V1.WinUtilTweakCatalog.All.Count;
            var bgTweak = Revifox.Engine.Windows.V1.WinUtilTweakCatalog.FindById("WPFTweaksDisableBGapps")!;
            var utcTweak = Revifox.Engine.Windows.V1.WinUtilTweakCatalog.FindById("WPFTweaksUTC")!;
            var extTweak = Revifox.Engine.Windows.V1.WinUtilTweakCatalog.FindById("WPFToggleShowExt")!;
            var mpoTweak = Revifox.Engine.Windows.V1.WinUtilTweakCatalog.FindById("WPFMultiplaneOverlay")!;
            var rightClickTweak = Revifox.Engine.Windows.V1.WinUtilTweakCatalog.FindById("WPFTweaksRightClickMenu")!;
            var stickyTweak = Revifox.Engine.Windows.V1.WinUtilTweakCatalog.FindById("WPFToggleStickyKeys")!;

            var t1 = runtime.Tweaks.ApplyTweak(bgTweak);
            var t1Repeat = runtime.Tweaks.ApplyTweak(bgTweak); // must deduplicate!
            var t2 = runtime.Tweaks.ApplyTweak(utcTweak);
            var t3 = runtime.Tweaks.ApplyTweak(extTweak, toggleState: true);
            var t4 = runtime.Tweaks.ApplyTweak(mpoTweak, parameter: Revifox.Engine.Windows.V1.WinUtilTweakEngine.MpoModes[1]);
            var t5 = runtime.Tweaks.ApplyTweak(rightClickTweak);
            var t6 = runtime.Tweaks.ApplyTweak(stickyTweak, toggleState: true);

            report["tweakApplyOk"] = t1.Succeeded && t1Repeat.Succeeded && t2.Succeeded && t3.Succeeded && t4.Succeeded && t5.Succeeded && t6.Succeeded;
            report["rightClickAppliedDetected"] = runtime.Tweaks.DetectIsApplied(rightClickTweak);
            report["stickyKeysValueKind"] = backend.ReadRegistry("HKCU", @"Control Panel\Accessibility\StickyKeys", "Flags").ValueKind;
            report["liveRegBgAppsValue"] = backend.ReadRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled").Value;
            report["liveRegUtcValue"] = backend.ReadRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control\TimeZoneInformation", "RealTimeIsUniversal").Value;
            report["liveRegMpoValue"] = backend.ReadRegistry("HKLM", @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode").Value;
            var dedupRow = runtime.Journal.GetAction("tweak.WPFTweaksDisableBGapps");
            report["tweakDeduplicatedSingleRow"] = runtime.Journal.GetLatestActions().Count(a => a.ActionId == "tweak.WPFTweaksDisableBGapps") == 1 && dedupRow?.ApplyCount == 2;

            // Verify AppX detection (34 approved apps across 6 categories)
            var appxDetected = runtime.AppxRemoval.DetectAll();
            report["appxCatalogCount"] = appxDetected.Count;
            report["appxPresentCount"] = appxDetected.Count(a => a.IsPresent);
            // Verify persistent Before/After baseline save
            var winBase = Revifox.Engine.Windows.V1.PersistedWindowsSnapshot.FromDiagnostics(before.Diagnostics, 0, "Sandbox baseline");
            runtime.Journal.SaveWindowsSnapshot(Revifox.Engine.Windows.V1.RevifoxJournalStore.WindowsBaselineSlot, winBase);
            Trace("Step 2 done");
            FlushReport();

            // 3. Config & Updates: 5 Windows Features + 3 Reversible Update Profiles + Export/Import JSON
            Trace("Step 3: Config & Updates");
            var feats = runtime.ConfigUpdates.QueryFeatures();
            report["configFeaturesCount"] = feats.Count;
            var profRec = runtime.ConfigUpdates.ApplyWindowsUpdateProfile(Revifox.Engine.Windows.V1.WindowsUpdateProfileId.RecommendedStable);
            var detectedRec = runtime.ConfigUpdates.DetectActiveUpdateProfileState().ToString();
            var profDis = runtime.ConfigUpdates.ApplyWindowsUpdateProfile(Revifox.Engine.Windows.V1.WindowsUpdateProfileId.DisableUpdates);
            var detectedDis = runtime.ConfigUpdates.DetectActiveUpdateProfileState().ToString();
            var profDef = runtime.ConfigUpdates.ApplyWindowsUpdateProfile(Revifox.Engine.Windows.V1.WindowsUpdateProfileId.WindowsDefault);
            var detectedDef = runtime.ConfigUpdates.DetectActiveUpdateProfileState().ToString();
            var exportedJson = runtime.ConfigUpdates.ExportConfigJson(["7zip.7zip", "Discord.Discord"]);
            var imported = runtime.ConfigUpdates.ParseConfigJson(exportedJson);
            report["updateProfilesOk"] = profRec.Succeeded && detectedRec == "RecommendedStable"
                && profDis.Succeeded && detectedDis == "DisableUpdates"
                && profDef.Succeeded && detectedDef == "WindowsDefault";
            report["configExportImportOk"] = imported is not null && imported.AppVersion == Revifox.Engine.Windows.V1.BuildInfo.Version && imported.SelectedAppIds.Contains("7zip.7zip");
            Trace("Step 3 done");
            FlushReport();

            // 4. O&O ShutUp10++ official download + real Authenticode WinVerifyTrust check (don't leave window open)
            Trace("Step 4: O&O ShutUp10++");
            var oosuDir = Path.Combine(Path.GetTempPath(), "revifox-oosu-test");
            var oosuLaunched = false;
            var oosuTester = new Revifox.Engine.Windows.V1.OosuLauncher(launchProcess: _ => oosuLaunched = true);
            var oosuRes = await oosuTester.DownloadVerifyAndLaunchAsync(oosuDir);
            report["oosuDownloadAndAuthenticodeVerified"] = oosuRes.Succeeded && oosuLaunched;
            report["oosuMessage"] = oosuRes.Message;
            Trace($"Step 4 done: ok={oosuRes.Succeeded}");
            FlushReport();

            // 5. Persistence across restart + External-Edit Conflict Preservation + Global Undo All
            Trace("Step 5: Restart Persistence + Conflict Preservation + Global Undo All");
            var countBeforeClose = runtime.Journal.GetLatestActions().Count;
            runtime.Dispose();

            using var reopenedRuntime = Revifox.App.V1.RevifoxRuntime.CreateLive(dbPath);
            var countAfterReopen = reopenedRuntime.Journal.GetLatestActions().Count;
            report["persistenceAcrossRestartOk"] = countAfterReopen == countBeforeClose && countAfterReopen > 0;

            // Manually edit GlobalUserDisabled externally to "2"
            reopenedRuntime.Backend.WriteRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", "DWord", "2");

            var undoSummary = reopenedRuntime.Tweaks.UndoAll();
            report["undoAllRestored"] = undoSummary.RestoredCount;
            report["undoAllConflicts"] = undoSummary.ConflictCount;
            report["undoAllSkipped"] = undoSummary.SkippedNonReversibleCount;
            report["undoAllFailed"] = undoSummary.FailedCount;
            report["undoAllConflictDetails"] = undoSummary.Items.Where(i => i.ConflictDetected).Select(i => $"{i.ActionId}: {i.Message}").ToArray();
            report["undoAllFailedDetails"] = undoSummary.Items.Where(i => !i.Restored && !i.ConflictDetected && !i.NotReversible).Select(i => $"{i.ActionId}: {i.Message}").ToArray();
            report["rightClickRevertedOk"] = !reopenedRuntime.Tweaks.DetectIsApplied(rightClickTweak);
            report["baselinePersistedAfterReopenOk"] = reopenedRuntime.Journal.LoadWindowsSnapshot(Revifox.Engine.Windows.V1.RevifoxJournalStore.WindowsBaselineSlot) is not null;
            var preservedVal = reopenedRuntime.Backend.ReadRegistry("HKCU", @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled").Value;
            report["externalEditPreservedValue"] = preservedVal;
            report["externalEditPreservedOk"] = preservedVal == "2" && undoSummary.ConflictCount >= 1;
            report["updateProfileRevertedToDefault"] = reopenedRuntime.ConfigUpdates.DetectActiveUpdateProfile() == Revifox.Engine.Windows.V1.WindowsUpdateProfileId.WindowsDefault;
            report["mpoRevertedOk"] = !reopenedRuntime.Backend.ReadRegistry("HKLM", @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode").Existed;
            Trace($"Step 5 done: restored={undoSummary.RestoredCount} conflicts={undoSummary.ConflictCount}");
            FlushReport();

            // 6. Real WinGet provisioning + Machine-Scoped & User-Scoped Install / Update / Uninstall + AppsGridViewModel UI state verification
            Trace("Step 6: Real WinGet + AppsGridViewModel verification");
            var wgExe = Revifox.WinGet.WindowsDualContextWinGetLauncher.ResolveWinGetExe();
            var wgAlias = Revifox.WinGet.WinGetProcessRunner.Resolve(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            report["wingetExe"] = wgExe;
            report["wingetLocalAlias"] = wgAlias;
            Trace($"Step 6 resolved wgExe={wgExe} wgAlias={wgAlias}");

            var liveData = new Data.LiveAppData();
            var appServices = new AppServices(new AppSettings(), liveData) { V1 = reopenedRuntime };
            var appsVm = new Screens.AppsGridViewModel(appServices);

            Trace("Step 6: Initial LoadInstalledInventoryAsync");
            await appsVm.LoadInstalledInventoryAsync();
            var initialInv = await liveData.RefreshWinGetAsync(CancellationToken.None);
            report["wingetStatus"] = initialInv.Status.ToString();
            report["wingetInitialInstalledCount"] = initialInv.Apps.Count;
            Trace($"Step 6 initial inventory: status={initialInv.Status} count={initialInv.Apps.Count}");
            FlushReport();

            if (initialInv.Status == Data.WinGetStatus.Ok)
            {
                async Task<(int ExitCode, string StdOut, string StdErr)> RunWinGetRawAsync(params string[] wgArgs)
                {
                    var psi = new System.Diagnostics.ProcessStartInfo(wgExe ?? "winget.exe")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardInput = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                    };
                    foreach (var a in wgArgs) psi.ArgumentList.Add(a);
                    using var p = System.Diagnostics.Process.Start(psi)!;
                    p.StandardInput.Close();
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(240));
                    using var drain = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
                    var outTask = p.StandardOutput.ReadToEndAsync(drain.Token);
                    var errTask = p.StandardError.ReadToEndAsync(drain.Token);
                    try
                    {
                        await p.WaitForExitAsync(cts.Token);
                        var code = p.ExitCode;
                        drain.CancelAfter(TimeSpan.FromSeconds(2));
                        string stdout = "", stderr = "";
                        try
                        {
                            stdout = await outTask;
                            stderr = await errTask;
                        }
                        catch (OperationCanceledException) { }
                        return (code, stdout, stderr);
                    }
                    catch (OperationCanceledException)
                    {
                        try { p.Kill(entireProcessTree: true); } catch { }
                        return (-1, "", "TIMEOUT");
                    }
                }

                async Task<Revifox.WinGet.DualContextWinGetResult> RunBrokerTimedAsync(Revifox.WinGet.DualContextAction action, string pkgId)
                {
                    using var stepCts = new CancellationTokenSource(TimeSpan.FromSeconds(240));
                    return await reopenedRuntime.WinGetBroker.ExecuteAsync(action, pkgId, stepCts.Token);
                }

                // --- A. Machine-Scoped Package (7zip.7zip, curated Utilities card) ---
                var machineCard = appsVm.VisibleCards.FirstOrDefault(c => c.Id.Equals("7zip.7zip", StringComparison.OrdinalIgnoreCase));
                report["machineCardFoundInCuratedGrid"] = machineCard is not null;

                // A1. Fresh Machine-Scoped Install via WinGetDualContextBroker (MachineElevated)
                Trace("Step 6 A1: Machine fresh install 7zip.7zip");
                var mInstallRes = await RunBrokerTimedAsync(Revifox.WinGet.DualContextAction.Install, "7zip.7zip");
                await appsVm.LoadInstalledInventoryAsync();
                report["machineFreshInstall"] = new Dictionary<string, object?>
                {
                    ["outcome"] = mInstallRes.Outcome.ToString(),
                    ["exitCode"] = mInstallRes.ExitCode,
                    ["contextUsed"] = mInstallRes.ContextUsed.ToString(),
                    ["detail"] = mInstallRes.Detail,
                    ["uiIsInstalled"] = machineCard?.IsInstalled == true,
                    ["uiHasUpdate"] = machineCard?.HasUpdate == true,
                    ["uiInstalledVersion"] = machineCard?.InstalledVersion ?? "",
                    ["machineBinaryExists"] = File.Exists(@"C:\Program Files\7-Zip\7z.exe"),
                };
                Trace($"Step 6 A1 done: outcome={mInstallRes.Outcome} ctx={mInstallRes.ContextUsed} uiInstalled={machineCard?.IsInstalled} ver={machineCard?.InstalledVersion}");
                FlushReport();

                // A2. Real Machine-Scoped Uninstall via WinGetDualContextBroker
                Trace("Step 6 A2: Machine uninstall 7zip.7zip");
                var mUninstallRes1 = await RunBrokerTimedAsync(Revifox.WinGet.DualContextAction.Uninstall, "7zip.7zip");
                await appsVm.LoadInstalledInventoryAsync();
                report["machineUninstall"] = new Dictionary<string, object?>
                {
                    ["outcome"] = mUninstallRes1.Outcome.ToString(),
                    ["exitCode"] = mUninstallRes1.ExitCode,
                    ["contextUsed"] = mUninstallRes1.ContextUsed.ToString(),
                    ["detail"] = mUninstallRes1.Detail,
                    ["uiIsInstalled"] = machineCard?.IsInstalled == true,
                    ["machineBinaryStillExists"] = File.Exists(@"C:\Program Files\7-Zip\7z.exe"),
                };
                Trace($"Step 6 A2 done: outcome={mUninstallRes1.Outcome} uiInstalled={machineCard?.IsInstalled}");
                FlushReport();

                // A3. Plant older 7zip.7zip (26.05) -> Verify AppsGridViewModel detects HasUpdate -> Real Update via WinGetDualContextBroker
                Trace("Step 6 A3: Plant 7zip.7zip 26.05 and update to latest");
                var plantMachineOld = await RunWinGetRawAsync(
                    "install", "--id", "7zip.7zip", "-e", "--version", "26.05", "--source", "winget",
                    "--scope", "machine", "--silent", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity");
                await appsVm.LoadInstalledInventoryAsync();
                var mBeforeUpdateInstalled = machineCard?.IsInstalled == true;
                var mBeforeUpdateHasUpdate = machineCard?.HasUpdate == true;
                var mBeforeUpdateVer = machineCard?.InstalledVersion ?? "";
                var mBeforeUpdateLatest = machineCard?.LatestVersion ?? "";
                var mBeforeUpdatesCount = appsVm.UpdatesAvailableCount;
                Trace($"Step 6 A3 planted: exit={plantMachineOld.ExitCode} uiInstalled={mBeforeUpdateInstalled} hasUpdate={mBeforeUpdateHasUpdate} ver={mBeforeUpdateVer}->{mBeforeUpdateLatest}");

                var mUpdateRes = await RunBrokerTimedAsync(Revifox.WinGet.DualContextAction.Update, "7zip.7zip");
                await appsVm.LoadInstalledInventoryAsync();
                report["machineUpdate"] = new Dictionary<string, object?>
                {
                    ["olderPlantExit"] = plantMachineOld.ExitCode,
                    ["uiBeforeUpdate_IsInstalled"] = mBeforeUpdateInstalled,
                    ["uiBeforeUpdate_HasUpdate"] = mBeforeUpdateHasUpdate,
                    ["uiBeforeUpdate_InstalledVersion"] = mBeforeUpdateVer,
                    ["uiBeforeUpdate_LatestVersion"] = mBeforeUpdateLatest,
                    ["uiBeforeUpdate_UpdatesAvailableCount"] = mBeforeUpdatesCount,
                    ["outcome"] = mUpdateRes.Outcome.ToString(),
                    ["exitCode"] = mUpdateRes.ExitCode,
                    ["contextUsed"] = mUpdateRes.ContextUsed.ToString(),
                    ["detail"] = mUpdateRes.Detail,
                    ["uiAfterUpdate_IsInstalled"] = machineCard?.IsInstalled == true,
                    ["uiAfterUpdate_HasUpdate"] = machineCard?.HasUpdate == true,
                    ["uiAfterUpdate_InstalledVersion"] = machineCard?.InstalledVersion ?? "",
                    ["uiAfterUpdate_LatestVersion"] = machineCard?.LatestVersion ?? "",
                };
                Trace($"Step 6 A3 updated: outcome={mUpdateRes.Outcome} uiInstalled={machineCard?.IsInstalled} hasUpdate={machineCard?.HasUpdate} ver={machineCard?.InstalledVersion}");
                FlushReport();

                // Clean up 7zip.7zip after update test
                await RunBrokerTimedAsync(Revifox.WinGet.DualContextAction.Uninstall, "7zip.7zip");

                // --- B. User-Scoped Package (BurntSushi.ripgrep.MSVC — portable user-scoped package) ---
                // B1. Live WinGet Search via AppsGridViewModel (verifies search + U-03 fallback icon "PKG")
                Trace("Step 6 B1: WinGet search BurntSushi.ripgrep.MSVC");
                appsVm.SearchQuery = "BurntSushi.ripgrep.MSVC";
                await appsVm.SearchWinGetAsync();
                var userCard = appsVm.VisibleCards.FirstOrDefault(c => c.Id.Equals("BurntSushi.ripgrep.MSVC", StringComparison.OrdinalIgnoreCase));
                report["userSearchCardFound"] = userCard is not null;
                report["userSearchCardFallbackIcon"] = userCard?.IconText ?? "";
                Trace($"Step 6 B1 done: found={userCard is not null} icon={userCard?.IconText}");
                FlushReport();

                var userPkgRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WinGet", "Packages");

                // B2. Fresh User-Scoped Install via WinGetDualContextBroker (InteractiveUser)
                Trace("Step 6 B2: User-scoped install BurntSushi.ripgrep.MSVC");
                var uInstallRes = await RunBrokerTimedAsync(Revifox.WinGet.DualContextAction.Install, "BurntSushi.ripgrep.MSVC");
                await appsVm.LoadInstalledInventoryAsync();
                userCard = appsVm.VisibleCards.FirstOrDefault(c => c.Id.Equals("BurntSushi.ripgrep.MSVC", StringComparison.OrdinalIgnoreCase));
                var uProfileExistsAfterInstall = Directory.Exists(userPkgRoot) && Directory.GetDirectories(userPkgRoot, "BurntSushi.ripgrep.MSVC*").Length > 0;
                report["userFreshInstall"] = new Dictionary<string, object?>
                {
                    ["outcome"] = uInstallRes.Outcome.ToString(),
                    ["exitCode"] = uInstallRes.ExitCode,
                    ["contextUsed"] = uInstallRes.ContextUsed.ToString(),
                    ["detail"] = uInstallRes.Detail,
                    ["uiIsInstalled"] = userCard?.IsInstalled == true,
                    ["uiHasUpdate"] = userCard?.HasUpdate == true,
                    ["uiInstalledVersion"] = userCard?.InstalledVersion ?? "",
                    ["installedInUserProfile"] = uProfileExistsAfterInstall,
                };
                Trace($"Step 6 B2 done: outcome={uInstallRes.Outcome} ctx={uInstallRes.ContextUsed} uiInstalled={userCard?.IsInstalled} inUserProfile={uProfileExistsAfterInstall}");
                FlushReport();

                // B3. User-Scoped Uninstall via WinGetDualContextBroker (InteractiveUser)
                Trace("Step 6 B3: User-scoped uninstall BurntSushi.ripgrep.MSVC");
                var uUninstallRes = await RunBrokerTimedAsync(Revifox.WinGet.DualContextAction.Uninstall, "BurntSushi.ripgrep.MSVC");
                await appsVm.LoadInstalledInventoryAsync();
                userCard = appsVm.VisibleCards.FirstOrDefault(c => c.Id.Equals("BurntSushi.ripgrep.MSVC", StringComparison.OrdinalIgnoreCase));
                var uProfileExistsAfterUninstall = Directory.Exists(userPkgRoot) && Directory.GetDirectories(userPkgRoot, "BurntSushi.ripgrep.MSVC*").Length > 0;
                report["userUninstall"] = new Dictionary<string, object?>
                {
                    ["outcome"] = uUninstallRes.Outcome.ToString(),
                    ["exitCode"] = uUninstallRes.ExitCode,
                    ["contextUsed"] = uUninstallRes.ContextUsed.ToString(),
                    ["detail"] = uUninstallRes.Detail,
                    ["uiIsInstalled"] = userCard?.IsInstalled == true,
                    ["userProfileDirStillExists"] = uProfileExistsAfterUninstall,
                };
                Trace($"Step 6 B3 done: outcome={uUninstallRes.Outcome} uiInstalled={userCard?.IsInstalled}");
                FlushReport();

                // B4. Plant older BurntSushi.ripgrep.MSVC (15.2.0) -> Verify AppsGridViewModel detects HasUpdate -> Real User-Scoped Update -> Uninstall
                Trace("Step 6 B4: Plant BurntSushi.ripgrep.MSVC 15.2.0 and update");
                var plantUserOld = await RunWinGetRawAsync(
                    "install", "--id", "BurntSushi.ripgrep.MSVC", "-e", "--version", "15.2.0", "--source", "winget",
                    "--scope", "user", "--silent", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity");
                await appsVm.LoadInstalledInventoryAsync();
                userCard = appsVm.VisibleCards.FirstOrDefault(c => c.Id.Equals("BurntSushi.ripgrep.MSVC", StringComparison.OrdinalIgnoreCase));
                var uBeforeUpdateInstalled = userCard?.IsInstalled == true;
                var uBeforeUpdateHasUpdate = userCard?.HasUpdate == true;
                var uBeforeUpdateVer = userCard?.InstalledVersion ?? "";
                var uBeforeUpdateLatest = userCard?.LatestVersion ?? "";
                Trace($"Step 6 B4 planted: exit={plantUserOld.ExitCode} uiInstalled={uBeforeUpdateInstalled} hasUpdate={uBeforeUpdateHasUpdate} ver={uBeforeUpdateVer}->{uBeforeUpdateLatest}");

                var uUpdateRes = await RunBrokerTimedAsync(Revifox.WinGet.DualContextAction.Update, "BurntSushi.ripgrep.MSVC");
                await appsVm.LoadInstalledInventoryAsync();
                userCard = appsVm.VisibleCards.FirstOrDefault(c => c.Id.Equals("BurntSushi.ripgrep.MSVC", StringComparison.OrdinalIgnoreCase));
                report["userUpdate"] = new Dictionary<string, object?>
                {
                    ["olderPlantExit"] = plantUserOld.ExitCode,
                    ["uiBeforeUpdate_IsInstalled"] = uBeforeUpdateInstalled,
                    ["uiBeforeUpdate_HasUpdate"] = uBeforeUpdateHasUpdate,
                    ["uiBeforeUpdate_InstalledVersion"] = uBeforeUpdateVer,
                    ["uiBeforeUpdate_LatestVersion"] = uBeforeUpdateLatest,
                    ["outcome"] = uUpdateRes.Outcome.ToString(),
                    ["exitCode"] = uUpdateRes.ExitCode,
                    ["contextUsed"] = uUpdateRes.ContextUsed.ToString(),
                    ["detail"] = uUpdateRes.Detail,
                    ["uiAfterUpdate_IsInstalled"] = userCard?.IsInstalled == true,
                    ["uiAfterUpdate_HasUpdate"] = userCard?.HasUpdate == true,
                    ["uiAfterUpdate_InstalledVersion"] = userCard?.InstalledVersion ?? "",
                    ["uiAfterUpdate_LatestVersion"] = userCard?.LatestVersion ?? "",
                };
                Trace($"Step 6 B4 updated: outcome={uUpdateRes.Outcome} uiInstalled={userCard?.IsInstalled} hasUpdate={userCard?.HasUpdate} ver={userCard?.InstalledVersion}");
                FlushReport();

                await RunBrokerTimedAsync(Revifox.WinGet.DualContextAction.Uninstall, "BurntSushi.ripgrep.MSVC");
                appsVm.SearchQuery = "";
            }

            Trace("ALL STEPS COMPLETE");
            exitCode = 0;
        }
        catch (Exception ex)
        {
            Trace($"EXCEPTION: {ex}");
            report["error"] = ex.ToString();
        }
        finally
        {
            FlushReport();
            Shutdown(exitCode);
        }
    }

#endif

    // Startup timing hook; without the variable nothing here runs.
    private void MeasureOnFirstRender(Window window)
    {
        if (Environment.GetEnvironmentVariable("REVIFOX_MEASURE_STARTUP") is not { Length: > 0 } timingFile) return;
        window.ContentRendered += (_, _) =>
        {
            try
            {
                var line = StartupMeasurement();
                // Optional: visit all eight screens (real views, real view models, fixture or live data) and sample memory again, so the number reflects a window
                // with representative content and the chart loaded instead of an empty Home.
                if (Environment.GetEnvironmentVariable("REVIFOX_MEASURE_SCREENS") is { Length: > 0 } && window is ShellWindow shell)
                {
                    foreach (var screen in shell.Model.AllScreens)
                    {
                        shell.Model.Go(screen.Key);
                        shell.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
                    }
                    line += " " + ScreensMeasurement();
                }
                File.AppendAllText(timingFile, line + Environment.NewLine);
            }
            finally { Shutdown(); }
        };
    }

    private static string StartupMeasurement()
    {
        using var process = Process.GetCurrentProcess();
        var renderedMs = (DateTime.Now - process.StartTime).TotalMilliseconds;
        const double mib = 1024 * 1024;
        return string.Create(CultureInfo.InvariantCulture,
            $"renderedMs={renderedMs:0} workingSetMB={process.WorkingSet64 / mib:0.0} privateMB={process.PrivateMemorySize64 / mib:0.0} peakWorkingSetMB={process.PeakWorkingSet64 / mib:0.0}");
    }

    private static string ScreensMeasurement()
    {
        using var process = Process.GetCurrentProcess();
        const double mib = 1024 * 1024;
        return string.Create(CultureInfo.InvariantCulture, $"screensWorkingSetMB={process.WorkingSet64 / mib:0.0} screensPeakMB={process.PeakWorkingSet64 / mib:0.0}");
    }
}
