using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using Revifox.App.Data;
using Revifox.App.Design.Gallery;
using Revifox.App.Engine;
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
        // Explicit diagnostic self-verification of installed vs portable boundaries.
        if (TryGetArgValue(e.Args, "--verify-runtime=", out var verifyOutPath))
        {
            var runScan = e.Args.Any(a => string.Equals(a, "--verify-scan", StringComparison.OrdinalIgnoreCase));
            var runPreview = e.Args.Any(a => string.Equals(a, "--verify-preview", StringComparison.OrdinalIgnoreCase));
            _ = TryGetArgValue(e.Args, "--verify-preview-entry=", out var previewEntryId);
            _ = TryGetArgValue(e.Args, "--verify-quarantine=", out var quarantineFilePath);
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            _ = RunAndShutdownAsync(verifyOutPath, runScan, runPreview, previewEntryId, quarantineFilePath);
            return;
        }

        // Explicit launch of the design-system gallery with fixture data.
        if (GalleryOptions.IsGalleryRequest(e.Args))
        {
            var gallery = GalleryWindow.Open(GalleryOptions.Parse(e.Args));
            MeasureOnFirstRender(gallery);
            gallery.Show();
            return;
        }
#endif

        // The product window. Production release builds ignore --fixture.
        var runtimeMode = AppPaths.DetectRuntimeMode(Environment.ProcessPath);
        var databasePath = AppPaths.ResolveAppDatabasePath(runtimeMode, Environment.GetEnvironmentVariable("REVIFOX_DB"));
        var userStateDbPath = AppPaths.ResolveUserStateDatabasePath(runtimeMode, databasePath, Environment.GetEnvironmentVariable("REVIFOX_USER_DB"));
        var shellOptions = ShellOptions.Parse(e.Args);
#if REVIFOX_PRODUCTION_RELEASE
        shellOptions = shellOptions with { Fixture = null };
#endif
        _host = new ShellHost(shellOptions, databasePath, userStateDatabasePath: userStateDbPath, runtimeMode: runtimeMode);
        MeasureOnFirstRender(_host.Start());
        // First launch only, once the main window is up; a startup measurement must see the product window alone.
        if (Environment.GetEnvironmentVariable("REVIFOX_MEASURE_STARTUP") is not { Length: > 0 })
        {
            Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.ContextIdle, _host.ShowWelcomeIfNeeded);
            Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, _host.StartAutomaticUpdateCheckIfEnabled);
        }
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

    private async Task RunAndShutdownAsync(
        string outputJsonPath,
        bool runScan,
        bool runPreview,
        string previewEntryId,
        string quarantineFilePath)
    {
        var exitCode = 1;
        try
        {
            exitCode = await RunRuntimeVerificationAsync(outputJsonPath, runScan, runPreview, previewEntryId, quarantineFilePath);
        }
        catch (Exception ex)
        {
            // Diagnostic hook only (compiled out of production builds): say why instead of leaving no report.
            try { File.WriteAllText(outputJsonPath, JsonSerializer.Serialize(new Dictionary<string, object?> { ["error"] = ex.GetType().Name + ": " + ex.Message })); } catch (IOException) { }
        }
        finally
        {
            Shutdown(exitCode);
        }
    }

    /// <summary>
    /// Exercises the actual packaged app's <see cref="ShellHost"/> wiring: runtime-mode detection, shared read-only DB open,
    /// per-user "Keep as is" persistence, optional read-only Scan, optional live UAC-launched dry-run fix preview through
    /// <see cref="Screens.ReviewViewModel"/>, and installed-vs-portable quarantine boundary enforcement.
    /// </summary>
    private static async Task<int> RunRuntimeVerificationAsync(
        string outputJsonPath,
        bool runScan,
        bool runPreview,
        string previewEntryId,
        string quarantineFilePath)
    {
        var runtimeMode = AppPaths.DetectRuntimeMode(Environment.ProcessPath);
        var sharedDb = AppPaths.ResolveAppDatabasePath(runtimeMode, Environment.GetEnvironmentVariable("REVIFOX_DB"));
        var userStateDb = AppPaths.ResolveUserStateDatabasePath(runtimeMode, sharedDb, Environment.GetEnvironmentVariable("REVIFOX_USER_DB"));
        var data = new LiveAppData(sharedDb, userStateDatabasePath: userStateDb);
        var host = new ShellHost(new ShellOptions(null, "en", ThemeChoice.Light, UiMode.Advanced, "review"), sharedDb, data: data, userStateDatabasePath: userStateDb, runtimeMode: runtimeMode);

        try
        {
            var home = data.LoadHome();
            var facts = data.LoadSettingsFacts();
            var timeline = data.LoadTimeline();

            var keepSetOk = data.SetKeptAsIs("verify.m7.test-finding", true);
            var keepUnsetOk = data.SetKeptAsIs("verify.m7.test-finding", false);

            bool? scanSucceeded = null;
            int? scanSamples = null;
            bool? scanStartupDataGapPresent = null;
            string[]? scanItems = null; // fixed input names, statuses and reasons only
            if (runScan)
            {
                try
                {
                    var outcome = await data.ScanAsync(null, CancellationToken.None);
                    scanSucceeded = true;
                    scanSamples = outcome.Items.Count;
                    scanItems = [.. outcome.Items.Select(i => $"{i.Input}={i.Status}{(i.Reason is null ? "" : $" ({i.Reason})")}")];
                    var afterFindings = data.LoadFindings();
                    scanStartupDataGapPresent = afterFindings.Findings.Any(f => f.Id == "datagap.startup.count");
                }
                catch
                {
                    scanSucceeded = false;
                }
            }

            var canLaunchEngineHost = InstalledEngineLauncher.TryBuildLaunchStartInfo(
                Environment.ProcessPath,
                EnginePipe.DefaultName(),
                out _,
                out var engineLaunchReason);

            var portableBlocksEngine = false;
            if ((runtimeMode == RuntimeMode.Portable || host.DiagnosisOnly) && host.RealEngineClient is { } blockedClient)
            {
                try { _ = await blockedClient.GetStatusAsync(CancellationToken.None); }
                catch (EngineUnavailableException ex)
                {
                    portableBlocksEngine = ex.Message.Contains("diagnosis-only", StringComparison.OrdinalIgnoreCase)
                        || ex.Message.Contains("scan-and-diagnose", StringComparison.OrdinalIgnoreCase);
                }
            }

            var runtimeServices = host.CreateRuntimeServices();
            var reviewCheck = new Screens.ReviewViewModel(runtimeServices);
            reviewCheck.Refresh();
            var changesCheck = new Screens.ChangesViewModel(runtimeServices);
            await changesCheck.LoadAsync();
            var settingsCheck = new Screens.SettingsViewModel(runtimeServices);
            settingsCheck.Refresh();

            bool? previewConnected = null;
            bool? previewDryRun = null;
            string? previewError = null;
            string? previewEntryDisposition = null;
            if (runPreview)
            {
                try
                {
                    var services = host.CreateRuntimeServices();
                    var review = new Screens.ReviewViewModel(services);
                    review.Refresh();
                    await review.PlanSafeFixesAsync();
                    previewConnected = services.Engine.Connection == EngineConnection.Connected;
                    previewDryRun = !string.IsNullOrEmpty(review.PlanMode);

                    if (!string.IsNullOrWhiteSpace(previewEntryId))
                    {
                        var plan = await services.Engine.PlanAsync("verify-" + Guid.NewGuid().ToString("N"), [previewEntryId], [previewEntryId], CancellationToken.None);
                        previewConnected = services.Engine.Connection == EngineConnection.Connected;
                        previewDryRun = plan.DryRun;
                        previewEntryDisposition = plan.Entries.FirstOrDefault()?.Disposition.ToString() ?? "None";
                    }
                }
                catch (Exception ex)
                {
                    previewConnected = false;
                    previewError = ex.GetType().Name + ": " + ex.Message;
                }
            }

            bool? quarantineBlockedInPortable = null;
            bool? quarantineInstalledCycleOk = null;
            string? quarantineDetail = null;
            if (!string.IsNullOrWhiteSpace(quarantineFilePath))
            {
                var services = host.CreateRuntimeServices();
                var changes = new Screens.ChangesViewModel(services);
                changes.LoadQuarantine();
                var moveRes = services.Quarantine.QuarantineFile(quarantineFilePath);
                if (runtimeMode == RuntimeMode.Portable || host.DiagnosisOnly)
                {
                    var restoreRes = services.Quarantine.RestoreItem("fake-id");
                    var delRes = services.Quarantine.DeletePermanently("fake-id", confirmedIrreversible: true);
                    var purgeRes = services.Quarantine.PurgeExpired();
                    var uiDisabled = !changes.ChooseQuarantineFileCommand.CanExecute(null);
                    quarantineBlockedInPortable = services.Quarantine.IsDiagnosisOnlyBlocked
                        && uiDisabled
                        && moveRes.Outcome != Revifox.Quarantine.QuarantineOutcome.Quarantined
                        && restoreRes.Outcome != Revifox.Quarantine.RestoreOutcome.Restored
                        && delRes.PurgedCount == 0
                        && purgeRes.PurgedCount == 0
                        && File.Exists(quarantineFilePath);
                    quarantineDetail = $"uiDisabled={uiDisabled}, move={moveRes.Outcome}, restore={restoreRes.Outcome}, delPurged={delRes.PurgedCount}, fileStillPresent={File.Exists(quarantineFilePath)}";
                }
                else
                {
                    var movedId = moveRes.Entry?.Id;
                    var movedOk = moveRes.Outcome == Revifox.Quarantine.QuarantineOutcome.Quarantined && !string.IsNullOrEmpty(movedId) && !File.Exists(quarantineFilePath);
                    var restoredOk = false;
                    var deletedOk = false;
                    if (movedOk)
                    {
                        var restoreRes = services.Quarantine.RestoreItem(movedId!, overwriteExisting: false);
                        restoredOk = restoreRes.Outcome == Revifox.Quarantine.RestoreOutcome.Restored && File.Exists(quarantineFilePath);
                        if (restoredOk)
                        {
                            var move2 = services.Quarantine.QuarantineFile(quarantineFilePath);
                            if (move2.Outcome == Revifox.Quarantine.QuarantineOutcome.Quarantined && move2.Entry is not null)
                            {
                                var delRes = services.Quarantine.DeletePermanently(move2.Entry.Id, confirmedIrreversible: true);
                                deletedOk = delRes.PurgedCount == 1 && !File.Exists(quarantineFilePath);
                            }
                        }
                    }
                    quarantineInstalledCycleOk = !services.Quarantine.IsDiagnosisOnlyBlocked && movedOk && restoredOk && deletedOk;
                    quarantineDetail = $"movedOk={movedOk}, restoredOk={restoredOk}, deletedOk={deletedOk}";
                }
            }

            var report = new Dictionary<string, object?>
            {
                ["runtimeMode"] = runtimeMode.ToString(),
                ["diagnosisOnly"] = host.DiagnosisOnly,
                ["usesSplitUserStore"] = !string.Equals(Path.GetFullPath(sharedDb), Path.GetFullPath(userStateDb), StringComparison.OrdinalIgnoreCase),
                ["sharedDbExists"] = File.Exists(sharedDb),
                ["sharedDbReadable"] = !home.DatabaseError && !timeline.DatabaseError,
                ["watcherLastRunHealth"] = facts.LastRun.ToString(),
                ["keepAsIsSetOk"] = keepSetOk,
                ["keepAsIsUnsetOk"] = keepUnsetOk,
                ["scanSucceeded"] = scanSucceeded,
                ["scanItemCount"] = scanSamples,
                ["scanItems"] = scanItems,
                ["scanStartupDataGapPresent"] = scanStartupDataGapPresent,
                ["reviewPreviewSafeEnabled"] = reviewCheck.PlanSafeFixesCommand.CanExecute(null),
                ["reviewPlanEnabled"] = reviewCheck.PlanCommand.CanExecute(null),
                ["reviewApplyEnabled"] = reviewCheck.ApplyCommand.CanExecute(null),
                ["reviewModeNote"] = reviewCheck.ModeNote,
                ["changesTryAgainVisible"] = changesCheck.ShowEngineUnavailable,
                ["changesLiveUndoAvailable"] = changesCheck.Live,
                ["changesEngineLabel"] = changesCheck.EngineLabel,
                ["settingsApplyOptInAvailable"] = settingsCheck.ApplyOptInAvailable,
                ["canBuildInstalledEngineLaunch"] = canLaunchEngineHost,
                ["engineLaunchNote"] = canLaunchEngineHost ? "Installed Program Files engine host verified" : engineLaunchReason,
                ["portableBlocksEngine"] = portableBlocksEngine,
                ["previewConnected"] = previewConnected,
                ["previewDryRun"] = previewDryRun,
                ["previewEntryDisposition"] = previewEntryDisposition,
                ["previewError"] = previewError,
                ["quarantineBlockedInPortable"] = quarantineBlockedInPortable,
                ["quarantineInstalledCycleOk"] = quarantineInstalledCycleOk,
                ["quarantineDetail"] = quarantineDetail,
            };

            var dir = Path.GetDirectoryName(Path.GetFullPath(outputJsonPath));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(outputJsonPath, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }
        finally
        {
            host.RealEngineClient?.Dispose();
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
