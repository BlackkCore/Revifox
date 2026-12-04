using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Windows;
using Uia = System.Windows.Automation;

namespace Revifox.M7SandboxLab;

/// <summary>
/// <c>--verify-delivery</c>: the exact installer to be delivered, with the documented trust setup and nothing else. It signs nothing,
/// writes no trust-config and uses only the pins and the signed fix list compiled and shipped in the product.
/// Phase 1 (the Sandbox's default administrator, UAC off): trust setup, clean install, standard-user checks.
/// Phase 2 (after a guest restart with UAC on): the installed app launched unelevated by an unelevated process, welcome, scan, preview,
/// warning, real apply and undo. This disposable guest elevates without prompting (ConsentPromptBehaviorAdmin=0), so the consent
/// prompt itself is NOT checked here.
/// </summary>
internal static partial class Program
{
    private const string CertificateFile = "revifox-private-release.cer";
    // The UI Automation tree also lists collapsed elements, so a check must look for what a result adds, never for what it hides.
    private static bool ShowsLastScan(IEnumerable<string> texts) =>
        texts.Any(t => t.StartsWith("Last scan: ", StringComparison.Ordinal) && t.Any(char.IsDigit)); // LastScanFormat
    private const string DeliveryEntryId = "enable-usb-selective-suspend-dc"; // no test record anywhere: goes through the warning
    private static readonly string DeliveryStatePath = Path.Combine(SandboxOutDir, "delivery-state.json");

    private sealed record DeliveryState(uint Original, uint? ValueBeforePreset, string GpuValue, int InstallChecksFailed, string From = "");

    private static int RunTwoPhase(Func<int> first, Func<int> second)
    {
        Directory.CreateDirectory(SandboxWorkDir);
        try { return File.Exists(DeliveryStatePath) ? second() : first(); }
        catch (Exception ex)
        {
            Record("Delivery_UnhandledException", false, ex.ToString());
            return FinishDelivery();
        }
    }

    private static int FinishDelivery()
    {
        var failed = Results.Count(r => !r.Passed);
        WriteLine($"SUMMARY: {Results.Count - failed}/{Results.Count} passed in this phase, {failed} failed.");
        var earlier = File.Exists(DeliveryStatePath) ? JsonSerializer.Deserialize<DeliveryState>(File.ReadAllText(DeliveryStatePath))!.InstallChecksFailed : 0;
        File.WriteAllText(DonePath, failed == 0 && earlier == 0 ? "PASS" : "FAIL", new UTF8Encoding(false));
        foreach (var log in Directory.EnumerateFiles(SandboxWorkDir, "*.log")) // kept for diagnosing a failed check
            File.Copy(log, Path.Combine(SandboxOutDir, Path.GetFileName(log)), overwrite: true);
        _ = RunSystemExe("shutdown.exe", ["/s", "/t", "5"], 10_000);
        return failed == 0 ? ExitPassed : ExitCheckFailed;
    }

    private static void RecordGuestOs()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")!;
        string Value(string name) => key.GetValue(name)?.ToString() ?? "unknown";
        WriteLine($"GuestOS: ProductName='{Value("ProductName")}', EditionID='{Value("EditionID")}', DisplayVersion='{Value("DisplayVersion")}', Build={Value("CurrentBuildNumber")}.{Value("UBR")}");
    }

    private static WinVerifyTrustSignatureVerifier ProductVerifier() => new(EngineHostTrustConfig.ProductionPublisherThumbprints);

    /// <summary>The one documented trust step (docs/INSTALL.md): the public certificate into LocalMachine\Root, nothing else.</summary>
    private static void ImportReleaseCertificate(string payloadDir, string msi)
    {
        var cer = Path.Combine(payloadDir, CertificateFile);
        using var certificate = X509CertificateLoader.LoadCertificateFromFile(cer);
        WriteLine($"Certificate: {certificate.Subject}, SHA-256={certificate.GetCertHashString(HashAlgorithmName.SHA256)}, notAfterUtc={certificate.NotAfter.ToUniversalTime():u}, hasPrivateKey={certificate.HasPrivateKey}");
        var before = ProductVerifier().Verify(msi);
        Record("Trust_RefusedBeforeSetup", before.Status == BinarySignatureStatus.UntrustedOrInvalidSignature, before.ToString());
        var import = RunExe(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $"Import-Certificate -FilePath '{cer}' -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null"], 60_000);
        var after = ProductVerifier().Verify(msi);
        Record("Trust_InstallerSignedByPinnedPublisherAfterSetup", import.ExitCode == 0 && after.IsTrusted, $"importExit={import.ExitCode}, {after}");
    }

    private static void RecordInstalledSignatures(string root)
    {
        var verifier = ProductVerifier();
        var files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .Where(f => f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)).ToList();
        var untrusted = files.Where(f => WinVerifyTrustSignatureVerifier.RunWinVerifyTrust(f) != 0).Select(Path.GetFileName).ToList();
        var ours = files.Where(f => Path.GetFileName(f).StartsWith("Revifox", StringComparison.OrdinalIgnoreCase)).ToList();
        var notOurs = ours.Where(f => !verifier.IsSignedByUs(f)).Select(Path.GetFileName).ToList();
        Record("Install_EveryBinarySignatureVerifies", untrusted.Count == 0, $"{files.Count} exe/dll checked; failing: {(untrusted.Count == 0 ? "none" : string.Join(",", untrusted.Take(10)))}");
        Record("Install_ProductBinariesSignedByPinnedPublisher", ours.Count > 0 && notOurs.Count == 0, $"{ours.Count} Revifox files; failing: {(notOurs.Count == 0 ? "none" : string.Join(",", notOurs.Take(10)))}");
        var testTrust = Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostTrustConfig.FileName);
        Record("Install_NoTestTrustOverride", !File.Exists(testTrust), $"trust-config present={File.Exists(testTrust)}");
    }

    private static string ProbeEngineSession(string name)
    {
        var sid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;
        var probe = RunExe(Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.EngineHostExeName),
            ["--ipc-session", "--pipe", name, "--user-sid", sid, "--session-id", Process.GetCurrentProcess().SessionId.ToString(), "--idle-timeout-seconds", "3"], 60_000);
        return probe.StdOut.Trim().Replace(Environment.NewLine, " | ");
    }

    private static int DeliveryInstall()
    {
        File.WriteAllText(LiveLogPath, "", new UTF8Encoding(false));
        WriteLine("=== DELIVERY 1/2: trust setup and clean install of the delivered installer ===");
        RecordGuestOs();
        var payload = Path.Combine(AppContext.BaseDirectory, "payload");
        var msi = CopyPayload("new.msi");
        var zip = CopyPayload("portable.zip");
        WriteLine($"InstallerSha256: {ComputeSha256(msi)}");
        WriteLine($"PortableSha256: {ComputeSha256(zip)}");
        ImportReleaseCertificate(payload, msi);

        CheckUnsafeDestinationsRefused(msi);
        _ = VerifyCleanInstallAndWatcher(msi, Work("install-delivery.log"));
        var root = AppPaths.DefaultInstallRoot;
        Thread.Sleep(10_000);
        Record("Silent_DidNotLaunchApp", Process.GetProcessesByName("Revifox.App").Length == 0, "no Revifox.App process after the silent install");
        CheckInstalledAt("Silent_DefaultFolderAndShortcuts", root, startMenu: true, desktop: false);
        CheckWatcherTask("Silent_WatcherTaskRunsAndSucceeds", root, elevate: false);
        var repair = Msiexec($"/fa \"{msi}\" /qn", "repair.log");
        Record("Repair_Succeeds", repair == 0, $"msiexec /fa exit={repair}");
        CheckInstalledAt("Repair_KeepsFolderAndShortcuts", root, startMenu: true, desktop: false);
        RecordInstalledSignatures(root);
        var first = ProbeEngineSession("revifox-lab-delivery-seed");
        Record("Install_ShippedFixListAcceptedByCleanInstall",
            first.Contains("catalog-seed: Accepted", StringComparison.Ordinal) && first.Contains("source=VerifiedCatalogStore", StringComparison.Ordinal)
            && first.Contains("apply-mode: dry-run", StringComparison.Ordinal), first);
        // The task check above ran the watcher again, so the "app does not write the shared store" fingerprint is taken here.
        VerifyStandardUserAndAppModes(zip, ComputeSha256(AppPaths.DefaultMeasurementsDbPath), devProbes: false);
        _ = RunSystemExe("net.exe", ["user", "RevifoxStd", "/delete"], 15_000); // the restart must log straight back in

        // A value different from the fix's target, so the fix has something to do. Set as the guest administrator, before the app is involved.
        var entries = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(root, "catalog", "entries"));
        var (start, found) = PreparePowerValue((SetPowerSetting)entries.Single(e => e.Id == DeliveryEntryId).Apply!.Single());
        var gpu = new WindowsSystemAdapter().Detect(entries.Single(e => e.Id == GpuId).Apply![0]).Value ?? "absent";
        CheckUnsignedCallersRefused(root);
        SeedStuckChange(); // resolved from the installed app in the second phase

        SaveFirstPhase(start, found, gpu);
        RestartWithUacOn();
        return ExitPassed;
    }

    private static Uia.AutomationElement? ButtonNamed(Uia.AutomationElement root, string name) =>
        FindAll(root, Uia.ControlType.Button).FirstOrDefault(b => b.Current.Name == name);

    private static (Process App, Uia.AutomationElement? Window) StartAppAsUser(string appExe)
    {
        var app = Process.Start(new ProcessStartInfo(appExe) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(appExe)! })!;
        var window = WaitFor(() => FindAppWindow(app.Id), AppWindowTimeoutMs);
        if (window is not null) _ = WaitFor(() => NavItem(window, "review"), AppWindowTimeoutMs);
        return (app, window);
    }

    private static void CheckWelcomeShownOnce(string appExe)
    {
        var (app, window) = StartAppAsUser(appExe);
        var token = InspectProcessToken(app.Id);
        Record("Launch_NormalUser", window is not null && token is { Error: null, IsElevated: false, IsAdminEnabled: false } && token.IntegrityRid <= 0x2000, token.Format());
        if (window is null) { CloseAppAndHost(app, "welcome"); return; }
        var browsers = Process.GetProcessesByName("msedge").Length;
        var later = WaitFor(() => ById(window, "welcome-later"), ControlTimeoutMs);
        Thread.Sleep(1000);
        CaptureScreenPng("delivery-welcome.png");
        if (later is not null) Invoke(later);
        var closed = later is not null && WaitUntil(() => ById(window, "welcome-later") is null, ControlTimeoutMs);
        Thread.Sleep(2000);
        Record("Welcome_ShownOnFirstLaunchAndDismissed", closed && Process.GetProcessesByName("msedge").Length == browsers,
            $"shown={later is not null}, closed={closed}, browserProcesses before={browsers} after={Process.GetProcessesByName("msedge").Length}");
        CloseAppAndHost(app, "welcome");

        var (again, secondWindow) = StartAppAsUser(appExe);
        Thread.Sleep(8000);
        Record("Welcome_NotShownAgain", secondWindow is not null && ById(secondWindow, "welcome-later") is null, $"secondLaunchWindow={secondWindow is not null}");
        CloseAppAndHost(again, "welcome-again");
    }

    private static void CheckScan(Uia.AutomationElement window)
    {
        long Rows() => RowCounts(AppPaths.DefaultUserStateDbPath).Values.Sum() + RowCounts(AppPaths.DefaultMeasurementsDbPath).Values.Sum();
        var userBefore = RowCounts(AppPaths.DefaultUserStateDbPath);
        if (!Navigate(window, "home", "Scan_NavigateHome")) return;
        var scan = WaitFor(() => ButtonNamed(window, "Scan this PC") is { Current.IsEnabled: true } b ? b : null, ControlTimeoutMs);
        if (scan is null) { Record("Scan_Complete", false, "no enabled 'Scan this PC' button"); return; }
        Invoke(scan);
        var started = WaitUntil(() => ButtonNamed(window, "Scan this PC") is not { Current.IsEnabled: true }, ControlTimeoutMs);
        var finished = started && WaitUntil(() => ButtonNamed(window, "Scan this PC") is { Current.IsEnabled: true }, 240_000);
        Thread.Sleep(2000);
        CaptureScreenPng("delivery-scan.png");
        var userAfter = RowCounts(AppPaths.DefaultUserStateDbPath);
        var shown = Texts(window).Where(t => t.Length < 120).Distinct().Take(60);
        Record("Scan_Complete", finished && userAfter.Values.Sum() > userBefore.Values.Sum() && ShowsLastScan(Texts(window)),
            $"started={started}, finished={finished}, userRows {userBefore.Values.Sum()} -> {userAfter.Values.Sum()}, allRows={Rows()}, screen='{string.Join(" / ", shown)}'");
    }

    private static int DeliveryUi()
    {
        var state = JsonSerializer.Deserialize<DeliveryState>(File.ReadAllText(DeliveryStatePath))!;
        WriteLine("=== DELIVERY 2/2: installed app, unelevated ===");
        var lab = InspectProcessToken(Environment.ProcessId);
        Record("Launch_LabIsUnelevated", lab is { Error: null, IsElevated: false, IsAdminEnabled: false }, lab.Format());
        var appExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.AppExeName);
        var hostExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.EngineHostExeName);
        var entries = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(AppPaths.DefaultInstallRoot, "catalog", "entries"));
        var entry = entries.Single(e => e.Id == DeliveryEntryId);
        var op = (SetPowerSetting)entry.Apply!.Single();
        var gpu = entries.Single(e => e.Id == GpuId);
        var adapter = new WindowsSystemAdapter();
        uint? Real() => ParsePowerUint(adapter.Detect(op).Value);
        string Gpu() => adapter.Detect(gpu.Apply![0]).Value ?? "absent";
        var facts = WindowsPcEnvironment.Read();
        DecideAcceptance(entry);
        Record("Delivery_StartingState", Real() == state.Original && _uiLiveNeedsAcceptance,
            $"{DeliveryEntryId}={Real()} (expected {state.Original}, target {op.Value}), gpu={Gpu()}, featureVersion={facts.FeatureVersion}, edition={facts.Profile.Edition}, needsAcceptance={_uiLiveNeedsAcceptance}");

        CheckWelcomeShownOnce(appExe);

        var (app, window) = StartAppAsUser(appExe);
        if (window is null) { Record("Delivery_AppWindow", false, "no window"); return FinishDelivery(); }
        CheckScan(window);

        // Opt in through Settings (the elevated verb), then preview: nothing may change.
        TurnApplyOn(window);
        // Still on Settings: what the installed app says about its fix list, the network and undoing.
        var settingsTexts = Texts(window).Where(t => t.StartsWith("Fix catalog", StringComparison.Ordinal) || t.StartsWith("Telemetry", StringComparison.Ordinal)).Distinct().ToList();
        Record("Settings_ShowsTheCorrectedTexts",
            settingsTexts.Contains("Fix catalog: included with this build.")
            && settingsTexts.Any(t => t.StartsWith("Telemetry: off. Revifox collects and sends no usage data", StringComparison.Ordinal))
            && ById(window, "revert-all-preview") is not null,
            $"{string.Join(" / ", settingsTexts)}; revertAllButton={ById(window, "revert-all-preview") is not null}");
        if (PlanEntry(window, DeliveryEntryId, "Preview", alsoTick: GpuId))
        {
            var confirm = WaitFor(() => Under(window, "review-confirm", DeliveryEntryId), PlanTimeoutMs);
            var label = NameOf(window, "review-engine-label");
            Record("Preview_ChangesNothing", confirm is not null && label.Contains(EnEngineLive, StringComparison.Ordinal) && Real() == state.Original && Gpu() == state.GpuValue,
                $"confirmRow={confirm is not null}, engineLabel='{label}', value={Real()} (original {state.Original}), gpu={Gpu()} (original {state.GpuValue}), plan='{PlanText(window)}'");
            Record("Gpu_PreviewOnly", confirm is not null && Under(window, "review-confirm", GpuId) is null, $"gpuConfirmRow={Under(window, "review-confirm", GpuId) is not null}");
            if (confirm is not null && Toggle(confirm, "Cancel_ConfirmTick"))
            {
                var accept = WaitFor(() => ById(window, "review-accept-warning"), ControlTimeoutMs);
                Thread.Sleep(1000);
                CaptureScreenPng("delivery-warning.png");
                var blocked = ById(window, "review-apply") is { Current.IsEnabled: false };
                var refused = "";
                try { if (ById(window, "review-apply") is { } apply) Invoke(apply); }
                catch (Exception ex) { refused = ex.GetType().Name; }
                // Tick, then take it back: the button must close again.
                var reblocked = false;
                if (accept is not null && Toggle(accept, "Cancel_Accept"))
                {
                    ((Uia.TogglePattern)accept.GetCurrentPattern(Uia.TogglePattern.Pattern)).Toggle();
                    reblocked = WaitUntil(() => ById(window, "review-apply") is { Current.IsEnabled: false }, ControlTimeoutMs);
                }
                Thread.Sleep(3000);
                Record("Warning_NotAccepted_NothingChanges", accept is not null && blocked && reblocked && Real() == state.Original,
                    $"warningBox={accept is not null}, applyDisabled={blocked}, invokeRefused={refused}, disabledAfterUntick={reblocked}, value={Real()} (original {state.Original})");
            }
        }
        CloseAppAndHost(app, "cancel"); // walking away from the confirmation
        Record("Warning_CancelledByClosing_NothingChanged", Real() == state.Original && Gpu() == state.GpuValue, $"value={Real()} (original {state.Original}), gpu={Gpu()}");

        // Accept, apply for real, undo: PositiveLeg also checks the warning again and that GPU scheduling stays untouched.
        var launched = LaunchApp(appExe, "Apply_AppWindow");
        if (launched.Window is not null)
            _ = PositiveLeg(launched.App, launched.Window, hostExe, ProductVerifier(), adapter, op, DeliveryEntryId, entry.Title, state.Original, gpu);
        CloseAppAndHost(launched.App, "apply");
        Record("Undo_ExactOriginalAtEnd", Real() == state.Original && Gpu() == state.GpuValue, $"value={Real()} (original {state.Original}), gpu={Gpu()} (original {state.GpuValue})");

        // Changes are enabled now, so the half-done row offers its actions; look at it in both themes and languages before resolving it.
        CheckThemesAndLanguages(appExe);

        // Two sessions: resolve the seeded half-done change, then apply again from a fresh one and revert everything.
        var recovery = LaunchApp(appExe, "Recovery_AppWindow");
        if (recovery.Window is not null) CheckKeepFromUi(recovery.Window, adapter);
        CloseAppAndHost(recovery.App, "recovery");
        var revert = LaunchApp(appExe, "RevertAll_AppWindow");
        if (revert.Window is not null) CheckRevertEverything(revert.App, revert.Window, hostExe, adapter, op, entry, state.Original, gpu);
        CloseAppAndHost(revert.App, "revert-all");
        Record("RevertEverything_ExactOriginalAtEnd", Real() == state.Original && Gpu() == state.GpuValue, $"value={Real()} (original {state.Original}), gpu={Gpu()} (original {state.GpuValue})");

        CheckPortableScanOnly();

        var uninstall = Msiexec($"/x \"{Work("new.msi")}\" /qn", "delivery-uninstall.log", elevate: true);
        Record("Silent_UninstallSucceeds", uninstall == 0, $"msiexec /x exit={uninstall}");
        CheckUninstalled("Silent_UninstallLeavesNothingInstalled", AppPaths.DefaultInstallRoot, elevate: true);
        Record("Silent_UninstallKeepsHistory", File.Exists(AppPaths.DefaultUserStateDbPath), $"user history exists={File.Exists(AppPaths.DefaultUserStateDbPath)}");
        return FinishDelivery();
    }
}
