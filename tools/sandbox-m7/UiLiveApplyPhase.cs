using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Windows;
using Revifox.Updater;
using Revifox.Windows.Security;
using Uia = System.Windows.Automation;

namespace Revifox.M7SandboxLab;

/// <summary>
/// --verify-ui-live-apply: INSTALLED App UI (driven by UI Automation, no App flag or hidden entry point) -> installed engine host launched by the App
/// (runas) -> authenticated pipe (signature + same user/session) -> real apply -> real undo, then the same flow with the opt-in OFF must not write.
/// Every wait is bounded; a "SKIP" detail means NOT validated.
/// </summary>
internal static partial class Program
{
    // Power entries that change a per-machine value (the App and the elevated engine are the same user anyway; HKCU entries are avoided on purpose).
    // The first has no test record anywhere, so it goes through the warning and its acceptance box; the rest are tested on 24H2 Enterprise.
    private static readonly string[] UiLiveCandidates = ["enable-usb-selective-suspend-dc",
        "set-ac-display-timeout-15m", "set-ac-sleep-timeout-30m", "set-dc-display-timeout-5m", "set-dc-sleep-timeout-15m"];
    private const string EnWarningUntested = "Not tested on your Windows version or edition"; // WarningUntested
    private static bool _uiLiveNeedsAcceptance;
    private const string HostProcessName = "Revifox.Engine.Host";
    private static string? _lastChangeId; // the journal id the last apply report showed
    // Preview-only fix: ticked next to the fix under test, so one accepted warning and one Apply run with it in the same preview.
    private const string GpuId = "enable-hardware-gpu-scheduling";
    private const string EnGpuPreviewOnly = "Preview only: Revifox cannot yet check"; // Availability_HardwareNotVerified

    // English texts mirrored from src/Revifox.App/Resources/Strings.resx. Structure (which controls exist) is asserted first; these are matched and always recorded.
    private const string EnReviewLiveNote = "Changes are allowed on this PC.";          // ReviewLiveNote
    private const string EnEngineLive = "Engine: connected, changes allowed";             // Engine_ConnectedLive
    private const string EnApplyDone = "The changes were made.";                          // ApplyDone
    private const string EnRestored = "Restored";                                         // Verdict_Restore

    private const int AppWindowTimeoutMs = 60_000;
    private const int ControlTimeoutMs = 30_000;
    private const int PlanTimeoutMs = 120_000; // the first plan launches the elevated engine host and loads the signed store
    private const int WriteTimeoutMs = 60_000;

    private static void VerifyUiLiveApply(string workDir, string msi100)
    {
        WriteLine("--- 0. Clean Install of Packaged MSI 1.0.0 ---");
        var installRc = RunSystemExe("msiexec.exe", ["/i", msi100, "/qn", "/norestart", "/l*v", Path.Combine(workDir, "install-ui-live.log")], 300_000);
        Record("UiLive_MsiInstall_1_0_0", installRc.ExitCode == 0, $"msiexec exit={installRc.ExitCode}");
        if (installRc.ExitCode != 0) return;

        var installRoot = AppPaths.DefaultInstallRoot;
        var appExe = Path.Combine(installRoot, AppPaths.AppExeName);
        var hostExe = Path.Combine(installRoot, AppPaths.EngineHostExeName);
        var adminDir = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true);
        var optInFlag = adminDir.GetFilePath(EngineHostRunner.ApplyOptInFileName);

        WriteLine("--- 1. Sandbox-Only Test Credentials, Signed Store of the Shipped Entries, Opt-In ON via the Installed Verb ---");
        var cerPath = Path.Combine(workDir, "sandbox-ui-live.cer");
        var psSign = string.Join("; ",
            "$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Revifox Sandbox UI Live Test' -CertStoreLocation 'Cert:\\LocalMachine\\My' -HashAlgorithm SHA256 -KeyExportPolicy NonExportable",
            $"Export-Certificate -Cert $cert -FilePath '{cerPath}' -Force | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPublisher' | Out-Null",
            $"$s1 = Set-AuthenticodeSignature -FilePath '{appExe}' -Certificate $cert -HashAlgorithm SHA256",
            $"$s2 = Set-AuthenticodeSignature -FilePath '{hostExe}' -Certificate $cert -HashAlgorithm SHA256",
            "Write-Output ($s1.Status.ToString() + ',' + $s2.Status.ToString())");
        var signProc = RunExe(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psSign], 60_000);
        if (!File.Exists(cerPath))
        {
            Record("UiLive_TestCredentialsProvisioned", false, $"test certificate not exported (exit={signProc.ExitCode}, err={signProc.StdErr.Trim()})");
            return;
        }
        var thumb = X509CertificateLoader.LoadCertificateFromFile(cerPath).GetCertHashString(HashAlgorithmName.SHA256);
        var verifier = new WinVerifyTrustSignatureVerifier([thumb]);
        var signedOk = verifier.IsSignedByUs(appExe) && verifier.IsSignedByUs(hostExe);

        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        File.WriteAllText(adminDir.GetFilePath(EngineHostTrustConfig.FileName), JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [thumb],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        Record("UiLive_TestCredentialsProvisioned", signedOk, $"signStatus={signProc.StdOut.Trim()}, appAndHostVerifiedAgainstTestThumbprint={signedOk}, trustConfig=thumbprint+testRootKey");
        if (!signedOk) return;

        IReadOnlyList<CatalogEntry> shipped;
        try
        {
            shipped = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(installRoot, "catalog", "entries"));
            var now = DateTimeOffset.UtcNow;
            var catBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(new Revifox.Catalog.Catalog
            {
                SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 2, Entries = [.. shipped],
            }));
            var manifest = CatalogSigner.SignManifest(catPriv, catBytes);
            var bundle = new CatalogBundle(
                CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, now.AddHours(-1).ToUnixTimeSeconds(), now.AddDays(7).ToUnixTimeSeconds()),
                manifest,
                CatalogSigner.SignTimestamp(catPriv, manifest, 1, now.AddMinutes(-5).ToUnixTimeSeconds(), now.AddDays(3).ToUnixTimeSeconds()),
                CatalogSigner.SignRevocations(catPriv, 1, []),
                new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catBytes });
            Directory.CreateDirectory(AppPaths.DefaultCatalogCacheDirectory);
            var up = new CatalogStore(new DiskCatalogDirectory(AppPaths.DefaultCatalogCacheDirectory), "1.0.0", Convert.FromHexString(rootPubHex)).Update(bundle, now);
            Record("UiLive_VerifiedStoreOfShippedEntries", up.Swapped && up.Verification.IsAccepted && shipped.Count == 61,
                $"shippedEntries={shipped.Count} (expected 61), swapped={up.Swapped}, accepted={up.Verification.IsAccepted}, ioFailed={up.IoFailed}");
            if (!up.Swapped || !up.Verification.IsAccepted) return;
        }
        catch (Exception ex)
        {
            Record("UiLive_VerifiedStoreOfShippedEntries", false, $"{ex.GetType().Name}: {ex.Message}");
            return;
        }

        var adapter = new WindowsSystemAdapter();
        SetPowerSetting? targetOp = null;
        string entryId = "", entryTitle = "";
        uint? original = null, startValue = null; // startValue: what this guest had before any pre-set; cleanup restores it
        Process? app = null;
        try
        {
            var on = RunExe(hostExe, ["--set-apply-optin", "on", "--user-confirmed"], 30_000);
            Record("UiLive_OptInOnViaInstalledVerb", on.ExitCode == 0 && File.Exists(optInFlag), $"exit={on.ExitCode}, flagPresent={File.Exists(optInFlag)}, out={on.StdOut.Trim()}");
            if (on.ExitCode != 0) return;

            // The installed host's own decision for a session started now (no client connects; it idles out after 3 s).
            var sid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;
            var session = Process.GetCurrentProcess().SessionId;
            var probe = RunExe(hostExe, ["--ipc-session", "--pipe", "revifox-lab-ui-live-probe", "--user-sid", sid, "--session-id", session.ToString(), "--idle-timeout-seconds", "3"], 60_000);
            var decidesLive = probe.StdOut.Contains("apply-mode: live (apply opt-in on, verified catalog)", StringComparison.Ordinal)
                && probe.StdOut.Contains("source=VerifiedCatalogStore", StringComparison.Ordinal);
            Record("UiLive_InstalledHostDecidesLive", decidesLive, probe.StdOut.Trim().Replace(Environment.NewLine, " | "));
            if (!decidesLive) return;

            WriteLine("--- 2. Entry Selection (gate, servicing, managed state and a real current value different from the target) ---");
            var facts = WindowsPcEnvironment.Read();
            var notes = new List<string>();
            foreach (var id in UiLiveCandidates)
            {
                var entry = shipped.FirstOrDefault(e => e.Id == id);
                if (entry?.Apply is not [SetPowerSetting op]) { notes.Add($"{id}: not in the installed catalog as one SetPowerSetting"); continue; }
                var status = ExecutionGate.StatusFor(entry, facts.FeatureVersion, facts.Profile.Edition);
                var open = facts.Profile.OpenByAcceptance(entry, facts.FeatureVersion);
                var blocker = facts.Profile.ManagedBlock ?? (open ? null : facts.Profile.CompatibilityProblem(entry, facts.FeatureVersion)
                    ?? ExecutionGate.ServicingProblem(facts.FeatureVersion, facts.Profile.Edition, DateTimeOffset.UtcNow)
                    ?? (status < ExecutionGate.MinimumStatus ? $"validation status {status}" : null));
                if (blocker is not null) { notes.Add($"{id}: {blocker}"); continue; }
                var needsAcceptance = open && ValidationGate.WarningFor(entry, facts.FeatureVersion, facts.Profile.Edition, DateTimeOffset.UtcNow).Needed;
                var snap = adapter.Detect(op);
                var cur = ParsePowerUint(snap.Value);
                var start = cur;
                if (needsAcceptance && cur == op.Value)
                {
                    // A guest already at the target could never reach the warning path: move this disposable guest off it first.
                    var set = adapter.Apply(op with { Value = op.Value == 0 ? 1u : 0u }, MutationPrecondition.Expecting(snap));
                    cur = ParsePowerUint(adapter.Detect(op).Value);
                    notes.Add($"{id}: guest value PRE-SET by the lab from {start} to {cur} ({set.Outcome} {set.Reason})");
                }
                if (cur is null || cur == op.Value) { notes.Add($"{id}: current={snap.Value} (target {op.Value})"); continue; }
                (targetOp, entryId, entryTitle, original, startValue) = (op, id, entry.Title, cur, start);
                _uiLiveNeedsAcceptance = needsAcceptance;
                break;
            }
            var env = $"featureVersion={facts.FeatureVersion}, edition={facts.Profile.Edition?.ToString() ?? "unknown"}, managed={facts.Profile.ManagedState}";
            if (targetOp is null)
            {
                Record("UiLive_EntrySelected", false, $"BLOCKED no candidate the engine would run here ({env}): {string.Join("; ", notes)}");
                return;
            }
            Record("UiLive_EntrySelected", true, $"{entryId} ({targetOp.Setting}/{targetOp.Source}): real current={original}, target={targetOp.Value}, {env}{(notes.Count > 0 ? "; passed over: " + string.Join("; ", notes) : "")}");

            var gpu = shipped.First(e => e.Id == GpuId);

            WriteLine("--- 3. Installed App UI -> Engine (runas) -> Authenticated Pipe -> Real Apply -> Real Undo ---");
            var launched = LaunchApp(appExe, "UiLive_AppWindow");
            app = launched.App;
            if (launched.Window is null) return;
            CaptureBrandShots();
            if (PositiveLeg(app, launched.Window, hostExe, verifier, adapter, targetOp, entryId, entryTitle, original!.Value, gpu))
                CheckRevokedConfirmation(launched.Window, hostExe, adapter, targetOp, entryId, original.Value);
        }
        finally
        {
            CloseAppAndHost(app, "cleanup");
            try
            {
                var offFinal = RunExe(hostExe, ["--set-apply-optin", "off", "--user-confirmed"], 30_000);
                WriteLine($"  cleanup: opt-in off exit={offFinal.ExitCode}, flagPresent={File.Exists(optInFlag)}");
            }
            catch (Exception ex) { WriteLine($"  cleanup: opt-in off failed: {ex.GetType().Name}: {ex.Message}"); }
            if (targetOp is not null && startValue is { } orig)
            {
                try
                {
                    var now = adapter.Detect(targetOp);
                    if (ParsePowerUint(now.Value) != orig)
                    {
                        var r = adapter.Apply(targetOp with { Value = orig }, MutationPrecondition.Expecting(now));
                        WriteLine($"  cleanup: restored {entryId} from {now.Value} to {orig}: {r.Outcome} {r.Reason}");
                    }
                    var final = ParsePowerUint(adapter.Detect(targetOp).Value);
                    Record("UiLive_CleanupValueIsOriginal", final == orig, $"{entryId}: original={orig}, final={final}");
                }
                catch (Exception ex) { Record("UiLive_CleanupValueIsOriginal", false, $"{ex.GetType().Name}: {ex.Message}"); }
            }
        }
    }

    private static bool PositiveLeg(Process app, Uia.AutomationElement window, string hostExe, WinVerifyTrustSignatureVerifier verifier, WindowsSystemAdapter adapter,
        SetPowerSetting op, string entryId, string entryTitle, uint original, CatalogEntry gpu, bool undo = true)
    {
        uint? Real() => ParsePowerUint(adapter.Detect(op).Value);
        string GpuValue() => adapter.Detect(gpu.Apply![0]).Value ?? "absent";
        var gpuBefore = GpuValue();
        var hostsBefore = Process.GetProcessesByName(HostProcessName).Length;

        if (!PlanEntry(window, entryId, "UiLive_Positive", alsoTick: GpuId)) return false;

        // Live is proven by structure first: the confirm step (filled only when the engine's own status says live) shows this entry.
        var consentSeen = false;
        var confirmBox = WaitFor(() =>
        {
            consentSeen |= Process.GetProcessesByName("consent").Length > 0;
            return Under(window, "review-confirm", entryId);
        }, PlanTimeoutMs);
        var modeNote = NameOf(window, "review-mode-note");
        var engineLabel = NameOf(window, "review-engine-label");
        var hosts = Process.GetProcessesByName(HostProcessName);
        var hostInfo = string.Join(",", hosts.Select(h => $"pid={h.Id}/session={h.SessionId}"));
        var appSession = app.SessionId;
        var elevated = new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        var uacNote = consentSeen
            ? "a consent.exe (UAC prompt) process was seen during the plan wait: a secure-desktop prompt cannot be driven by UI Automation"
            : elevated
                ? "no consent prompt observed: the App inherited the lab's elevated token, so runas elevated silently; the unelevated App + UAC prompt path was NOT exercised"
                : "no consent prompt observed: App unelevated and this disposable guest elevates without prompting; the prompt itself was NOT exercised";
        var liveOk = confirmBox is not null && hosts.Length == 1 && hostsBefore == 0 && hosts[0].SessionId == appSession
            && modeNote.StartsWith(EnReviewLiveNote, StringComparison.Ordinal) && engineLabel.Contains(EnEngineLive, StringComparison.Ordinal);
        Record("UiLive_Positive_AppReportsLiveAndOffersConfirm", liveOk,
            $"confirmRow={(confirmBox is not null)}, modeNote='{modeNote}', engineLabel='{engineLabel}', hostsBefore={hostsBefore}, hosts=[{hostInfo}], appPid={app.Id}/session={appSession}, "
            + $"hostImageSignedByTestCert={verifier.IsSignedByUs(hostExe)}, banner='{NameOf(window, "review-banner")}', plan='{PlanText(window)}'; {uacNote}");
        foreach (var h in hosts) h.Dispose();
        if (!liveOk || confirmBox is null) return false;

        // Live engine and a confirm row for the other fix are on screen, so a missing GPU row means "not offered", not "nothing offered".
        var planBefore = PlanText(window);
        var label = ById(window, "review-options") is { } options ? Texts(options).FirstOrDefault(t => t.Contains(EnGpuPreviewOnly, StringComparison.Ordinal)) : null;
        var gpuPreviewed = planBefore.Contains(gpu.Title, StringComparison.Ordinal) && !planBefore.Contains("Refused:", StringComparison.Ordinal) && !planBefore.Contains("Skipped:", StringComparison.Ordinal);
        Record("UiLive_Gpu_PreviewedButNotOffered", gpuPreviewed && label is not null && Under(window, "review-confirm", GpuId) is null && gpuBefore != "dword:2",
            $"label='{label}', gpuConfirmRow={(Under(window, "review-confirm", GpuId) is not null)}, otherConfirmRow={entryId}, gpuValue={gpuBefore}, plan='{planBefore}'");

        var before = Real();
        if (!Toggle(confirmBox, "UiLive_Positive_ConfirmRowTicked")) return false;
        if (!AcceptWarning(window, "UiLive_Positive")) return false;
        var apply = WaitFor(() => ById(window, "review-apply") is { Current.IsEnabled: true } b ? b : null, ControlTimeoutMs);
        if (apply is null) { Record("UiLive_Positive_ApplyClicked", false, "'Make these changes' (review-apply) not enabled after ticking the confirm row"); return false; }
        Invoke(apply);

        var changed = WaitUntil(() => Real() == op.Value, WriteTimeoutMs);
        // The apply call has returned once the App cleared its confirm step (finally block of ApplyAsync).
        WaitUntil(() => Under(window, "review-confirm", entryId) is null, ControlTimeoutMs);
        var banner = NameOf(window, "review-banner");
        var plan = PlanText(window);
        var after = Real();
        Record("UiLive_Positive_RealApplyFromUi", changed && after == op.Value && before == original && banner.Contains(EnApplyDone, StringComparison.Ordinal),
            $"{entryId}: before={before}, after={after} (target {op.Value}), banner='{banner}', engineReport='{plan}'");
        var gpuAfter = GpuValue();
        Record("UiLive_Gpu_UnchangedAfterAcceptedApply", changed && _uiLiveNeedsAcceptance && gpuAfter == gpuBefore && !plan.Contains(gpu.Title, StringComparison.Ordinal),
            $"warningAcceptedForOtherFix={_uiLiveNeedsAcceptance}, otherFixChanged={changed}, gpuValue before={gpuBefore} after={gpuAfter}, applyReportNamesGpu={plan.Contains(gpu.Title, StringComparison.Ordinal)}");
        if (!changed) return false;
        _lastChangeId = Regex.Match(plan, @"\(change ([^)\s]+)\)") is { Success: true } m ? m.Groups[1].Value : null;
        if (!undo) return true;

        // Changes: undo that change by its journalled id (shown in the apply report), falling back to the row's "Undo: <title>" button.
        if (!Navigate(window, "changes", "UiLive_Positive_NavigateChanges")) return false;
        var changeId = _lastChangeId;
        var how = changeId is null ? "row name (no change id in the report)" : $"journal id {changeId}";
        var undoButton = WaitFor(() =>
        {
            if (changeId is not null && ById(window, changeId) is { Current.IsEnabled: true } byId) return byId;
            return changeId is null ? FindAll(window, Uia.ControlType.Button).FirstOrDefault(b => b.Current.IsEnabled && b.Current.Name.EndsWith(": " + entryTitle, StringComparison.Ordinal)) : null;
        }, ControlTimeoutMs);
        if (undoButton is null)
        {
            Record("UiLive_Positive_RealUndoFromUi", false, $"no enabled Undo button found by {how}; changesEngineLabel='{NameOf(window, "changes-engine-label")}', banner='{NameOf(window, "changes-banner")}'");
            return false;
        }
        Invoke(undoButton);
        var restored = WaitUntil(() => Real() == original, WriteTimeoutMs);
        var undoBanner = "";
        WaitUntil(() => (undoBanner = NameOf(window, "changes-banner")).Length > 0, ControlTimeoutMs);
        var final = Real();
        Record("UiLive_Positive_RealUndoFromUi", restored && final == original && undoBanner.Contains(EnRestored, StringComparison.Ordinal),
            $"{entryId}: found Undo by {how}; afterUndo={final} (original {original}), banner='{undoBanner}', changesEngineLabel='{NameOf(window, "changes-engine-label")}'");
        return restored && final == original;
    }

    private static void CheckRevokedConfirmation(Uia.AutomationElement window, string hostExe, WindowsSystemAdapter adapter,
        SetPowerSetting op, string entryId, uint original)
    {
        if (!PlanEntry(window, entryId, "UiLive_Revoke")) return;
        var confirm = WaitFor(() => Under(window, "review-confirm", entryId), PlanTimeoutMs);
        if (confirm is null) { Record("UiLive_Revoke", false, "No live confirmation before revocation."); return; }
        if (!Toggle(confirm, "UiLive_RevokeTick")) return;
        if (!AcceptWarning(window, "UiLive_Revoke")) return;
        var apply = ById(window, "review-apply");
        if (apply?.Current.IsEnabled != true) { Record("UiLive_Revoke", false, "Confirmed apply was unavailable."); return; }
        var off = RunExe(hostExe, ["--set-apply-optin", "off", "--user-confirmed"], 30_000);
        Record("UiLive_OptInOffViaInstalledVerb", off.ExitCode == 0, $"exit={off.ExitCode}");
        if (off.ExitCode != 0) return;

        Invoke(apply);
        var refused = WaitUntil(() => NameOf(window, "review-banner").Contains("The engine is in preview mode", StringComparison.Ordinal)
            && Under(window, "review-confirm", entryId) is null, ControlTimeoutMs);
        var value = ParsePowerUint(adapter.Detect(op).Value);
        Record("UiLive_OpenConfirmationRevoked", refused && value == original,
            $"existing connection, banner='{NameOf(window, "review-banner")}', original={original}, final={value}");
    }

    /// <summary>For an entry that needs acceptance: the warning is on screen, Apply is disabled until the box is ticked, then it is ticked.</summary>
    private static bool AcceptWarning(Uia.AutomationElement window, string prefix)
    {
        if (!_uiLiveNeedsAcceptance) { Record(prefix + "_NoWarningNeeded", ById(window, "review-accept-warning") is null, "tested, supported entry: no acceptance box"); return true; }
        var box = WaitFor(() => ById(window, "review-accept-warning"), ControlTimeoutMs);
        var disabledBefore = ById(window, "review-apply") is { Current.IsEnabled: false };
        var texts = ById(window, "review-confirm") is { } list ? Texts(list) : [];
        var shown = texts.FirstOrDefault(t => t.Contains(EnWarningUntested, StringComparison.Ordinal));
        Record(prefix + "_WarningShownAndApplyBlocked", box is not null && disabledBefore && shown is not null,
            $"acceptBox={(box is not null)}, applyDisabledBeforeAccepting={disabledBefore}, warningText='{shown}'");
        return box is not null && disabledBefore && Toggle(box, prefix + "_WarningAccepted");
    }

    /// <summary>Every name under <paramref name="root"/> in the raw view.</summary>
    private static List<string> Texts(Uia.AutomationElement root)
    {
        var texts = new List<string>();
        void Walk(Uia.AutomationElement e, int depth)
        {
            if (depth > 14 || texts.Count > 2000) return;
            for (var c = Uia.TreeWalker.RawViewWalker.GetFirstChild(e); c is not null; c = Uia.TreeWalker.RawViewWalker.GetNextSibling(c))
            {
                if (c.Current.Name is { Length: > 0 } n) texts.Add(n);
                Walk(c, depth + 1);
            }
        }
        Walk(root, 0);
        return texts;
    }

    /// <summary>The guest's app user is new, so its first launch would open the modal welcome over the window these checks drive.</summary>
    private static void MarkWelcomeDismissed()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revifox", "settings.json");
        var settings = File.Exists(path) ? System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(path))!.AsObject() : [];
        settings["WelcomeDismissed"] = true;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, settings.ToJsonString());
    }

    private static (Process App, Uia.AutomationElement? Window) LaunchApp(string appExe, string recordName)
    {
        // Plain CreateProcess: the App inherits the lab's (elevated) token in the interactive session; nothing is passed on the command line.
        MarkWelcomeDismissed();
        var app = Process.Start(new ProcessStartInfo(appExe) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(appExe)! })
            ?? throw new InvalidOperationException("could not start the installed App");
        var window = WaitFor(() => Uia.AutomationElement.RootElement.FindFirst(Uia.TreeScope.Children,
            new Uia.AndCondition(
                new Uia.PropertyCondition(Uia.AutomationElement.ProcessIdProperty, app.Id),
                new Uia.PropertyCondition(Uia.AutomationElement.ControlTypeProperty, Uia.ControlType.Window))), AppWindowTimeoutMs);
        // The window exists before its navigation is built; wait for the Review entry so later lookups do not race startup.
        if (window is not null && WaitFor(() => NavItem(window, "review"), AppWindowTimeoutMs) is null)
        {
            Record(recordName, false, $"App window found (pid={app.Id}) but no navigation item 'nav-review' within {AppWindowTimeoutMs / 1000}s");
            return (app, null);
        }
        Record(recordName, window is not null, window is null
            ? $"SKIP no top-level window for pid={app.Id} within {AppWindowTimeoutMs / 1000}s (exited={app.HasExited}); UI flow NOT validated"
            : $"pid={app.Id}, session={app.SessionId}, title='{window.Current.Name}'");
        return (app, window);
    }

    private static bool PlanEntry(Uia.AutomationElement window, string entryId, string prefix, string? alsoTick = null)
    {
        if (!Navigate(window, "review", prefix + "_NavigateReview")) return false;
        var option = WaitFor(() => Under(window, "review-options", entryId), ControlTimeoutMs);
        if (option is null)
        {
            Record(prefix + "_ReviewOptionFound", false, $"no checkbox '{entryId}' under review-options within {ControlTimeoutMs / 1000}s");
            return false;
        }
        if (!Toggle(option, prefix + "_ReviewOptionTicked")) return false;
        if (alsoTick is not null)
        {
            var second = WaitFor(() => Under(window, "review-options", alsoTick), ControlTimeoutMs);
            if (second is null || !Toggle(second, prefix + "_SecondOptionTicked")) { Record(prefix + "_SecondOptionFound", second is not null, alsoTick); return false; }
        }
        var plan = WaitFor(() => ById(window, "review-plan") is { Current.IsEnabled: true } b ? b : null, ControlTimeoutMs);
        if (plan is null)
        {
            Record(prefix + "_PlanClicked", false, "plan button (review-plan) not enabled after ticking the option");
            return false;
        }
        Invoke(plan);
        return true;
    }

    private static bool Navigate(Uia.AutomationElement window, string key, string recordName)
    {
        var item = WaitFor(() => NavItem(window, key), ControlTimeoutMs);
        if (item is null) { Record(recordName, false, $"navigation item nav-{key} not found"); return false; }
        ((Uia.SelectionItemPattern)item.GetCurrentPattern(Uia.SelectionItemPattern.Pattern)).Select();
        var ok = WaitUntil(() => ((Uia.SelectionItemPattern)item.GetCurrentPattern(Uia.SelectionItemPattern.Pattern)).Current.IsSelected, ControlTimeoutMs);
        if (!ok) Record(recordName, false, $"nav-{key} did not become selected");
        return ok;
    }

    private static Uia.AutomationElement? NavItem(Uia.AutomationElement window, string key) => ById(window, "nav-" + key);

    private static bool Toggle(Uia.AutomationElement box, string recordName)
    {
        var toggle = (Uia.TogglePattern)box.GetCurrentPattern(Uia.TogglePattern.Pattern);
        if (toggle.Current.ToggleState != Uia.ToggleState.On) toggle.Toggle();
        var ok = WaitUntil(() => toggle.Current.ToggleState == Uia.ToggleState.On, ControlTimeoutMs);
        if (!ok) Record(recordName, false, $"checkbox '{box.Current.AutomationId}' did not become ticked");
        return ok;
    }

    private static void Invoke(Uia.AutomationElement button) => ((Uia.InvokePattern)button.GetCurrentPattern(Uia.InvokePattern.Pattern)).Invoke();

    private static Uia.AutomationElement? ById(Uia.AutomationElement root, string id) =>
        root.FindFirst(Uia.TreeScope.Descendants, new Uia.PropertyCondition(Uia.AutomationElement.AutomationIdProperty, id));

    /// <summary>The element with <paramref name="id"/> inside the container <paramref name="containerId"/> (review options and confirm rows share entry ids).</summary>
    private static Uia.AutomationElement? Under(Uia.AutomationElement root, string containerId, string id) =>
        ById(root, containerId) is { } container ? ById(container, id) : null;

    private static IEnumerable<Uia.AutomationElement> FindAll(Uia.AutomationElement root, Uia.ControlType type) =>
        root.FindAll(Uia.TreeScope.Descendants, new Uia.PropertyCondition(Uia.AutomationElement.ControlTypeProperty, type)).Cast<Uia.AutomationElement>();

    private static string NameOf(Uia.AutomationElement root, string id)
    {
        try { return ById(root, id)?.Current.Name ?? ""; }
        catch (Exception ex) when (IsUiaTransient(ex)) { return ""; }
    }

    /// <summary>Every text under the plan list. Template text blocks are not control elements, so this walks the raw view.</summary>
    private static string PlanText(Uia.AutomationElement window)
    {
        try
        {
            if (ById(window, "review-plan-lines") is not { } list) return "";
            var parts = new List<string>();
            void Walk(Uia.AutomationElement e, int depth)
            {
                if (depth > 12 || parts.Count > 64) return;
                for (var c = Uia.TreeWalker.RawViewWalker.GetFirstChild(e); c is not null; c = Uia.TreeWalker.RawViewWalker.GetNextSibling(c))
                {
                    if (c.Current.ControlType == Uia.ControlType.Text && c.Current.Name is { Length: > 0 } n) parts.Add(n);
                    Walk(c, depth + 1);
                }
            }
            Walk(list, 0);
            return string.Join(" / ", parts.Distinct());
        }
        catch (Exception ex) when (IsUiaTransient(ex)) { return ""; }
    }

    private static Uia.AutomationElement? WaitFor(Func<Uia.AutomationElement?> find, int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            try { if (find() is { } e) return e; }
            catch (Exception ex) when (IsUiaTransient(ex)) { }
            if (sw.ElapsedMilliseconds > timeoutMs) return null;
            Thread.Sleep(250);
        }
    }

    private static bool WaitUntil(Func<bool> condition, int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            try { if (condition()) return true; }
            catch (Exception ex) when (IsUiaTransient(ex)) { }
            if (sw.ElapsedMilliseconds > timeoutMs) return false;
            Thread.Sleep(250);
        }
    }

    private static bool IsUiaTransient(Exception ex) => ex is Uia.ElementNotAvailableException or InvalidOperationException or COMException;

    /// <summary>Closes the App window (kills it after 20 s), then waits for the engine host to end with the pipe session (kills it after 60 s). Every step is logged.</summary>
    private static void CloseAppAndHost(Process? app, string when)
    {
        if (app is not null)
        {
            using (app)
            {
                try
                {
                    if (!app.HasExited)
                    {
                        app.CloseMainWindow();
                        if (!app.WaitForExit(20_000)) { app.Kill(entireProcessTree: true); WriteLine($"  {when}: App did not close within 20 s; killed"); }
                        else WriteLine($"  {when}: App closed (exit={app.ExitCode})");
                    }
                }
                catch (Exception ex) { WriteLine($"  {when}: closing the App failed: {ex.GetType().Name}: {ex.Message}"); }
            }
        }
        if (WaitUntil(() => Process.GetProcessesByName(HostProcessName).Length == 0, 60_000))
        {
            WriteLine($"  {when}: no engine host running");
            return;
        }
        foreach (var h in Process.GetProcessesByName(HostProcessName))
        {
            using (h)
            {
                try { h.Kill(); h.WaitForExit(10_000); WriteLine($"  {when}: engine host pid={h.Id} still running after 60 s; killed"); }
                catch (Exception ex) { WriteLine($"  {when}: killing engine host pid={h.Id} failed: {ex.GetType().Name}: {ex.Message}"); }
            }
        }
    }
}
