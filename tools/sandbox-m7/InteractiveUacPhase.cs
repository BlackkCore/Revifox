using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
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
/// Interactive UAC verification flow inside a single Windows Sandbox session (D1).
/// Preserves normal guest UAC policy (read-only inspection only), installs the MSI built from HEAD,
/// provisions disposable guest-only signing + VerifiedCatalogStore, launches Revifox.App.exe unelevated,
/// verifies app and engine tokens, observes UAC prompts, and drives Settings opt-in -> Review plan -> Apply -> Changes Undo.
/// </summary>
internal static partial class Program
{
    private static readonly string UacEvidencePath = Path.Combine(SandboxOutDir, "interactive-uac-evidence.txt");
    private static readonly string UacReadyPath = Path.Combine(SandboxOutDir, "UAC-READY.txt");
    private static readonly string UacStatePath = Path.Combine(SandboxWorkDir, "uac-state.json");

    private sealed record UacState(
        string EntryId,
        string EntryTitle,
        PowerSettingKey Setting,
        PowerSource Source,
        uint OriginalValue,
        uint TargetValue,
        int AppPid,
        string LaunchMethod,
        string CertThumbprint);

    private sealed record ProcessTokenInfo(
        int Pid,
        int SessionId,
        string UserName,
        string UserSid,
        bool IsElevated,
        string ElevationType,
        string IntegrityLevel,
        uint IntegrityRid,
        bool IsAdminEnabled,
        bool HasLinkedToken,
        string? Error = null)
    {
        public string Format() => Error is not null
            ? $"pid={Pid} error={Error}"
            : $"pid={Pid}, session={SessionId}, user={UserName} ({UserSid}), elevated={IsElevated}, elevationType={ElevationType}, integrity={IntegrityLevel}(0x{IntegrityRid:X}), adminEnabled={IsAdminEnabled}, hasLinkedToken={HasLinkedToken}";
    }

    private static int RunInteractiveUacCommand(string[] args, M7SandboxGuardResult guard)
    {
        Directory.CreateDirectory(SandboxWorkDir);
        var mode = args.First(a => a.StartsWith("--uac-", StringComparison.OrdinalIgnoreCase)).ToLowerInvariant();
        UacCancelMode = args.Contains("--uac-cancel", StringComparer.OrdinalIgnoreCase);
        if ((mode == "--uac-setup" || (mode == "--uac-auto" && !File.Exists(UacPhasePath))) && Directory.Exists(SandboxOutDir))
        {
            File.WriteAllText(UacEvidencePath, "", new UTF8Encoding(false));
            if (File.Exists(UacReadyPath)) File.Delete(UacReadyPath);
            if (File.Exists(DonePath)) File.Delete(DonePath);
        }

        try
        {
            return mode switch
            {
                "--uac-setup" => UacSetup(guard),
                "--uac-auto" => UacAuto(guard),
                "--uac-inspect" => UacInspect(),
                "--uac-trigger-optin" => UacTriggerOptIn(),
                "--uac-trigger-plan" => UacTriggerPlan(),
                "--uac-apply-and-undo" => UacApplyAndUndo(),
                "--uac-cleanup" => UacCleanup(),
                _ => throw new ArgumentException($"Unknown --uac-* command: {mode}"),
            };
        }
        catch (Exception ex)
        {
            UacLog($"[ERROR] {mode}: {ex.GetType().Name}: {ex.Message}");
            return ExitCheckFailed;
        }
    }

    private static void UacLog(string line)
    {
        var clean = $"[{DateTimeOffset.UtcNow:HH:mm:ss}] " + Sanitize(line);
        Console.WriteLine(clean);
        try
        {
            if (Directory.Exists(SandboxOutDir))
                File.AppendAllText(UacEvidencePath, clean + Environment.NewLine, new UTF8Encoding(false));
        }
        catch { }
    }

    private static int UacSetup(M7SandboxGuardResult guard, bool launchApp = true)
    {
        UacLog("=== INTERACTIVE UAC VERIFICATION (WINDOWS SANDBOX) ===");
        UacLog($"UTC: {DateTimeOffset.UtcNow:O}");
        UacLog($"Guard: Wdag={guard.TokenAccountIsWdag}, ContainerType={guard.ContainerTypeValue}, CExecSvc={guard.CExecSvcPresent}, ReadOnlyMount={guard.SandboxMountPathMatch}");

        // 1. Guest OS edition, build, UBR, and PcProfile facts.
        using (var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
        {
            var product = cv?.GetValue("ProductName")?.ToString() ?? "unknown";
            var editionId = cv?.GetValue("EditionID")?.ToString() ?? "unknown";
            var displayVer = cv?.GetValue("DisplayVersion")?.ToString() ?? "unknown";
            var build = cv?.GetValue("CurrentBuildNumber")?.ToString() ?? "unknown";
            var ubr = cv?.GetValue("UBR")?.ToString() ?? "unknown";
            var facts = WindowsPcEnvironment.Read();
            UacLog($"GuestOS: ProductName='{product}', EditionID='{editionId}', DisplayVersion='{displayVer}', Build={build}.{ubr}, RuntimeOS='{Environment.OSVersion}', PcProfile=({facts.FeatureVersion}/{facts.Profile.Edition}/{facts.Profile.ManagedState})");
        }

        // 2. Guest UAC policy (strictly READ-ONLY; normal UAC behavior preserved).
        using (var pol = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"))
        {
            string Val(string name) => pol?.GetValue(name)?.ToString() ?? "<unset>";
            UacLog($"GuestUacPolicy (read-only): EnableLUA={Val("EnableLUA")}, ConsentPromptBehaviorAdmin={Val("ConsentPromptBehaviorAdmin")}, ConsentPromptBehaviorUser={Val("ConsentPromptBehaviorUser")}, PromptOnSecureDesktop={Val("PromptOnSecureDesktop")}, FilterAdministratorToken={Val("FilterAdministratorToken")}, EnableInstallerDetection={Val("EnableInstallerDetection")}, ValidateAdminCodeSignatures={Val("ValidateAdminCodeSignatures")}");
        }

        // 3. Token diagnostics for current lab process and explorer.exe.
        var labToken = InspectProcessToken(Environment.ProcessId);
        UacLog($"LabToken: {labToken.Format()}");

        var explorer = WaitForProcess("explorer", 20_000);
        ProcessTokenInfo? expToken = null;
        if (explorer is not null)
        {
            expToken = InspectProcessToken(explorer.Id);
            UacLog($"ExplorerToken: {expToken.Format()}");
            explorer.Dispose();
        }
        else
        {
            UacLog("ExplorerToken: explorer.exe not observed within 20s");
        }

        // 4. Clean MSI install from staged payload.
        var srcMsi = Path.Combine(AppContext.BaseDirectory, "payload", "Revifox-1.0.0-x64.msi");
        var msi100 = Path.Combine(SandboxWorkDir, "Revifox-1.0.0-x64.msi");
        File.Copy(srcMsi, msi100, overwrite: true);
        UacLog($"StagedMsiSha256: {ComputeSha256(msi100)}");

        var installRc = RunSystemExe("msiexec.exe", ["/i", msi100, "/qn", "/norestart", "/l*v", Path.Combine(SandboxWorkDir, "install-uac.log")], 300_000);
        UacLog($"MsiInstall_1_0_0: exit={installRc.ExitCode}");
        if (installRc.ExitCode != 0) return ExitCheckFailed;

        var installRoot = AppPaths.DefaultInstallRoot;
        var appExe = Path.Combine(installRoot, AppPaths.AppExeName);
        var hostExe = Path.Combine(installRoot, AppPaths.EngineHostExeName);
        var appVer = FileVersionInfo.GetVersionInfo(appExe).ProductVersion ?? "unknown";
        var hostVer = FileVersionInfo.GetVersionInfo(hostExe).ProductVersion ?? "unknown";
        UacLog($"InstalledVersions: App='{appVer}', EngineHost='{hostVer}'");

        // 5. Disposable Sandbox-only test signing + VerifiedCatalogStore of all 61 shipped entries.
        var cerPath = Path.Combine(SandboxWorkDir, "sandbox-uac-test.cer");
        var psSign = string.Join("; ",
            "$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Revifox Sandbox Interactive UAC Test' -CertStoreLocation 'Cert:\\LocalMachine\\My' -HashAlgorithm SHA256 -KeyExportPolicy NonExportable",
            $"Export-Certificate -Cert $cert -FilePath '{cerPath}' -Force | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPublisher' | Out-Null",
            $"$s1 = Set-AuthenticodeSignature -FilePath '{appExe}' -Certificate $cert -HashAlgorithm SHA256",
            $"$s2 = Set-AuthenticodeSignature -FilePath '{hostExe}' -Certificate $cert -HashAlgorithm SHA256",
            "Write-Output ($s1.Status.ToString() + ',' + $s2.Status.ToString())");
        var signProc = RunExe(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psSign], 60_000);
        if (!File.Exists(cerPath))
        {
            UacLog($"TestSigning: FAILED (exit={signProc.ExitCode}, err={signProc.StdErr.Trim()})");
            return ExitCheckFailed;
        }
        var thumb = X509CertificateLoader.LoadCertificateFromFile(cerPath).GetCertHashString(HashAlgorithmName.SHA256);
        var verifier = new WinVerifyTrustSignatureVerifier([thumb]);
        var signedOk = verifier.IsSignedByUs(appExe) && verifier.IsSignedByUs(hostExe);
        UacLog($"TestSigning: status={signProc.StdOut.Trim()}, thumbprint={thumb[..16]}..., verified={signedOk}");
        if (!signedOk) return ExitCheckFailed;

        var adminDir = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true);
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        File.WriteAllText(adminDir.GetFilePath(EngineHostTrustConfig.FileName), JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [thumb],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        var shipped = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(installRoot, "catalog", "entries"));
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
        UacLog($"VerifiedCatalogStore: shippedEntries={shipped.Count}, swapped={up.Swapped}, accepted={up.Verification.IsAccepted}");
        if (!up.Swapped || !up.Verification.IsAccepted) return ExitCheckFailed;

        // Confirm opt-in flag starts OFF (will be turned ON through the normal Settings UI).
        var optInFlag = adminDir.GetFilePath(EngineHostRunner.ApplyOptInFileName);
        if (File.Exists(optInFlag)) File.Delete(optInFlag);
        UacLog($"InitialOptInFlag: exists={File.Exists(optInFlag)} (expected False so Settings UI opts in)");

        // 6. Select reversible entry (prefer set-ac-display-timeout-15m).
        var adapter = new WindowsSystemAdapter();
        var envFacts = WindowsPcEnvironment.Read();
        SetPowerSetting? targetOp = null;
        string entryId = "", entryTitle = "";
        uint? original = null;
        foreach (var id in UiLiveCandidates)
        {
            var entry = shipped.FirstOrDefault(e => e.Id == id);
            if (entry?.Apply is not [SetPowerSetting op]) continue;
            var status = ExecutionGate.StatusFor(entry, envFacts.FeatureVersion, envFacts.Profile.Edition);
            var blocker = envFacts.Profile.CompatibilityProblem(entry, envFacts.FeatureVersion)
                ?? envFacts.Profile.ManagedBlock
                ?? ExecutionGate.ServicingProblem(envFacts.FeatureVersion, envFacts.Profile.Edition, DateTimeOffset.UtcNow)
                ?? (status < ExecutionGate.MinimumStatus ? $"validation status {status}" : null);
            if (blocker is not null) continue;
            var cur = ParsePowerUint(adapter.Detect(op).Value);
            if (cur is null || cur == op.Value) continue;
            (targetOp, entryId, entryTitle, original) = (op, id, entry.Title, cur);
            break;
        }
        if (targetOp is null || original is null)
        {
            UacLog("EntrySelection: FAILED - no eligible reversible power entry found.");
            return ExitCheckFailed;
        }
        UacLog($"SelectedEntry: {entryId} ({targetOp.Setting}/{targetOp.Source}), original={original}, target={targetOp.Value}");

        if (!launchApp)
        {
            File.WriteAllText(UacStatePath, JsonSerializer.Serialize(new UacState(entryId, entryTitle, targetOp.Setting, targetOp.Source, original.Value, targetOp.Value, 0, "", thumb)), new UTF8Encoding(false));
            return ExitPassed;
        }

        // 7. Launch installed Revifox.App.exe with an UNELEVATED token and verify token BEFORE testing.
        var (appPid, launchMethod, launchError) = LaunchAppUnelevated(appExe, expToken);
        if (appPid <= 0)
        {
            UacLog($"UnelevatedAppLaunch: FAILED method={launchMethod}, error={launchError}");
            File.WriteAllText(UacReadyPath, "LAUNCH_FAILED", new UTF8Encoding(false));
            return ExitCheckFailed;
        }

        // Brief wait for process init, then inspect token.
        Thread.Sleep(500);
        var appToken = InspectProcessToken(appPid);
        UacLog($"UnelevatedAppLaunch: method={launchMethod} -> {appToken.Format()}");
        var isUnelevated = appToken.Error is null && !appToken.IsElevated && !appToken.IsAdminEnabled && appToken.IntegrityRid <= 0x2000;
        UacLog($"AppTokenVerifiedUnelevated: {isUnelevated}");

        // Wait for the main window to render.
        var win = WaitFor(() => FindAppWindow(appPid), AppWindowTimeoutMs);
        if (win is not null)
        {
            _ = WaitFor(() => NavItem(win, "settings"), ControlTimeoutMs);
            UacLog($"AppWindowReady: pid={appPid}, title='{win.Current.Name}'");
        }
        else
        {
            UacLog($"AppWindowReady: NOT FOUND within {AppWindowTimeoutMs / 1000}s (pid={appPid})");
        }

        var state = new UacState(entryId, entryTitle, targetOp.Setting, targetOp.Source, original.Value, targetOp.Value, appPid, launchMethod, thumb);
        File.WriteAllText(UacStatePath, JsonSerializer.Serialize(state), new UTF8Encoding(false));
        File.WriteAllText(UacReadyPath, isUnelevated && win is not null ? "READY" : "READY_WITH_ISSUES", new UTF8Encoding(false));
        return isUnelevated && win is not null ? ExitPassed : ExitCheckFailed;
    }

    // ---- Orchestrated flow (--uac-auto): phase 1 installs and provisions with the Sandbox's default UAC-off guest, turns UAC ON in the guest only and
    // restarts the guest (Windows Sandbox keeps the guest and re-runs the logon command across an in-guest restart); phase 2 runs from a genuinely
    // unelevated split token, drives the real Settings/Review/Changes UI and waits for the owner (or operator) to answer the real consent prompts.

    private static readonly string UacPhasePath = Path.Combine(SandboxOutDir, "uac-auto-phase.txt");
    private const int UacApprovalWaitMs = 300_000;

    // --uac-cancel: the operator cancels the engine-launch consent prompt; the lab then checks that nothing started and nothing changed.
    private static bool UacCancelMode;

    private static int UacFinish(string status)
    {
        UacLog($"UacAutoStatus: {status}");
        if (Directory.Exists(SandboxOutDir)) File.WriteAllText(DonePath, status, new UTF8Encoding(false));
        return status == "PASS" ? ExitPassed : ExitCheckFailed;
    }

    private static void UacSignal(string name, string detail)
    {
        UacLog($"Signal {name}: {detail}");
        if (Directory.Exists(SandboxOutDir)) File.WriteAllText(Path.Combine(SandboxOutDir, name + ".txt"), detail, new UTF8Encoding(false));
    }

    private static int UacAuto(M7SandboxGuardResult guard)
    {
        if (!File.Exists(UacPhasePath))
        {
            if (UacSetup(guard, launchApp: false) != ExitPassed) return UacFinish("FAIL");
            using (var pol = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", writable: true))
                pol!.SetValue("EnableLUA", 1, RegistryValueKind.DWord);
            UacLog("GuestUacPolicyChange: EnableLUA 0 -> 1 (this Sandbox guest only, discarded when it closes); restarting the guest so Admin Approval Mode applies");
            File.WriteAllText(UacPhasePath, "restarted", new UTF8Encoding(false));
            RunSystemExe("shutdown.exe", ["/r", "/t", "3"], 10_000);
            return ExitPassed;
        }

        try { return UacAfterRestart(); }
        catch (Exception ex)
        {
            UacLog($"[ERROR] uac-auto phase 2: {ex.GetType().Name}: {ex.Message}");
            return UacFinish("FAIL");
        }
    }

    private static int UacAfterRestart()
    {
        UacLog("=== PHASE 2: after guest restart ===");
        UacLog($"UTC: {DateTimeOffset.UtcNow:O}");
        using (var pol = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"))
        {
            string Val(string name) => pol?.GetValue(name)?.ToString() ?? "<unset>";
            UacLog($"GuestUacPolicy: EnableLUA={Val("EnableLUA")}, ConsentPromptBehaviorAdmin={Val("ConsentPromptBehaviorAdmin")}, PromptOnSecureDesktop={Val("PromptOnSecureDesktop")}");
        }
        var labToken = InspectProcessToken(Environment.ProcessId);
        UacLog($"LabToken: {labToken.Format()}");
        var explorer = WaitForProcess("explorer", 60_000);
        var expToken = explorer is null ? null : InspectProcessToken(explorer.Id);
        explorer?.Dispose();
        UacLog($"ExplorerToken: {expToken?.Format() ?? "explorer.exe not observed"}");
        var splitToken = labToken is { Error: null, IsElevated: false, HasLinkedToken: true };
        UacLog($"AdminApprovalModeActive (unelevated split token with a linked elevated token): {splitToken}");
        if (!splitToken) return UacFinish("FAIL");

        var state = LoadUacState();
        var appExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.AppExeName);
        var (appPid, launchMethod, launchError) = LaunchAppUnelevated(appExe, expToken);
        if (appPid <= 0) { UacLog($"UnelevatedAppLaunch: FAILED method={launchMethod}, error={launchError}"); return UacFinish("FAIL"); }
        Thread.Sleep(500);
        var appToken = InspectProcessToken(appPid);
        UacLog($"UnelevatedAppLaunch: method={launchMethod} -> {appToken.Format()}");
        var appUnelevated = appToken is { Error: null, IsElevated: false, IsAdminEnabled: false } && appToken.IntegrityRid <= 0x2000;
        UacLog($"AppTokenVerifiedUnelevated: {appUnelevated}");
        var win = WaitFor(() => FindAppWindow(appPid), AppWindowTimeoutMs);
        if (!appUnelevated || win is null) { UacLog($"AppWindowReady: {(win is null ? "NOT FOUND" : "ok")}"); return UacFinish("FAIL"); }
        _ = WaitFor(() => NavItem(win, "settings"), ControlTimeoutMs);
        File.WriteAllText(UacStatePath, JsonSerializer.Serialize(state with { AppPid = appPid, LaunchMethod = launchMethod }), new UTF8Encoding(false));
        if (UacCancelMode) return UacCancelEnginePrompt(win, state, appPid);

        var optInFlag = Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostRunner.ApplyOptInFileName);
        var optIn = false;
        for (var attempt = 1; attempt <= 3 && !optIn; attempt++)
        {
            if (attempt > 1) UacLog($"OptInRetry: attempt {attempt}");
            UacWaitForGo("OPTIN");
            UacTriggerOptIn();
            UacSignal("UAC-PROMPT-OPTIN", $"Attempt {attempt}: answer the Windows consent prompt for the Settings opt-in (Yes).");
            optIn = UacWaitForAnswer(() => File.Exists(optInFlag), "OptIn", promptCloseIsAnswer: true);
        }
        UacLog($"OptInUacResult: consentSeenNow={Process.GetProcessesByName("consent").Length > 0}, optInFlagWritten={optIn}");
        if (!optIn) { UacCleanup(); return UacFinish("PROMPT_NOT_ANSWERED"); }

        UacWaitForGo("ENGINE");
        UacTriggerPlan();
        UacSignal("UAC-PROMPT-ENGINE", "Answer the Windows consent prompt for the engine host (Yes).");
        var planned = UacWaitForAnswer(() => Under(win, "review-confirm", state.EntryId) is not null, "Engine");
        UacLog($"EngineUacResult: confirmRowShown={planned}");
        if (!planned) { UacCleanup(); return UacFinish("PROMPT_NOT_ANSWERED"); }

        var rc = UacApplyAndUndo();
        UacCleanup();
        return UacFinish(rc == ExitPassed ? "PASS" : "FAIL");
    }

    // Lets the operator get the Sandbox window in front before a consent prompt is raised: writes READY-<name>.txt and waits for GO-<name>.txt in the evidence folder.
    private static void UacWaitForGo(string name)
    {
        if (!Directory.Exists(SandboxOutDir)) return;
        var go = Path.Combine(SandboxOutDir, $"GO-{name}.txt");
        UacSignal($"READY-{name}", "Bring the Sandbox window to the front; the next consent prompt starts when GO-" + name + ".txt appears.");
        _ = WaitUntil(() => File.Exists(go), 600_000);
        try { File.Delete(go); } catch (IOException) { }
        UacLog($"Go{name}: continuing");
    }

    // After a consent prompt closed without the expected effect: what the elevated host left behind and what the app says.
    private static void UacDiagnose()
    {
        try
        {
            var dir = AppPaths.DefaultEngineDataDirectory;
            UacLog($"Diag: engineDataDir={dir}, exists={Directory.Exists(dir)}");
            if (Directory.Exists(dir))
                foreach (var f in new DirectoryInfo(dir).EnumerateFileSystemInfos().Take(30)) UacLog($"Diag:   {f.Name} {(f is FileInfo fi ? fi.Length + " B" : "dir")} {f.LastWriteTimeUtc:HH:mm:ss}");
            UacLog("Diag: processes=" + string.Join(", ", Process.GetProcesses().Where(p => p.ProcessName.StartsWith("Revifox", StringComparison.OrdinalIgnoreCase) || p.ProcessName == "consent").Select(p => $"{p.ProcessName}:{p.Id}")));
            if (FindAppWindow(LoadUacState().AppPid) is { } win)
            {
                var seen = 0;
                foreach (Uia.AutomationElement e in win.FindAll(Uia.TreeScope.Descendants, Uia.Condition.TrueCondition))
                {
                    var c = e.Current;
                    if (string.IsNullOrWhiteSpace(c.Name) || c.Name.Length > 160) continue;
                    if (c.AutomationId.Contains("optin", StringComparison.OrdinalIgnoreCase) || c.AutomationId.Contains("banner", StringComparison.OrdinalIgnoreCase) || c.AutomationId.Contains("engine", StringComparison.OrdinalIgnoreCase) || c.AutomationId.Contains("mode", StringComparison.OrdinalIgnoreCase))
                    { UacLog($"Diag: ui {c.AutomationId} = '{c.Name}'"); if (++seen > 25) break; }
                }
            }
        }
        catch (Exception ex) { UacLog($"Diag: failed {ex.GetType().Name}: {ex.Message}"); }
    }

    // Waits for the outcome of a consent prompt and logs when the prompt appeared and went away, so "answered Yes but nothing happened" can be told from "prompt dismissed or timed out".
    private static bool UacWaitForAnswer(Func<bool> done, string what, bool promptCloseIsAnswer = false)
    {
        var sw = Stopwatch.StartNew();
        long? seen = null, gone = null;
        while (sw.ElapsedMilliseconds < UacApprovalWaitMs)
        {
            try { if (done()) { UacLog($"{what}Answer: done at {sw.ElapsedMilliseconds} ms (consent seen at {seen}, gone at {gone})"); return true; } }
            catch (Exception ex) when (IsUiaTransient(ex)) { }
            var open = Process.GetProcessesByName("consent").Length > 0;
            if (open && seen is null) { seen = sw.ElapsedMilliseconds; UacLog($"{what}Consent: prompt open at {seen} ms"); }
            if (!open && seen is not null && gone is null) { gone = sw.ElapsedMilliseconds; UacLog($"{what}Consent: prompt closed at {gone} ms"); }
            // The engine data directory is admin-only, so this unelevated lab cannot see the opt-in flag (File.Exists is false on access denied); the next step proves the opt-in took effect.
            if (promptCloseIsAnswer && gone is { } g0 && sw.ElapsedMilliseconds - g0 > 8_000) { UacLog($"{what}Answer: prompt closed at {g0} ms; the flag is unreadable to this unelevated lab, so the effect is checked at the next step"); return true; }
            if (gone is { } g && sw.ElapsedMilliseconds - g > 45_000) { UacLog($"{what}Consent: prompt closed at {g} ms but the expected result never appeared"); UacDiagnose(); return false; }
            Thread.Sleep(250);
        }
        UacLog($"{what}Answer: timed out (consent seen at {seen}, gone at {gone})");
        return false;
    }

    // The engine-launch consent prompt is cancelled by the operator: the engine host must not start, the setting must stay at its original value, and the app must stay up and unelevated.
    private static int UacCancelEnginePrompt(Uia.AutomationElement win, UacState state, int appPid)
    {
        UacLog("--- CANCEL PATH: ENGINE LAUNCH PROMPT ---");
        var adapter = new WindowsSystemAdapter();
        var op = new SetPowerSetting { Setting = state.Setting, Source = state.Source, Value = state.TargetValue };
        uint? Setting() => ParsePowerUint(adapter.Detect(op).Value);
        UacLog($"PreCancel: {state.EntryId}={Setting()} (original={state.OriginalValue}), engineHosts={Process.GetProcessesByName("Revifox.Engine.Host").Length}, consentOpen={Process.GetProcessesByName("consent").Length > 0}");

        UacWaitForGo("ENGINE");
        UacTriggerPlan();
        UacSignal("UAC-PROMPT-ENGINE-CANCEL", "Click Cancel (or No) on the Windows consent prompt for the engine host. Do NOT click Yes.");

        var sw = Stopwatch.StartNew();
        long? seen = null, gone = null;
        while (sw.ElapsedMilliseconds < UacApprovalWaitMs && gone is null)
        {
            var open = Process.GetProcessesByName("consent").Length > 0;
            if (open && seen is null) { seen = sw.ElapsedMilliseconds; UacLog($"CancelConsent: prompt open at {seen} ms"); }
            if (!open && seen is not null) { gone = sw.ElapsedMilliseconds; UacLog($"CancelConsent: prompt closed at {gone} ms"); }
            Thread.Sleep(250);
        }

        Thread.Sleep(15_000); // grace: a Yes would have started the engine host by now
        var hosts = Process.GetProcessesByName("Revifox.Engine.Host");
        var hostDesc = string.Join("; ", hosts.Select(h => InspectProcessToken(h.Id).Format()));
        foreach (var h in hosts) h.Dispose();
        var setting = Setting();
        var appAlive = false;
        try { using var app = Process.GetProcessById(appPid); appAlive = !app.HasExited; } catch (ArgumentException) { }
        var appToken = appAlive ? InspectProcessToken(appPid) : null;
        var confirmRow = FindAppWindow(appPid) is { } w && Under(w, "review-confirm", state.EntryId) is not null;
        UacLog($"AfterCancel: engineHosts={hosts.Length} [{hostDesc}], {state.EntryId}={setting} (original={state.OriginalValue}), confirmRow={confirmRow}, appAlive={appAlive}, appUnelevated={appToken is { IsElevated: false }}");
        if (FindAppWindow(appPid) is { } win2)
            UacLog($"CancelUI: reviewModeNote='{NameOf(win2, "review-mode-note")}', reviewEngineLabel='{NameOf(win2, "review-engine-label")}', reviewBanner='{NameOf(win2, "review-banner")}'");

        var pass = seen is not null && gone is not null && hosts.Length == 0 && setting == state.OriginalValue && !confirmRow && appAlive && appToken is { IsElevated: false };
        if (seen is null) UacLog("CancelResult: the consent prompt never appeared");
        else if (hosts.Length > 0) UacLog("CancelResult: the engine host is running, so the prompt was answered Yes, not Cancel");
        UacLog($"CancelResult: promptShownAndClosed={seen is not null && gone is not null}, engineStayedOff={hosts.Length == 0}, settingUnchanged={setting == state.OriginalValue}");
        UacCleanup();
        return UacFinish(pass ? "PASS" : "FAIL");
    }

    private static int UacInspect()
    {
        var state = LoadUacState();
        var adapter = new WindowsSystemAdapter();
        var op = new SetPowerSetting { Setting = state.Setting, Source = state.Source, Value = state.TargetValue };
        var cur = ParsePowerUint(adapter.Detect(op).Value);
        var optInExists = File.Exists(Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostRunner.ApplyOptInFileName));

        var apps = Process.GetProcessesByName("Revifox.App");
        var hosts = Process.GetProcessesByName("Revifox.Engine.Host");
        var consents = Process.GetProcessesByName("consent");

        UacLog("--- INSPECT ---");
        UacLog($"Setting({state.EntryId}): current={cur}, original={state.OriginalValue}, target={state.TargetValue}, optInFlagExists={optInExists}");
        UacLog($"Processes: appCount={apps.Length}, engineHostCount={hosts.Length}, consentCount={consents.Length}");
        foreach (var p in apps) { UacLog("  App: " + InspectProcessToken(p.Id).Format()); p.Dispose(); }
        foreach (var p in hosts) { UacLog("  EngineHost: " + InspectProcessToken(p.Id).Format()); p.Dispose(); }
        foreach (var p in consents) { UacLog($"  Consent: pid={p.Id}, session={p.SessionId}"); p.Dispose(); }

        if (FindAppWindow(state.AppPid) is { } win)
        {
            UacLog($"UI: reviewModeNote='{NameOf(win, "review-mode-note")}', reviewEngineLabel='{NameOf(win, "review-engine-label")}', reviewBanner='{NameOf(win, "review-banner")}', confirmRow={(Under(win, "review-confirm", state.EntryId) is not null)}");
        }
        return ExitPassed;
    }

    private static int UacTriggerOptIn()
    {
        var state = LoadUacState();
        var appToken = InspectProcessToken(state.AppPid);
        UacLog($"--- TRIGGER OPT-IN VIA SETTINGS UI ---");
        UacLog($"PreOptInAppToken: {appToken.Format()}");

        var win = FindAppWindow(state.AppPid);
        if (win is null) { UacLog("TriggerOptIn: App window not found."); return ExitCheckFailed; }

        if (!Navigate(win, "settings", "Uac_NavSettings"))
        {
            UacLog("TriggerOptIn: failed to navigate to Settings.");
            return ExitCheckFailed;
        }

        var box = WaitFor(() => ById(win, "apply-optin"), ControlTimeoutMs);
        if (box is null) { UacLog("TriggerOptIn: apply-optin checkbox not found."); return ExitCheckFailed; }

        var toggle = (Uia.TogglePattern)box.GetCurrentPattern(Uia.TogglePattern.Pattern);
        UacLog($"OptInCheckboxBefore: state={toggle.Current.ToggleState}, isEnabled={box.Current.IsEnabled}");
        if (toggle.Current.ToggleState != Uia.ToggleState.On)
        {
            // The app waits for the elevated verb (the consent prompt) inside this call, so UIA would time out here: fire it and keep watching.
            _ = Task.Run(() => { try { toggle.Toggle(); } catch (Exception ex) { UacLog($"ToggleCall: {ex.GetType().Name} (expected while the consent prompt is open)"); } });
        }

        var optInFlag = Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostRunner.ApplyOptInFileName);
        var sw = Stopwatch.StartNew();
        var consentObserved = false;
        var optInWritten = false;
        while (sw.ElapsedMilliseconds < 12_000)
        {
            if (Process.GetProcessesByName("consent").Length > 0)
            {
                consentObserved = true;
                break;
            }
            if (File.Exists(optInFlag))
            {
                optInWritten = true;
                break;
            }
            Thread.Sleep(150);
        }

        UacLog($"OptInTriggerResult: consentObserved={consentObserved}, optInFlagExists={optInWritten || File.Exists(optInFlag)}, elapsedMs={sw.ElapsedMilliseconds}");
        return ExitPassed;
    }

    private static int UacTriggerPlan()
    {
        var state = LoadUacState();
        var adapter = new WindowsSystemAdapter();
        var op = new SetPowerSetting { Setting = state.Setting, Source = state.Source, Value = state.TargetValue };
        var beforePlan = ParsePowerUint(adapter.Detect(op).Value);
        var optInFlag = Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostRunner.ApplyOptInFileName);

        UacLog($"--- TRIGGER ENGINE LAUNCH & PLAN VIA REVIEW UI ---");
        UacLog($"PrePlanState: optInFlagExists={File.Exists(optInFlag)}, {state.EntryId}={beforePlan} (original={state.OriginalValue}), engineHostsBefore={Process.GetProcessesByName("Revifox.Engine.Host").Length}");

        var win = FindAppWindow(state.AppPid);
        if (win is null) { UacLog("TriggerPlan: App window not found."); return ExitCheckFailed; }

        if (!PlanEntry(win, state.EntryId, "Uac_Plan"))
        {
            UacLog("TriggerPlan: failed to select entry and click review-plan.");
            return ExitCheckFailed;
        }

        var sw = Stopwatch.StartNew();
        var consentObserved = false;
        var confirmReady = false;
        while (sw.ElapsedMilliseconds < 15_000)
        {
            if (Process.GetProcessesByName("consent").Length > 0)
            {
                consentObserved = true;
                break;
            }
            if (Under(win, "review-confirm", state.EntryId) is not null)
            {
                confirmReady = true;
                break;
            }
            Thread.Sleep(150);
        }

        var hosts = Process.GetProcessesByName("Revifox.Engine.Host");
        var hostDesc = string.Join("; ", hosts.Select(h => InspectProcessToken(h.Id).Format()));
        foreach (var h in hosts) h.Dispose();
        var afterWaitVal = ParsePowerUint(adapter.Detect(op).Value);
        UacLog($"PlanTriggerResult: consentObserved={consentObserved}, confirmReady={confirmReady}, elapsedMs={sw.ElapsedMilliseconds}, settingNow={afterWaitVal}, engineHosts=[{hostDesc}]");
        return ExitPassed;
    }

    private static int UacApplyAndUndo()
    {
        var state = LoadUacState();
        var adapter = new WindowsSystemAdapter();
        var op = new SetPowerSetting { Setting = state.Setting, Source = state.Source, Value = state.TargetValue };
        uint? Real() => ParsePowerUint(adapter.Detect(op).Value);

        UacLog($"--- VERIFY PLAN, APPLY, AND UNDO ---");
        var win = FindAppWindow(state.AppPid);
        if (win is null) { UacLog("ApplyAndUndo: App window not found."); return ExitCheckFailed; }

        var confirmBox = WaitFor(() => Under(win, "review-confirm", state.EntryId), 60_000);
        var modeNote = NameOf(win, "review-mode-note");
        var engineLabel = NameOf(win, "review-engine-label");
        var planBanner = NameOf(win, "review-banner");
        var planText = PlanText(win);
        var afterPlanValue = Real();

        var appToken = InspectProcessToken(state.AppPid);
        var hosts = Process.GetProcessesByName("Revifox.Engine.Host");
        var hostTokens = hosts.Select(h => InspectProcessToken(h.Id)).ToList();
        foreach (var h in hosts) h.Dispose();

        UacLog($"AppToken: {appToken.Format()}");
        foreach (var ht in hostTokens) UacLog($"EngineHostToken: {ht.Format()}");
        UacLog($"AfterPlanCheck: confirmRow={(confirmBox is not null)}, settingAfterPlan={afterPlanValue} (original={state.OriginalValue}, unchanged={afterPlanValue == state.OriginalValue}), modeNote='{modeNote}', engineLabel='{engineLabel}', banner='{planBanner}', plan='{planText}'");

        var appUnelevated = !appToken.IsElevated && !appToken.IsAdminEnabled && appToken.IntegrityRid <= 0x2000;
        var hostElevated = hostTokens.Count == 1 && hostTokens[0].IsElevated && hostTokens[0].IsAdminEnabled && hostTokens[0].IntegrityRid >= 0x3000
            && hostTokens[0].SessionId == appToken.SessionId && string.Equals(hostTokens[0].UserSid, appToken.UserSid, StringComparison.Ordinal);
        UacLog($"ElevationBoundaryCheck: appUnelevated={appUnelevated}, hostElevatedSameUserSameSession={hostElevated}");

        if (confirmBox is null || afterPlanValue != state.OriginalValue || !modeNote.StartsWith(EnReviewLiveNote, StringComparison.Ordinal) || !engineLabel.Contains(EnEngineLive, StringComparison.Ordinal))
        {
            UacLog("ApplyAndUndo: pre-apply live/plan verification FAILED.");
            return ExitCheckFailed;
        }

        // Apply via Review UI.
        if (!Toggle(confirmBox, "Uac_ConfirmTick")) return ExitCheckFailed;
        var applyBtn = WaitFor(() => ById(win, "review-apply") is { Current.IsEnabled: true } b ? b : null, ControlTimeoutMs);
        if (applyBtn is null) { UacLog("ApplyAndUndo: review-apply button not enabled."); return ExitCheckFailed; }
        Invoke(applyBtn);

        var changed = WaitUntil(() => Real() == state.TargetValue, WriteTimeoutMs);
        WaitUntil(() => Under(win, "review-confirm", state.EntryId) is null, ControlTimeoutMs);
        var applyBanner = NameOf(win, "review-banner");
        var applyPlan = PlanText(win);
        var appliedValue = Real();
        UacLog($"RealApplyResult: changed={changed}, original={state.OriginalValue}, applied={appliedValue} (target={state.TargetValue}), banner='{applyBanner}', report='{applyPlan}'");
        if (!changed || appliedValue != state.TargetValue) return ExitCheckFailed;

        // Undo via Changes UI.
        if (!Navigate(win, "changes", "Uac_NavChanges")) { UacLog("ApplyAndUndo: failed to navigate to Changes."); return ExitCheckFailed; }
        var changeId = Regex.Match(applyPlan, @"\(change ([^)\s]+)\)") is { Success: true } m ? m.Groups[1].Value : null;
        var undoBtn = WaitFor(() =>
        {
            if (changeId is not null && ById(win, changeId) is { Current.IsEnabled: true } byId) return byId;
            return changeId is null ? FindAll(win, Uia.ControlType.Button).FirstOrDefault(b => b.Current.IsEnabled && b.Current.Name.EndsWith(": " + state.EntryTitle, StringComparison.Ordinal)) : null;
        }, ControlTimeoutMs);
        if (undoBtn is null) { UacLog($"RealUndoResult: FAILED - no enabled Undo button for changeId={changeId ?? "<none>"}"); return ExitCheckFailed; }
        Invoke(undoBtn);

        var restored = WaitUntil(() => Real() == state.OriginalValue, WriteTimeoutMs);
        var undoBanner = "";
        WaitUntil(() => (undoBanner = NameOf(win, "changes-banner")).Length > 0, ControlTimeoutMs);
        var restoredValue = Real();
        UacLog($"RealUndoResult: restored={restored}, changeId={changeId ?? "<title-match>"}, restoredValue={restoredValue} (original={state.OriginalValue}), banner='{undoBanner}', engineLabel='{NameOf(win, "changes-engine-label")}'");

        return restored && restoredValue == state.OriginalValue && appUnelevated && hostElevated ? ExitPassed : ExitCheckFailed;
    }

    private static int UacCleanup()
    {
        UacLog("--- CLEANUP ---");
        UacState? state = File.Exists(UacStatePath) ? JsonSerializer.Deserialize<UacState>(File.ReadAllText(UacStatePath)) : null;
        Process? app = null;
        if (state is not null)
        {
            try { app = Process.GetProcessById(state.AppPid); } catch { }
        }
        CloseAppAndHost(app, "uac-cleanup");

        var hostExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.EngineHostExeName);
        var optInFlag = Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostRunner.ApplyOptInFileName);
        if (File.Exists(hostExe))
        {
            try
            {
                var off = RunExe(hostExe, ["--set-apply-optin", "off", "--user-confirmed"], 30_000);
                UacLog($"CleanupOptInOff: exit={off.ExitCode}, flagPresent={File.Exists(optInFlag)}");
            }
            catch (System.ComponentModel.Win32Exception ex) { UacLog($"CleanupOptInOff: skipped, the unelevated lab cannot start the host ({ex.NativeErrorCode}); the guest is discarded anyway"); }
        }
        if (state is not null)
        {
            var adapter = new WindowsSystemAdapter();
            var op = new SetPowerSetting { Setting = state.Setting, Source = state.Source, Value = state.TargetValue };
            var cur = adapter.Detect(op);
            if (ParsePowerUint(cur.Value) != state.OriginalValue)
            {
                var r = adapter.Apply(op with { Value = state.OriginalValue }, MutationPrecondition.Expecting(cur));
                UacLog($"CleanupRestoreFallback: {r.Outcome} {r.Reason}");
            }
            var finalVal = ParsePowerUint(adapter.Detect(op).Value);
            UacLog($"CleanupFinalValue: {state.EntryId} original={state.OriginalValue}, final={finalVal}");
        }
        if (Directory.Exists(SandboxOutDir))
            File.WriteAllText(DonePath, "DONE", new UTF8Encoding(false));
        return ExitPassed;
    }

    private static UacState LoadUacState() =>
        JsonSerializer.Deserialize<UacState>(File.ReadAllText(UacStatePath)) ?? throw new InvalidOperationException("uac-state.json missing or invalid");

    private static Uia.AutomationElement? FindAppWindow(int pid) =>
        Uia.AutomationElement.RootElement.FindFirst(Uia.TreeScope.Children,
            new Uia.AndCondition(
                new Uia.PropertyCondition(Uia.AutomationElement.ProcessIdProperty, pid),
                new Uia.PropertyCondition(Uia.AutomationElement.ControlTypeProperty, Uia.ControlType.Window)));

    private static Process? WaitForProcess(string name, int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            var list = Process.GetProcessesByName(name);
            if (list.Length > 0)
            {
                for (var i = 1; i < list.Length; i++) list[i].Dispose();
                return list[0];
            }
            Thread.Sleep(250);
        }
        return null;
    }

    private static (int Pid, string Method, string? Error) LaunchAppUnelevated(string appExe, ProcessTokenInfo? explorerToken)
    {
        MarkWelcomeDismissed();
        var workingDir = Path.GetDirectoryName(appExe)!;

        // Method 1: Prefer explorer.exe's native unelevated split token when explorer is already unelevated.
        if (explorerToken is { Error: null, IsElevated: false })
        {
            var (pid, err) = LaunchWithExplorerToken(appExe, workingDir, explorerToken.Pid);
            if (pid > 0) return (pid, "explorer-split-token", null);
            UacLog($"ExplorerTokenLaunchFallback: {err}");
        }

        // Method 2: SAFER NormalUser restricted token (Medium integrity, Administrators deny-only, same user SID & session).
        var (saferPid, saferErr) = LaunchWithSaferNormalUserToken(appExe, workingDir);
        return (saferPid, "safer-normal-user-medium-il", saferErr);
    }

    private static (int Pid, string? Error) LaunchWithExplorerToken(string appExe, string workingDir, int explorerPid)
    {
        var hProc = OpenProcess(0x0400 /* PROCESS_QUERY_INFORMATION */, false, (uint)explorerPid);
        if (hProc == IntPtr.Zero) return (0, $"OpenProcess(explorer) err={Marshal.GetLastWin32Error()}");
        try
        {
            if (!OpenProcessToken(hProc, 0x0002 | 0x0008 /* TOKEN_DUPLICATE | TOKEN_QUERY */, out var hExpToken))
                return (0, $"OpenProcessToken(explorer) err={Marshal.GetLastWin32Error()}");
            try
            {
                if (!DuplicateTokenEx(hExpToken, 0x018B /* ASSIGN_PRIMARY|DUPLICATE|QUERY|ADJUST_DEFAULT|ADJUST_SESSIONID */, IntPtr.Zero, 2, 1, out var hPrimary))
                    return (0, $"DuplicateTokenEx(explorer) err={Marshal.GetLastWin32Error()}");
                try
                {
                    var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = @"winsta0\default" };
                    if (!CreateProcessWithTokenW(hPrimary, 0, appExe, null, 0, IntPtr.Zero, workingDir, ref si, out var pi))
                        return (0, $"CreateProcessWithTokenW err={Marshal.GetLastWin32Error()}");
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    return ((int)pi.dwProcessId, null);
                }
                finally { CloseHandle(hPrimary); }
            }
            finally { CloseHandle(hExpToken); }
        }
        finally { CloseHandle(hProc); }
    }

    private static (int Pid, string? Error) LaunchWithSaferNormalUserToken(string appExe, string workingDir)
    {
        if (!SaferCreateLevel(2 /* SAFER_SCOPEID_USER */, 0x20000 /* SAFER_LEVELID_NORMALUSER */, 1 /* SAFER_LEVEL_OPEN */, out var hLevel, IntPtr.Zero))
            return (0, $"SaferCreateLevel err={Marshal.GetLastWin32Error()}");
        try
        {
            if (!SaferComputeTokenFromLevel(hLevel, IntPtr.Zero, out var hSaferToken, 0, IntPtr.Zero))
                return (0, $"SaferComputeTokenFromLevel err={Marshal.GetLastWin32Error()}");
            try
            {
                // Explicitly set integrity level to Medium (S-1-16-8192).
                if (!ConvertStringSidToSidW("S-1-16-8192", out var mediumSid))
                    return (0, $"ConvertStringSidToSidW(Medium) err={Marshal.GetLastWin32Error()}");
                try
                {
                    var tml = new TOKEN_MANDATORY_LABEL { Label = new SID_AND_ATTRIBUTES { Sid = mediumSid, Attributes = 0x00000020 /* SE_GROUP_INTEGRITY */ } };
                    var tmlSize = Marshal.SizeOf<TOKEN_MANDATORY_LABEL>() + GetLengthSid(mediumSid);
                    if (!SetTokenInformation(hSaferToken, 25 /* TokenIntegrityLevel */, ref tml, (uint)tmlSize))
                        return (0, $"SetTokenInformation(Medium) err={Marshal.GetLastWin32Error()}");
                }
                finally { LocalFree(mediumSid); }

                var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = @"winsta0\default" };
                if (!CreateProcessAsUserW(hSaferToken, appExe, null, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, workingDir, ref si, out var pi))
                    return (0, $"CreateProcessAsUserW err={Marshal.GetLastWin32Error()}");
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return ((int)pi.dwProcessId, null);
            }
            finally { CloseHandle(hSaferToken); }
        }
        finally { SaferCloseLevel(hLevel); }
    }

    private static ProcessTokenInfo InspectProcessToken(int pid)
    {
        try
        {
            int sessionId;
            using (var p = Process.GetProcessById(pid)) sessionId = p.SessionId;

            var hProc = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, (uint)pid);
            if (hProc == IntPtr.Zero) return new ProcessTokenInfo(pid, sessionId, "", "", false, "Unknown", "Unknown", 0, false, false, $"OpenProcess err={Marshal.GetLastWin32Error()}");
            try
            {
                if (!OpenProcessToken(hProc, 0x0008 | 0x0002 /* TOKEN_QUERY | TOKEN_DUPLICATE */, out var hToken))
                {
                    if (!OpenProcessToken(hProc, 0x0008 /* TOKEN_QUERY */, out hToken))
                        return new ProcessTokenInfo(pid, sessionId, "", "", false, "Unknown", "Unknown", 0, false, false, $"OpenProcessToken err={Marshal.GetLastWin32Error()}");
                }
                try
                {
                    var (userName, userSid) = ReadTokenUser(hToken);
                    var isElevated = ReadTokenDword(hToken, 20 /* TokenElevation */) != 0;
                    var elevType = ReadTokenDword(hToken, 18 /* TokenElevationType */) switch
                    {
                        1 => "Default",
                        2 => "Full",
                        3 => "Limited",
                        var x => $"Other({x})",
                    };
                    var (ilName, ilRid) = ReadTokenIntegrity(hToken);
                    var isAdmin = CheckAdminMembership(hToken);
                    var hasLinked = CheckHasLinkedToken(hToken);
                    return new ProcessTokenInfo(pid, sessionId, userName, userSid, isElevated, elevType, ilName, ilRid, isAdmin, hasLinked);
                }
                finally { CloseHandle(hToken); }
            }
            finally { CloseHandle(hProc); }
        }
        catch (Exception ex)
        {
            return new ProcessTokenInfo(pid, -1, "", "", false, "Unknown", "Unknown", 0, false, false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private static (string Name, string Sid) ReadTokenUser(IntPtr hToken)
    {
        GetTokenInformation(hToken, 1 /* TokenUser */, IntPtr.Zero, 0, out var needed);
        var buf = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!GetTokenInformation(hToken, 1, buf, needed, out _)) return ("unknown", "unknown");
            var sid = new SecurityIdentifier(Marshal.ReadIntPtr(buf));
            string name;
            try { name = sid.Translate(typeof(NTAccount)).Value; } catch { name = sid.Value; }
            return (name, sid.Value);
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static uint ReadTokenDword(IntPtr hToken, int infoClass)
    {
        var buf = Marshal.AllocHGlobal(4);
        try
        {
            return GetTokenInformation(hToken, infoClass, buf, 4, out _) ? (uint)Marshal.ReadInt32(buf) : 0u;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static (string Name, uint Rid) ReadTokenIntegrity(IntPtr hToken)
    {
        GetTokenInformation(hToken, 25 /* TokenIntegrityLevel */, IntPtr.Zero, 0, out var needed);
        if (needed == 0) return ("Unknown", 0);
        var buf = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!GetTokenInformation(hToken, 25, buf, needed, out _)) return ("Unknown", 0);
            var sidPtr = Marshal.ReadIntPtr(buf);
            var countPtr = GetSidSubAuthorityCount(sidPtr);
            if (countPtr == IntPtr.Zero) return ("Unknown", 0);
            var count = Marshal.ReadByte(countPtr);
            if (count == 0) return ("Unknown", 0);
            var rid = (uint)Marshal.ReadInt32(GetSidSubAuthority(sidPtr, (uint)(count - 1)));
            var label = rid switch
            {
                < 0x1000 => "Untrusted",
                < 0x2000 => "Low",
                < 0x3000 => rid == 0x2000 ? "Medium" : "MediumPlus",
                < 0x4000 => "High",
                _ => "System",
            };
            return (label, rid);
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static bool CheckAdminMembership(IntPtr hToken)
    {
        if (!DuplicateTokenEx(hToken, 0x0008 /* TOKEN_QUERY */, IntPtr.Zero, 1 /* SecurityIdentification */, 2 /* TokenImpersonation */, out var hImp))
            return false;
        try
        {
            if (!ConvertStringSidToSidW("S-1-5-32-544", out var adminSid)) return false;
            try
            {
                return CheckTokenMembership(hImp, adminSid, out var isMember) && isMember;
            }
            finally { LocalFree(adminSid); }
        }
        finally { CloseHandle(hImp); }
    }

    private static bool CheckHasLinkedToken(IntPtr hToken)
    {
        var buf = Marshal.AllocHGlobal(IntPtr.Size);
        try
        {
            if (!GetTokenInformation(hToken, 19 /* TokenLinkedToken */, buf, (uint)IntPtr.Size, out _)) return false;
            var linked = Marshal.ReadIntPtr(buf);
            if (linked != IntPtr.Zero) { CloseHandle(linked); return true; }
            return false;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public uint dwProcessId, dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_MANDATORY_LABEL
    {
        public SID_AND_ATTRIBUTES Label;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, uint TokenInformationLength, out uint ReturnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, ref TOKEN_MANDATORY_LABEL TokenInformation, uint TokenInformationLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CheckTokenMembership(IntPtr TokenHandle, IntPtr SidToCheck, [MarshalAs(UnmanagedType.Bool)] out bool IsMember);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern IntPtr GetSidSubAuthorityCount(IntPtr pSid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern IntPtr GetSidSubAuthority(IntPtr pSid, uint nSubAuthority);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int GetLengthSid(IntPtr pSid);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSidToSidW(string StringSid, out IntPtr Sid);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessWithTokenW(IntPtr hToken, uint dwLogonFlags, string? lpApplicationName, string? lpCommandLine, uint dwCreationFlags, IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessAsUserW(IntPtr hToken, string? lpApplicationName, string? lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SaferCreateLevel(uint dwScopeId, uint dwLevelId, uint OpenFlags, out IntPtr pLevelHandle, IntPtr lpReserved);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SaferComputeTokenFromLevel(IntPtr LevelHandle, IntPtr InAccessToken, out IntPtr OutAccessToken, uint dwFlags, IntPtr lpReserved);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SaferCloseLevel(IntPtr hLevelHandle);
}
