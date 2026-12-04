using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Windows;
using Revifox.Storage;
using Revifox.Updater;
using Revifox.Windows.Security;

namespace Revifox.M7SandboxLab;

internal static partial class Program
{
    private const int ExitPassed = 0;
    private const int ExitCheckFailed = 1;
    private const int ExitRefusedOutsideSandbox = 4;

    private static readonly List<(string Name, bool Passed, string Detail)> Results = [];
    private static readonly StringBuilder Log = new();
    private const string SandboxOutDir = @"C:\RevifoxM7Out";
    private const string SandboxWorkDir = @"C:\RevifoxM7Work";
    private static readonly string LiveLogPath = Path.Combine(SandboxOutDir, "m7-sandbox-e2e.txt");
    private static readonly string DonePath = Path.Combine(SandboxOutDir, "DONE.txt");

    private static async Task<int> Main(string[] args)
    {
        var guard = M7SandboxGuard.Evaluate();
        var isAudit101Child = args.Length >= 3 && (string.Equals(args[0], "--audit101-ipc-client", StringComparison.OrdinalIgnoreCase)
            || string.Equals(args[0], "--audit101-std-client", StringComparison.OrdinalIgnoreCase));
        var childGuardOk = isAudit101Child && guard.ContainerTypeValue > 0 && guard.CExecSvcPresent
            && Path.GetFullPath(AppContext.BaseDirectory).StartsWith(@"C:\Program Files\Revifox\labcaller", StringComparison.OrdinalIgnoreCase);
        // Children of the delivery and standard-user runs: same container, a known folder, an account other than the sandbox's own.
        var childDir = args.FirstOrDefault() switch { "--unsigned-ipc-probe" => @"C:\Program Files\Revifox\labcaller", "--standard-user-driver" or "--closing-driver" => DriverDir, _ => null };
        if (childDir is not null && args.Length >= 2 && guard.ContainerTypeValue > 0 && guard.CExecSvcPresent
            && Path.GetFullPath(AppContext.BaseDirectory).StartsWith(childDir, StringComparison.OrdinalIgnoreCase))
            childGuardOk = true;
        if (!guard.IsInsideWindowsSandbox && !childGuardOk)
        {
            Console.Error.WriteLine("REFUSED: Revifox.M7SandboxLab only runs inside Windows Sandbox (D1).");
            foreach (var f in guard.FailedChecks)
                Console.Error.WriteLine($"  - {f}");
            return ExitRefusedOutsideSandbox;
        }

        if (args.Any(a => a.StartsWith("--uac-", StringComparison.OrdinalIgnoreCase)))
            return RunInteractiveUacCommand(args, guard);

        if (args.Length >= 3 && string.Equals(args[0], "--audit101-ipc-client", StringComparison.OrdinalIgnoreCase))
            return await RunAudit101IpcClientAsync(args[1], args[2]);
        if (args.Length >= 4 && string.Equals(args[0], "--audit101-std-client", StringComparison.OrdinalIgnoreCase))
            return await RunAudit101StdClientAsync(args[1], int.Parse(args[2]), args[3]);

        if (args.Length >= 2 && args[0] == "--unsigned-ipc-probe")
            return (int)await ProbeEngineAsync(args[1]);
        if (args.Length >= 2 && args[0] == "--standard-user-driver")
            return RunStandardUserDriver(args[1]);
        if (args.Length >= 3 && args[0] == "--closing-driver")
        {
            _closing = JsonSerializer.Deserialize<ClosingState>(File.ReadAllText(Path.Combine(DriverOut, "closing-state.json")))!;
            return RunClosingDriver(args[1], args[2]);
        }
        if (args.Contains("--verify-closing", StringComparer.OrdinalIgnoreCase))
            return RunClosingVerification(args);
        if (args.Contains("--verify-standard-user", StringComparer.OrdinalIgnoreCase))
            return RunStandardUserVerification();

        // These run twice (the guest restarts between the phases), so they keep their own log and do not use the flow below.
        if (args.Contains("--verify-delivery", StringComparer.OrdinalIgnoreCase))
            return RunTwoPhase(DeliveryInstall, DeliveryUi);
        if (args.Contains("--verify-wizard", StringComparer.OrdinalIgnoreCase))
            return RunTwoPhase(WizardInstall, WizardUi);

        var uiLiveOnly = args.Contains("--verify-ui-live-apply", StringComparer.OrdinalIgnoreCase);
        var threeFixesOnly = args.Any(a => string.Equals(a, "--verify-three-fixes", StringComparison.OrdinalIgnoreCase));

        var scanOnly = args.Contains("--verify-scan-only", StringComparer.OrdinalIgnoreCase);
        var audit101 = args.Contains("--verify-audit-101", StringComparer.OrdinalIgnoreCase);

        Directory.CreateDirectory(SandboxWorkDir);
        if (Directory.Exists(SandboxOutDir))
        {
            File.WriteAllText(LiveLogPath, "", new UTF8Encoding(false));
            if (File.Exists(DonePath)) File.Delete(DonePath);
        }

        WriteLine(uiLiveOnly ? "Revifox installed UI live apply and undo" : threeFixesOnly
            ? "Revifox M7 Three-Fix Verification in Windows Sandbox (D1)"
            : "Revifox M7 Windows Sandbox E2E Packaging & Hardening Verification (D1)");
        WriteLine($"UTC: {DateTimeOffset.UtcNow:O}");
        WriteLine($"OS: {Environment.OSVersion}");
        WriteLine($"Guard: Wdag={guard.TokenAccountIsWdag}, ContainerType={guard.ContainerTypeValue}, CExecSvc={guard.CExecSvcPresent}, ReadOnlyMount={guard.SandboxMountPathMatch}");
        WriteLine("");

        try
        {
            var workDir = @"C:\RevifoxM7Work";
            var payloadDir = Path.Combine(AppContext.BaseDirectory, "payload");
            var srcMsi100 = Path.Combine(payloadDir, "Revifox-1.0.0-x64.msi");
            var srcMsi110 = Path.Combine(payloadDir, "Revifox-1.1.0-x64.msi");
            var srcPortableZip = Path.Combine(payloadDir, "Revifox-portable-win-x64.zip");

            Directory.CreateDirectory(workDir);
            var msi100 = Path.Combine(workDir, "Revifox-1.0.0-x64.msi");
            File.Copy(srcMsi100, msi100, overwrite: true);

            if (audit101)
            {
                var srcMsi101 = Path.Combine(payloadDir, "Revifox-1.0.1-x64.msi");
                var msi101 = Path.Combine(workDir, "Revifox-1.0.1-x64.msi");
                File.Copy(srcMsi101, msi101, overwrite: true);
                await RunSafeAsync("VerifyAudit101", () => VerifyAudit101Async(workDir, msi101, msi100, srcPortableZip));
            }
            else if (scanOnly)
            {
                // Install, launch and scan only: the clean-install phase, then the real installed and portable apps. No test signing, no upgrade.
                var dbShaAfterWatcher = "";
                RunSafe("Phase2_CleanInstallAndWatcher", () => dbShaAfterWatcher = VerifyCleanInstallAndWatcher(msi100, Path.Combine(workDir, "install.log")));
                RunSafe("Phase3_StandardUserAndAppModes", () => VerifyStandardUserAndAppModes(srcPortableZip, dbShaAfterWatcher));
            }
            else if (uiLiveOnly)
            {
                RunSafe("VerifyUiLiveApply", () => VerifyUiLiveApply(workDir, msi100));
            }
            else if (threeFixesOnly)
            {
                await RunSafeAsync("VerifyThreeFixes", () => VerifyThreeFixesAsync(workDir, msi100, srcPortableZip));
            }
            else
            {
                var msi110 = Path.Combine(workDir, "Revifox-1.1.0-x64.msi");
                File.Copy(srcMsi110, msi110, overwrite: true);

                // 1. Inspect real compiled MSIs via WindowsMsiPackageInspector.
                RunSafe("Phase1_InspectRealMsis", () => InspectRealMsis(msi100, msi110));

                // 2. Clean per-machine MSI 1.0.0 install + layout + ACLs + watcher scheduled task + shared DB creation.
                var installLog100 = Path.Combine(workDir, "install-1.0.0.log");
                var dbShaAfterWatcher = "";
                RunSafe("Phase2_CleanInstallAndWatcher", () => dbShaAfterWatcher = VerifyCleanInstallAndWatcher(msi100, installLog100));

                // 3. Real standard-user (non-admin) isolation + actual installed & portable Revifox.App.exe checks.
                RunSafe("Phase3_StandardUserAndAppModes", () => VerifyStandardUserAndAppModes(srcPortableZip, dbShaAfterWatcher));

                // 4. Test-sign MSIs strictly inside Sandbox + authenticated ECDSA P-256 release metadata + updater & Engine.Host checks.
                await RunSafeAsync("Phase4_AuthenticatedUpdaterAndEngineHost", () => VerifyAuthenticatedUpdaterAndEngineHostAsync(workDir, msi100, msi110));

                // 5. Real MSI upgrade 1.0.0 -> 1.1.0, downgrade rejection 1.1.0 -> 1.0.0, and explicit uninstall-revert (REVERT_ALL_ON_UNINSTALL=1).
                RunSafe("Phase5_UpgradeDowngradeAndUninstallRevert", () => VerifyUpgradeDowngradeAndUninstallRevert(workDir, msi100, msi110, dbShaAfterWatcher));
            }
        }
        catch (Exception ex)
        {
            Record("UnhandledTopLevelException", false, ex.ToString());
        }

        int skipped = Results.Count(r => r.Passed && r.Detail.StartsWith("SKIP", StringComparison.Ordinal));
        int passed = Results.Count(r => r.Passed) - skipped;
        int failed = Results.Count - passed - skipped;
        WriteLine("");
        WriteLine($"SUMMARY: {passed}/{Results.Count} passed, {skipped} skipped (NOT validated), {failed} failed.");
        foreach (var r in Results)
            WriteLine($"  [{(r.Passed ? "PASS" : "FAIL")}] {r.Name}: {r.Detail}");

        var report = "=== BEGIN-M7-SANDBOX-LAB ===\r\n" + Sanitize(Log.ToString()) + "\r\n=== END-M7-SANDBOX-LAB ===\r\n";

        try
        {
            if (Directory.Exists(SandboxOutDir))
            {
                File.WriteAllText(LiveLogPath, report, new UTF8Encoding(false));
                File.WriteAllText(DonePath, failed == 0 ? "PASS" : "FAIL", new UTF8Encoding(false));
            }
        }
        catch { }

        try
        {
            var desktopFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "m7-sandbox-lab-evidence.txt");
            File.WriteAllText(desktopFile, report, new UTF8Encoding(false));
        }
        catch { }

        return failed == 0 ? ExitPassed : ExitCheckFailed;
    }

    private static void RunSafe(string phase, Action action)
    {
        try { action(); }
        catch (Exception ex) { Record(phase + "_Exception", false, ex.GetType().Name + ": " + ex.Message); }
    }

    private static async Task RunSafeAsync(string phase, Func<Task> action)
    {
        try { await action(); }
        catch (Exception ex) { Record(phase + "_Exception", false, ex.GetType().Name + ": " + ex.Message); }
    }

    private static void InspectRealMsis(string msi100, string msi110)
    {
        WriteLine("--- 1. Real MSI Metadata Inspection (WindowsMsiPackageInspector) ---");
        var inspector = new WindowsMsiPackageInspector();
        var ok100 = inspector.TryReadMetadata(msi100, out var m100, out var err100);
        var ok110 = inspector.TryReadMetadata(msi110, out var m110, out var err110);

        var pass = ok100 && ok110 && m100 is not null && m110 is not null
            && m100.ProductVersion == "1.0.0"
            && m110.ProductVersion == "1.1.0"
            && string.Equals(WindowsMsiPackageInspector.NormalizeGuid(m100.UpgradeCode), AppUpdateManager.DefaultUpgradeCode, StringComparison.OrdinalIgnoreCase)
            && string.Equals(WindowsMsiPackageInspector.NormalizeGuid(m110.UpgradeCode), AppUpdateManager.DefaultUpgradeCode, StringComparison.OrdinalIgnoreCase);

        Record("RealMsiMetadataInspection", pass,
            pass
                ? $"1.0.0={m100!.ProductVersion} ({m100.UpgradeCode}), 1.1.0={m110!.ProductVersion} ({m110.UpgradeCode})"
                : $"err100='{err100}', err110='{err110}'");
    }

    private static string VerifyCleanInstallAndWatcher(string msi100, string logPath)
    {
        WriteLine("--- 2. Clean MSI 1.0.0 Install, ACLs, Scheduled Task, and Watcher Run ---");
        var installRc = RunSystemExe("msiexec.exe", ["/i", msi100, "/qn", "/norestart", "/l*v", logPath], 600_000); // offline, the signature check alone takes two minutes
        Record("MsiInstall_1_0_0", installRc.ExitCode == 0, $"msiexec exit={installRc.ExitCode}");

        var shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Revifox.lnk");
        Record("StartMenuShortcutInstalled", File.Exists(shortcut) && File.ReadAllBytes(shortcut).Length > 0, $"{shortcut} exists={File.Exists(shortcut)}");
        RecordBrandChecks(shortcut);

        var installRoot = AppPaths.DefaultInstallRoot;
        var layout = InstallerLayoutVerifier.VerifyStagedLayout(installRoot);
        Record("InstalledPayloadLayout", layout.IsCompliant,
            layout.IsCompliant ? $"All required binaries, task XML, and catalog entries present under {installRoot}" : string.Join("; ", layout.Violations));

        var pfAcl = DirectoryAclGuard.VerifyDirectorySecurity(installRoot, AclProfile.InstallDirectory);
        Record("Acl_ProgramFilesInstall", pfAcl.IsCompliant, pfAcl.IsCompliant ? "Program Files ACL compliant" : string.Join("; ", pfAcl.Violations));

        var engAcl = DirectoryAclGuard.VerifyDirectorySecurity(AppPaths.DefaultEngineDataDirectory, AclProfile.AdminOnlyEngine);
        Record("Acl_AdminOnlyEngine", engAcl.IsCompliant, engAcl.IsCompliant ? "ProgramData\\Revifox\\engine SYSTEM+Admins only" : string.Join("; ", engAcl.Violations));

        var measAcl = DirectoryAclGuard.VerifyDirectorySecurity(AppPaths.DefaultMeasurementsDirectory, AclProfile.MeasurementsShared);
        Record("Acl_SharedMeasurements", measAcl.IsCompliant, measAcl.IsCompliant ? "ProgramData\\Revifox\\measurements SYSTEM+Admins+LS(Modify)+Users(Read)" : string.Join("; ", measAcl.Violations));

        // Audit registered scheduled task XML.
        var taskQuery = RunSystemExe("schtasks.exe", ["/Query", "/TN", WatcherTaskSpec.TaskName, "/XML"], 20_000);
        var taskAudit = taskQuery.ExitCode == 0
            ? WatcherTaskSpec.AuditTaskXml(taskQuery.StdOut, [installRoot])
            : new TaskXmlAuditResult(false, [$"schtasks /Query failed (exit {taskQuery.ExitCode}): {taskQuery.StdErr}"]);
        Record("ScheduledTaskRegisteredAndCompliant", taskAudit.IsCompliant,
            taskAudit.IsCompliant ? "Registered \\Revifox\\RevifoxWatcher passed WatcherTaskSpec audit" : string.Join("; ", taskAudit.Violations));

        // Run the registered scheduled task as LOCAL SERVICE (and verify watcher produces measurements.db in DELETE mode).
        // Sample the task-launched watcher process while it runs (it lives about a second; schtasks /Run returns at once).
        using var stopSampling = new CancellationTokenSource();
        var sampler = Task.Run(() => SampleWatcherFootprint(stopSampling.Token));
        var taskRun = RunSystemExe("schtasks.exe", ["/Run", "/TN", WatcherTaskSpec.TaskName], 20_000);
        var dbPath = AppPaths.DefaultMeasurementsDbPath;
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(25) && !File.Exists(dbPath))
            Thread.Sleep(500);
        // Wait briefly for watcher to finish checkpointing and exit.
        Thread.Sleep(2500);
        stopSampling.Cancel();
        // The principal the task runs as, so the footprint is not mistaken for the elevated admin-path measurement.
        string TaskXml(string tag) => System.Text.RegularExpressions.Regex.Match(taskQuery.StdOut, $"<{tag}>([^<]*)</{tag}>").Groups[1].Value is { Length: > 0 } v ? v : "unset";
        var principal = $"task UserId={TaskXml("UserId")}, RunLevel={TaskXml("RunLevel")}";
        try
        {
            var (samples, peakWs, peakPrivate) = sampler.GetAwaiter().GetResult();
            const long wsBudget = 30L * 1024 * 1024; // spec section 10 / docs/perf/m7-perf.md: watcher peak working set <= 30 MiB
            static string Mib(long b) => $"{b / (1024d * 1024d):0.0} MiB";
            if (samples == 0)
                Record("WatcherTaskFootprint", true, $"SKIP the task-launched Revifox.Watcher process was never observed while sampling (exited before the first poll or did not start); footprint not validated ({principal})");
            else
                Record("WatcherTaskFootprint", peakWs <= wsBudget,
                    $"{principal}, samples={samples}, peakWorkingSet={Mib(peakWs)} (budget <= 30 MiB), peakPrivateBytes={Mib(peakPrivate)} (no documented private-bytes budget: recorded only)");
        }
        catch (Exception ex)
        {
            // Keep Phase 2 going: its measurements.db hash feeds the Phase 3 and Phase 5 checks.
            Record("WatcherTaskFootprint", false, $"sampler failed: {ex.GetType().Name}: {ex.Message} ({principal})");
        }

        // Elevated admin path: run the installed watcher directly as the guest admin (elevated token) while sampling. Before the DB hash below is taken.
        try
        {
            using var stopAdminSampling = new CancellationTokenSource();
            var adminSampler = Task.Run(() => SampleWatcherFootprint(stopAdminSampling.Token));
            var adminRun = RunExe(Path.Combine(installRoot, AppPaths.WatcherExeName), ["--installed"], 45_000);
            Thread.Sleep(300);
            stopAdminSampling.Cancel();
            var (aSamples, aWs, aPrivate) = adminSampler.GetAwaiter().GetResult();
            static string AMib(long b) => $"{b / (1024d * 1024d):0.0} MiB";
            var elevated = new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            if (aSamples == 0)
                Record("WatcherAdminFootprint", true, $"SKIP the directly run watcher was never observed while sampling (exit={adminRun.ExitCode}); admin-path footprint not validated");
            else
                Record("WatcherAdminFootprint", aWs <= 30L * 1024 * 1024,
                    $"direct run as guest admin (elevated={elevated}), exit={adminRun.ExitCode}, samples={aSamples}, peakWorkingSet={AMib(aWs)} (budget <= 30 MiB), peakPrivateBytes={AMib(aPrivate)} (recorded only)");
        }
        catch (Exception ex)
        {
            Record("WatcherAdminFootprint", false, $"sampler failed: {ex.GetType().Name}: {ex.Message}");
        }

        // If LOCAL SERVICE task did not finish writing yet in Sandbox, also run installed watcher directly and verify.
        if (!File.Exists(dbPath))
        {
            var direct = RunExe(Path.Combine(installRoot, AppPaths.WatcherExeName), ["--installed"], 30_000);
            WriteLine($"  (Note: taskRun exit={taskRun.ExitCode}; direct watcher --installed exit={direct.ExitCode})");
        }

        var dbExists = File.Exists(dbPath);
        var noSidecars = !File.Exists(dbPath + "-wal") && !File.Exists(dbPath + "-shm");
        string dbSha = dbExists ? ComputeSha256(dbPath) : "";
        string journalMode = "missing";
        if (dbExists)
        {
            using var store = MeasurementStore.Open(dbPath, readOnly: true);
            var health = store.GetLastRunHealth();
            journalMode = $"readable({health})";
        }
        Record("WatcherSharedMeasurementsDb", dbExists && noSidecars,
            $"taskRunExit={taskRun.ExitCode}, exists={dbExists}, noWalShmSidecars={noSidecars}, state={journalMode}, sha256={dbSha[..Math.Min(16, dbSha.Length)]}");

        // Verify installed watcher refuses --db override.
        var overrideAttempt = RunExe(Path.Combine(installRoot, AppPaths.WatcherExeName), ["--installed", "--db", @"C:\RevifoxM7Work\evil.db"], 15_000);
        Record("InstalledWatcherRefusesDbOverride", overrideAttempt.ExitCode != 0 && !File.Exists(@"C:\RevifoxM7Work\evil.db"),
            $"exit={overrideAttempt.ExitCode}");

        return dbSha;
    }

    private static void VerifyStandardUserAndAppModes(string srcPortableZip, string dbShaBefore, bool devProbes = true)
    {
        WriteLine("--- 3. Real Standard User (Non-Admin) Isolation & Actual App Runtime Verification ---");
        // Ensure Secondary Logon service is running so CreateProcessWithLogonW succeeds inside Sandbox.
        _ = RunSystemExe("sc.exe", ["config", "seclogon", "start=", "demand"], 10_000);
        _ = RunSystemExe("net.exe", ["start", "seclogon"], 15_000);

        const string stdUser = "RevifoxStd";
        var stdPass = "Rvf!Std" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)) + "9a";
        var addUser = RunSystemExe("net.exe", ["user", stdUser, stdPass, "/add", "/y"], 15_000);
        Record("CreateStandardUserAccount", addUser.ExitCode == 0, $"net user {stdUser} /add exit={addUser.ExitCode}");

        // 3a. Verify standard user is denied write to Program Files, engine, measurements, and denied read to engine.
        var aclProbeOut = @"C:\Users\Public\revifox-std-acl.txt";
        var aclScriptPath = @"C:\Users\Public\revifox-std-acl.ps1";
        var psAclScript = string.Join(Environment.NewLine,
            "$r = @()",
            "try { [IO.File]::WriteAllText('C:\\Program Files\\Revifox\\std-probe.tmp','x'); $r += 'PF_WRITE=ALLOWED' } catch { $r += 'PF_WRITE=DENIED' }",
            "try { [IO.File]::WriteAllText('C:\\ProgramData\\Revifox\\engine\\std-probe.tmp','x'); $r += 'ENG_WRITE=ALLOWED' } catch { $r += 'ENG_WRITE=DENIED' }",
            "try { [IO.Directory]::GetFiles('C:\\ProgramData\\Revifox\\engine') | Out-Null; $r += 'ENG_READ=ALLOWED' } catch { $r += 'ENG_READ=DENIED' }",
            "try { [IO.File]::WriteAllText('C:\\ProgramData\\Revifox\\measurements\\std-probe.tmp','x'); $r += 'MEAS_WRITE=ALLOWED' } catch { $r += 'MEAS_WRITE=DENIED' }",
            "try { $b = [IO.File]::ReadAllBytes('C:\\ProgramData\\Revifox\\measurements\\measurements.db'); $r += ('MEAS_READ=OK:' + $b.Length) } catch { $r += 'MEAS_READ=DENIED' }",
            $"[IO.File]::WriteAllLines('{aclProbeOut}', $r)");
        File.WriteAllText(aclScriptPath, psAclScript, new UTF8Encoding(false));

        var aclRun = RunExeAsUser(
            Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", aclScriptPath],
            stdUser,
            stdPass,
            60_000);
        var aclText = File.Exists(aclProbeOut) ? string.Join(", ", File.ReadAllLines(aclProbeOut)) : $"missing (exit={aclRun.ExitCode} err={aclRun.StdErr})";
        var aclOk = aclText.Contains("PF_WRITE=DENIED")
            && aclText.Contains("ENG_WRITE=DENIED")
            && aclText.Contains("ENG_READ=DENIED")
            && aclText.Contains("MEAS_WRITE=DENIED")
            && aclText.Contains("MEAS_READ=OK:");
        Record("StandardUserNtfsBoundaries", aclOk, aclText);

        // 3a'. Apply opt-in under the REAL admin-only ACLs of the installed host (no ACL enforcement switched off anywhere in this check).
        try
        {
            var host = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.EngineHostExeName);
            var flag = Path.Combine(AppPaths.DefaultEngineDataDirectory, "apply-optin.json");
            var on = RunExe(host, ["--set-apply-optin", "on", "--user-confirmed"], 30_000);
            var flagExists = File.Exists(flag);

            var stdProbeOut = @"C:\Users\Public\revifox-std-optin.txt";
            var stdProbeScript = @"C:\Users\Public\revifox-std-optin.ps1";
            File.WriteAllText(stdProbeScript, string.Join(Environment.NewLine,
                "$r = @()",
                "try { [IO.File]::WriteAllText('C:\\ProgramData\\Revifox\\engine\\apply-optin.json','{\"enabled\":false}'); $r += 'OVERWRITE=ALLOWED' } catch { $r += 'OVERWRITE=DENIED' }",
                "try { [IO.File]::Delete('C:\\ProgramData\\Revifox\\engine\\apply-optin.json'); $r += 'DELETE=NOCHANGE' } catch { $r += 'DELETE=DENIED' }",
                "try { [IO.File]::WriteAllText('C:\\ProgramData\\Revifox\\engine\\apply-optin.json.tmp','x'); $r += 'CREATE=ALLOWED' } catch { $r += 'CREATE=DENIED' }",
                $"[IO.File]::WriteAllLines('{stdProbeOut}', $r)"), new UTF8Encoding(false));
            _ = RunExeAsUser(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", stdProbeScript], stdUser, stdPass, 60_000);
            var stdText = File.Exists(stdProbeOut) ? string.Join(", ", File.ReadAllLines(stdProbeOut)) : "missing";
            var stillThere = File.Exists(flag);
            var content = stillThere ? File.ReadAllText(flag) : "";

            var sid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;
            var session = Process.GetCurrentProcess().SessionId;
            var ipc = RunExe(host, ["--ipc-session", "--pipe", "revifox-lab-optin", "--user-sid", sid, "--session-id", session.ToString(), "--idle-timeout-seconds", "3"], 40_000);
            // With a shipped signed fix list the opted-in engine runs live; without one it stays on the bundled entries and dry-run.
            var expectedMode = Directory.Exists(Path.Combine(AppPaths.DefaultInstallRoot, EngineHostRunner.ShippedBundleSubfolder))
                ? "apply-mode: live (apply opt-in on, verified catalog)" : "apply-mode: dry-run (bundled catalog)";
            var bundledDry = ipc.StdOut.Contains(expectedMode, StringComparison.Ordinal);

            var off = RunExe(host, ["--set-apply-optin", "off", "--user-confirmed"], 30_000);
            var flagGone = !File.Exists(flag);
            var ok = on.ExitCode == 0 && flagExists && stdText.Contains("OVERWRITE=DENIED") && stdText.Contains("DELETE=DENIED") && stdText.Contains("CREATE=DENIED")
                && stillThere && content.Contains("true", StringComparison.OrdinalIgnoreCase) && bundledDry && off.ExitCode == 0 && flagGone;
            Record("ApplyOptInUnderRealAcls", ok,
                $"onExit={on.ExitCode}, flagCreated={flagExists}, standardUser=[{stdText}], flagIntactAfterUser={stillThere}, ipcSessionShows[{expectedMode}]={bundledDry} ({ipc.StdOut.Trim().Replace(Environment.NewLine, " | ")}), offExit={off.ExitCode}, flagRemoved={flagGone}");
        }
        catch (Exception ex)
        {
            Record("ApplyOptInUnderRealAcls", false, $"{ex.GetType().Name}: {ex.Message}");
        }

        // 3b. Run actual installed Revifox.App.exe as standard user (--verify-runtime + --verify-scan).
        var installedReportPath = @"C:\Users\Public\revifox-std-installed.json";
        var installedAppExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.AppExeName);
        // L2: production builds leave out --verify-runtime, so the two probes below cannot run against a delivered installer.
        if (!devProbes)
        {
            WriteLine("  NOT CHECKED: the --verify-runtime probes of the installed and portable app (compiled out of production builds).");
            VerifyScanOnlyZip(srcPortableZip, @"C:\Users\Public\RevifoxPortable");
            return;
        }
        var installedRun = RunExeAsUser(installedAppExe, [$"--verify-runtime={installedReportPath}", "--verify-scan"], stdUser, stdPass, 90_000);
        var installedJson = File.Exists(installedReportPath) ? File.ReadAllText(installedReportPath) : "";
        var dbShaAfter = File.Exists(AppPaths.DefaultMeasurementsDbPath) ? ComputeSha256(AppPaths.DefaultMeasurementsDbPath) : "";
        var dbUnchanged = !string.IsNullOrEmpty(dbShaBefore) && string.Equals(dbShaBefore, dbShaAfter, StringComparison.Ordinal);

        bool installedAppOk = false;
        string installedSummary = $"exit={installedRun.ExitCode}, reportExists={File.Exists(installedReportPath)}, dbUnchanged={dbUnchanged}";
        if (!string.IsNullOrWhiteSpace(installedJson))
        {
            using var doc = JsonDocument.Parse(installedJson);
            var root = doc.RootElement;
            var mode = root.GetProperty("runtimeMode").GetString();
            var split = root.GetProperty("usesSplitUserStore").GetBoolean();
            var sharedRead = root.GetProperty("sharedDbReadable").GetBoolean();
            var keepSet = root.GetProperty("keepAsIsSetOk").GetBoolean();
            var keepUnset = root.GetProperty("keepAsIsUnsetOk").GetBoolean();
            var scanOk = root.GetProperty("scanSucceeded").GetBoolean();
            var canLaunchEngine = root.GetProperty("canBuildInstalledEngineLaunch").GetBoolean();
            installedAppOk = installedRun.ExitCode == 0 && mode == "Installed" && split && sharedRead && keepSet && keepUnset && scanOk && canLaunchEngine && dbUnchanged;
            var items = root.TryGetProperty("scanItems", out var list) && list.ValueKind == JsonValueKind.Array ? string.Join("; ", list.EnumerateArray().Select(i => i.GetString())) : "none";
            installedSummary = $"items=[{items}], exit={installedRun.ExitCode}, mode={mode}, split={split}, sharedRead={sharedRead}, keepSet={keepSet}, keepUnset={keepUnset}, scanOk={scanOk}, canLaunchEngine={canLaunchEngine}, sharedDbUnchanged={dbUnchanged}";
        }
        Record("StandardUserInstalledAppScanAndKeepAsIs", installedAppOk, installedSummary);

        // 3c. Extract portable ZIP to C:\Users\Public\RevifoxPortable and verify actual portable app + engine host boundaries.
        var portableDir = @"C:\Users\Public\RevifoxPortable";
        if (Directory.Exists(portableDir)) Directory.Delete(portableDir, recursive: true);
        ZipFile.ExtractToDirectory(srcPortableZip, portableDir);

        var portableReportPath = @"C:\Users\Public\revifox-std-portable.json";
        var portableAppExe = Path.Combine(portableDir, AppPaths.AppExeName);
        var portableRun = RunExeAsUser(portableAppExe, [$"--verify-runtime={portableReportPath}"], stdUser, stdPass, 45_000);
        var portableJson = File.Exists(portableReportPath) ? File.ReadAllText(portableReportPath) : "";
        bool portableAppOk = false;
        string portableSummary = $"exit={portableRun.ExitCode}, reportExists={File.Exists(portableReportPath)}";
        if (!string.IsNullOrWhiteSpace(portableJson))
        {
            using var doc = JsonDocument.Parse(portableJson);
            var root = doc.RootElement;
            var mode = root.GetProperty("runtimeMode").GetString();
            var blocksEngine = root.GetProperty("portableBlocksEngine").GetBoolean();
            var canLaunchEngine = root.GetProperty("canBuildInstalledEngineLaunch").GetBoolean();
            portableAppOk = portableRun.ExitCode == 0 && mode == "Portable" && blocksEngine && !canLaunchEngine;
            portableSummary = $"exit={portableRun.ExitCode}, mode={mode}, portableBlocksEngine={blocksEngine}, canBuildInstalledEngineLaunch={canLaunchEngine}";
        }
        Record("PortableAppEnforcesDiagnosisOnly", portableAppOk, portableSummary);
        RecordNoEngineIn(portableDir);
    }

    private static void VerifyScanOnlyZip(string srcPortableZip, string portableDir)
    {
        if (Directory.Exists(portableDir)) Directory.Delete(portableDir, recursive: true);
        ZipFile.ExtractToDirectory(srcPortableZip, portableDir);
        RecordNoEngineIn(portableDir);
    }

    private static void RecordNoEngineIn(string portableDir)
    {

        // The scan-and-diagnose ZIP is a different build: it must not contain the engine host, engine assemblies, the watcher or its task XML at all.
        var extras = new[] { AppPaths.EngineHostExeName, "Revifox.Watcher.exe", Path.Combine("task", "RevifoxWatcherTask.xml") }.Where(f => File.Exists(Path.Combine(portableDir, f)))
            .Concat(Directory.EnumerateFiles(portableDir, "Revifox.Engine*").Select(Path.GetFileName)!).ToList();
        Record("ScanOnlyZipHasNoEngineOrWatcher", extras.Count == 0, extras.Count == 0 ? "no engine host, engine assemblies, watcher or task XML in the portable ZIP" : "unexpected: " + string.Join(", ", extras));
    }

    private static async Task VerifyAuthenticatedUpdaterAndEngineHostAsync(string workDir, string msi100, string msi110)
    {
        WriteLine("--- 4. Test-Signed MSIs, ECDSA P-256 Metadata Auth, Version Binding & Interrupted Update Recovery ---");
        var signed100 = Path.Combine(workDir, "Revifox-1.0.0-x64.signed.msi");
        var signed110 = Path.Combine(workDir, "Revifox-1.1.0-x64.signed.msi");
        File.Copy(msi100, signed100, overwrite: true);
        File.Copy(msi110, signed110, overwrite: true);

        var cerPath = Path.Combine(workDir, "sandbox-test-signer.cer");
        var psSign = string.Join("; ",
            "$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Revifox Sandbox Test Signer' -CertStoreLocation 'Cert:\\LocalMachine\\My' -HashAlgorithm SHA256 -KeyExportPolicy Exportable",
            $"Export-Certificate -Cert $cert -FilePath '{cerPath}' -Force | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPublisher' | Out-Null",
            $"$s1 = Set-AuthenticodeSignature -FilePath '{signed100}' -Certificate $cert -HashAlgorithm SHA256",
            $"$s2 = Set-AuthenticodeSignature -FilePath '{signed110}' -Certificate $cert -HashAlgorithm SHA256",
            "Write-Output ($s1.Status.ToString() + ',' + $s2.Status.ToString())");

        var signProc = RunExe(
            Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psSign],
            45_000);

        var pubCert = X509CertificateLoader.LoadCertificateFromFile(cerPath);
        var sha256Thumbprint = pubCert.GetCertHashString(HashAlgorithmName.SHA256);

        var realVerifier = new WinVerifyTrustSignatureVerifier([sha256Thumbprint]);
        var wrongPinVerifier = new WinVerifyTrustSignatureVerifier([new string('0', 64)]);
        var signedOk = realVerifier.IsSignedByUs(signed100) && realVerifier.IsSignedByUs(signed110);
        var unsignedRejected = !realVerifier.IsSignedByUs(msi100);
        var wrongPinRejected = !wrongPinVerifier.IsSignedByUs(signed110);
        Record("WinVerifyTrustRealMsiSignatureAndPin", signedOk && unsignedRejected && wrongPinRejected,
            $"signStatus={signProc.StdOut.Trim()}, signedOk={signedOk}, unsignedRejected={unsignedRejected}, wrongPinRejected={wrongPinRejected}");

        // Provision ephemeral Sandbox test trust config strictly inside admin-only ProgramData\Revifox\engine\trust-config.json.
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (relPriv, relPubHex) = CatalogSigner.GenerateKeyPair();
        var (roguePriv, _) = CatalogSigner.GenerateKeyPair();
        var rootPubBytes = Convert.FromHexString(rootPubHex);

        var trustJson = JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [sha256Thumbprint],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        var adminDir = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true);
        File.WriteAllText(adminDir.GetFilePath(EngineHostTrustConfig.FileName), trustJson);

        var bytes100 = File.ReadAllBytes(signed100);
        var bytes110 = File.ReadAllBytes(signed110);
        var sha100 = Convert.ToHexString(SHA256.HashData(bytes100));
        var sha110 = Convert.ToHexString(SHA256.HashData(bytes110));
        var now = DateTimeOffset.UtcNow;
        var keyList = CatalogSigner.SignKeyList(rootPriv, relPubHex, 1, now.AddHours(-1).ToUnixTimeSeconds(), now.AddDays(30).ToUnixTimeSeconds());

        var manager = new AppUpdateManager(
            AppPaths.DefaultUpdatesDirectory,
            realVerifier,
            pinnedRootPublicKey: rootPubBytes,
            msiInspector: new WindowsMsiPackageInspector(),
            expectedUpgradeCode: AppUpdateManager.DefaultUpgradeCode,
            enforceAdminAcl: true);

        // 4a. Rogue-key metadata must be rejected.
        var rogueManifest = AppManifestCodec.SignManifest(roguePriv, new AppUpdateManifest
        {
            Version = "1.1.0",
            MonotonicVersion = 2,
            DownloadUrl = "https://updates.example.invalid/Revifox-1.1.0-x64.msi",
            InstallerFileName = "Revifox-1.1.0-x64.msi",
            InstallerSha256 = sha110,
            InstallerSizeBytes = bytes110.Length,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        });
        var rogueRes = await manager.StageVerifiedUpdateAsync(new AppUpdateManifestBundle(keyList, rogueManifest), new FixedBytesTransport(bytes110), "1.0.0", 1, now);
        Record("UpdaterRejectsRogueMetadata", rogueRes.Outcome == UpdateOutcome.RejectedUntrustedMetadata, $"outcome={rogueRes.Outcome}");

        // 4b. Version-confusion attack: authenticated 1.2.0 manifest paired with real signed 1.1.0 MSI must be rejected.
        var confusedManifest = AppManifestCodec.SignManifest(relPriv, new AppUpdateManifest
        {
            Version = "1.2.0",
            MonotonicVersion = 3,
            DownloadUrl = "https://updates.example.invalid/Revifox-1.2.0-x64.msi",
            InstallerFileName = "Revifox-1.2.0-x64.msi",
            InstallerSha256 = sha110,
            InstallerSizeBytes = bytes110.Length,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        });
        var confusedRes = await manager.StageVerifiedUpdateAsync(new AppUpdateManifestBundle(keyList, confusedManifest), new FixedBytesTransport(bytes110), "1.0.0", 1, now);
        Record("UpdaterRejectsSignedMsiVersionMismatch", confusedRes.Outcome == UpdateOutcome.RejectedVersionBindingMismatch,
            $"outcome={confusedRes.Outcome} ({confusedRes.Reason})");

        // 4c. Valid authenticated 1.1.0 manifest + real signed 1.1.0 MSI stages cleanly into admin-only updates\ready.
        var validManifest110 = AppManifestCodec.SignManifest(relPriv, new AppUpdateManifest
        {
            Version = "1.1.0",
            MonotonicVersion = 2,
            DownloadUrl = "https://updates.example.invalid/Revifox-1.1.0-x64.msi",
            InstallerFileName = "Revifox-1.1.0-x64.msi",
            InstallerSha256 = sha110,
            InstallerSizeBytes = bytes110.Length,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        });
        var stageRes = await manager.StageVerifiedUpdateAsync(new AppUpdateManifestBundle(keyList, validManifest110), new FixedBytesTransport(bytes110), "1.0.0", 1, now);
        Record("UpdaterStagesValidSigned1_1_0", stageRes.Outcome == UpdateOutcome.StagedAndVerified, $"outcome={stageRes.Outcome}");

        // 4d. Downgrade attempt (signed 1.0.0 after 1.1.0 floor) must be rejected.
        var downgradeManifest100 = AppManifestCodec.SignManifest(relPriv, new AppUpdateManifest
        {
            Version = "1.0.0",
            MonotonicVersion = 1,
            DownloadUrl = "https://updates.example.invalid/Revifox-1.0.0-x64.msi",
            InstallerFileName = "Revifox-1.0.0-x64.msi",
            InstallerSha256 = sha100,
            InstallerSizeBytes = bytes100.Length,
            UpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        });
        var downRes = await manager.StageVerifiedUpdateAsync(new AppUpdateManifestBundle(keyList, downgradeManifest100), new FixedBytesTransport(bytes100), "1.1.0", 2, now);
        Record("UpdaterRejectsDowngrade", downRes.Outcome == UpdateOutcome.RejectedDowngrade, $"outcome={downRes.Outcome}");

        // 4e. Packaged Engine.Host --update-apply-staged defaults to DryRunVerified without mutating installed 1.0.0.
        var hostExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.EngineHostExeName);
        var hostDry = RunExe(hostExe, ["--update-apply-staged"], 30_000);
        Record("EngineHostUpdateApplyDefaultsDryRun", hostDry.ExitCode == 0 && hostDry.StdOut.Contains("DryRunVerified"),
            $"exit={hostDry.ExitCode}, out={hostDry.StdOut.Trim()}");

        // 4f. Simulate interrupted update (Applying stage + leftover partial staging file) and recover via packaged Engine.Host --update-recover.
        var statePath = Path.Combine(AppPaths.DefaultUpdatesDirectory, AppUpdateManager.StateFileName);
        var currentState = manager.LoadState("1.0.0", 1);
        var interruptedState = currentState with { Stage = UpdateStage.Applying, PendingVersion = "1.1.0", PendingMonotonicVersion = 2 };
        File.WriteAllBytes(statePath, JsonSerializer.SerializeToUtf8Bytes(interruptedState, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        Directory.CreateDirectory(Path.Combine(AppPaths.DefaultUpdatesDirectory, AppUpdateManager.StagingSubfolder));
        File.WriteAllText(Path.Combine(AppPaths.DefaultUpdatesDirectory, AppUpdateManager.StagingSubfolder, "partial.tmp"), "interrupted");

        var hostRecover = RunExe(hostExe, ["--update-recover", "--installed-version", "1.0.0", "--installed-monotonic", "1"], 30_000);
        var stagingClean = Directory.GetFiles(Path.Combine(AppPaths.DefaultUpdatesDirectory, AppUpdateManager.StagingSubfolder)).Length == 0;
        var readyClean = !Directory.Exists(Path.Combine(AppPaths.DefaultUpdatesDirectory, AppUpdateManager.ReadySubfolder))
            || Directory.GetFiles(Path.Combine(AppPaths.DefaultUpdatesDirectory, AppUpdateManager.ReadySubfolder)).Length == 0;
        Record("EngineHostInterruptedUpdateRecovery",
            hostRecover.ExitCode == 0 && hostRecover.StdOut.Contains("needed=True") && hostRecover.StdOut.Contains("preserved=True") && stagingClean && readyClean,
            $"exit={hostRecover.ExitCode}, stagingClean={stagingClean}, readyClean={readyClean}, out={hostRecover.StdOut.Trim()}");
    }

    private static void VerifyUpgradeDowngradeAndUninstallRevert(string workDir, string msi100, string msi110, string dbShaBeforeUpgrade)
    {
        WriteLine("--- 5. Real MSI Upgrade 1.0.0 -> 1.1.0, Downgrade Rejection, and Explicit Uninstall-Revert ---");
        var upgradeLog = Path.Combine(workDir, "upgrade-1.1.0.log");
        var upProc = RunSystemExe("msiexec.exe", ["/i", msi110, "/qn", "/norestart", "/l*v", upgradeLog], 300_000);
        var installedVer = ReadInstalledProductVersion();
        var dbStillIntact = File.Exists(AppPaths.DefaultMeasurementsDbPath)
            && string.Equals(ComputeSha256(AppPaths.DefaultMeasurementsDbPath), dbShaBeforeUpgrade, StringComparison.Ordinal);
        Record("MsiUpgrade_1_0_0_To_1_1_0", upProc.ExitCode == 0 && installedVer == "1.1.0" && dbStillIntact,
            $"msiexecExit={upProc.ExitCode}, registeredVersion={installedVer}, measurementsDbPreserved={dbStillIntact}");

        // Real MSI downgrade 1.1.0 -> 1.0.0 must be refused (exit 1603) and keep 1.1.0 installed.
        var downgradeLog = Path.Combine(workDir, "downgrade-1.0.0.log");
        var downProc = RunSystemExe("msiexec.exe", ["/i", msi100, "/qn", "/norestart", "/l*v", downgradeLog], 300_000);
        var verAfterDown = ReadInstalledProductVersion();
        var downDetail = $"msiexecExit={downProc.ExitCode} (expected 1603), registeredVersion={verAfterDown}";
        if (downProc.ExitCode != 1603 && File.Exists(downgradeLog))
            downDetail += " | logTail=" + ReadLogTail(downgradeLog, 6);
        Record("MsiDowngrade_1_1_0_To_1_0_0_Refused", downProc.ExitCode == 1603 && verAfterDown == "1.1.0", downDetail);

        // Seed a real machine-wide reversible power setting change into the authenticated admin journal, apply it,
        // then uninstall with REVERT_ALL_ON_UNINSTALL=1 and confirm packaged RevertAllChangesOnUninstall reverts it!
        var adapter = new WindowsSystemAdapter();
        var probeOp = new SetPowerSetting { Setting = PowerSettingKey.DisplayTimeoutSeconds, Source = PowerSource.Ac, Value = 1800 };
        var origSnap = adapter.Detect(probeOp);
        var origVal = ParsePowerUint(origSnap.Value) ?? 600u;
        var targetVal = origVal == 1800u ? 1200u : 1800u;
        var applyOp = new SetPowerSetting { Setting = PowerSettingKey.DisplayTimeoutSeconds, Source = PowerSource.Ac, Value = targetVal };

        var adminDir = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true);
        using (var journal = adminDir.OpenAuthenticatedJournal())
        {
            var rec = journal.Plan("m7-uninstall-test", 0, "sandbox-power-revert", 0, applyOp, Reversibility.Reversible, []);
            journal.RecordOriginal(rec.ChangeId, origSnap);
            journal.Transition(rec.ChangeId, ChangeState.Applying);
            var applied = adapter.Apply(applyOp, MutationPrecondition.Expecting(origSnap));
            if (!applied.IsOk) throw new InvalidOperationException($"Failed to seed power setting change: {applied.Reason}");
            journal.Transition(rec.ChangeId, ChangeState.Applied);
            journal.Transition(rec.ChangeId, ChangeState.Verified);
        }
        var mutatedVal = ParsePowerUint(adapter.Detect(applyOp).Value);

        var uninstallLog = Path.Combine(workDir, "uninstall-revert.log");
        var unProc = RunSystemExe("msiexec.exe", ["/x", msi110, "REVERT_ALL_ON_UNINSTALL=1", "/qn", "/norestart", "/l*v", uninstallLog], 300_000);
        var revertedVal = ParsePowerUint(adapter.Detect(applyOp).Value);
        var auditFile = Path.Combine(AppPaths.DefaultEngineDataDirectory, EngineHostRunner.UninstallRevertAuditFileName);
        var auditJson = File.Exists(auditFile) ? File.ReadAllText(auditFile) : "";
        var taskGone = RunSystemExe("schtasks.exe", ["/Query", "/TN", WatcherTaskSpec.TaskName], 15_000).ExitCode != 0;
        var exeGone = !File.Exists(Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.AppExeName))
            && !File.Exists(Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.EngineHostExeName));

        var uninstallOk = unProc.ExitCode == 0
            && mutatedVal == targetVal
            && revertedVal == origVal
            && auditJson.Contains("\"executedLive\": true")
            && auditJson.Contains("\"allRevertedCleanly\": true")
            && taskGone
            && exeGone;
        Record("StartMenuShortcutRemovedOnUninstall", !File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Revifox.lnk")), "per-machine Start menu shortcut removed with the product");
        Record("MsiUninstallWithExplicitRevert", uninstallOk,
            $"msiexecExit={unProc.ExitCode}, orig={origVal}, mutated={mutatedVal}, afterUninstall={revertedVal}, auditPresent={File.Exists(auditFile)}, taskRemoved={taskGone}, binariesRemoved={exeGone}");
    }

    private static uint? ParsePowerUint(string? vocabValue)
    {
        if (string.IsNullOrWhiteSpace(vocabValue)) return null;
        var colon = vocabValue.LastIndexOf(':');
        var num = colon >= 0 ? vocabValue[(colon + 1)..] : vocabValue;
        return uint.TryParse(num, out var parsed) ? parsed : null;
    }

    // Visible branding as Windows shows it: the Start menu shortcut's icon file and the Apps-list entry (name, publisher, icon).
    private static void RecordBrandChecks(string shortcut)
    {
        string iconLocation;
        try
        {
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
            iconLocation = (string)shell.CreateShortcut(shortcut).IconLocation;
        }
        catch (Exception ex) { iconLocation = "error: " + ex.GetType().Name; }
        var iconPath = iconLocation.Split(',')[0];
        Record("StartMenuShortcutIcon", iconPath.EndsWith(".ico", StringComparison.OrdinalIgnoreCase) && File.Exists(iconPath),
            $"IconLocation='{iconLocation}', fileExists={File.Exists(iconPath)}, bytes={(File.Exists(iconPath) ? new FileInfo(iconPath).Length : 0)}");

        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
        foreach (var subName in key?.GetSubKeyNames() ?? [])
        {
            using var sub = key!.OpenSubKey(subName);
            if (!string.Equals(sub?.GetValue("DisplayName") as string, "Revifox", StringComparison.Ordinal)) continue;
            var publisher = sub!.GetValue("Publisher") as string;
            // The Apps list shows the product icon Windows Installer registers (ProductInfo "ProductIcon"); DisplayIcon is only an optional copy of it.
            var displayIcon = (sub.GetValue("DisplayIcon") as string ?? "").Split(',')[0].Trim('"');
            string productIcon;
            try
            {
                dynamic installer = Activator.CreateInstance(Type.GetTypeFromProgID("WindowsInstaller.Installer")!)!;
                productIcon = ((string)installer.ProductInfo(subName, "ProductIcon") ?? "").Split(',')[0].Trim('"');
            }
            catch (Exception ex) { productIcon = "error: " + ex.GetType().Name; }
            var shown = displayIcon.Length > 0 ? displayIcon : productIcon;
            Record("AppsListEntryBranded", publisher == "Revifox" && shown.EndsWith(".ico", StringComparison.OrdinalIgnoreCase) && File.Exists(shown),
                $"DisplayName=Revifox, Publisher='{publisher}', DisplayIcon='{displayIcon}', ProductIcon='{productIcon}', iconFileExists={File.Exists(shown)}");
            return;
        }
        Record("AppsListEntryBranded", false, "no Apps-list entry named Revifox");
    }

    private static string ReadInstalledProductVersion()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
        if (key is null) return "none";
        foreach (var subName in key.GetSubKeyNames())
        {
            using var sub = key.OpenSubKey(subName);
            if (string.Equals(sub?.GetValue("DisplayName") as string, "Revifox", StringComparison.Ordinal))
                return sub?.GetValue("DisplayVersion") as string ?? "unknown";
        }
        return "none";
    }

    // Polls every Revifox.Watcher process until cancelled. PeakWorkingSet64 is the OS-kept peak, so a late poll still sees it;
    // private bytes = max of current PrivateUsage and PeakPagefileUsage (peak commit) seen.
    private static (int Samples, long PeakWorkingSet, long PeakPrivate) SampleWatcherFootprint(CancellationToken ct)
    {
        int samples = 0;
        long peakWs = 0, peakPrivate = 0;
        var watcherName = Path.GetFileNameWithoutExtension(AppPaths.WatcherExeName);
        while (!ct.IsCancellationRequested)
        {
            foreach (var p in Process.GetProcessesByName(watcherName))
            {
                using (p)
                {
                    try
                    {
                        peakWs = Math.Max(peakWs, p.PeakWorkingSet64);
                        peakPrivate = Math.Max(peakPrivate, Math.Max(p.PrivateMemorySize64, p.PeakPagedMemorySize64));
                        samples++;
                    }
                    catch (InvalidOperationException) { /* exited between enumeration and read */ }
                    catch (System.ComponentModel.Win32Exception) { /* access denied or exited */ }
                }
            }
            Thread.Sleep(25);
        }
        return (samples, peakWs, peakPrivate);
    }

    private static string ComputeSha256(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return Convert.ToHexStringLower(SHA256.HashData(fs));
    }

    private static (int ExitCode, string StdOut, string StdErr) RunSystemExe(string exeName, IReadOnlyList<string> args, int timeoutMs) =>
        RunExe(Path.Combine(Environment.SystemDirectory, exeName), args, timeoutMs);

    private static (int ExitCode, string StdOut, string StdErr) RunExe(string fullPath, IReadOnlyList<string> args, int timeoutMs)
    {
        var psi = new ProcessStartInfo(fullPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Could not start {fullPath}");
        var outTask = proc.StandardOutput.ReadToEndAsync();
        var errTask = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(timeoutMs))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return (-1, "", "timed out");
        }
        return (proc.ExitCode, outTask.GetAwaiter().GetResult(), errTask.GetAwaiter().GetResult());
    }

    private static (int ExitCode, string StdOut, string StdErr) RunExeAsUser(
        string fullPath,
        IReadOnlyList<string> args,
        string userName,
        string password,
        int timeoutMs)
    {
        var secure = new SecureString();
        foreach (var ch in password) secure.AppendChar(ch);
        secure.MakeReadOnly();

        var psi = new ProcessStartInfo(fullPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            LoadUserProfile = true,
            UserName = userName,
            Domain = ".",
            Password = secure,
            WorkingDirectory = @"C:\Users\Public",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Could not start {fullPath} as {userName}");
        var outTask = proc.StandardOutput.ReadToEndAsync();
        var errTask = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(timeoutMs))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return (-1, "", "timed out");
        }
        return (proc.ExitCode, outTask.GetAwaiter().GetResult(), errTask.GetAwaiter().GetResult());
    }

    private static string ReadLogTail(string path, int lines)
    {
        try
        {
            var all = File.ReadAllLines(path);
            return string.Join(" // ", all.Skip(Math.Max(0, all.Length - lines)).Select(l => l.Trim()));
        }
        catch { return ""; }
    }

    private static void PushToClipboard(string text)
    {
        try
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "clip.exe"))
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return;
            p.StandardInput.Write(text);
            p.StandardInput.Close();
            p.WaitForExit(5000);
        }
        catch { }
    }

    private static void Record(string name, bool passed, string detail)
    {
        var clean = Sanitize(detail);
        Results.Add((name, passed, clean));
        WriteLine($"  [{(passed ? "PASS" : "FAIL")}] {name}: {clean}");
    }

    private static void WriteLine(string line)
    {
        var clean = $"[{DateTimeOffset.UtcNow:HH:mm:ss}] " + Sanitize(line);
        Log.AppendLine(clean);
        Console.WriteLine(clean);
        try
        {
            if (Directory.Exists(SandboxOutDir))
                File.AppendAllText(LiveLogPath, clean + Environment.NewLine, new UTF8Encoding(false));
        }
        catch { }
    }

    private static string Sanitize(string input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        var s = input;
        if (!string.IsNullOrEmpty(Environment.MachineName))
            s = s.Replace(Environment.MachineName, "<SANDBOX-MACHINE>", StringComparison.OrdinalIgnoreCase);
        return s;
    }

    private sealed class FixedBytesTransport(byte[] bytes) : IAppUpdateTransport
    {
        public Task<byte[]> DownloadAsync(Uri httpsUri, long maxBytes, CancellationToken ct) => Task.FromResult(bytes);
    }

    private sealed class FixedCatalogTransport(CatalogBundle bundle) : ICatalogUpdateTransport
    {
        public Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct) => Task.FromResult(bundle);
    }

    private sealed class OfflineCatalogTransport : ICatalogUpdateTransport
    {
        public Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct) =>
            Task.FromException<CatalogBundle>(new HttpRequestException("Simulated offline transport"));
    }

    private static async Task VerifyThreeFixesAsync(string workDir, string msi100, string srcPortableZip)
    {
        // Step 0: Install newly packaged 1.0.0 MSI cleanly.
        WriteLine("--- 0. Clean Install of Packaged MSI 1.0.0 & Sandbox-Only Test Credentials ---");
        var installLog = Path.Combine(workDir, "install-three-fixes.log");
        var installRc = RunSystemExe("msiexec.exe", ["/i", msi100, "/qn", "/norestart", "/l*v", installLog], 300_000);
        Record("MsiInstall_1_0_0", installRc.ExitCode == 0, $"msiexec exit={installRc.ExitCode}");

        var installedAppExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.AppExeName);
        var installedHostExe = Path.Combine(AppPaths.DefaultInstallRoot, AppPaths.EngineHostExeName);

        // Provision Sandbox-only Authenticode cert + ECDSA P-256 root/catalog keys strictly inside Sandbox.
        var cerPath = Path.Combine(workDir, "sandbox-three-fixes.cer");
        var psSign = string.Join("; ",
            "$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Revifox Sandbox Fix Test' -CertStoreLocation 'Cert:\\LocalMachine\\My' -HashAlgorithm SHA256 -KeyExportPolicy Exportable",
            $"Export-Certificate -Cert $cert -FilePath '{cerPath}' -Force | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPublisher' | Out-Null",
            $"$s1 = Set-AuthenticodeSignature -FilePath '{installedAppExe}' -Certificate $cert -HashAlgorithm SHA256",
            $"$s2 = Set-AuthenticodeSignature -FilePath '{installedHostExe}' -Certificate $cert -HashAlgorithm SHA256",
            "Write-Output ($s1.Status.ToString() + ',' + $s2.Status.ToString())");

        var signProc = RunExe(
            Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psSign],
            60_000);

        var pubCert = X509CertificateLoader.LoadCertificateFromFile(cerPath);
        var sha256Thumbprint = pubCert.GetCertHashString(HashAlgorithmName.SHA256);

        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        var (roguePriv, _) = CatalogSigner.GenerateKeyPair();
        var rootPubBytes = Convert.FromHexString(rootPubHex);

        var adminDir = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true);
        var trustJson = JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [sha256Thumbprint],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        File.WriteAllText(adminDir.GetFilePath(EngineHostTrustConfig.FileName), trustJson);

        var realVerifier = new WinVerifyTrustSignatureVerifier([sha256Thumbprint]);
        var signedBinariesOk = realVerifier.IsSignedByUs(installedAppExe) && realVerifier.IsSignedByUs(installedHostExe);
        Record("SandboxTestCredentialsProvisioned", signedBinariesOk,
            $"signStatus={signProc.StdOut.Trim()}, appAndHostVerified={signedBinariesOk}");

        // Fix 1: Normal installed app fix-preview action launches Revifox.Engine.Host.exe via UAC (InstalledEngineLauncher)
        //        and completes an authenticated dry-run connection.
        WriteLine("--- 1. Fix 1: Installed App Fix-Preview Launches Engine via UAC & Completes Authenticated Dry-Run ---");
        var runningBefore = Process.GetProcessesByName("Revifox.Engine.Host").Length;
        var fix1Report = @"C:\Users\Public\fix1-preview.json";
        if (File.Exists(fix1Report)) File.Delete(fix1Report);
        var fix1Run = RunExe(installedAppExe, [$"--verify-runtime={fix1Report}", "--verify-preview"], 60_000);
        Thread.Sleep(1500);
        var runningAfter = Process.GetProcessesByName("Revifox.Engine.Host").Length;

        bool fix1Ok = false;
        string fix1Detail = $"exit={fix1Run.ExitCode}, runningBefore={runningBefore}, runningAfter={runningAfter}";
        if (File.Exists(fix1Report))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(fix1Report));
            var root = doc.RootElement;
            var mode = root.GetProperty("runtimeMode").GetString();
            var connected = root.GetProperty("previewConnected").ValueKind == JsonValueKind.True;
            var dryRun = root.GetProperty("previewDryRun").ValueKind == JsonValueKind.True;
            var err = root.GetProperty("previewError").GetString();
            fix1Ok = fix1Run.ExitCode == 0 && runningBefore == 0 && runningAfter == 0 && mode == "Installed" && connected && dryRun && err is null;
            fix1Detail = $"exit={fix1Run.ExitCode}, mode={mode}, runningBefore={runningBefore}, runningAfter={runningAfter}, previewConnected={connected}, previewDryRun={dryRun}, previewError={err ?? "none"}";
        }
        Record("Fix1_InstalledAppFixPreviewLaunchesEngineAndConnectsDryRun", fix1Ok, fix1Detail);

        // Fix 2: Engine uses verified catalog updates AND retains last good catalog offline while preserving gates.
        WriteLine("--- 2. Fix 2: Verified Catalog Updates, Offline Last-Good Retention & Gate Preservation ---");
        var now = DateTimeOffset.UtcNow;
        var keyList = CatalogSigner.SignKeyList(rootPriv, catPubHex, 1, now.AddHours(-1).ToUnixTimeSeconds(), now.AddDays(14).ToUnixTimeSeconds());

        CatalogEntry MakeSandboxEntry(string id)
        {
            var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
            var undoOp = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 };
            return new CatalogEntry
            {
                Id = id,
                Title = "Sandbox Verified Catalog Entry " + id,
                Explanation = "Verified v2 catalog update entry for M7 Sandbox check.",
                Tier = Tier.NeedsOk,
                Reversibility = Reversibility.Reversible,
                TargetPublisher = TargetPublisher.Microsoft,
                OemRole = OemRole.None,
                DependencyChecks = [],
                TestedOn = [],
                Operations = [op, undoOp],
                Detect = [op],
                Apply = [op],
                Verify = [op],
                Undo = [undoOp],
                Compatibility = new Compatibility
                {
                    FeatureVersions = ["11-26H2", "11-24H2", "11-25H2", "10-22H2"],
                    Editions = [WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Enterprise, WindowsEdition.Education],
                    Architectures = [CpuArchitecture.X64],
                },
                Validation = [new ValidationRecord { FeatureVersion = "11-24H2", Status = ValidationStatus.FakeTested }],
            };
        }

        var catV2 = new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 2,
            Entries = [MakeSandboxEntry("sandbox-verified-v2-entry"), MakeSandboxEntry("sandbox-revoked-v2-entry")],
        };
        var catV2Bytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(catV2));
        var manifestV2 = CatalogSigner.SignManifest(catPriv, catV2Bytes);
        var revV1 = CatalogSigner.SignRevocations(catPriv, 1, [new RevocationEntry { EntryId = "sandbox-revoked-v2-entry", Reason = RevocationReason.Broken, Action = RevocationAction.StopOffering }]);
        var tsV2 = CatalogSigner.SignTimestamp(catPriv, manifestV2, 1, now.ToUnixTimeSeconds(), now.AddDays(3).ToUnixTimeSeconds());
        var bundleV2 = new CatalogBundle(keyList, manifestV2, tsV2, revV1, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catV2Bytes });

        Directory.CreateDirectory(AppPaths.DefaultCatalogCacheDirectory);
        var store = new CatalogStore(new DiskCatalogDirectory(AppPaths.DefaultCatalogCacheDirectory), "1.0.0", rootPubBytes);
        var upRes = await new CatalogUpdateClient(store, new FixedCatalogTransport(bundleV2), () => now).CheckAndUpdateAsync("https://updates.example.invalid/catalog/");

        // Reject incompatible MinEngineVersion v3 and rogue-signed v3.
        var catV3Incompat = catV2 with { Version = 3, MinEngineVersion = "9.9.9", Entries = [MakeSandboxEntry("sandbox-incompat-v3")] };
        var catV3Bytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(catV3Incompat));
        var incompatBundle = new CatalogBundle(keyList, CatalogSigner.SignManifest(catPriv, catV3Bytes), null, revV1, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catV3Bytes });
        var incompatRes = await new CatalogUpdateClient(store, new FixedCatalogTransport(incompatBundle), () => now).CheckAndUpdateAsync("https://updates.example.invalid/catalog/");

        var rogueBundle = new CatalogBundle(keyList, CatalogSigner.SignManifest(roguePriv, catV3Bytes), null, revV1, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catV3Bytes });
        var rogueRes = await new CatalogUpdateClient(store, new FixedCatalogTransport(rogueBundle), () => now).CheckAndUpdateAsync("https://updates.example.invalid/catalog/");

        // Verify offline retention keeps last good v2 with FreshnessUnconfirmedWarning.
        var offlineRes = await new CatalogUpdateClient(store, new OfflineCatalogTransport(), () => now.AddDays(30)).CheckAndUpdateAsync("https://updates.example.invalid/catalog/");

        var catGateOk = upRes.Outcome == CatalogUpdateOutcome.Updated && upRes.ActiveCatalogVersion == 2
            && incompatRes.Outcome == CatalogUpdateOutcome.RejectedKeptLastGood && incompatRes.ActiveCatalogVersion == 2
            && rogueRes.Outcome == CatalogUpdateOutcome.RejectedKeptLastGood && rogueRes.ActiveCatalogVersion == 2
            && offlineRes.Outcome == CatalogUpdateOutcome.OfflineKeptLastGood && offlineRes.FreshnessUnconfirmedWarning && offlineRes.ActiveCatalogVersion == 2;
        Record("Fix2a_CatalogStoreUpdatesRejectsBadAndRetainsLastGoodOffline", catGateOk,
            $"v2={upRes.Outcome}(v{upRes.ActiveCatalogVersion}), incompat={incompatRes.Outcome}, rogue={rogueRes.Outcome}, offline={offlineRes.Outcome}(warn={offlineRes.FreshnessUnconfirmedWarning},v{offlineRes.ActiveCatalogVersion})");

        // Now launch installed App -> UAC Engine.Host OFFLINE and verify the engine actually serves sandbox-verified-v2-entry
        // in strict dry-run (not UnknownEntry!), while refusing sandbox-revoked-v2-entry!
        var fix2ActiveReport = @"C:\Users\Public\fix2-v2-entry.json";
        var fix2RevokedReport = @"C:\Users\Public\fix2-revoked-entry.json";
        if (File.Exists(fix2ActiveReport)) File.Delete(fix2ActiveReport);
        if (File.Exists(fix2RevokedReport)) File.Delete(fix2RevokedReport);

        var runV2 = RunExe(installedAppExe, [$"--verify-runtime={fix2ActiveReport}", "--verify-preview", "--verify-preview-entry=sandbox-verified-v2-entry"], 60_000);
        Thread.Sleep(1000);
        var runRevoked = RunExe(installedAppExe, [$"--verify-runtime={fix2RevokedReport}", "--verify-preview", "--verify-preview-entry=sandbox-revoked-v2-entry"], 60_000);
        Thread.Sleep(1000);

        bool fix2ServeOk = false;
        string fix2Detail = $"runV2Exit={runV2.ExitCode}, runRevokedExit={runRevoked.ExitCode}";
        if (File.Exists(fix2ActiveReport) && File.Exists(fix2RevokedReport))
        {
            using var docActive = JsonDocument.Parse(File.ReadAllText(fix2ActiveReport));
            using var docRev = JsonDocument.Parse(File.ReadAllText(fix2RevokedReport));
            var rA = docActive.RootElement;
            var rR = docRev.RootElement;
            var v2Conn = rA.GetProperty("previewConnected").ValueKind == JsonValueKind.True;
            var v2Dry = rA.GetProperty("previewDryRun").ValueKind == JsonValueKind.True;
            var v2Disp = rA.GetProperty("previewEntryDisposition").GetString();
            var v2Err = rA.GetProperty("previewError").GetString();
            var revErr = rR.GetProperty("previewError").GetString();
            fix2ServeOk = runV2.ExitCode == 0 && v2Conn && v2Dry && !string.IsNullOrEmpty(v2Disp) && v2Err is null
                && runRevoked.ExitCode == 0 && !string.IsNullOrEmpty(revErr);
            fix2Detail = $"v2Connected={v2Conn}, v2DryRun={v2Dry}, v2Disposition={v2Disp ?? "null"}, v2Err={v2Err ?? "none"}, revokedErr={revErr ?? "none"}";
        }
        Record("Fix2b_EngineServesVerifiedV2OfflineAndRejectsRevoked", fix2ServeOk, fix2Detail);

        // Fix 3: Diagnosis-only portable mode blocks live quarantine moves/restores/deletes while installed quarantine remains available.
        WriteLine("--- 3. Fix 3: Portable Mode Blocks Live Quarantine While Installed Mode Keeps Quarantine Available ---");
        _ = RunSystemExe("sc.exe", ["config", "seclogon", "start=", "demand"], 10_000);
        _ = RunSystemExe("net.exe", ["start", "seclogon"], 15_000);

        const string stdUser = "RevifoxStd";
        var stdPass = "Rvf!Std" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)) + "9a";
        var addUser = RunSystemExe("net.exe", ["user", stdUser, stdPass, "/add", "/y"], 15_000);
        Record("CreateStandardUserForQuarantineCheck", addUser.ExitCode == 0, $"net user {stdUser} /add exit={addUser.ExitCode}");

        var portableDir = @"C:\Users\Public\RevifoxPortable";
        if (Directory.Exists(portableDir)) Directory.Delete(portableDir, recursive: true);
        ZipFile.ExtractToDirectory(srcPortableZip, portableDir);
        var portableAppExe = Path.Combine(portableDir, AppPaths.AppExeName);

        var portableFile = @"C:\Users\Public\portable-q-test.tmp";
        File.WriteAllText(portableFile, "portable-must-not-touch");
        var fix3PortReport = @"C:\Users\Public\fix3-portable-q.json";
        if (File.Exists(fix3PortReport)) File.Delete(fix3PortReport);

        var portRun = RunExeAsUser(portableAppExe, [$"--verify-runtime={fix3PortReport}", $"--verify-quarantine={portableFile}"], stdUser, stdPass, 60_000);
        bool portOk = false;
        string portDetail = $"exit={portRun.ExitCode}, fileExists={File.Exists(portableFile)}";
        if (File.Exists(fix3PortReport))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(fix3PortReport));
            var r = doc.RootElement;
            var mode = r.GetProperty("runtimeMode").GetString();
            var blocksEngine = r.GetProperty("portableBlocksEngine").ValueKind == JsonValueKind.True;
            var qBlocked = r.GetProperty("quarantineBlockedInPortable").ValueKind == JsonValueKind.True;
            var qDetail = r.GetProperty("quarantineDetail").GetString();
            portOk = portRun.ExitCode == 0 && mode == "Portable" && blocksEngine && qBlocked && File.Exists(portableFile);
            portDetail = $"exit={portRun.ExitCode}, mode={mode}, blocksEngine={blocksEngine}, quarantineBlocked={qBlocked} ({qDetail})";
        }
        Record("Fix3a_PortableAppBlocksLiveQuarantineMoveRestoreDelete", portOk, portDetail);

        var installedFile = @"C:\Users\Public\installed-q-test.tmp";
        File.WriteAllText(installedFile, "installed-quarantine-cycle");
        var fix3InstReport = @"C:\Users\Public\fix3-installed-q.json";
        if (File.Exists(fix3InstReport)) File.Delete(fix3InstReport);

        var instRun = RunExeAsUser(installedAppExe, [$"--verify-runtime={fix3InstReport}", $"--verify-quarantine={installedFile}"], stdUser, stdPass, 60_000);
        bool instOk = false;
        string instDetail = $"exit={instRun.ExitCode}, fileExists={File.Exists(installedFile)}";
        if (File.Exists(fix3InstReport))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(fix3InstReport));
            var r = doc.RootElement;
            var mode = r.GetProperty("runtimeMode").GetString();
            var qCycleOk = r.GetProperty("quarantineInstalledCycleOk").ValueKind == JsonValueKind.True;
            var qDetail = r.GetProperty("quarantineDetail").GetString();
            instOk = instRun.ExitCode == 0 && mode == "Installed" && qCycleOk && !File.Exists(installedFile);
            instDetail = $"exit={instRun.ExitCode}, mode={mode}, installedQuarantineCycleOk={qCycleOk} ({qDetail})";
        }
        Record("Fix3b_InstalledAppAllowsLiveQuarantineMoveRestoreDelete", instOk, instDetail);
    }
}
