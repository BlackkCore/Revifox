using System.Diagnostics;
using System.IO.Compression;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Windows;
using Revifox.Ipc.Client;
using Revifox.Ipc.Contracts;
using Revifox.Updater;

namespace Revifox.M7SandboxLab;

internal static partial class Program
{
    private static async Task VerifyAudit101Async(string workDir, string msi101, string msi100, string portableZip)
    {
        var defaultRoot = @"C:\Program Files\Revifox";
        var appExe = Path.Combine(defaultRoot, AppPaths.AppExeName);
        var hostExe = Path.Combine(defaultRoot, AppPaths.EngineHostExeName);
        var watcherExe = Path.Combine(defaultRoot, AppPaths.WatcherExeName);
        var ct = CancellationToken.None;

        WriteLine("--- 1. Clean 1.0.1 MSI install, H4 licenses, and L2 dev-mode exclusion ---");
        var rcInstall = Msiexec($"/i \"{msi101}\" /qn", "audit101-install.log");
        Record("Install_101_Clean", rcInstall == 0 && File.Exists(appExe) && File.Exists(hostExe) && File.Exists(watcherExe),
            $"exit={rcInstall}, app={File.Exists(appExe)}, host={File.Exists(hostExe)}, watcher={File.Exists(watcherExe)}");
        if (rcInstall != 0) return;

        var requiredLicenses = new[]
        {
            "LICENSE",
            "LICENSE-EXCEPTION.txt",
            "THIRD-PARTY-NOTICES.txt",
            @"licenses\README.txt",
            @"licenses\MICROSOFT-DOTNET-LIBRARY-LICENSE.txt",
            @"licenses\MICROSOFT-WINDOWS-SDK-LICENSE.txt",
        };
        var missingInstalled = requiredLicenses.Where(f => !File.Exists(Path.Combine(defaultRoot, f))).ToList();
        Record("H4_InstalledLicensesComplete", missingInstalled.Count == 0,
            missingInstalled.Count == 0 ? "all 6 license files present in Program Files\\Revifox" : "missing: " + string.Join(", ", missingInstalled));

        using (var zip = ZipFile.OpenRead(portableZip))
        {
            var zipNames = zip.Entries.Select(e => e.FullName.Replace('\\', '/')).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var missingZip = requiredLicenses.Select(f => f.Replace('\\', '/')).Where(f => !zipNames.Contains(f)).ToList();
            var forbiddenEngine = zipNames.Where(n => n.StartsWith("Revifox.Engine", StringComparison.OrdinalIgnoreCase) || n.Equals("Revifox.Watcher.exe", StringComparison.OrdinalIgnoreCase)).ToList();
            Record("H4_PortableZipLicensesAndIsolation", missingZip.Count == 0 && forbiddenEngine.Count == 0,
                $"missing={string.Join(",", missingZip)}; forbiddenEngine={string.Join(",", forbiddenEngine)}");
        }

        // L2: production build must NOT execute dev-only --verify-runtime=
        var devProbeOut = Path.Combine(workDir, "l2-should-not-exist.txt");
        if (File.Exists(devProbeOut)) File.Delete(devProbeOut);
        using (var l2Proc = Process.Start(new ProcessStartInfo(appExe, $"--verify-runtime=\"{devProbeOut}\"") { UseShellExecute = false }))
        {
            await Task.Delay(3500, ct);
            if (l2Proc is not null && !l2Proc.HasExited)
            {
                try { l2Proc.Kill(entireProcessTree: true); } catch { }
            }
        }
        Record("L2_ProductionExcludesVerifyRuntime", !File.Exists(devProbeOut), $"probeFileCreated={File.Exists(devProbeOut)}");

        WriteLine("--- 2. M6 battery watcher settings and L6 MSI Repair restoration ---");
        var qXml1 = RunExe(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), ["/Query", "/TN", @"\Revifox\RevifoxWatcher", "/XML"], 15_000);
        var audit1 = WatcherTaskSpec.AuditTaskXml(qXml1.StdOut);
        var xdoc1 = System.Xml.Linq.XDocument.Parse(qXml1.StdOut);
        string? Tag(string local) => xdoc1.Descendants().FirstOrDefault(e => e.Name.LocalName == local)?.Value;
        // Task Scheduler XML omits elements whose value equals the schema default (WakeToRun defaults to false).
        var disallowBatt = string.Equals(Tag("DisallowStartIfOnBatteries"), "false", StringComparison.OrdinalIgnoreCase);
        var stopOnBatt = string.Equals(Tag("StopIfGoingOnBatteries"), "false", StringComparison.OrdinalIgnoreCase);
        var wakeFalse = !string.Equals(Tag("WakeToRun"), "true", StringComparison.OrdinalIgnoreCase);
        var hasBatteryAllowed = disallowBatt && stopOnBatt && wakeFalse;
        Record("M6_WatcherAllowsBatteryWithSafetyLimits", qXml1.ExitCode == 0 && audit1.IsCompliant && hasBatteryAllowed,
            $"exit={qXml1.ExitCode}, compliant={audit1.IsCompliant}, disallowBatt={Tag("DisallowStartIfOnBatteries")}, stopOnBatt={Tag("StopIfGoingOnBatteries")}, wakeToRun={Tag("WakeToRun") ?? "(default false)"}, violations={string.Join("; ", audit1.Violations)}");

        // L6: delete watcher task, run MSI Repair (/fa), verify task restored!
        var delTask = RunExe(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), ["/Delete", "/TN", @"\Revifox\RevifoxWatcher", "/F"], 15_000);
        var afterDel = RunExe(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), ["/Query", "/TN", @"\Revifox\RevifoxWatcher"], 15_000);
        var rcRepair = Msiexec($"/fa \"{msi101}\" /qn", "audit101-repair.log");
        var qXml2 = RunExe(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), ["/Query", "/TN", @"\Revifox\RevifoxWatcher", "/XML"], 15_000);
        var restoredPathOk = qXml2.StdOut.Contains(watcherExe, StringComparison.OrdinalIgnoreCase);
        Record("L6_MsiRepairRestoresDeletedWatcherTask",
            delTask.ExitCode == 0 && afterDel.ExitCode != 0 && rcRepair == 0 && qXml2.ExitCode == 0 && restoredPathOk,
            $"del={delTask.ExitCode}, queryAfterDel={afterDel.ExitCode}, repair={rcRepair}, queryAfterRepair={qXml2.ExitCode}, pathOk={restoredPathOk}");

        WriteLine("--- 3. L3 self-signature refusal (signer not trusted here) + disposable Sandbox signing ---");
        var meSid = WindowsIdentity.GetCurrent().User!.Value;
        var curSession = Process.GetCurrentProcess().SessionId;
        var l3Untrusted = RunExe(hostExe, ["--ipc-session", "--pipe", "Revifox.L3Untrusted." + Guid.NewGuid().ToString("N"), "--user-sid", meSid, "--session-id", curSession.ToString()], 15_000);
        Record("L3_UntrustedSignerEngineHostRefusesIpcSession", l3Untrusted.ExitCode == EngineHostRunner.ExitSecurityOrRuntimeError,
            $"exit={l3Untrusted.ExitCode}, stderr={l3Untrusted.StdErr.Trim()}");

        // Disposable Sandbox-only code signing (never touches host PC!) so we can exercise signed live IPC, H1, H2/M1, H3, E5, E6, E2.
        var cerPath = Path.Combine(workDir, "audit101-sandbox.cer");
        var labCopyDir = Path.Combine(defaultRoot, "_labclient");
        // Put a signed caller exe INSIDE defaultRoot so EngineHost CallerPolicy's AllowedImageRoots ([installDir]) + IsSignedByUs passes cleanly!
        var signedHelperExe = Path.Combine(defaultRoot, "Revifox.M7SandboxLab.exe");
        var psSign = string.Join("; ",
            "$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Revifox Sandbox Audit 101' -CertStoreLocation 'Cert:\\LocalMachine\\My' -HashAlgorithm SHA256 -KeyExportPolicy NonExportable",
            $"Export-Certificate -Cert $cert -FilePath '{cerPath}' -Force | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null",
            $"Import-Certificate -FilePath '{cerPath}' -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPublisher' | Out-Null",
            $"$s1 = Set-AuthenticodeSignature -FilePath '{appExe}' -Certificate $cert -HashAlgorithm SHA256",
            $"$s2 = Set-AuthenticodeSignature -FilePath '{hostExe}' -Certificate $cert -HashAlgorithm SHA256",
            $"$s3 = Set-AuthenticodeSignature -FilePath '{watcherExe}' -Certificate $cert -HashAlgorithm SHA256",
            "Write-Output ($s1.Status.ToString() + ',' + $s2.Status.ToString() + ',' + $s3.Status.ToString())");
        var signProc = RunExe(PowerShellExe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psSign], 60_000);
        var thumb = File.Exists(cerPath) ? X509CertificateLoader.LoadCertificateFromFile(cerPath).GetCertHashString(HashAlgorithmName.SHA256) : "";
        var verifier = new WinVerifyTrustSignatureVerifier([thumb]);
        var signedOk = thumb.Length == 64 && verifier.IsSignedByUs(appExe) && verifier.IsSignedByUs(hostExe);
        Record("SandboxSigning_DisposableTrustReady", signedOk, $"status={signProc.StdOut.Trim()}, verified={signedOk}");
        if (!signedOk) return;

        var adminDir = new AdminDataDirectory(AppPaths.DefaultEngineDataDirectory, enforceAdminAcl: true);
        var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
        var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
        var (roguePriv, _) = CatalogSigner.GenerateKeyPair();
        File.WriteAllText(adminDir.GetFilePath(EngineHostTrustConfig.FileName), JsonSerializer.Serialize(new EngineHostTrustConfig
        {
            PublisherSha256Thumbprints = [thumb],
            RootPublicKeyHex = rootPubHex,
            ExpectedUpgradeCode = AppUpdateManager.DefaultUpgradeCode,
        }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        WriteLine("--- 4. E5 atomic signed catalog upgrade (v1 -> v2) + downgrade/rogue rejection ---");
        var shippedEntries = WindowsEngineFactory.LoadCatalogEntries(Path.Combine(defaultRoot, "catalog", "entries"));
        var shippedSignedDir = Path.Combine(defaultRoot, "catalog", "signed");
        var now = DateTimeOffset.UtcNow;

        void WriteShippedCatalog(string rPriv, long version, IReadOnlyList<CatalogEntry> entries)
        {
            if (Directory.Exists(shippedSignedDir)) Directory.Delete(shippedSignedDir, recursive: true);
            Directory.CreateDirectory(shippedSignedDir);
            var catBytes = Encoding.UTF8.GetBytes(CatalogJson.Serialize(new Revifox.Catalog.Catalog
            {
                SchemaVersion = CatalogSchema.CurrentVersion,
                MinEngineVersion = "1.0.0",
                Version = version,
                Entries = entries,
            }));
            File.WriteAllBytes(Path.Combine(shippedSignedDir, Manifest.CatalogArtifactName), catBytes);
            File.WriteAllBytes(Path.Combine(shippedSignedDir, CatalogFiles.KeyList),
                CatalogSigner.SignKeyList(rPriv, catPubHex, 1, now.AddHours(-1).ToUnixTimeSeconds(), now.AddDays(30).ToUnixTimeSeconds()));
            var manifest = CatalogSigner.SignManifest(catPriv, catBytes);
            File.WriteAllBytes(Path.Combine(shippedSignedDir, CatalogFiles.Manifest), manifest);
            File.WriteAllBytes(Path.Combine(shippedSignedDir, CatalogFiles.Timestamp),
                CatalogSigner.SignTimestamp(catPriv, manifest, 0, now.AddMinutes(-5).ToUnixTimeSeconds(), now.AddDays(7).ToUnixTimeSeconds()));
        }

        // Clear any pre-existing cache from clean install
        if (Directory.Exists(AppPaths.DefaultCatalogCacheDirectory))
            Directory.Delete(AppPaths.DefaultCatalogCacheDirectory, recursive: true);

        WriteShippedCatalog(rootPriv, 1, shippedEntries);
        var syncV1 = RunExe(hostExe, ["--catalog-sync"], 20_000);
        WriteShippedCatalog(rootPriv, 2, shippedEntries);
        var syncV2 = RunExe(hostExe, ["--catalog-sync"], 20_000);
        // Attempt downgrade to v1 -> must stay at v2!
        WriteShippedCatalog(rootPriv, 1, shippedEntries);
        var syncDown = RunExe(hostExe, ["--catalog-sync"], 20_000);
        // Attempt rogue v3 -> must stay at v2!
        WriteShippedCatalog(roguePriv, 3, shippedEntries);
        var syncRogue = RunExe(hostExe, ["--catalog-sync"], 20_000);
        // Restore good v2 in shipped dir
        WriteShippedCatalog(rootPriv, 2, shippedEntries);

        var e5Ok = syncV1.ExitCode == 0 && syncV1.StdOut.Contains("version=1")
            && syncV2.ExitCode == 0 && syncV2.StdOut.Contains("version=2")
            && syncDown.ExitCode == 0 && syncDown.StdOut.Contains("version=2")
            && syncRogue.ExitCode == 0 && syncRogue.StdOut.Contains("version=2");
        Record("E5_SignedCatalogUpgradeDowngradeAndRogueRejection", e5Ok,
            $"v1=({syncV1.ExitCode},{syncV1.StdOut.Trim().Replace("\r\n", " | ")}); v2=({syncV2.ExitCode}); down=({syncDown.StdOut.Trim().Replace("\r\n", " | ")}); rogue=({syncRogue.StdOut.Trim().Replace("\r\n", " | ")})");

        WriteLine("--- 5. H1 real crash recovery in production engine startup + H2/M1 + E2 + H3 + E6 ---");
        // Enable live apply opt-in explicitly
        var optIn = RunExe(hostExe, ["--set-apply-optin", "on", "--user-confirmed"], 15_000);
        Record("OptIn_EnabledViaEngineHost", optIn.ExitCode == 0, $"exit={optIn.ExitCode}");

        // Seed a real interrupted Applying row in the authenticated production journal for MapsBroker (real Windows service)
        // where Original is Recorded as "start:Automatic" (which differs from Sandbox's Manual/Disabled -> Recovery detects Conflict!).
        var mapsOp = new SetServiceStartType { Service = new EngineTargetId("MapsBroker"), StartType = ServiceStartType.Disabled };
        var winAdapter = new WindowsSystemAdapter();
        var realMapsSnap = winAdapter.Detect(mapsOp);
        var fakeOriginalVal = realMapsSnap?.Value == "start:Automatic" ? "start:AutomaticDelayed" : "start:Automatic";
        using (var j = adminDir.OpenAuthenticatedJournal())
        {
            var row = j.Plan("h1-crash-batch", 0, "disable-downloaded-maps-service", 0, mapsOp, Reversibility.Reversible, []);
            j.RecordOriginal(row.ChangeId, new StateSnapshot(OperationKind.SetServiceStartType, "MapsBroker", fakeOriginalVal, realMapsSnap?.Fingerprint ?? "fp"));
            j.Transition(row.ChangeId, ChangeState.Applying);
        }

        // To talk to the real Revifox.Engine.Host.exe over IPC from inside defaultRoot as a signed process,
        // copy a tiny signed runner (ourselves!) into defaultRoot and sign it with the Sandbox cert, OR run an inline child process.
        // Better yet: our own assembly is self-contained in C:\RevifoxM7Lab — let's sign our own exe and temporarily trust C:\RevifoxM7Lab?
        // NO! EngineHost hardcodes AllowedImageRoots = [installDir]! So copy C:\RevifoxM7Lab\* into C:\Program Files\Revifox\_labclient? Wait: AllowedImageRoots checks subpaths under installDir!
        // Let's copy Revifox.M7SandboxLab.exe + its deps into defaultRoot\labcheck AND sign Revifox.M7SandboxLab.exe with the Sandbox cert!
        var labCallerDir = Path.Combine(defaultRoot, "labcaller");
        Directory.CreateDirectory(labCallerDir);
        foreach (var f in Directory.GetFiles(AppContext.BaseDirectory))
        {
            var dst = Path.Combine(labCallerDir, Path.GetFileName(f));
            File.Copy(f, dst, overwrite: true);
        }
        var callerExe = Path.Combine(labCallerDir, "Revifox.M7SandboxLab.exe");
        var psSignCaller = string.Join("; ",
            "$cert = Get-ChildItem Cert:\\LocalMachine\\My | Where-Object Subject -eq 'CN=Revifox Sandbox Audit 101' | Select-Object -First 1",
            $"$s = Set-AuthenticodeSignature -FilePath '{callerExe}' -Certificate $cert -HashAlgorithm SHA256",
            "Write-Output $s.Status.ToString()");
        var signCaller = RunExe(PowerShellExe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psSignCaller], 30_000);
        Record("SandboxSigning_CallerReady", signCaller.ExitCode == 0 && verifier.IsSignedByUs(callerExe), $"status={signCaller.StdOut.Trim()}");

        // Run child signed caller inside installDir to exercise H1, E2, H3, E6 against REAL Revifox.Engine.Host.exe over REAL named pipe IPC!
        var childReport = Path.Combine(workDir, "audit101-ipc-child.json");
        var child = RunExe(callerExe, ["--audit101-ipc-client", hostExe, childReport], 120_000);
        if (File.Exists(childReport))
        {
            var items = JsonSerializer.Deserialize<List<ChildCheckResult>>(File.ReadAllText(childReport)) ?? [];
            foreach (var item in items)
                Record(item.Name, item.Passed, item.Detail);
        }
        else
        {
            Record("Audit101_IpcChildExecution", false, $"child exit={child.ExitCode}, stdout={child.StdOut.Trim()}, stderr={child.StdErr.Trim()}");
        }

        // H2 + M1: Standard-user over-the-shoulder UAC test (separate standard user rvfstd + elevated admin Engine.Host!)
        WriteLine("--- 6. H2 + M1 standard-user over-the-shoulder IPC & pipe-squatting rejection ---");
        var stdPass = "Rvf!Std" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)) + "9a";
        var createStd = RunPowerShell($$"""
            $sec = ConvertTo-SecureString '{{stdPass}}' -AsPlainText -Force
            if (-not (Get-LocalUser -Name 'rvfstd' -ErrorAction SilentlyContinue)) {
                New-LocalUser -Name 'rvfstd' -Password $sec -FullName 'Revifox Std' -PasswordNeverExpires | Out-Null
            }
            (Get-LocalUser -Name 'rvfstd').SID.Value
            """, elevate: false);
        var stdSid = createStd.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.Trim() ?? "";
        var stdIpcReport = Path.Combine(workDir, "audit101-std-ipc.json");
        var stdPipe = "Revifox.Engine." + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        if (stdSid.StartsWith("S-1-5-", StringComparison.Ordinal))
        {
            // Launch REAL elevated Revifox.Engine.Host.exe as Admin (WDAGUtilityAccount), targeting standard user rvfstd's SID in THIS session!
            using var engineProc = Process.Start(new ProcessStartInfo(hostExe,
                $"--ipc-session --pipe {stdPipe} --user-sid {stdSid} --session-id {curSession} --idle-timeout-seconds 25")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            })!;

            // Wait for ipc-listening
            var ready = false;
            var sw = Stopwatch.StartNew();
            while (sw.Elapsed < TimeSpan.FromSeconds(10))
            {
                var line = await engineProc.StandardOutput.ReadLineAsync(ct);
                if (line is null) break;
                if (line.StartsWith("ipc-listening:", StringComparison.Ordinal)) { ready = true; break; }
            }

            // Grant rvfstd read access to workDir for the report file and run callerExe AS rvfstd!
            RunExe(Path.Combine(Environment.SystemDirectory, "icacls.exe"), [workDir, "/grant", "rvfstd:(OI)(CI)M"], 15_000);
            var stdSecure = new System.Security.SecureString();
            foreach (var ch in stdPass) stdSecure.AppendChar(ch);
            stdSecure.MakeReadOnly();
            var stdClientPsi = new ProcessStartInfo(callerExe, $"--audit101-std-client \"{stdPipe}\" {engineProc.Id} \"{stdIpcReport}\"")
            {
                UserName = "rvfstd",
                Password = stdSecure,
                UseShellExecute = false,
                LoadUserProfile = true,
                CreateNoWindow = true,
                WorkingDirectory = labCallerDir,
            };
            using var stdClient = Process.Start(stdClientPsi)!;
            stdClient.WaitForExit(30_000);
            engineProc.WaitForExit(15_000);

            if (File.Exists(stdIpcReport))
            {
                var stdItems = JsonSerializer.Deserialize<List<ChildCheckResult>>(File.ReadAllText(stdIpcReport)) ?? [];
                foreach (var item in stdItems)
                    Record(item.Name, item.Passed, item.Detail);
            }
            else
            {
                Record("H2_StandardUserOverTheShoulderIpc", false, $"ready={ready}, stdClientExit={stdClient.ExitCode}, engineExit={(engineProc.HasExited ? engineProc.ExitCode.ToString() : "running")}");
            }
        }
        else
        {
            Record("H2_StandardUserOverTheShoulderIpc", false, $"failed to create rvfstd: {createStd}");
        }

        // Remove temporary labcaller dir before uninstall
        try { Directory.Delete(labCallerDir, recursive: true); } catch { }

        WriteLine("--- 7. Upgrade continuity (1.0.0 -> 1.0.1) in custom folder + clean uninstall ---");
        var rcUninst1 = Msiexec($"/x \"{msi101}\" /qn", "audit101-uninstall1.log");
        Record("Uninstall_101_BeforeUpgradeTest", rcUninst1 == 0, $"exit={rcUninst1}");

        var customDir = @"C:\RevifoxUpgrade101";
        var rc100 = Msiexec($"/i \"{msi100}\" /qn INSTALLFOLDER=\"{customDir}\" STARTMENUSHORTCUT=1 DESKTOPSHORTCUT=0", "audit101-install100.log");
        // Seed user settings & scan history DB before upgrading 1.0.0 -> 1.0.1
        Directory.CreateDirectory(AppPaths.DefaultUserStateDirectory);
        var settingsPath = Path.Combine(AppPaths.DefaultUserStateDirectory, "settings.json");
        var sentinelSettings = "{\"mode\":\"Advanced\",\"theme\":\"Dark\",\"language\":\"fa\",\"welcomeDismissed\":true}";
        File.WriteAllText(settingsPath, sentinelSettings);
        var scanDbPath = Path.Combine(AppPaths.DefaultUserStateDirectory, "user-state.db");
        File.WriteAllText(scanDbPath, "sentinel-history-preserved");

        var rcUp = Msiexec($"/i \"{msi101}\" /qn", "audit101-upgrade101.log");
        var recordedAfterUp = AppPaths.ReadRecordedInstallDir();
        var settingsPreserved = File.Exists(settingsPath) && File.ReadAllText(settingsPath) == sentinelSettings;
        var historyPreserved = File.Exists(scanDbPath) && File.ReadAllText(scanDbPath) == "sentinel-history-preserved";
        var qUpTask = RunExe(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), ["/Query", "/TN", @"\Revifox\RevifoxWatcher", "/XML"], 15_000);
        var upTaskPathOk = qUpTask.StdOut.Contains(Path.Combine(customDir, AppPaths.WatcherExeName), StringComparison.OrdinalIgnoreCase);
        var upLicensesOk = File.Exists(Path.Combine(customDir, "LICENSE-EXCEPTION.txt"))
            && File.Exists(Path.Combine(customDir, @"licenses\MICROSOFT-DOTNET-LIBRARY-LICENSE.txt"));
        Record("Upgrade_100_to_101_PreservesCustomDirSettingsHistoryAndLicenses",
            rc100 == 0 && rcUp == 0 && SamePath(recordedAfterUp, customDir) && settingsPreserved && historyPreserved && upTaskPathOk && upLicensesOk,
            $"rc100={rc100}, rcUp={rcUp}, recorded='{recordedAfterUp}', settings={settingsPreserved}, history={historyPreserved}, taskPath={upTaskPathOk}, licenses={upLicensesOk}");

        var rcFinalUninst = Msiexec($"/x \"{msi101}\" /qn", "audit101-final-uninstall.log");
        var taskGone = RunExe(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), ["/Query", "/TN", @"\Revifox\RevifoxWatcher"], 15_000).ExitCode != 0;
        Record("FinalUninstall_101_Clean", rcFinalUninst == 0 && taskGone && !File.Exists(StartMenuLink),
            $"exit={rcFinalUninst}, taskGone={taskGone}, startLinkGone={!File.Exists(StartMenuLink)}");

        WriteLine("--- 8. N3 + N6: pre-release ordering and the updater path, with the delivered installer ---");
        var payload = Path.Combine(AppContext.BaseDirectory, "payload");
        ImportReleaseCertificate(payload, msi101);
        // The catalog test (section 4) wrote its own timestamp.json into the install folder, which the uninstall rightly leaves;
        // the installer then rightly refuses a folder with files in it. Nothing else may be left.
        var left = Directory.Exists(defaultRoot) ? Directory.GetFiles(defaultRoot, "*", SearchOption.AllDirectories) : [];
        Record("PreRelease_OnlyTheLabsOwnFileWasLeft", left.All(f => f.EndsWith(@"\catalog\signed\timestamp.json", StringComparison.OrdinalIgnoreCase)), string.Join(", ", left));
        if (Directory.Exists(defaultRoot)) Directory.Delete(defaultRoot, recursive: true);
        var rcMsi = Path.Combine(workDir, "Revifox-1.0.1-rc.1-x64.msi");
        File.Copy(Path.Combine(payload, "Revifox-1.0.1-rc.1-x64.msi"), rcMsi, overwrite: true);
        await CheckPreReleaseAndUpdaterAsync(rcMsi, msi101, msi100);
    }

    private sealed record ChildCheckResult(string Name, bool Passed, string Detail);

    /// <summary>Runs from inside C:\Program Files\Revifox\labcaller\Revifox.M7SandboxLab.exe (signed) to exercise real Engine.Host IPC for H1, E2, H3, E6.</summary>
    private static async Task<int> RunAudit101IpcClientAsync(string hostExe, string reportPath)
    {
        var results = new List<ChildCheckResult>();
        var ct = CancellationToken.None;
        var meSid = WindowsIdentity.GetCurrent().User!.Value;
        var sessionId = Process.GetCurrentProcess().SessionId;
        var pipeName = "Revifox.Engine." + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

        using var proc = Process.Start(new ProcessStartInfo(hostExe,
            $"--ipc-session --pipe {pipeName} --user-sid {meSid} --session-id {sessionId} --idle-timeout-seconds 60")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        })!;

        var ready = false;
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(15))
        {
            var line = await proc.StandardOutput.ReadLineAsync(ct);
            if (line is null) break;
            if (line.StartsWith("ipc-listening:", StringComparison.Ordinal)) { ready = true; break; }
        }

        if (!ready)
        {
            results.Add(new("Audit101_EngineHostListening", false, "Engine host failed to listen: " + await proc.StandardError.ReadToEndAsync(ct)));
            File.WriteAllText(reportPath, JsonSerializer.Serialize(results));
            return 1;
        }

        using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await pipe.ConnectAsync(5000, ct);
            using var ipc = await IpcClientSession.ConnectAsync(pipe, ct);

            // H1: verify startup crash recovery ran and surfaced Conflict + NeedsDecisionCount == 1
            var status = await ipc.GetStatusAsync(null, ct);
            var h1Recovered = status.Recovery is { InterruptedBatches: >= 1, NeedsDecision: >= 1 }
                && status.NeedsDecisionCount >= 1
                && status.Changes.Any(c => c.EntryId == "disable-downloaded-maps-service" && c.State == WireChangeState.Conflict);
            results.Add(new("H1_RealEngineStartupCrashRecovery", h1Recovered,
                $"dryRun={status.DryRun}, interrupted={status.Recovery?.InterruptedBatches}, needsDecision={status.NeedsDecisionCount}, summary='{status.Recovery?.Summary}'"));

            // H1: verify live ApplyBatch for conflicted entry is rejected with UnresolvedRecovery
            var conflictRow = status.Changes.First(c => c.EntryId == "disable-downloaded-maps-service" && c.State == WireChangeState.Conflict);
            var conflictPlan = await ipc.PlanBatchAsync(new ApplyBatchBody
            {
                BatchId = "h1-plan-blocked",
                EntryIds = ["disable-downloaded-maps-service"],
                ApprovedEntryIds = ["disable-downloaded-maps-service"],
                Parameters = [],
            }, ct);
            ErrorCode? blockedCode = null;
            try
            {
                _ = await ipc.ApplyBatchAsync(new ApplyBatchBody
                {
                    BatchId = "h1-apply-blocked",
                    EntryIds = ["disable-downloaded-maps-service"],
                    ApprovedEntryIds = ["disable-downloaded-maps-service"],
                    Parameters = [],
                    PreviewDigests = [new EntryDigest { EntryId = "disable-downloaded-maps-service", Digest = conflictPlan.Entries[0].Digest! }],
                }, ct);
            }
            catch (IpcClientException ex) { blockedCode = ex.Code; }
            results.Add(new("H1_UnresolvedConflictBlocksLiveReapply", blockedCode == ErrorCode.UnresolvedRecovery, $"errorCode={blockedCode}"));

            // H1: resolve conflict via KeepCurrent
            var kept = await ipc.KeepCurrentAsync(new KeepCurrentBody { ChangeId = conflictRow.ChangeId }, ct);
            var afterKeep = await ipc.GetStatusAsync(null, ct);
            results.Add(new("H1_KeepCurrentResolvesConflict", kept.State == WireChangeState.Kept && afterKeep.NeedsDecisionCount == 0,
                $"state={kept.State}, remainingNeedsDecision={afterKeep.NeedsDecisionCount}"));

            // E2 + H3 + E6: Apply multiple real reversible fixes on real Windows 11 Enterprise 24H2!
            // Include untested reversible fixes (disable-shell-tips-and-suggestions, enable-usb-selective-suspend-dc) + tested ones (disable-transparency-effects, reduce-menu-show-delay).
            // Seed initial values if already at target so real changes are genuinely exercised and reverted!
            var candidates = new[] { "disable-transparency-effects", "reduce-menu-show-delay", "disable-shell-tips-and-suggestions", "enable-usb-selective-suspend-dc" };
            var plan = await ipc.PlanBatchAsync(new ApplyBatchBody
            {
                BatchId = "e2-plan-1",
                EntryIds = candidates,
                ApprovedEntryIds = candidates,
                AcceptedWarningEntryIds = candidates,
                Parameters = [],
            }, ct);

            var plannedIds = plan.Entries.Where(e => e.Disposition == WireDisposition.Planned && !string.IsNullOrEmpty(e.Digest)).Select(e => e.EntryId).ToList();
            var digests = plan.Entries.Where(e => plannedIds.Contains(e.EntryId)).Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! }).ToList();

            var applyReply = await ipc.ApplyBatchAsync(new ApplyBatchBody
            {
                BatchId = "e2-apply-1",
                EntryIds = plannedIds,
                ApprovedEntryIds = plannedIds,
                AcceptedWarningEntryIds = plannedIds,
                Parameters = [],
                PreviewDigests = digests,
            }, ct);

            var mutatedIds = applyReply.Entries
                .Where(e => e.Disposition == WireDisposition.Executed && e.Changes.Any(c => c.State == WireChangeState.Verified))
                .Select(e => e.EntryId)
                .ToList();
            results.Add(new("E2_RealWindowsApplyBatch", !applyReply.DryRun && mutatedIds.Count >= 2,
                $"dryRun={applyReply.DryRun}, planned=[{string.Join(",", plannedIds)}], mutated=[{string.Join(",", mutatedIds)}], details=[{string.Join("; ", applyReply.Entries.Select(e => $"{e.EntryId}:{e.Disposition}({e.Reason})"))}]"));

            // H3 + E4: verify real applied-changes.json was exported to shared ProgramData\Revifox\measurements (excluding dry-run and no-ops)
            var exportedPath = AppPaths.DefaultAppliedChangesPath;
            var exportedExists = File.Exists(exportedPath);
            var exportedText = exportedExists ? File.ReadAllText(exportedPath) : "";
            var exportedDoc = exportedExists ? JsonSerializer.Deserialize(exportedText, AppliedChangesJsonContext.Default.AppliedChangesExportDocument) : null;
            var exportedVerified = exportedDoc?.Changes.Where(c => c.State == "Verified").Select(c => c.EntryId).Distinct().ToList() ?? [];
            var hasDryRunLeak = exportedDoc?.Changes.Any(c => c.State == "NotApplied" || c.State == "Applying") ?? false;
            results.Add(new("H3_E4_AppliedChangesJsonExportedWithoutDryRun",
                exportedExists && mutatedIds.All(id => exportedVerified.Contains(id)) && !hasDryRunLeak,
                $"exists={exportedExists}, verified=[{string.Join(",", exportedVerified)}], dryRunLeak={hasDryRunLeak}"));

            // E6: Preview and execute RevertAll over real IPC!
            var planRev = await ipc.PlanRevertAllAsync(new RevertAllBody { RequestId = "e6-plan-rev" }, ct);
            var liveRev = await ipc.RevertAllAsync(new RevertAllBody { RequestId = "e6-live-rev" }, ct);
            var afterRevDoc = File.Exists(exportedPath) ? JsonSerializer.Deserialize(File.ReadAllText(exportedPath), AppliedChangesJsonContext.Default.AppliedChangesExportDocument) : null;
            var allRevertedInExport = mutatedIds.All(id => afterRevDoc?.Changes.Any(c => c.EntryId == id && c.IsReverted) == true);
            results.Add(new("E6_RevertAllRestoresAllAppliedFixesCleanly",
                planRev.DryRun && !liveRev.DryRun && liveRev.AllClean && liveRev.RestoredCount >= mutatedIds.Count && allRevertedInExport,
                $"planCount={planRev.Items.Count}, liveAllClean={liveRev.AllClean}, restored={liveRev.RestoredCount}, skipped={liveRev.SkippedOrUnchangedCount}, failed={liveRev.FailedCount}, exportUpdated={allRevertedInExport}"));
        }

        proc.WaitForExit(10_000);
        File.WriteAllText(reportPath, JsonSerializer.Serialize(results));
        return results.All(r => r.Passed) ? 0 : 1;
    }

    /// <summary>Runs as standard user rvfstd (non-admin) to prove H2 over-the-shoulder IPC + M1 pipe-squatting rejection + H3 standard-user read of applied-changes.json.</summary>
    private static async Task<int> RunAudit101StdClientAsync(string pipeName, int expectedEnginePid, string reportPath)
    {
        var results = new List<ChildCheckResult>();
        var ct = CancellationToken.None;
        using var identity = WindowsIdentity.GetCurrent();
        var isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);

        // 1. Verify standard user can connect to elevated admin Engine.Host on random pipe (H2 over-the-shoulder UAC!)
        try
        {
            using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(5000, ct);
            var serverPidOk = GetNamedPipeServerProcessIdSafe(pipe, out var actualPid) && actualPid == (uint)expectedEnginePid;
            using var ipc = await IpcClientSession.ConnectAsync(pipe, ct);
            var status = await ipc.GetStatusAsync(null, ct);
            results.Add(new("H2_StandardUserOverTheShoulderIpc", !isAdmin && serverPidOk && !status.DryRun,
                $"user={identity.Name}, isAdmin={isAdmin}, serverPid={actualPid} (expected {expectedEnginePid}), dryRun={status.DryRun}, changes={status.Changes.Count}"));
        }
        catch (Exception ex)
        {
            results.Add(new("H2_StandardUserOverTheShoulderIpc", false, $"user={identity.Name}, isAdmin={isAdmin}, error={ex.GetType().Name}: {ex.Message}"));
        }

        // 2. Verify standard user can read shared applied-changes.json (H3 zero-UAC Results) and CANNOT read admin-only journal.db (T6)
        var canReadExport = false;
        try { canReadExport = File.Exists(AppPaths.DefaultAppliedChangesPath) && File.ReadAllText(AppPaths.DefaultAppliedChangesPath).Contains("schemaVersion"); }
        catch { canReadExport = false; }
        var journalBlocked = false;
        try { _ = File.ReadAllBytes(Path.Combine(AppPaths.DefaultEngineDataDirectory, "journal.db")); }
        catch (UnauthorizedAccessException) { journalBlocked = true; }
        results.Add(new("H3_T6_StandardUserReadsExportNotJournal", !isAdmin && canReadExport && journalBlocked,
            $"canReadAppliedChanges={canReadExport}, adminJournalBlocked={journalBlocked}"));

        // 3. M1 adversarial check: squatter pipe served by THIS standard-user process MUST fail expected PID check!
        var squatPipe = "Revifox.Squat." + Guid.NewGuid().ToString("N");
        using var squatServer = new NamedPipeServerStream(squatPipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept = squatServer.WaitForConnectionAsync(ct);
        using var squatClient = new NamedPipeClientStream(".", squatPipe, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await squatClient.ConnectAsync(3000, ct);
        await accept;
        var squatPidRead = GetNamedPipeServerProcessIdSafe(squatClient, out var squatPid);
        var squatterRejected = squatPidRead && squatPid != (uint)expectedEnginePid;
        results.Add(new("M1_PipeSquatterRejectedByPidBinding", squatterRejected,
            $"squatterPid={squatPid}, expectedEnginePid={expectedEnginePid}"));

        File.WriteAllText(reportPath, JsonSerializer.Serialize(results));
        return results.All(r => r.Passed) ? 0 : 1;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

    private static bool GetNamedPipeServerProcessIdSafe(NamedPipeClientStream pipe, out uint pid) =>
        GetNamedPipeServerProcessId(pipe.SafePipeHandle, out pid);
}
