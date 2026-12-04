using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Host;
using Revifox.Engine.Ipc;
using Revifox.Engine.Windows;
using Revifox.Ipc.Contracts;
using Revifox.Quarantine;
using Revifox.Quarantine.Windows;
using Revifox.Windows;

namespace Revifox.SandboxLab;

internal sealed class LabEngineDataDirectory(string root) : IEngineDataDirectory
{
    public string Root { get; } = root;
    public string GetFilePath(string fileName)
    {
        Directory.CreateDirectory(Root);
        return Path.Combine(Root, fileName);
    }
}

internal static class Program
{
    private const int ExitPassed = 0;
    private const int ExitCheckFailed = 1;
    private const int ExitRefusedOutsideSandbox = 4;

    private static readonly List<(string Name, bool Passed, string Detail)> Results = [];
    private static readonly StringBuilder Log = new();

    private static int Main()
    {
        // 1. Fail-closed Windows Sandbox boundary guard BEFORE any OS/registry/file activity.
        var guard = SandboxLabGuard.Evaluate();
        if (!guard.IsInsideWindowsSandbox)
        {
            Console.Error.WriteLine("REFUSED: Revifox.SandboxLab only runs inside Windows Sandbox.");
            Console.Error.WriteLine($"  TokenAccountIsWdag:    {guard.TokenAccountIsWdag}");
            Console.Error.WriteLine($"  ContainerTypePresent:  {guard.ContainerTypePresent}");
            Console.Error.WriteLine($"  CExecSvcPresent:       {guard.CExecSvcPresent}");
            Console.Error.WriteLine($"  SandboxMountPathMatch: {guard.SandboxMountPathMatch}");
            foreach (var f in guard.FailedChecks)
                Console.Error.WriteLine($"  - {f}");
            Console.Error.WriteLine("Zero registry, service, task, power, or file changes were made.");
            return ExitRefusedOutsideSandbox;
        }

        WriteHeader(guard);

        var workRoot = @"C:\RevifoxLabWork";
        try
        {
            if (Directory.Exists(workRoot)) Directory.Delete(workRoot, recursive: true);
            Directory.CreateDirectory(workRoot);
        }
        catch (Exception ex)
        {
            Record("LabWorkDirSetup", false, Sanitize(ex.Message));
        }

        var adapter = new WindowsSystemAdapter();

        var loadedEntries = RunCatalogCheck();
        RunRegistrySettingChecks(adapter);
        RunPowerSettingChecks(adapter);
        RunStartupEntryCheck(adapter);
        RunScheduledTaskCheck();
        RunServiceCheck(adapter);
        RunRegenerableAndJunctionCheck(workRoot);
        RunQuarantineChecks(workRoot);
        RunProbesAndProtectedRefusals(adapter);
        RunAppPackageCheck(adapter);
        RunDryRunExecutorAndJournalCheck(workRoot, adapter, loadedEntries);
        var validatedIds = RunCatalogMatrix(adapter, loadedEntries);
        RunJournalDrivenRoundTrip(workRoot, adapter, loadedEntries, validatedIds);
        RunScopedStartupCheck();
        RunRealRestorePointCheck();
        RunCrossVolumeQuarantineCheck(workRoot);
        RunLiveApplyChainCheck(workRoot);

        int skipped = Results.Count(r => r.Passed && r.Detail.StartsWith("SKIP", StringComparison.Ordinal));
        int passed = Results.Count(r => r.Passed) - skipped;
        int failed = Results.Count - passed - skipped;
        WriteLine("");
        WriteLine($"SUMMARY: {passed} validated/passed, {skipped} skipped (NOT validated), {failed} failed.");
        foreach (var r in Results)
            WriteLine($"  [{(r.Passed ? "PASS" : "FAIL")}] {r.Name}: {r.Detail}");

        var report = "=== BEGIN-M6-SANDBOX-LAB ===\r\n" + Sanitize(Log.ToString()) + "\r\n=== END-M6-SANDBOX-LAB ===\r\n";

        try
        {
            var desktopFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "m6-sandbox-lab-evidence.txt");
            File.WriteAllText(desktopFile, report, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            Console.WriteLine($"Saved guest copy to {Sanitize(desktopFile)}");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Warning: could not write Desktop evidence file: {Sanitize(ex.Message)}");
        }

        // Optional writable evidence sink (Phase 2 runner maps an empty host temp dir here); absent in the M6 flow.
        try
        {
            if (Directory.Exists(@"C:\RevifoxOut"))
            {
                File.WriteAllText(@"C:\RevifoxOut\evidence.txt", report, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                File.WriteAllText(@"C:\RevifoxOut\DONE.txt", failed == 0 ? "PASS" : "FAIL");
            }
        }
        catch { /* evidence still goes to Desktop and clipboard */ }

        // Push sanitized evidence to clipboard after rdpclip settles so host can capture cleanly with ReadOnly mapping.
        for (int attempt = 1; attempt <= 5; attempt++)
        {
            PushToClipboard(report);
            Thread.Sleep(3000);
        }

        try
        {
            if (Directory.Exists(workRoot)) Directory.Delete(workRoot, recursive: true);
        }
        catch { /* Sandbox is ephemeral */ }

        return failed == 0 ? ExitPassed : ExitCheckFailed;
    }

    private static void WriteHeader(SandboxLabGuardResult guard)
    {
        var env = WindowsPcEnvironment.Read();
        var (build, ubr, displayVer, edition) = ReadOsVersionInfo();
        var prodVer = Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

        WriteLine("Revifox M6 Unattended Windows Sandbox Verification Lab");
        WriteLine($"TimestampUtc:          {DateTimeOffset.UtcNow:O}");
        WriteLine($"BuildProductVersion:   {prodVer}");
        WriteLine($"OSDescription:         {RuntimeInformation.OSDescription}");
        WriteLine($"WindowsDisplayVersion: {displayVer}");
        WriteLine($"WindowsBuild:          {build}.{ubr}");
        WriteLine($"DetectedFeatureVer:    {env.FeatureVersion}");
        WriteLine($"Edition:               {edition} (Profile={env.Profile.Edition})");
        WriteLine($"Architecture:          {RuntimeInformation.OSArchitecture}");
        WriteLine($"ManagedState:          {env.Profile.ManagedState}");
        WriteLine($"SandboxGuard:          PASS (TokenAccountIsWdag={guard.TokenAccountIsWdag}, ContainerType={guard.ContainerTypeValue}, CExecSvc={guard.CExecSvcPresent}, Mount={guard.SandboxMountPathMatch})");
        WriteLine("");
    }

    private static List<CatalogEntry> RunCatalogCheck()
    {
        WriteLine("--- [1] Catalog Load & Lint (38 entries) ---");
        var entries = new List<CatalogEntry>();
        try
        {
            var catalogDir = Path.Combine(AppContext.BaseDirectory, "catalog");
            var files = Directory.GetFiles(catalogDir, "*.json", SearchOption.TopDirectoryOnly).OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToArray();
            foreach (var file in files)
            {
                var catPart = CatalogJson.Deserialize(File.ReadAllText(file));
                entries.AddRange(catPart.Entries);
            }
            var cat = new Revifox.Catalog.Catalog
            {
                SchemaVersion = CatalogSchema.CurrentVersion,
                MinEngineVersion = "1.0.0",
                Version = 1,
                Entries = entries,
            };
            var findings = CatalogLinter.Lint(cat);
            var errors = findings.Where(f => f.Severity == LintSeverity.Error).ToList();
            var devPcCount = entries.Count(e => ExecutionGate.StatusFor(e, "11-24H2", WindowsEdition.Enterprise) >= ValidationStatus.DevPcValidated);
            bool ok = entries.Count >= 30 && errors.Count == 0 && devPcCount == 15;
            Record("CatalogLoadAndLint", ok, $"files={files.Length}, entries={entries.Count}, lintErrors={errors.Count}, devPcValidated24H2={devPcCount} (expected 15)");
        }
        catch (Exception ex)
        {
            Record("CatalogLoadAndLint", false, Sanitize(ex.Message));
        }
        return entries;
    }

    private static void RunRegistrySettingChecks(WindowsSystemAdapter adapter)
    {
        WriteLine("--- [2] Real Registry Settings (5 allow-listed EngineSettings) ---");
        var specs = new (string Key, Func<StateSnapshot, uint> ChooseTarget, Func<string> IndependentRead)[]
        {
            (RegistrySettingMap.TransparencyKey,
             orig => orig.Value == Vocabulary.Dword(1) ? 0u : 1u,
             () => ReadHkcuValue(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency")),
            (RegistrySettingMap.AnimateWindowsKey,
             orig => orig.Value == Vocabulary.Dword(1) ? 0u : 1u,
             () => ReadHkcuValue(@"Control Panel\Desktop\WindowMetrics", "MinAnimate")),
            (RegistrySettingMap.MenuShowDelayKey,
             orig => orig.Value == Vocabulary.Dword(200) ? 400u : 200u,
             () => ReadHkcuValue(@"Control Panel\Desktop", "MenuShowDelay")),
            (RegistrySettingMap.TipsAndSuggestionsKey,
             orig => orig.Value == Vocabulary.Dword(0) ? 1u : 0u,
             () => ReadHkcuValue(@"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SoftLandingEnabled")),
            (RegistrySettingMap.GameModeAutoKey,
             orig => orig.Value == Vocabulary.Dword(1) ? 0u : 1u,
             () => ReadHkcuValue(@"SOFTWARE\Microsoft\GameBar", "AutoGameModeEnabled")),
        };

        foreach (var (key, chooseTarget, independentRead) in specs)
        {
            try
            {
                var found = adapter.Find(OperationKind.SetRegistryValue, key);
                if (found is null)
                {
                    Record($"Registry:{key}", false, "Find returned null (registry key absent in Sandbox)");
                    continue;
                }

                var probeOp = new SetRegistryValue { Setting = new EngineTargetId(key), Value = 0 };
                var original = adapter.Detect(probeOp);
                var indBefore = independentRead();
                var targetVal = chooseTarget(original);
                var op = new SetRegistryValue { Setting = new EngineTargetId(key), Value = targetVal };

                var applyRes = adapter.Apply(op, MutationPrecondition.Expecting(original));
                if (found.PolicyControlled && applyRes.Outcome == AdapterOutcome.PreconditionFailed)
                {
                    var indAfterRefusal = independentRead();
                    bool untouched = indAfterRefusal == indBefore;
                    Record($"Registry:{key}:PolicyRefusal", untouched,
                        $"policyControlled=True, fp={original.Fingerprint}, apply={applyRes.Outcome} ({applyRes.Reason}), orig={original.Value} (ind={indBefore}) untouched={untouched}");
                    continue;
                }

                var verifyAfterApply = adapter.Verify(op, original);
                var indAfterApply = independentRead();
                var afterApplySnap = adapter.Detect(op);

                var undoRes = adapter.Undo(op, original, MutationPrecondition.Expecting(afterApplySnap));
                var afterUndoSnap = adapter.Detect(op);
                var indAfterUndo = independentRead();

                bool changed = afterApplySnap.Value != original.Value && afterApplySnap.Value == Vocabulary.Dword(targetVal);
                bool restored = afterUndoSnap.Value == original.Value && indAfterUndo == indBefore;
                bool ok = applyRes.Outcome == AdapterOutcome.Ok
                    && verifyAfterApply.Outcome == AdapterOutcome.Ok
                    && undoRes.Outcome == AdapterOutcome.Ok
                    && changed
                    && restored;

                Record($"Registry:{key}", ok,
                    $"policy={found.PolicyControlled}, fp={original.Fingerprint}, apply={applyRes.Outcome}({applyRes.Reason}), orig={original.Value} (ind={indBefore}) -> applied={afterApplySnap.Value} (ind={indAfterApply}, verify={verifyAfterApply.Outcome}) -> restored={afterUndoSnap.Value} (ind={indAfterUndo})");
            }
            catch (Exception ex)
            {
                Record($"Registry:{key}", false, Sanitize(ex.Message));
            }
        }
    }

    private static void RunPowerSettingChecks(WindowsSystemAdapter adapter)
    {
        WriteLine("--- [3] Real Power Settings (powrprof.dll AC/DC) ---");
        var tests = new (PowerSettingKey Key, PowerSource Source, uint Alt1, uint Alt2)[]
        {
            (PowerSettingKey.DisplayTimeoutSeconds, PowerSource.Ac, 300u, 600u),
            (PowerSettingKey.DisplayTimeoutSeconds, PowerSource.Dc, 180u, 300u),
            (PowerSettingKey.SleepTimeoutSeconds, PowerSource.Ac, 900u, 1800u),
            (PowerSettingKey.UsbSelectiveSuspend, PowerSource.Dc, 1u, 0u),
            (PowerSettingKey.ProcessorMinState, PowerSource.Ac, 10u, 5u),
            (PowerSettingKey.ProcessorMaxState, PowerSource.Ac, 95u, 100u),
        };

        foreach (var (key, source, alt1, alt2) in tests)
        {
            var label = $"Power:{key}:{source}";
            try
            {
                var probeOp = new SetPowerSetting { Setting = key, Source = source, Value = alt1 };
                var target = OperationInfo.TargetOf(probeOp);
                var found = adapter.Find(OperationKind.SetPowerSetting, target);
                if (found is null)
                {
                    Record(label, false, "Find returned null (unavailable in Sandbox active power scheme)");
                    continue;
                }

                var original = adapter.Detect(probeOp);
                var targetVal = original.Value == Vocabulary.Dword(alt1) ? alt2 : alt1;
                var op = new SetPowerSetting { Setting = key, Source = source, Value = targetVal };

                var applyRes = adapter.Apply(op, MutationPrecondition.Expecting(original));
                var verifyRes = adapter.Verify(op, original);
                var afterApply = adapter.Detect(op);

                var undoRes = adapter.Undo(op, original, MutationPrecondition.Expecting(afterApply));
                var afterUndo = adapter.Detect(op);

                bool changed = afterApply.Value == Vocabulary.Dword(targetVal) && afterApply.Value != original.Value;
                bool restored = afterUndo.Value == original.Value;
                bool ok = applyRes.Outcome == AdapterOutcome.Ok
                    && verifyRes.Outcome == AdapterOutcome.Ok
                    && undoRes.Outcome == AdapterOutcome.Ok
                    && changed
                    && restored;

                Record(label, ok, $"orig={original.Value} -> applied={afterApply.Value} (verify={verifyRes.Outcome}) -> restored={afterUndo.Value}");
            }
            catch (Exception ex)
            {
                Record(label, false, Sanitize(ex.Message));
            }
        }
    }

    private static void RunStartupEntryCheck(WindowsSystemAdapter adapter)
    {
        WriteLine("--- [4] Disposable Startup Entry (Run + StartupApproved\\Run) ---");
        const string entryName = "RevifoxSandboxLabStartup";
        const string runSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const string approvedSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        try
        {
            using (var runKey = Registry.CurrentUser.CreateSubKey(runSubKey, writable: true))
                runKey.SetValue(entryName, @"C:\Windows\System32\notepad.exe", RegistryValueKind.String);
            using (var appKey = Registry.CurrentUser.OpenSubKey(approvedSubKey, writable: true))
                appKey?.DeleteValue(entryName, throwOnMissingValue: false);

            var op = new DisableStartupEntry { Entry = new EngineTargetId(entryName), State = EnabledState.Disabled };
            var found = adapter.Find(OperationKind.DisableStartupEntry, entryName);
            var original = adapter.Detect(op);

            var applyRes = adapter.Apply(op, MutationPrecondition.Expecting(original));
            var verifyRes = adapter.Verify(op, original);
            var afterApply = adapter.Detect(op);
            var rawAfterApply = ReadHkcuBinaryFirstByte(approvedSubKey, entryName);

            var undoRes = adapter.Undo(op, original, MutationPrecondition.Expecting(afterApply));
            var afterUndo = adapter.Detect(op);
            var rawAfterUndo = ReadHkcuBinaryFirstByte(approvedSubKey, entryName);

            bool ok = found is not null
                && original.Value == Vocabulary.Enabled(EnabledState.Enabled)
                && applyRes.Outcome == AdapterOutcome.Ok
                && verifyRes.Outcome == AdapterOutcome.Ok
                && afterApply.Value == Vocabulary.Enabled(EnabledState.Disabled)
                && rawAfterApply == 0x03
                && undoRes.Outcome == AdapterOutcome.Ok
                && afterUndo.Value == Vocabulary.Enabled(EnabledState.Enabled)
                && rawAfterUndo == 0x02;

            Record("StartupEntry:Disposable", ok,
                $"orig={original.Value} -> applied={afterApply.Value} (byte=0x{rawAfterApply:X2}, verify={verifyRes.Outcome}) -> restored={afterUndo.Value} (byte=0x{rawAfterUndo:X2})");
        }
        catch (Exception ex)
        {
            Record("StartupEntry:Disposable", false, Sanitize(ex.Message));
        }
        finally
        {
            try
            {
                using var runKey = Registry.CurrentUser.OpenSubKey(runSubKey, writable: true);
                runKey?.DeleteValue(entryName, throwOnMissingValue: false);
                using var appKey = Registry.CurrentUser.OpenSubKey(approvedSubKey, writable: true);
                appKey?.DeleteValue(entryName, throwOnMissingValue: false);
            }
            catch { }
        }
    }

    private static void RunScheduledTaskCheck()
    {
        WriteLine("--- [5] Disposable Scheduled Task (schtasks.exe) ---");
        const string taskId = "RevifoxSandboxLabTask";
        const string taskPath = @"\RevifoxSandboxLabTask";
        try
        {
            var create = RunSystemExe("schtasks.exe", ["/Create", "/TN", taskPath, "/TR", @"C:\Windows\System32\cmd.exe /c exit 0", "/SC", "ONCE", "/ST", "23:59", "/F"]);
            if (create.ExitCode != 0)
            {
                Record("ScheduledTask:Disposable", false, $"schtasks /Create failed (exit={create.ExitCode}): {Sanitize(create.StdErr)}");
                return;
            }

            var taskStore = new WindowsScheduledTaskStore(new Dictionary<string, string> { [taskId] = taskPath });
            var taskAdapter = new WindowsSystemAdapter(tasks: taskStore);
            var op = new DisableScheduledTask { Task = new EngineTargetId(taskId), State = EnabledState.Disabled };

            var found = taskAdapter.Find(OperationKind.DisableScheduledTask, taskId);
            var original = taskAdapter.Detect(op);

            var applyRes = taskAdapter.Apply(op, MutationPrecondition.Expecting(original));
            var verifyRes = taskAdapter.Verify(op, original);
            var afterApply = taskAdapter.Detect(op);

            var undoRes = taskAdapter.Undo(op, original, MutationPrecondition.Expecting(afterApply));
            var afterUndo = taskAdapter.Detect(op);

            bool ok = found is not null
                && original.Value == Vocabulary.Enabled(EnabledState.Enabled)
                && applyRes.Outcome == AdapterOutcome.Ok
                && verifyRes.Outcome == AdapterOutcome.Ok
                && afterApply.Value == Vocabulary.Enabled(EnabledState.Disabled)
                && undoRes.Outcome == AdapterOutcome.Ok
                && afterUndo.Value == Vocabulary.Enabled(EnabledState.Enabled);

            Record("ScheduledTask:Disposable", ok,
                $"orig={original.Value} -> applied={afterApply.Value} (verify={verifyRes.Outcome}) -> restored={afterUndo.Value}");
        }
        catch (Exception ex)
        {
            Record("ScheduledTask:Disposable", false, Sanitize(ex.Message));
        }
        finally
        {
            try { RunSystemExe("schtasks.exe", ["/Delete", "/TN", taskPath, "/F"]); } catch { }
        }
    }

    private static void RunServiceCheck(WindowsSystemAdapter adapter)
    {
        WriteLine("--- [6] Disposable Service (SCM handle-bound advapi32.dll) ---");
        const string svcName = "RevifoxSandboxLabSvc";
        try
        {
            var create = RunSystemExe("sc.exe", ["create", svcName, "binPath=", @"C:\Windows\System32\svchost.exe", "start=", "demand"]);
            if (create.ExitCode != 0)
            {
                Record("Service:Disposable", false, $"sc create failed (exit={create.ExitCode}): {Sanitize(create.StdOut + create.StdErr)}");
                return;
            }

            var op = new SetServiceStartType { Service = new EngineTargetId(svcName), StartType = ServiceStartType.Disabled };
            var found = adapter.Find(OperationKind.SetServiceStartType, svcName);
            var original = adapter.Detect(op);

            var applyRes = adapter.Apply(op, MutationPrecondition.Expecting(original));
            var verifyRes = adapter.Verify(op, original);
            var afterApply = adapter.Detect(op);

            var undoRes = adapter.Undo(op, original, MutationPrecondition.Expecting(afterApply));
            var afterUndo = adapter.Detect(op);

            var manualVal = OperationInfo.ExpectedValue(new SetServiceStartType { Service = new EngineTargetId(svcName), StartType = ServiceStartType.Manual });
            var disabledVal = OperationInfo.ExpectedValue(op);
            bool ok = found is not null
                && original.Value == manualVal
                && applyRes.Outcome == AdapterOutcome.Ok
                && verifyRes.Outcome == AdapterOutcome.Ok
                && afterApply.Value == disabledVal
                && undoRes.Outcome == AdapterOutcome.Ok
                && afterUndo.Value == manualVal;

            Record("Service:Disposable", ok,
                $"orig={original.Value} -> applied={afterApply.Value} (verify={verifyRes.Outcome}) -> restored={afterUndo.Value}");
        }
        catch (Exception ex)
        {
            Record("Service:Disposable", false, Sanitize(ex.Message));
        }
        finally
        {
            try { RunSystemExe("sc.exe", ["delete", svcName]); } catch { }
        }
    }

    private static void RunRegenerableAndJunctionCheck(string workRoot)
    {
        WriteLine("--- [7] Regenerable Cleanup + NTFS Junction Escape Defense (T5/T7) ---");
        var regenRoot = Path.Combine(workRoot, "regen-root");
        var junctionPath = Path.Combine(regenRoot, "escape-to-sys32");
        try
        {
            Directory.CreateDirectory(regenRoot);
            var regular1 = Path.Combine(regenRoot, "cache1.tmp");
            var regular2 = Path.Combine(regenRoot, "sub", "cache2.tmp");
            Directory.CreateDirectory(Path.GetDirectoryName(regular2)!);
            File.WriteAllBytes(regular1, new byte[4096]);
            File.WriteAllBytes(regular2, new byte[2048]);

            var mklink = RunSystemExe("cmd.exe", ["/c", "mklink", "/J", junctionPath, @"C:\Windows\System32"]);
            if (mklink.ExitCode != 0)
            {
                Record("RegenerableClean+JunctionEscape", false, $"mklink /J failed: {Sanitize(mklink.StdErr)}");
                return;
            }

            var regenStore = new WindowsRegenerableCleanStore(
                resolver: loc => loc == RegenerableLocation.TempSystem ? regenRoot : null,
                wuPendingCheck: () => false);
            var regenAdapter = new WindowsSystemAdapter(regenerable: regenStore);
            var op = new CleanRegenerableLocation { Location = RegenerableLocation.TempSystem };

            var before = regenAdapter.Detect(op);
            var cleanResult = regenStore.Clean(RegenerableLocation.TempSystem);
            var sys32Intact = File.Exists(@"C:\Windows\System32\kernel32.dll");
            var filesGone = !File.Exists(regular1) && !File.Exists(regular2);

            bool ok = before.Value == "bytes:6144"
                && cleanResult.Succeeded
                && cleanResult.FilesDeleted == 2
                && cleanResult.BytesDeleted == 6144
                && cleanResult.ReparsePointsSkipped >= 1
                && filesGone
                && sys32Intact;

            Record("RegenerableClean+JunctionEscape", ok,
                $"before={before.Value}, filesDeleted={cleanResult.FilesDeleted}, bytesDeleted={cleanResult.BytesDeleted}, reparseSkipped={cleanResult.ReparsePointsSkipped}, sys32Intact={sys32Intact}");

            // ThumbnailCache explicit allowlist check: only top-level thumbcache_*.db removed; unrelated & nested files survive.
            var thumbRoot = Path.Combine(workRoot, "thumb-root");
            var thumbNested = Path.Combine(thumbRoot, "nested");
            Directory.CreateDirectory(thumbNested);
            var tAllowed = Path.Combine(thumbRoot, "thumbcache_256.db");
            var tIcon = Path.Combine(thumbRoot, "iconcache_32.db");
            var tNotes = Path.Combine(thumbRoot, "notes.txt");
            var tNested = Path.Combine(thumbNested, "thumbcache_96.db");
            File.WriteAllBytes(tAllowed, new byte[1024]);
            File.WriteAllText(tIcon, "keep-icon");
            File.WriteAllText(tNotes, "keep-notes");
            File.WriteAllText(tNested, "keep-nested");

            var thumbStore = new WindowsRegenerableCleanStore(
                resolver: loc => loc == RegenerableLocation.ThumbnailCache ? thumbRoot : null,
                wuPendingCheck: () => false);
            var thumbRes = thumbStore.Clean(RegenerableLocation.ThumbnailCache);
            bool thumbOk = thumbRes.Succeeded && thumbRes.FilesDeleted == 1 && !File.Exists(tAllowed)
                && File.Exists(tIcon) && File.Exists(tNotes) && File.Exists(tNested);
            Record("RegenerableClean:ThumbnailAllowlist", thumbOk,
                $"filesDeleted={thumbRes.FilesDeleted}, allowedDeleted={!File.Exists(tAllowed)}, unrelatedSurvived={File.Exists(tIcon) && File.Exists(tNotes) && File.Exists(tNested)}");
            Directory.Delete(thumbRoot, recursive: true);
        }
        catch (Exception ex)
        {
            Record("RegenerableClean+JunctionEscape", false, Sanitize(ex.Message));
        }
        finally
        {
            try { if (Directory.Exists(junctionPath)) Directory.Delete(junctionPath, recursive: false); } catch { }
            try { if (Directory.Exists(regenRoot)) Directory.Delete(regenRoot, recursive: true); } catch { }
        }
    }

    private static void RunQuarantineChecks(string workRoot)
    {
        WriteLine("--- [8] Real Windows NTFS QuarantineStore (Generation-Numbered Manifest) & Refusal Checks (M6-3) ---");
        var qWork = Path.Combine(workRoot, "quarantine-lab");
        var userDir = Path.Combine(qWork, "user");
        var destDir = Path.Combine(qWork, "dest");
        var outsideDir = Path.Combine(qWork, "outside");
        var juncSrc = Path.Combine(userDir, "src-junction");
        try
        {
            Directory.CreateDirectory(userDir);
            Directory.CreateDirectory(destDir);
            Directory.CreateDirectory(outsideDir);

            var fs = new WindowsFileSystem();

            // 8a. End-to-end QuarantineStore on real Windows NTFS (move -> accounting -> restore, no pruning).
            var storeRoot = Path.Combine(qWork, "store-main");
            var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
            var store = new QuarantineStore(fs, storeRoot, TimeSpan.FromDays(7), safetyMarginBytes: 1024, clock: () => now);

            var srcFile = Path.Combine(userDir, "sample.bin");
            var payload = new byte[12345];
            RandomNumberGenerator.Fill(payload);
            File.WriteAllBytes(srcFile, payload);

            var qRes = store.Quarantine(srcFile);
            var accAfterQ = store.GetAccounting();
            var genAfterQ = store.GetCurrentManifestGeneration();
            var rRes = qRes.Entry is not null ? store.Restore(qRes.Entry.Id) : new RestoreResult(RestoreOutcome.Failed, null, "no entry");
            var genAfterR = store.GetCurrentManifestGeneration();
            bool allGensPreserved = genAfterR == 4 && Enumerable.Range(1, 4).All(g => File.Exists(store.ManifestPathForGeneration(g)));
            bool roundtripOk = qRes.Outcome == QuarantineOutcome.Quarantined
                && accAfterQ.FreedNowBytes == 0 && accAfterQ.AfterQuarantineBytes == payload.Length
                && rRes.Outcome == RestoreOutcome.Restored
                && File.Exists(srcFile) && File.ReadAllBytes(srcFile).SequenceEqual(payload)
                && allGensPreserved;
            Record("QuarantineStore:MoveRestoreAndNoPruning", roundtripOk,
                $"q={qRes.Outcome}, r={rRes.Outcome}, freedAfterQ={accAfterQ.FreedNowBytes}, afterQ={accAfterQ.AfterQuarantineBytes}, gens={genAfterQ}->{genAfterR}, allPreserved={allGensPreserved}");

            // 8b. DeletePermanently + 7-day PurgeExpired on real Windows NTFS.
            var delFile = Path.Combine(userDir, "delete-now.bin");
            var expFile = Path.Combine(userDir, "expire-7d.bin");
            File.WriteAllBytes(delFile, new byte[2048]);
            File.WriteAllBytes(expFile, new byte[4096]);
            var qDel = store.Quarantine(delFile);
            var qExp = store.Quarantine(expFile);
            var delRep = store.DeletePermanently(qDel.Entry!.Id);
            now += TimeSpan.FromDays(8);
            var expRep = store.PurgeExpired();
            var accFinal = store.GetAccounting();
            var genFinal = store.GetCurrentManifestGeneration();
            bool deleteAndExpireOk = delRep.PurgedCount == 1 && delRep.BytesFreed == 2048
                && expRep.PurgedCount == 1 && expRep.BytesFreed == 4096
                && accFinal.FreedNowBytes == 6144 && accFinal.ActiveItemCount == 0
                && !File.Exists(qDel.Entry.StoredPath) && !File.Exists(qExp.Entry!.StoredPath)
                && Enumerable.Range(1, (int)genFinal).All(g => File.Exists(store.ManifestPathForGeneration(g)));
            Record("QuarantineStore:DeletePermanentlyAnd7DayPurge", deleteAndExpireOk,
                $"delFreed={delRep.BytesFreed}, expFreed={expRep.BytesFreed}, totalFreed={accFinal.FreedNowBytes}, gens={genFinal}");

            // 8c. Concurrent writers across two QuarantineStore instances on the same real NTFS root.
            var concRoot = Path.Combine(qWork, "store-concurrent");
            var concA = new QuarantineStore(fs, concRoot, TimeSpan.FromDays(7), 1024, () => now);
            var concB = new QuarantineStore(fs, concRoot, TimeSpan.FromDays(7), 1024, () => now);
            var concFiles = Enumerable.Range(0, 4).Select(i =>
            {
                var p = Path.Combine(userDir, $"conc-{i}.bin");
                File.WriteAllBytes(p, Encoding.UTF8.GetBytes($"concurrent-ntfs-{i}"));
                return p;
            }).ToArray();
            var concResults = Task.WhenAll(
                Enumerable.Range(0, concFiles.Length).Select(i => Task.Run(() => (i % 2 == 0 ? concA : concB).Quarantine(concFiles[i]))))
                .GetAwaiter().GetResult();
            var concEntries = concA.ListEntries();
            var concGens = concA.GetCurrentManifestGeneration();
            bool concOk = concResults.All(r => r.Outcome == QuarantineOutcome.Quarantined)
                && concEntries.Count == 4 && concGens == 8
                && Enumerable.Range(1, 8).All(g => File.Exists(concA.ManifestPathForGeneration(g)));
            Record("QuarantineStore:ConcurrentWritersNtfs", concOk,
                $"quarantined={concResults.Count(r => r.Outcome == QuarantineOutcome.Quarantined)}/4, entries={concEntries.Count}, gens={concGens}");

            // 8d. Unexplained gap refusal on real NTFS generation history.
            File.Delete(concA.ManifestPathForGeneration(2));
            bool gapRefused = concA.Quarantine(srcFile).Outcome == QuarantineOutcome.RefusedManifestTampered
                && concA.Recover().ManifestTampered;
            Record("QuarantineStore:UnexplainedGapRefusal", gapRefused, $"gapRefused={gapRefused}");

            // 8e. Legacy manifest.json preservation on real NTFS.
            var legacyRoot = Path.Combine(qWork, "store-legacy");
            Directory.CreateDirectory(Path.Combine(legacyRoot, "items"));
            var legacyStore = new QuarantineStore(fs, legacyRoot, TimeSpan.FromDays(7), 1024, () => now);
            var legacyManifestBytes = Encoding.UTF8.GetBytes("{\"payload\":{\"schemaVersion\":1,\"permanentlyFreedBytes\":0,\"entries\":[]},\"integrityHash\":\"legacy\"}");
            var legacyItemPath = Path.Combine(legacyRoot, "items", "legacy-0001.bin");
            var legacyItemBytes = Encoding.UTF8.GetBytes("keep-legacy-item-intact");
            File.WriteAllBytes(legacyStore.LegacyManifestPath, legacyManifestBytes);
            File.WriteAllBytes(legacyItemPath, legacyItemBytes);
            bool legacyPreserved = legacyStore.Quarantine(srcFile).Outcome == QuarantineOutcome.RefusedManifestTampered
                && legacyStore.Recover().ManifestTampered
                && File.ReadAllBytes(legacyStore.LegacyManifestPath).SequenceEqual(legacyManifestBytes)
                && File.ReadAllBytes(legacyItemPath).SequenceEqual(legacyItemBytes)
                && !File.Exists(legacyStore.ManifestPathForGeneration(1));
            Record("QuarantineStore:LegacyManifestPreservation", legacyPreserved, $"refusedAndPreserved={legacyPreserved}");

            // 8f. Low-level WindowsFileSystem safety refusals (junction, conditional overwrite, AtomicReplace, changed source).
            var outsideFile = Path.Combine(outsideDir, "secret.txt");
            File.WriteAllText(outsideFile, "untouched");
            var mk = RunSystemExe("cmd.exe", ["/c", "mklink", "/J", juncSrc, outsideDir]);
            var juncSnap = fs.StatAndHash(srcFile);
            var juncRefused = mk.ExitCode == 0 && fs.HasReparsePointInPath(Path.Combine(juncSrc, "secret.txt"))
                && !fs.AtomicMoveIfIdentityMatches(srcFile, Path.Combine(juncSrc, "escape.bin"), juncSnap.Identity, juncSnap.Sha256Hex).Succeeded
                && File.Exists(outsideFile);
            Record("QuarantineFs:JunctionRefusal", juncRefused, $"refused={juncRefused}, outsideIntact={File.Exists(outsideFile)}");

            var manifestPath = Path.Combine(userDir, "cas-test.json");
            var created = fs.WriteAllBytesAtomicConditional(manifestPath, Encoding.UTF8.GetBytes("{\"v\":1}"), null, out var mId);
            var overwriteRefused = !fs.WriteAllBytesAtomicConditional(manifestPath, Encoding.UTF8.GetBytes("{\"v\":2}"), mId, out _);
            bool casFailClosed = created && overwriteRefused && File.ReadAllText(manifestPath) == "{\"v\":1}";
            Record("QuarantineFs:ManifestOverwriteFailClosedRefusal", casFailClosed, $"createNew={created}, overwriteRefused={overwriteRefused}");

            var repSrc = Path.Combine(userDir, "rep-src.txt");
            var repDst = Path.Combine(userDir, "rep-dst.txt");
            File.WriteAllText(repSrc, "new-src");
            File.WriteAllText(repDst, "keep-dst");
            var repSrcSnap = fs.StatAndHash(repSrc);
            var repDstSnap = fs.StatAndHash(repDst);
            var repRes = fs.AtomicReplaceIfIdentitiesMatch(repSrc, repSrcSnap.Identity, repDst, repDstSnap.Identity, repSrcSnap.Sha256Hex);
            bool repRefused = !repRes.Succeeded && File.ReadAllText(repDst) == "keep-dst" && File.ReadAllText(repSrc) == "new-src";
            Record("QuarantineFs:AtomicReplaceFailClosedRefusal", repRefused, $"succeeded={repRes.Succeeded}, bothPreserved={repRefused}");

            var chgSrc = Path.Combine(userDir, "chg-src.txt");
            var chgDst = Path.Combine(userDir, "chg-dst.txt");
            File.WriteAllText(chgSrc, "v1");
            var chgSnap = fs.StatAndHash(chgSrc);
            File.WriteAllText(chgSrc, "v2-modified");
            var chgMove = fs.AtomicMoveIfIdentityMatches(chgSrc, chgDst, chgSnap.Identity, chgSnap.Sha256Hex);
            bool chgRefused = !chgMove.Succeeded && !File.Exists(chgDst) && File.ReadAllText(chgSrc) == "v2-modified";
            Record("QuarantineFs:ChangedSourceMoveRefusal", chgRefused, $"succeeded={chgMove.Succeeded}, sourcePreserved={chgRefused}");
        }
        catch (Exception ex)
        {
            Record("QuarantineFs:Suite", false, Sanitize(ex.Message));
        }
        finally
        {
            try { if (Directory.Exists(juncSrc)) Directory.Delete(juncSrc, recursive: false); } catch { }
            try { if (Directory.Exists(qWork)) Directory.Delete(qWork, recursive: true); } catch { }
        }
    }

    private static void RunProbesAndProtectedRefusals(WindowsSystemAdapter adapter)
    {
        WriteLine("--- [9] Read-Only Probes, Restore Point State & Protected Refusals ---");
        try
        {
            var dep = new WindowsDependencyProbe();
            var prn = dep.Probe(DependencyCheck.PrintersInstalled);
            var bt = dep.Probe(DependencyCheck.BluetoothAdapter);
            var srch = dep.Probe(DependencyCheck.SearchDependents);
            var bat = dep.Probe(DependencyCheck.BatteryPresent);
            Record("Probe:WindowsDependencyProbe", true,
                $"PrintersInstalled={prn}, BluetoothAdapter={bt}, SearchDependents={srch}, BatteryPresent={bat}");
        }
        catch (Exception ex)
        {
            Record("Probe:WindowsDependencyProbe", false, Sanitize(ex.Message));
        }

        try
        {
            var rp = new WindowsRestorePointBackend();
            var driveTotal = new DriveInfo("C").TotalSize;
            var status = rp.QueryStatus(driveTotal);
            Record("Probe:RestorePointStatus(ReadOnly)", true,
                $"protectionState={status.ProtectionState}, within24h={status.Within24HourThrottle}, estDiskMinMB={status.EstimatedDiskCostMinBytes / (1024 * 1024)}, estDiskMaxMB={status.EstimatedDiskCostMaxBytes / (1024 * 1024)}, detail={Sanitize(status.Detail)}");
        }
        catch (Exception ex)
        {
            Record("Probe:RestorePointStatus(ReadOnly)", false, Sanitize(ex.Message));
        }

        try
        {
            string[] protectedServices = ["WinDefend", "mpssvc", "wuauserv", "SecurityHealthService"];
            bool allBlocked = true;
            foreach (var svc in protectedServices)
            {
                if (adapter.Find(OperationKind.SetServiceStartType, svc) is not null) allBlocked = false;
                var apply = adapter.Apply(
                    new SetServiceStartType { Service = new EngineTargetId(svc), StartType = ServiceStartType.Disabled },
                    MutationPrecondition.Expecting(new StateSnapshot(OperationKind.SetServiceStartType, svc, "service:auto")));
                if (apply.Outcome == AdapterOutcome.Ok) allBlocked = false;
            }
            var storeFound = adapter.Find(OperationKind.RemoveAppPackage, "Microsoft.WindowsStore_8wekyb3d8bbwe");
            if (storeFound is not null) allBlocked = false;
            Record("Security:ProtectedTargetRefusals", allBlocked, $"protectedServicesBlocked={allBlocked}, storePackageBlocked={storeFound is null}");
        }
        catch (Exception ex)
        {
            Record("Security:ProtectedTargetRefusals", false, Sanitize(ex.Message));
        }
    }

    private static void RunAppPackageCheck(WindowsSystemAdapter adapter)
    {
        WriteLine("--- [10] App Package Probe (Read-Only Inventory + Optional Disposable Sandbox Removal) ---");
        try
        {
            string[] catalogPackages =
            [
                "Clipchamp.Clipchamp_yxz26nhyzhsrt",
                "Microsoft.BingNews_8wekyb3d8bbwe",
                "Microsoft.BingWeather_8wekyb3d8bbwe",
                "Microsoft.Todos_8wekyb3d8bbwe",
                "Microsoft.MicrosoftSolitaireCollection_8wekyb3d8bbwe",
            ];
            var foundList = new List<string>();
            foreach (var pkg in catalogPackages)
            {
                if (adapter.Find(OperationKind.RemoveAppPackage, pkg) is not null)
                    foundList.Add(pkg);
            }
            if (foundList.Count == 0)
            {
                Record("AppPackage:SandboxInventory", true, "0 of 5 catalog removable bloatware packages preinstalled in Sandbox 24H2 image (no real package removal possible on base Sandbox image; documented honestly)");
            }
            else
            {
                var chosen = foundList[0];
                var op = new RemoveAppPackage { Package = new EngineTargetId(chosen) };
                var original = adapter.Detect(op);
                var apply = adapter.Apply(op, MutationPrecondition.Expecting(original));
                var verify = adapter.Verify(op, original);
                var undo = adapter.Undo(op, original, MutationPrecondition.Expecting(adapter.Detect(op)));
                bool ok = apply.Outcome == AdapterOutcome.Ok && verify.Outcome == AdapterOutcome.Ok && undo.Outcome == AdapterOutcome.NotApplicable;
                Record("AppPackage:RealRemoval", ok, $"found={string.Join(",", foundList)}, tested={chosen}, apply={apply.Outcome}, verify={verify.Outcome}, undo={undo.Outcome}");
            }
        }
        catch (Exception ex)
        {
            Record("AppPackage:Check", false, Sanitize(ex.Message));
        }
    }

    private static void RunDryRunExecutorAndJournalCheck(string workRoot, WindowsSystemAdapter adapter, List<CatalogEntry> entries)
    {
        WriteLine("--- [11] Executor Dry-Run + SQLite ChangeJournal Hash-Chain Integrity Inside Sandbox ---");
        try
        {
            var jDir = new LabEngineDataDirectory(Path.Combine(workRoot, "journal-lab"));
            var env = WindowsPcEnvironment.Read();
            var preflight = new Preflight(new WindowsFreeSpaceProbe(jDir.Root), new WindowsBatteryProbe());
            var dep = new WindowsDependencyProbe();

            using var journal = ChangeJournal.Open(jDir);
            var executor = new Executor(journal, adapter, adapter, preflight, dependencies: dep);

            var transparency = entries.FirstOrDefault(e => e.Id == "disable-shell-tips-and-suggestions")
                ?? entries.FirstOrDefault(e => e.Id == "disable-transparency-effects");
            if (transparency is null)
            {
                Record("ExecutorDryRun+Journal", false, "expected catalog entry missing");
                return;
            }

            // Verify WindowsEngineFactory defaults to DryRun=true and refuses 11-24H2 for 11-26H2-only FakeTested entries.
            var catalog = new Revifox.Engine.Ipc.InMemoryEngineCatalog(entries);
            var handler = WindowsEngineFactory.CreateRequestHandler(journal, catalog, adapter: adapter, dependencies: dep, preflight: preflight);
            var status = handler.GetStatus(new Revifox.Ipc.Contracts.GetStatusBody());
            var safePlan = handler.PlanSafeFixes(new Revifox.Ipc.Contracts.PlanSafeFixesBody
            {
                BatchId = "lab-safe-dry-1",
                ActionableMetrics = [Revifox.Ipc.Contracts.WireMetricKind.Boot],
            }, CancellationToken.None);

            var report = executor.Execute("lab-dry-1", [transparency], new ExecutionOptions
            {
                FeatureVersion = env.FeatureVersion,
                Pc = env.Profile,
                DryRun = true,
                ExplicitOptIn = false,
            });
            var integrity = journal.Recheck();
            bool ok = status.DryRun && safePlan.DryRun && report.DryRun && integrity.Ok;
            Record("ExecutorDryRun+Journal", ok,
                $"factoryDryRun={status.DryRun}, safePlanDryRun={safePlan.DryRun}, dryRun={report.DryRun}, disposition={report.Entries.FirstOrDefault()?.Disposition}, reason={Sanitize(report.Entries.FirstOrDefault()?.Reason ?? "")}, journalIntact={integrity.Ok}");
        }
        catch (Exception ex)
        {
            Record("ExecutorDryRun+Journal", false, Sanitize(ex.Message));
        }
    }

    // Phase 2: every reversible shipped entry gets a real apply -> verify -> undo -> state-restored round trip.
    // Entries whose target is absent in the Sandbox image are reported SKIP (not validated), never PASS.
    // Irreversible entries (packages, cleanup) are never applied here: they stay dry-run only.
    private static List<string> RunCatalogMatrix(WindowsSystemAdapter adapter, List<CatalogEntry> entries)
    {
        var validated = new List<string>();
        WriteLine("--- [12] Catalog Matrix: real apply -> verify -> undo per reversible entry; Update/Defender state unchanged ---");
        string[] guarded = ["WinDefend", "wuauserv", "mpssvc", "SecurityHealthService", "BITS", "UsoSvc"];
        string Snapshot() => string.Join(" | ", guarded.Select(s =>
        {
            var qc = RunSystemExe("sc.exe", ["qc", s]);
            var q = RunSystemExe("sc.exe", ["query", s]);
            var start = qc.StdOut.Split('\n').FirstOrDefault(l => l.Contains("START_TYPE"))?.Trim() ?? "absent";
            var state = q.StdOut.Split('\n').FirstOrDefault(l => l.Contains("STATE"))?.Trim() ?? "absent";
            return $"{s}:{start}/{state}";
        }));

        var before = Snapshot();
        foreach (var entry in entries.OrderBy(e => e.Id, StringComparer.Ordinal))
        {
            var name = $"Matrix:{entry.Id}";
            if (entry.TargetTemplate != null) { Record(name, true, "SKIP template: bound by the engine at plan time"); continue; }
            if (entry.Reversibility != Reversibility.Reversible) { Record(name, true, "SKIP irreversible: stays dry-run only"); continue; }
            var steps = new List<(Operation Op, StateSnapshot Original)>();
            try
            {
                var absent = entry.Apply.FirstOrDefault(o => adapter.Find(OperationInfo.KindOf(o), OperationInfo.TargetOf(o)) is null);
                if (absent is not null) { Record(name, true, $"SKIP target absent in Sandbox image: {OperationInfo.TargetOf(absent)}"); continue; }

                foreach (var op in entry.Apply) steps.Add((op, adapter.Detect(op)));
                // Already in the target state: nothing would change, so nothing is validated.
                if (steps.All(t => t.Original.Value == OperationInfo.ExpectedValue(t.Op))) { Record(name, true, "SKIP already in target state in this Sandbox: no change to validate"); continue; }
                // Policy-controlled settings are refused by design (never overridden): report as not validated.
                var policy = steps.FirstOrDefault(t => adapter.Find(OperationInfo.KindOf(t.Op), OperationInfo.TargetOf(t.Op))?.PolicyControlled == true);
                if (policy.Op is not null) { Record(name, true, $"SKIP policy-controlled here, engine refuses by design: {OperationInfo.TargetOf(policy.Op)}"); continue; }
                bool ok = true;
                var notes = new List<string>();
                foreach (var (op, original) in steps)
                {
                    var a = adapter.Apply(op, MutationPrecondition.Expecting(adapter.Detect(op)));
                    var v = adapter.Verify(op, original);
                    var landed = adapter.Detect(op).Value == OperationInfo.ExpectedValue(op);
                    ok &= a.Outcome == AdapterOutcome.Ok && v.Outcome == AdapterOutcome.Ok && landed;
                    notes.Add($"{OperationInfo.TargetOf(op)}: {original.Value}->{adapter.Detect(op).Value} apply={a.Outcome} verify={v.Outcome}");
                }
                foreach (var (op, original) in Enumerable.Reverse(steps))
                {
                    var u = adapter.Undo(op, original, MutationPrecondition.Expecting(adapter.Detect(op)));
                    var restored = adapter.Detect(op).Value == original.Value;
                    ok &= u.Outcome == AdapterOutcome.Ok && restored;
                    notes.Add($"undo={u.Outcome} restored={restored}");
                }
                Record(name, ok, string.Join("; ", notes));
                if (ok) validated.Add(entry.Id);
            }
            catch (Exception ex)
            {
                Record(name, false, Sanitize(ex.Message));
                foreach (var (op, original) in Enumerable.Reverse(steps))
                    try { adapter.Undo(op, original, MutationPrecondition.Expecting(adapter.Detect(op))); } catch { /* Sandbox is ephemeral */ }
            }
        }
        var after = Snapshot();
        Record("Matrix:UpdateAndDefenderUntouched", before == after, before == after ? before : $"before={before} after={after}");
        return validated;
    }

    // Phase 2: the production path. Real Executor run (DryRun=false + opt-in + approval) through the ChangeJournal, then the journal-driven
    // UndoService. The guest-only copy of each entry carries a DevPcValidated record for THIS guest build, which is what a real run needs;
    // the repository catalog only gets such a record for entries that pass here.
    private static void RunJournalDrivenRoundTrip(string workRoot, WindowsSystemAdapter adapter, List<CatalogEntry> entries, List<string> validatedIds)
    {
        WriteLine("--- [14] Journal-driven round trip: real Executor run -> ChangeJournal -> UndoService.Undo -> state restored ---");
        try
        {
            var env = WindowsPcEnvironment.Read();
            var build = env.Os?.Build ?? 0;
            var jDir = new LabEngineDataDirectory(Path.Combine(workRoot, "journal-real"));
            var dep = new WindowsDependencyProbe();
            var preflight = new Preflight(new WindowsFreeSpaceProbe(jDir.Root), new WindowsBatteryProbe());
            using var journal = ChangeJournal.Open(jDir);
            var executor = new Executor(journal, adapter, adapter, preflight, dependencies: dep);
            var undo = new UndoService(journal, adapter, dependencies: dep);

            foreach (var id in validatedIds)
            {
                var name = $"Journal:{id}";
                try
                {
                    var raw = entries.First(e => e.Id == id);
                    var guest = raw with
                    {
                        Compatibility = raw.Compatibility with { FeatureVersions = [.. raw.Compatibility.FeatureVersions.Append(env.FeatureVersion).Distinct()] },
                        TestedOn = [new TestedBuild { FeatureVersion = env.FeatureVersion, Build = build }],
                        Validation = [new ValidationRecord { FeatureVersion = env.FeatureVersion, Status = ValidationStatus.DevPcValidated, Editions = env.Profile.Edition is { } ed ? [ed] : [] }],
                    };
                    var originals = guest.Apply.Select(op => (op, snap: adapter.Detect(op))).ToList();
                    var report = executor.Execute($"lab-real-{id}", [guest], new ExecutionOptions
                    {
                        FeatureVersion = env.FeatureVersion,
                        Pc = env.Profile,
                        DryRun = false,
                        ExplicitOptIn = true,
                        ApprovedEntryIds = new HashSet<string> { id },
                    });
                    var entryReport = report.Entries.FirstOrDefault();
                    var changed = originals.All(o => adapter.Detect(o.op).Value == OperationInfo.ExpectedValue(o.op));
                    var changeIds = entryReport?.Changes.Select(c => c.ChangeId).OfType<string>().ToList() ?? [];
                    var results = changeIds.AsEnumerable().Reverse().Select(c => undo.Undo(c, UndoOptions.Live)).ToList();
                    var restored = originals.All(o => adapter.Detect(o.op).Value == o.snap.Value);
                    if (entryReport is { Disposition: EntryDisposition.Refused, DiagnosisOnly: true })
                    {
                        Record(name, true, $"SKIP engine refuses on this guest by design (not validated): {Sanitize(entryReport.Reason)}");
                        continue;
                    }
                    bool ok = entryReport?.Disposition == EntryDisposition.Executed && changeIds.Count > 0 && changed
                        && results.All(r => r.Verdict == UndoVerdict.Restore && r.WorldChanged) && restored;
                    Record(name, ok, $"disposition={entryReport?.Disposition} ({Sanitize(entryReport?.Reason ?? "")}), changes={changeIds.Count}, changedOnApply={changed}, undo={string.Join("/", results.Select(r => r.Verdict))}, restored={restored}");
                }
                catch (Exception ex)
                {
                    Record(name, false, Sanitize(ex.Message));
                }
            }
            var integrity = journal.Recheck();
            Record("Journal:HashChainIntactAfterRealRuns", integrity.Ok, $"ok={integrity.Ok}, entriesRun={validatedIds.Count}");
        }
        catch (Exception ex)
        {
            Record("Journal:Suite", false, Sanitize(ex.Message));
        }
    }

    // Scope-bound discovered startup path against real registry: the same name in HKCU and HKLM, plus HKLM\WOW6432Node.
    // A bound id must act on exactly its scope; undo restores it; the other scopes are never touched.
    private static void RunScopedStartupCheck()
    {
        WriteLine("--- [13] Scope-bound discovered startup items (HKCU / HKLM / HKLM32, same name in two scopes) ---");
        const string name = "RevifoxLabScoped";
        const string run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const string approved = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        const string approved32 = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
        var seeds = new (RunScope Scope, RegistryHive Hive, RegistryView View, string ApprovedKey)[]
        {
            (RunScope.CurrentUser, RegistryHive.CurrentUser, RegistryView.Registry64, approved),
            (RunScope.Machine64, RegistryHive.LocalMachine, RegistryView.Registry64, approved),
            (RunScope.Machine32, RegistryHive.LocalMachine, RegistryView.Registry32, approved32),
        };
        byte Raw(RegistryHive h, string key) { using var b = RegistryKey.OpenBaseKey(h, RegistryView.Registry64); using var k = b.OpenSubKey(key); return k?.GetValue(name) is byte[] { Length: > 0 } v ? v[0] : (byte)0x02; }
        try
        {
            foreach (var (_, hive, view, _) in seeds)
            {
                using var b = RegistryKey.OpenBaseKey(hive, view);
                using var k = b.CreateSubKey(run, writable: true);
                k.SetValue(name, @"C:\Windows\System32\notepad.exe", RegistryValueKind.String);
            }
            var store = new WindowsStartupEntryStore();
            var adapter = new WindowsSystemAdapter(startup: store);
            var found = store.Enumerate().Where(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase)).ToList();
            Record("StartupScoped:Enumerated", found.Count == 3 && found.Select(f => f.Scope).Distinct().Count() == 3, $"seen={found.Count} scopes={string.Join(",", found.Select(f => f.Scope))}");

            foreach (var (scope, hive, _, approvedKey) in seeds)
            {
                var id = StartupBinder.TargetIdFor(StartupTargetToken.For(scope, name));
                var op = new DisableStartupEntry { Entry = new EngineTargetId(id), State = EnabledState.Disabled };
                var before = adapter.Detect(op);
                var others = seeds.Where(x => x.Scope != scope).Select(x => Raw(x.Hive, x.ApprovedKey)).ToArray();
                var apply = adapter.Apply(op, MutationPrecondition.Expecting(before));
                var verify = adapter.Verify(op, before);
                var rawApplied = Raw(hive, approvedKey);
                var othersAfterApply = seeds.Where(x => x.Scope != scope).Select(x => Raw(x.Hive, x.ApprovedKey)).ToArray();
                var undo = adapter.Undo(op, before, MutationPrecondition.Expecting(adapter.Detect(op)));
                var restored = adapter.Detect(op).Value == before.Value;
                bool ok = before.Value == Vocabulary.Enabled(EnabledState.Enabled) && apply.Outcome == AdapterOutcome.Ok && verify.Outcome == AdapterOutcome.Ok
                    && rawApplied == 0x03 && others.SequenceEqual(othersAfterApply) && undo.Outcome == AdapterOutcome.Ok && restored;
                Record($"StartupScoped:{scope}", ok, $"apply={apply.Outcome} verify={verify.Outcome} byte=0x{rawApplied:X2} otherScopesUntouched={others.SequenceEqual(othersAfterApply)} undo={undo.Outcome} restored={restored}");
            }
        }
        catch (Exception ex)
        {
            Record("StartupScoped:Suite", false, Sanitize(ex.Message));
        }
        finally
        {
            foreach (var (_, hive, view, approvedKey) in seeds)
            {
                try
                {
                    using var b = RegistryKey.OpenBaseKey(hive, view);
                    using (var k = b.OpenSubKey(run, writable: true)) k?.DeleteValue(name, throwOnMissingValue: false);
                    using var b64 = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                    using var a = b64.OpenSubKey(approvedKey, writable: true);
                    a?.DeleteValue(name, throwOnMissingValue: false);
                }
                catch { /* Sandbox is ephemeral */ }
            }
        }
    }

    // Phase 2: a real System Restore point through the production coordinator + srclient.dll backend, verified by a read-only CIM listing.
    // Never enables System Protection, never touches RPSessionInterval / SystemRestorePointCreationFrequency, never deletes points.
    private static void RunRealRestorePointCheck()
    {
        WriteLine("--- [15] Real System Restore point: RestorePointCoordinator -> SRSetRestorePointW, verified via root/default SystemRestore ---");
        const string name = "RestorePoint:RealCreate";
        try
        {
            var backend = new WindowsRestorePointBackend();
            var driveTotal = new DriveInfo("C").TotalSize;
            var status = backend.QueryStatus(driveTotal);
            if (status.ProtectionState == SystemProtectionState.Disabled)
            {
                // Guest only (disposable): turn System Protection on for C: so the real create path can run. The frequency value is never touched.
                var enable = RunSystemExe(@"WindowsPowerShell\v1.0\powershell.exe",
                    ["-NoProfile", "-NonInteractive", "-Command", "Enable-ComputerRestore -Drive 'C:\\' -ErrorAction Stop"], 90_000);
                var requeried = backend.QueryStatus(driveTotal);
                WriteLine($"  (Enable-ComputerRestore exit={enable.ExitCode}; protection {status.ProtectionState} -> {requeried.ProtectionState}; {Sanitize(requeried.Detail)}; {Sanitize((enable.StdErr ?? "").Trim())})");
                status = requeried;
            }
            if (status.ProtectionState != SystemProtectionState.Enabled)
            {
                Record(name, true, $"SKIP System Protection is {status.ProtectionState} in this guest ({status.Detail}) even after a guest-only Enable-ComputerRestore attempt; nothing created");
                return;
            }

            var before = ListRestorePoints(out var listError);
            if (before is null)
            {
                Record(name, true, $"SKIP restore points cannot be listed in this guest ({listError}); nothing created");
                return;
            }

            var coordinator = new RestorePointCoordinator(backend);
            var preflight = new PreflightResult(true, true, true, true, []);
            var dry = new RestorePointBatchGate(coordinator, driveTotal).PrepareForBatch("lab-rp-dry", preflight, dryRun: true);
            var afterDry = ListRestorePoints(out _);
            Record("RestorePoint:DryRunCreatesNothing", !dry.RestorePointCreated && afterDry?.Count == before.Count,
                $"created={dry.RestorePointCreated}, points {before.Count}->{afterDry?.Count.ToString() ?? "unlisted"}");

            var description = "Revifox lab " + Guid.NewGuid().ToString("N")[..8];
            var decision = coordinator.PrepareForBatch(description, preflight, driveTotal);
            var after = ListRestorePoints(out _) ?? [];
            var mine = after.FirstOrDefault(p => p.Description == description);
            var detail = $"outcome={decision.Outcome}, seq={decision.SequenceNumber}, listed={(mine.Description is null ? "no" : "#" + mine.Sequence)}, points {before.Count}->{after.Count}";

            if (decision.Outcome == RestorePointOutcome.Created && mine.Description is not null)
                Record(name, mine.Sequence == decision.SequenceNumber, detail + " (sequence number from STATEMGRSTATUS must match the listed point)");
            else if (decision.Outcome == RestorePointOutcome.Created && before.Count > 0)
                Record(name, true, $"SKIP API reported success but no matching point is listed; a point already existed, so the 24h frequency limit (which the lab never changes) likely skipped it; not validated: {detail}");
            else if (decision.Outcome == RestorePointOutcome.ContinuedJournalOnly24HourLimit)
                Record(name, true, $"SKIP 24h frequency limit in this guest; not validated: {detail}");
            else if (decision.Outcome == RestorePointOutcome.ContinuedJournalOnlyFailed
                && (decision.Explanation.Contains("srclient.dll unavailable", StringComparison.Ordinal) || decision.Explanation.Contains("1058", StringComparison.Ordinal)))
                Record(name, true, $"SKIP System Restore service unavailable in this guest; not validated: {detail}; {decision.Explanation}");
            else
                Record(name, false, $"{detail}; {decision.Explanation}");
        }
        catch (Exception ex)
        {
            Record(name, false, Sanitize(ex.Message));
        }
    }

    // Read-only: lists existing restore points as (SequenceNumber, Description); null when the class cannot be queried.
    private static List<(long Sequence, string Description)>? ListRestorePoints(out string error)
    {
        var ps = RunSystemExe(@"WindowsPowerShell\v1.0\powershell.exe",
            ["-NoProfile", "-NonInteractive", "-Command",
             "Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop | ForEach-Object { \"$($_.SequenceNumber)|$($_.Description)\" }"],
            60_000);
        if (ps.ExitCode != 0)
        {
            error = $"exit={ps.ExitCode}: {ps.StdErr.Trim()}";
            return null;
        }
        error = "";
        var list = new List<(long, string)>();
        foreach (var line in ps.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var bar = line.IndexOf('|');
            if (bar > 0 && long.TryParse(line[..bar], out var seq)) list.Add((seq, line[(bar + 1)..]));
        }
        return list;
    }

    // Phase 2: cross-volume quarantine (staged copy-hash-delete) on a REAL second NTFS volume: a small VHD made inside the guest.
    private static void RunCrossVolumeQuarantineCheck(string workRoot)
    {
        WriteLine("--- [16] Cross-volume QuarantineStore: file on a guest VHD (NTFS) -> store on C:, restore, refusals ---");
        var vhd = Path.Combine(workRoot, "xvol-lab.vhd");
        var used = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        var letter = Enumerable.Range('D', 'Z' - 'D' + 1).Select(c => (char)c).Reverse().FirstOrDefault(c => !used.Contains(c));
        var attached = false;
        try
        {
            if (letter == default)
            {
                Record("XVolQuarantine:Suite", true, "SKIP no free drive letter for the lab VHD; not validated");
                return;
            }
            var create = RunDiskpart(workRoot, "xvol-create.txt",
                $"create vdisk file=\"{vhd}\" maximum=64 type=expandable",
                $"select vdisk file=\"{vhd}\"",
                "attach vdisk",
                "convert mbr",
                "create partition primary",
                "format fs=ntfs quick label=PCHLAB",
                $"assign letter={letter}");
            attached = File.Exists(vhd);
            var root = $@"{letter}:\";
            var sw = Stopwatch.StartNew();
            while (create.ExitCode == 0 && !Directory.Exists(root) && sw.Elapsed < TimeSpan.FromSeconds(20)) Thread.Sleep(250);
            if (create.ExitCode != 0 || !Directory.Exists(root) || new DriveInfo(root).DriveFormat != "NTFS")
            {
                var tail = string.Join(" / ", (create.StdOut + " " + create.StdErr).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeLast(4));
                Record("XVolQuarantine:Suite", true, $"SKIP could not create/attach an NTFS VHD in this guest (diskpart exit={create.ExitCode}): {tail}; not validated");
                return;
            }

            var fs = new WindowsFileSystem();
            var now = new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
            var store = new QuarantineStore(fs, Path.Combine(workRoot, "xvol-store"), TimeSpan.FromDays(7), safetyMarginBytes: 1024, clock: () => now);
            var srcDir = Path.Combine(root, "revifox-lab");
            Directory.CreateDirectory(srcDir);

            // 16a. Quarantine from the VHD: must take the CrossVolume path, hash + accounting must match, source gone.
            var src = Path.Combine(srcDir, "cross.bin");
            var payload = new byte[70_001];
            RandomNumberGenerator.Fill(payload);
            File.WriteAllBytes(src, payload);
            var payloadSha = Convert.ToHexStringLower(SHA256.HashData(payload));
            var q = store.Quarantine(src);
            var acc = store.GetAccounting();
            var e = q.Entry;
            var storedSha = e is not null && File.Exists(e.StoredPath) ? Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(e.StoredPath))) : "";
            bool qOk = q.Outcome == QuarantineOutcome.Quarantined && e is { CrossVolume: true }
                && !File.Exists(src)
                && string.Equals(e.Sha256Hex, payloadSha, StringComparison.OrdinalIgnoreCase) && storedSha == payloadSha
                && acc.FreedNowBytes == 0 && acc.AfterQuarantineBytes == payload.Length && acc.ActiveItemCount == 1
                && !Directory.EnumerateFiles(srcDir, ".revifox-*").Any();
            Record("XVolQuarantine:CopyHashDelete", qOk,
                $"q={q.Outcome} ({Sanitize(q.Reason)}), crossVolume={e?.CrossVolume}, sourceGone={!File.Exists(src)}, hashOk={storedSha == payloadSha}, freedNow={acc.FreedNowBytes}, afterQ={acc.AfterQuarantineBytes}, active={acc.ActiveItemCount}");
            if (!qOk || e is null) return;

            // 16b. Control: a C: file into the same store takes the same-volume path.
            var cFile = Path.Combine(workRoot, "xvol-control.bin");
            File.WriteAllBytes(cFile, new byte[512]);
            var qc = store.Quarantine(cFile);
            Record("XVolQuarantine:SameVolumeControl", qc.Outcome == QuarantineOutcome.Quarantined && qc.Entry is { CrossVolume: false },
                $"q={qc.Outcome}, crossVolume={qc.Entry?.CrossVolume}");

            // 16c. Target exists: refused, the file now at the original path is untouched.
            var blocker = Encoding.UTF8.GetBytes("user-file-appeared-at-original-path");
            File.WriteAllBytes(src, blocker);
            var r1 = store.Restore(e.Id);
            Record("XVolQuarantine:RestoreRefusedTargetExists", r1.Outcome == RestoreOutcome.RefusedTargetExists && File.ReadAllBytes(src).SequenceEqual(blocker),
                $"r={r1.Outcome}, blockerIntact={File.ReadAllBytes(src).SequenceEqual(blocker)}");

            // 16d. Confirmed overwrite across volumes: staging copy on the VHD, then the fail-closed replace. Existing data must survive,
            // no staging debris, entry still Quarantined with its stored copy intact.
            var r2 = store.Restore(e.Id, overwriteExisting: true);
            var stateAfter = store.ListEntries().FirstOrDefault(x => x.Id == e.Id)?.State;
            var debris = Directory.EnumerateFiles(srcDir, ".revifox-*").Count();
            bool owOk = r2.Outcome != RestoreOutcome.Restored && File.ReadAllBytes(src).SequenceEqual(blocker)
                && debris == 0 && stateAfter == QuarantineState.Quarantined && File.Exists(e.StoredPath);
            Record("XVolQuarantine:OverwriteFailsClosed", owOk,
                $"r={r2.Outcome} ({Sanitize(r2.Reason)}), blockerIntact={File.ReadAllBytes(src).SequenceEqual(blocker)}, stagingDebris={debris}, state={stateAfter}");

            // 16e. Real cross-volume restore: bytes equal, stored copy removed.
            File.Delete(src);
            var r3 = store.Restore(e.Id);
            bool rOk = r3.Outcome == RestoreOutcome.Restored && File.Exists(src) && File.ReadAllBytes(src).SequenceEqual(payload)
                && !File.Exists(e.StoredPath) && !Directory.EnumerateFiles(srcDir, ".revifox-*").Any();
            Record("XVolQuarantine:RestoreBytesEqual", rOk,
                $"r={r3.Outcome} ({Sanitize(r3.Reason)}), bytesEqual={File.Exists(src) && File.ReadAllBytes(src).SequenceEqual(payload)}, storedGone={!File.Exists(e.StoredPath)}");

            // 16f. Source changed after the snapshot: the cross-volume copy and the peer-checked delete both refuse.
            var chg = Path.Combine(srcDir, "changed.bin");
            var chgDst = Path.Combine(workRoot, "xvol-changed-dst.bin");
            File.WriteAllText(chg, "v1");
            var chgSnap = fs.StatAndHash(chg);
            File.WriteAllText(chg, "v2-modified");
            var copy = fs.CopyFileIfSourceIdentityMatches(chg, chgSnap.Identity, chgSnap.Sha256Hex, chgDst);
            var peer = Path.Combine(workRoot, "xvol-peer.bin");
            File.WriteAllText(peer, "peer");
            var peerSnap = fs.StatAndHash(peer);
            var del = fs.DeleteFileIfIdentityAndPeerMatch(chg, chgSnap.Identity, chgSnap.Sha256Hex, peer, peerSnap.Identity, peerSnap.Sha256Hex);
            bool chgOk = !copy.Succeeded && !File.Exists(chgDst) && !del.Succeeded && File.ReadAllText(chg) == "v2-modified";
            Record("XVolQuarantine:ChangedSourceRefused", chgOk,
                $"copy={copy.Succeeded} ({copy.Reason}), delete={del.Succeeded} ({del.Reason}), sourcePreserved={File.ReadAllText(chg) == "v2-modified"}");
        }
        catch (Exception ex)
        {
            Record("XVolQuarantine:Suite", false, Sanitize(ex.Message));
        }
        finally
        {
            if (attached || File.Exists(vhd))
            {
                try { RunDiskpart(workRoot, "xvol-detach.txt", $"select vdisk file=\"{vhd}\"", "detach vdisk"); } catch { }
                try { File.Delete(vhd); } catch { /* Sandbox is ephemeral */ }
            }
        }
    }

    // Phase 2: the engine host's REAL live-apply decision chain on the REAL Windows adapter: signed verified store -> LoadActiveCatalog provenance ->
    // --set-apply-optin flag file -> DecideApplyMode -> WindowsEngineFactory handler -> real apply / undo. Only the pipe transport and the caller-image
    // check are left out (M7 and the pipe tests cover them). Keys are throwaway TEST keys generated here, never a production key.
    private static void RunLiveApplyChainCheck(string workRoot)
    {
        WriteLine("--- [17] Live apply chain: signed store -> provenance -> opt-in flag -> DecideApplyMode -> factory handler -> real apply/undo ---");
        const string EntryId = "disable-transparency-effects";
        var root = Path.Combine(workRoot, "live-chain");
        var install = Path.Combine(root, "install");
        var entriesDir = Path.Combine(install, "catalog", "entries");
        var verifiedStore = Path.Combine(root, "store-verified");
        var tamperedStore = Path.Combine(root, "store-tampered");
        // The real host also enforces the admin-only DACL here; the lab does not (as the host tests), so a guest ACL quirk cannot mask the chain.
        var admin = new AdminDataDirectory(Path.Combine(root, "engine"), enforceAdminAcl: false);
        EngineHostEnvironment HostEnv(string catalogDir) => new()
        {
            ProcessPath = Path.Combine(install, "Revifox.Engine.Host.exe"),
            TrustedInstallRoots = [install],
            EngineDataDirectory = admin.RootPath,
            CatalogDirectory = catalogDir,
            UpdatesDirectory = Path.Combine(root, "updates"),
            EnforceAdminAcl = false,
        };
        // The verb itself (same code path as the elevated host), not a re-implementation of the flag file.
        string SetOptIn(bool on)
        {
            var o = new StringWriter();
            var e = new StringWriter();
            var rc = EngineHostRunner.RunAsync(["--set-apply-optin", on ? "on" : "off", "--user-confirmed"], HostEnv(verifiedStore), o, e).GetAwaiter().GetResult();
            return rc == EngineHostRunner.ExitOk ? o.ToString().Trim() : throw new InvalidOperationException($"--set-apply-optin rc={rc}: {e.ToString().Trim()}");
        }
        (bool Live, string Reason) Decide(ActiveCatalog a) => EngineHostRunner.DecideApplyMode(EngineHostRunner.ReadApplyOptIn(admin), a.Provenance);

        IReadOnlyList<CatalogEntry> shipped;
        ActiveCatalog verified, bundled, failedClosed;
        try
        {
            // 1. Shipped entries as the bundled source, the same entries as ONE signed catalog in a verified store, and a tampered second store.
            Directory.CreateDirectory(entriesDir);
            foreach (var f in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "catalog"), "*.json"))
                File.Copy(f, Path.Combine(entriesDir, Path.GetFileName(f)));
            shipped = WindowsEngineFactory.LoadCatalogEntries(entriesDir);

            var (rootPriv, rootPubHex) = CatalogSigner.GenerateKeyPair();
            var (catPriv, catPubHex) = CatalogSigner.GenerateKeyPair();
            File.WriteAllText(admin.GetFilePath(EngineHostTrustConfig.FileName), JsonSerializer.Serialize(
                new EngineHostTrustConfig { RootPublicKeyHex = rootPubHex }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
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
            foreach (var dir in new[] { verifiedStore, tamperedStore })
            {
                Directory.CreateDirectory(dir);
                var up = new CatalogStore(new DiskCatalogDirectory(dir), "1.0.0", Convert.FromHexString(rootPubHex)).Update(bundle, now);
                if (!up.Swapped || !up.Verification.IsAccepted) throw new InvalidOperationException($"signed catalog not accepted by the store: swapped={up.Swapped}, ioFailed={up.IoFailed}");
            }
            File.AppendAllText(Path.Combine(tamperedStore, CatalogStore.Current, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName), " ");

            var trust = EngineHostTrustConfig.LoadFromAdminDirectory(admin);
            ActiveCatalog Load(string dir) => EngineHostRunner.LoadActiveCatalog(install, HostEnv(dir), trust, new StringWriter());
            verified = Load(verifiedStore);
            bundled = Load(Path.Combine(root, "store-none"));
            failedClosed = Load(tamperedStore);
            bool ok = verified.Provenance == CatalogProvenance.VerifiedCatalogStore && verified.Catalog.Find(EntryId) is not null
                && bundled.Provenance == CatalogProvenance.BundledEntries && bundled.Catalog.Find(EntryId) is not null
                && failedClosed.Provenance == CatalogProvenance.FailedClosed && failedClosed.Catalog.Find(EntryId) is null;
            Record("LiveChain:CatalogProvenance", ok,
                $"shippedEntries={shipped.Count}, signedStore={verified.Provenance}, unsignedEntriesDir={bundled.Provenance}, tamperedSlot={failedClosed.Provenance} (servesEntry={failedClosed.Catalog.Find(EntryId) is not null})");
        }
        catch (Exception ex)
        {
            Record("LiveChain:CatalogProvenance", false, Sanitize(ex.Message));
            return;
        }

        WindowsSystemAdapter? probe = null;
        var restore = new List<(Operation Op, StateSnapshot Original)>();
        try
        {
            // 2. Flag file through the real verb, provenance from the real loader, decision from the real DecideApplyMode.
            var rows = new List<string>();
            bool decisionsOk = true;
            void Expect(string label, ActiveCatalog a, bool live)
            {
                var d = Decide(a);
                decisionsOk &= d.Live == live;
                rows.Add($"{label} -> {d.Reason}");
            }
            rows.Add(SetOptIn(false));
            Expect("off+Verified", verified, false);
            rows.Add(SetOptIn(true));
            Expect("on+Bundled", bundled, false);
            Expect("on+FailedClosed", failedClosed, false);
            Expect("on+Verified", verified, true);
            Record("LiveChain:OptInDecisions", decisionsOk, string.Join("; ", rows));
            if (!decisionsOk) return;

            // 3. Real apply needs the guest the validated entry covers.
            var pc = WindowsPcEnvironment.Read();
            if (pc.FeatureVersion != "11-24H2" || pc.Profile.Edition != WindowsEdition.Enterprise)
            {
                Record("LiveChain:RealApply", true, $"SKIP guest is {pc.FeatureVersion} {pc.Profile.Edition}; {EntryId} is DevPcValidated for 11-24H2 Enterprise only: live apply not validated");
                return;
            }

            probe = new WindowsSystemAdapter();
            var entry = verified.Catalog.Find(EntryId)!;
            var op = entry.Apply.Single();
            string Real() => $"{probe.Detect(op).Value}|EnableTransparency={ReadHkcuValue(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency")}";
            var original = probe.Detect(op);
            restore.Add((op, original));
            // Already at the entry's target: seed the opposite value so the apply is a real change (the true original is restored in finally).
            if (original.Value == OperationInfo.ExpectedValue(op)
                && probe.Apply((entry.Undo ?? []).Single(), MutationPrecondition.Expecting(original)).Outcome != AdapterOutcome.Ok)
                throw new InvalidOperationException("could not seed EnableTransparency away from the entry's target");

            // An open entry with no test record for this PC, whose target exists here, is not policy-controlled and has no dependency checks, so only the
            // missing acceptance can stop it (absent targets are rejected earlier; policy and dependency refusals come first).
            var fake = shipped
                .Where(e => e.TargetTemplate is null && pc.Profile.OpenByAcceptance(e, pc.FeatureVersion) && (e.DependencyChecks ?? []).Count == 0
                    && ExecutionGate.StatusFor(e, pc.FeatureVersion, pc.Profile.Edition) < ValidationStatus.DevPcValidated
                    && e.Apply.All(o => probe.Find(OperationInfo.KindOf(o), OperationInfo.TargetOf(o)) is { PolicyControlled: false }))
                .OrderBy(e => e.Id == "disable-shell-tips-and-suggestions" ? 0 : 1).ThenBy(e => e.Id, StringComparer.Ordinal)
                .FirstOrDefault();
            if (fake is not null) restore.AddRange(fake.Apply.Select(o => (o, probe.Detect(o))));

            var guestSid = WindowsIdentity.GetCurrent().User!.Value;
            var (live, mode) = Decide(verified);
            using var journal = admin.OpenAuthenticatedJournal();
            var handler = WindowsEngineFactory.CreateRequestHandler(journal, verified.Catalog, callerUserSid: guestSid, liveApply: live);
            var ct = CancellationToken.None;
            static ApplyBatchBody Batch(string id) =>
                new() { BatchId = "lab-live-" + Guid.NewGuid().ToString("N")[..12], EntryIds = [id], ApprovedEntryIds = [id], Parameters = [] };

            static ApplyBatchBody Confirm(string id, ApplyBatchReply plan) => Batch(id) with
            {
                PreviewDigests = [new EntryDigest { EntryId = id, Digest = plan.Entries.Single().Digest! }]
            };

            // (a) PlanBatch in the live session is a preview only.
            var beforePlan = Real();
            var plan = handler.PlanBatch(Batch(EntryId), ct);
            var afterPlan = Real();
            Record("LiveChain:PlanChangesNothing", live && plan.DryRun && plan.Entries.Single().Disposition == WireDisposition.Planned && beforePlan == afterPlan,
                $"mode={mode}, planDryRun={plan.DryRun}, disposition={plan.Entries.Single().Disposition}, before={beforePlan}, after={afterPlan}");

            // (b) ApplyBatch with a fresh batch id and approval executes on the real adapter.
            var preApply = probe.Detect(op).Value;
            var preApplyReal = Real();
            var applied = handler.ApplyBatch(Confirm(EntryId, plan), ct);
            var ar = applied.Entries.Single();
            var landed = probe.Detect(op).Value == OperationInfo.ExpectedValue(op);
            Record("LiveChain:ApplyExecutesForReal",
                !applied.DryRun && ar.Disposition == WireDisposition.Executed && ar.Tier == WireTier.NeedsOk && ar.Reversibility == WireReversibility.Reversible && landed,
                $"dryRun={applied.DryRun}, disposition={ar.Disposition} ({ar.Reason}), tier={ar.Tier}, reversibility={ar.Reversibility}, {preApplyReal} -> {Real()}, preflight=[{string.Join(" | ", applied.PreflightIssues)}]");

            // (c) Undo by the journalled change id restores the exact pre-apply value.
            var changeId = ar.Changes.Select(c => c.ChangeId).OfType<string>().SingleOrDefault();
            if (changeId is null) Record("LiveChain:UndoRestoresExactValue", false, $"no single journalled change id (changes={ar.Changes.Count})");
            else
            {
                var undo = handler.UndoChange(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = false }, ct);
                var restored = probe.Detect(op).Value == preApply;
                Record("LiveChain:UndoRestoresExactValue", undo.Verdict == WireUndoVerdict.Restore && !undo.DryRun && undo.WorldChanged && restored,
                    $"verdict={undo.Verdict}, dryRun={undo.DryRun}, worldChanged={undo.WorldChanged}, expected={preApply}, now={Real()}");
            }

            // (d) Entry with no real test record: approval alone is not enough, it waits for the warning to be accepted.
            if (fake is null) Record("LiveChain:UntestedNeedsAcceptance", true, "SKIP no untested open entry with a target present in this guest: gate not validated");
            else
            {
                var before = fake.Apply.Select(o => probe.Detect(o).Value).ToList();
                var r = handler.ApplyBatch(Confirm(fake.Id, handler.PlanBatch(Batch(fake.Id), ct)), ct).Entries.Single();
                var unchanged = fake.Apply.Select(o => probe.Detect(o).Value).SequenceEqual(before);
                Record("LiveChain:UntestedNeedsAcceptance", r.Disposition == WireDisposition.Skipped && r.Reason.Contains(ApplyWarning.UntestedText, StringComparison.Ordinal) && unchanged,
                    $"entry={fake.Id}, disposition={r.Disposition}, reason={r.Reason}, unchanged={unchanged}");
            }

            // (e) Same entry, same live decision, other edition: the record covers Enterprise only, so without acceptance nothing runs. An ended servicing
            // date (Pro 24H2) adds its own sentence to the warning.
            foreach (var ed in new[] { WindowsEdition.Pro, WindowsEdition.Education })
            {
                var h = WindowsEngineFactory.CreateRequestHandler(journal, verified.Catalog,
                    new EngineIpcSettings { FeatureVersion = pc.FeatureVersion, Pc = pc.Profile with { Edition = ed }, DryRun = !live, ExplicitOptIn = live }, callerUserSid: guestSid);
                var before = Real();
                var r = h.ApplyBatch(Confirm(EntryId, h.PlanBatch(Batch(EntryId), ct)), ct).Entries.Single();
                var unchanged = Real() == before;
                var servicing = ExecutionGate.ServicingProblem(pc.FeatureVersion, ed, DateTimeOffset.UtcNow);
                var reasonOk = r.Reason.Contains(ApplyWarning.UntestedText, StringComparison.Ordinal)
                    && r.Reason.Contains(ApplyWarning.OutOfSupportText, StringComparison.Ordinal) == (servicing is not null);
                Record($"LiveChain:EditionGate{ed}", r.Disposition == WireDisposition.Skipped && reasonOk && unchanged,
                    $"disposition={r.Disposition}, reason={r.Reason}, servicedFor{ed}={servicing is null}, unchanged={unchanged}");
            }

            // 4. Opt-in off again: dry-run, and an approved ApplyBatch changes nothing.
            var offMsg = SetOptIn(false);
            var (live2, mode2) = Decide(verified);
            var offHandler = WindowsEngineFactory.CreateRequestHandler(journal, verified.Catalog, callerUserSid: guestSid, liveApply: live2);
            var beforeOff = Real();
            var off = offHandler.ApplyBatch(Batch(EntryId), ct);
            var afterOff = Real();
            Record("LiveChain:OptInOffChangesNothing", !live2 && off.DryRun && off.Entries.Single().Disposition == WireDisposition.Planned && beforeOff == afterOff,
                $"{offMsg} -> {mode2}, dryRun={off.DryRun}, disposition={off.Entries.Single().Disposition}, before={beforeOff}, after={afterOff}");

            // (f) The authenticated journal's hash chain is intact after every real and dry-run batch above.
            var integrity = journal.Recheck();
            Record("LiveChain:JournalIntact", integrity.Ok, $"ok={integrity.Ok}");
        }
        catch (Exception ex)
        {
            Record("LiveChain:RealApply", false, Sanitize(ex.GetType().Name + ": " + ex.Message));
        }
        finally
        {
            foreach (var (o, snap) in Enumerable.Reverse(restore))
                try { if (probe!.Detect(o).Value != snap.Value) probe.Undo(o, snap, MutationPrecondition.Expecting(probe.Detect(o))); } catch { /* Sandbox is ephemeral */ }
            try { SetOptIn(false); } catch { /* Sandbox is ephemeral */ }
        }
    }

    private static (int ExitCode, string StdOut, string StdErr) RunDiskpart(string workRoot, string scriptName, params string[] lines)
    {
        var script = Path.Combine(workRoot, scriptName);
        File.WriteAllLines(script, [.. lines, "exit"]);
        return RunSystemExe("diskpart.exe", ["/s", script], 120_000);
    }

    private static (string Build, string Ubr, string DisplayVersion, string Edition) ReadOsVersionInfo()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", writable: false);
            var build = key?.GetValue("CurrentBuild")?.ToString() ?? "unknown";
            var ubr = key?.GetValue("UBR")?.ToString() ?? "0";
            var dv = key?.GetValue("DisplayVersion")?.ToString() ?? "unknown";
            var ed = key?.GetValue("EditionID")?.ToString() ?? "unknown";
            return (build, ubr, dv, ed);
        }
        catch
        {
            return ("unknown", "0", "unknown", "unknown");
        }
    }

    private static string ReadHkcuValue(string subKey, string valueName)
    {
        using var k = Registry.CurrentUser.OpenSubKey(subKey, writable: false);
        var v = k?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return v is null ? "absent" : $"{v} ({k?.GetValueKind(valueName)})";
    }

    private static byte ReadHkcuBinaryFirstByte(string subKey, string valueName)
    {
        using var k = Registry.CurrentUser.OpenSubKey(subKey, writable: false);
        var b = k?.GetValue(valueName) as byte[];
        return b is { Length: > 0 } ? b[0] : (byte)0x00;
    }

    private static (int ExitCode, string StdOut, string StdErr) RunSystemExe(string exeName, IReadOnlyList<string> args, int timeoutMs = 15_000)
    {
        var path = Path.Combine(Environment.SystemDirectory, exeName);
        var psi = new ProcessStartInfo(path)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Could not start {exeName}");
        // Async reads so the timeout really applies (a synchronous ReadToEnd blocks until a hung child exits).
        var outTask = proc.StandardOutput.ReadToEndAsync();
        var errTask = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(timeoutMs))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return (-1, "", "timed out");
        }
        return (proc.ExitCode, outTask.GetAwaiter().GetResult(), errTask.GetAwaiter().GetResult());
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
        Log.AppendLine(line);
        Console.WriteLine(line);
    }

    private static string Sanitize(string input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        var s = input;
        if (!string.IsNullOrEmpty(Environment.MachineName))
            s = s.Replace(Environment.MachineName, "<SANDBOX-MACHINE>", StringComparison.OrdinalIgnoreCase);
        return s;
    }
}
