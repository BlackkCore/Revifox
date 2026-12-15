using Revifox.Core;
using System.Globalization;
using System.Net.Http;

namespace Revifox.Engine.Windows.V1;

public sealed record TweakExecutionResult(
    string ActionId,
    string Title,
    bool Succeeded,
    bool RestartRecommended,
    string Message,
    ActionRecordState State);

public sealed record UndoActionResult(
    string ActionId,
    string Title,
    bool Restored,
    bool ConflictDetected,
    bool NotReversible,
    string Message,
    ActionRecordState NewState);

public sealed record UndoAllSummary(
    int RestoredCount,
    int ConflictCount,
    int SkippedNonReversibleCount,
    int FailedCount,
    IReadOnlyList<UndoActionResult> Items);

/// <summary>
/// Executes all 69 official WinUtil tweaks natively via <see cref="INativeWindowsBackend"/>,
/// records deduplicated latest-state entries in <see cref="RevifoxJournalStore"/>,
/// and performs conflict-safe Undo / Undo All preserving any external user edits.
/// </summary>
public sealed class WinUtilTweakEngine(INativeWindowsBackend backend, RevifoxJournalStore journal)
{
    public const string UltimatePerfTemplateGuid = "e9a42b02-d5df-448d-aa00-03f14749eb61";
    public const string BalancedGuid = "381b4222-f694-41f0-9685-ff5bb260df2e";

    private static readonly IReadOnlyDictionary<string, (string[] V4, string[] V6)> DnsPresets =
        new Dictionary<string, (string[], string[])>(StringComparer.OrdinalIgnoreCase)
        {
            ["Default"] = ([], []),
            ["Cloudflare"] = (["1.1.1.1", "1.0.0.1"], ["2606:4700:4700::1111", "2606:4700:4700::1001"]),
            ["Google"] = (["8.8.8.8", "8.8.4.4"], ["2001:4860:4860::8888", "2001:4860:4860::8844"]),
            ["Quad9"] = (["9.9.9.9", "149.112.112.112"], ["2620:fe::fe", "2620:fe::9"]),
            ["OpenDNS"] = (["208.67.222.222", "208.67.220.220"], ["2620:119:35::35", "2620:119:53::53"]),
            ["AdGuard"] = (["94.140.14.14", "94.140.15.15"], ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"]),
        };

    public static IReadOnlyList<string> DnsPresetNames { get; } = ["Default", "Cloudflare", "Google", "Quad9", "OpenDNS", "AdGuard"];
    public static IReadOnlyList<string> MpoModes { get; } = ["Enabled", "Disabled (DWM OverlayTestMode)", "Disabled (GraphicsDrivers)"];

    /// <summary>Reads whether a tweak or live toggle is currently active on the machine.</summary>
    public bool DetectIsApplied(WinUtilTweakDefinition tweak)
    {
        if (tweak.Registry.Count > 0 && tweak.SpecialHandlerKey != "MultiplaneOverlay")
        {
            foreach (var r in tweak.Registry)
            {
                var snap = backend.ReadRegistry(r.Hive, r.Path, r.Name);
                if (r.RemoveOnApply)
                {
                    if (snap.Existed) return false;
                }
                else
                {
                    if (!snap.Existed || !string.Equals(snap.Value, r.ApplyValue, StringComparison.OrdinalIgnoreCase))
                        return false;
                }
            }
            if (tweak.Services.Count == 0) return true;
        }

        if (tweak.Services.Count > 0)
        {
            var matchedExisting = 0;
            foreach (var s in tweak.Services)
            {
                var snap = backend.ReadService(s.ServiceName);
                if (!snap.Existed) continue;
                matchedExisting++;
                if (snap.StartType != s.ApplyStartType) return false;
            }
            if (matchedExisting > 0 || tweak.Registry.Count > 0) return true;
            return false;
        }

        return tweak.SpecialHandlerKey switch
        {
            "SvcHostSplitting" => ReadSvcHostSplitThreshold() > 4_000_000,
            "AdobeBlock" => FileContainsMarker(HostsPath(), "# Revifox Adobe Block List"),
            "ClassicRightClick" => backend.ReadRegistry("HKCU", @"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32", "").Existed,
            _ => false,
        };
    }

    public string DetectCurrentMpoMode()
    {
        var dwm = backend.ReadRegistry("HKLM", @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode");
        if (dwm.Existed && dwm.Value == "5") return MpoModes[1];
        var drv = backend.ReadRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "DisableOverlays");
        if (drv.Existed && drv.Value == "1") return MpoModes[2];
        return MpoModes[0];
    }

    public TweakExecutionResult ApplyTweak(WinUtilTweakDefinition tweak, string? parameter = null, bool toggleState = true)
    {
        var actionId = $"tweak.{tweak.Id}";

        if (tweak.ControlKind == TweakControlKind.Toggle && !toggleState)
        {
            return ApplyToggleOff(tweak, actionId);
        }

        if (tweak.SpecialHandlerKey == "MultiplaneOverlay")
        {
            return ApplyMultiplaneOverlay(tweak, actionId, parameter ?? MpoModes[0]);
        }

        if (tweak.SpecialHandlerKey == "DnsPreset")
        {
            return ApplyDnsPreset(tweak, actionId, parameter ?? "Default");
        }

        // 1. Capture live original state before touching Windows.
        var origRegs = tweak.Registry.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        var origSvcs = tweak.Services.Select(s => backend.ReadService(s.ServiceName)).ToList();
        var extraOrig = new Dictionary<string, string>(StringComparer.Ordinal);
        var extraApplied = new Dictionary<string, string>(StringComparer.Ordinal);

        if (tweak.SpecialHandlerKey == "SvcHostSplitting")
        {
            var cur = backend.ReadRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB");
            origRegs.Add(cur);
        }
        else if (tweak.SpecialHandlerKey is "EnableUltimatePerformance" or "DisableUltimatePerformance")
        {
            var (_, activeOut, _) = backend.RunSystemTool("powercfg.exe", ["/getactivescheme"], TimeSpan.FromSeconds(10));
            extraOrig["ActiveSchemeRaw"] = activeOut.Trim();
        }

        // 2. Apply declarative registry + service operations.
        var failures = new List<string>();
        foreach (var r in tweak.Registry)
        {
            if (!backend.WriteRegistry(r.Hive, r.Path, r.Name, r.ValueKind, r.ApplyValue, r.RemoveOnApply))
                failures.Add(RuntimeText.T("tw.f.reg", "Registry {0}", $"{r.Hive}\\{r.Path}\\{r.Name}"));
        }
        foreach (var s in tweak.Services)
        {
            var current = backend.ReadService(s.ServiceName);
            if (!current.Existed) continue;
            if (!backend.SetServiceStartType(s.ServiceName, s.ApplyStartType, stopIfDisabling: s.StopOnApply))
                failures.Add(RuntimeText.T("tw.f.svc", "Service {0}", s.ServiceName));
        }

        // 3. Apply special handler if present.
        var specialMsg = ApplySpecialHandler(tweak.SpecialHandlerKey, extraApplied, failures);

        if (tweak.RestartExplorerOnChange)
            backend.RestartExplorer();
        else if (tweak.Registry.Any(r => r.Hive.Equals("HKCU", StringComparison.OrdinalIgnoreCase)))
            backend.BroadcastSettingsChange();

        // 4. Read back applied snapshot for conflict detection.
        var appliedRegs = tweak.Registry.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        if (tweak.SpecialHandlerKey == "SvcHostSplitting")
            appliedRegs.Add(backend.ReadRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB"));
        var appliedSvcs = tweak.Services.Select(s => backend.ReadService(s.ServiceName)).ToList();

        var origSnap = new ActionStateSnapshot(origRegs, origSvcs, [], [], extraOrig.Count > 0 ? extraOrig : null);
        var appSnap = new ActionStateSnapshot(appliedRegs, appliedSvcs, [], [], extraApplied.Count > 0 ? extraApplied : null);

        var ok = failures.Count == 0;
        var state = !ok
            ? ActionRecordState.Failed
            : tweak.Reversibility == ActionReversibility.NotReversible
                ? ActionRecordState.NotReversible
                : ActionRecordState.Applied;

        var note = ok
            ? (string.IsNullOrWhiteSpace(specialMsg) ? RuntimeText.T("apply.ok", "Applied successfully.") : specialMsg)
            : RuntimeText.T("apply.partial", "Partial or failed: {0}", string.Join("; ", failures));

        journal.RecordApply(
            actionId,
            tweak.TitleEn,
            tweak.Group.ToString(),
            "Tweaks",
            tweak.Reversibility,
            state,
            origSnap.ToJson(),
            appSnap.ToJson(),
            note);

        return new TweakExecutionResult(actionId, tweak.TitleEn, ok, tweak.RestartRecommended, note, state);
    }

    private TweakExecutionResult ApplyToggleOff(WinUtilTweakDefinition tweak, string actionId)
    {
        var origRegs = tweak.Registry.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        var failures = new List<string>();
        foreach (var r in tweak.Registry)
        {
            var remove = string.IsNullOrEmpty(r.DefaultOriginalValue) || r.DefaultOriginalValue == "<RemoveEntry>";
            if (!backend.WriteRegistry(r.Hive, r.Path, r.Name, r.ValueKind, r.DefaultOriginalValue, remove))
                failures.Add(RuntimeText.T("tw.f.reg", "Registry {0}", $"{r.Hive}\\{r.Path}\\{r.Name}"));
        }
        backend.BroadcastSettingsChange();

        var appliedRegs = tweak.Registry.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        var ok = failures.Count == 0;
        var state = ok ? ActionRecordState.Applied : ActionRecordState.Failed;
        var note = ok ? RuntimeText.T("tw.f.off", "Turned off.") : RuntimeText.T("tw.f.failed", "Failed: {0}", string.Join("; ", failures));

        journal.RecordApply(
            actionId,
            tweak.TitleEn,
            tweak.Group.ToString(),
            "Tweaks",
            ActionReversibility.Reversible,
            state,
            new ActionStateSnapshot(origRegs, [], [], []).ToJson(),
            new ActionStateSnapshot(appliedRegs, [], [], []).ToJson(),
            note);

        return new TweakExecutionResult(actionId, tweak.TitleEn, ok, tweak.RestartRecommended, note, state);
    }

    private TweakExecutionResult ApplyMultiplaneOverlay(WinUtilTweakDefinition tweak, string actionId, string mode)
    {
        var origRegs = tweak.Registry.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        bool ok;
        if (mode == MpoModes[1])
        {
            ok = backend.WriteRegistry("HKLM", @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", "DWord", "5")
                && backend.WriteRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "DisableOverlays", "DWord", null, removeValue: true);
        }
        else if (mode == MpoModes[2])
        {
            ok = backend.WriteRegistry("HKLM", @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", "DWord", null, removeValue: true)
                && backend.WriteRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "DisableOverlays", "DWord", "1");
        }
        else
        {
            ok = backend.WriteRegistry("HKLM", @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", "DWord", null, removeValue: true)
                && backend.WriteRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "DisableOverlays", "DWord", null, removeValue: true);
        }

        var appliedRegs = tweak.Registry.Select(r => backend.ReadRegistry(r.Hive, r.Path, r.Name)).ToList();
        var state = ok ? ActionRecordState.Applied : ActionRecordState.Failed;
        var note = ok ? RuntimeText.T("tw.mpoSet", "Multiplane Overlay set to {0}.", mode) : RuntimeText.T("tw.mpoFailed", "Failed to update Multiplane Overlay settings.");

        journal.RecordApply(
            actionId,
            tweak.TitleEn,
            tweak.Group.ToString(),
            "Tweaks",
            ActionReversibility.Reversible,
            state,
            new ActionStateSnapshot(origRegs, [], [], []).ToJson(),
            new ActionStateSnapshot(appliedRegs, [], [], []).ToJson(),
            note);

        return new TweakExecutionResult(actionId, tweak.TitleEn, ok, RestartRecommended: true, note, state);
    }

    private TweakExecutionResult ApplyDnsPreset(WinUtilTweakDefinition tweak, string actionId, string preset)
    {
        if (!DnsPresets.TryGetValue(preset, out var servers))
            return new TweakExecutionResult(actionId, tweak.TitleEn, false, false, RuntimeText.T("dns.unknown", "Unknown DNS preset '{0}'.", preset), ActionRecordState.Failed);

        var adapters = backend.ReadDnsAdapters();
        if (adapters.Count == 0)
        {
            var none = RuntimeText.T("dns.noAdapter", "No active network adapter was found, so DNS was not changed.");
            journal.RecordApply(actionId, tweak.TitleEn, tweak.Group.ToString(), "Tweaks", ActionReversibility.Reversible, ActionRecordState.Failed, null, null, none);
            return new TweakExecutionResult(actionId, tweak.TitleEn, false, false, none, ActionRecordState.Failed);
        }

        // The servers each adapter really had are kept per adapter GUID and address family, so Undo restores exactly them (an empty list is "automatic").
        var origExtra = new Dictionary<string, string>(StringComparer.Ordinal) { ["DnsAdapters"] = string.Join("|", adapters.Select(a => a.Id)) };
        var appExtra = new Dictionary<string, string>(StringComparer.Ordinal) { ["DnsPreset"] = preset, ["DnsAdapters"] = origExtra["DnsAdapters"] };
        var failed = new List<string>();
        foreach (var a in adapters)
        {
            var v6 = a.V6Index is null ? a.V6 : servers.V6;
            origExtra[$"Dns.{a.Id}.v4"] = string.Join(",", a.V4);
            origExtra[$"Dns.{a.Id}.v6"] = string.Join(",", a.V6);
            appExtra[$"Dns.{a.Id}.v4"] = string.Join(",", servers.V4);
            appExtra[$"Dns.{a.Id}.v6"] = string.Join(",", v6);
            if (!backend.SetDnsServers(a.Id, servers.V4, v6)) failed.Add(a.Name);
        }

        var ok = failed.Count == 0;
        if (!ok) appExtra["DnsPartial"] = "1"; // adapters may hold neither the old nor the new servers, so Undo must not read that as an outside edit
        var note = ok
            ? RuntimeText.T("dns.ok", "DNS set to {0} on {1} active adapter(s).", preset, adapters.Count)
            : RuntimeText.T("dns.failed", "DNS preset '{0}' could not be applied on: {1}. Undo restores the previous servers.", preset, string.Join(", ", failed));
        var state = ok ? ActionRecordState.Applied : ActionRecordState.Failed;

        journal.RecordApply(actionId, tweak.TitleEn, tweak.Group.ToString(), "Tweaks", ActionReversibility.Reversible, state,
            new ActionStateSnapshot([], [], [], [], origExtra).ToJson(), new ActionStateSnapshot([], [], [], [], appExtra).ToJson(), note);
        return new TweakExecutionResult(actionId, tweak.TitleEn, ok, false, note, state);
    }

    private string ApplySpecialHandler(string? key, Dictionary<string, string> extraApplied, List<string> failures)
    {
        switch (key)
        {
            case null:
                return "";

            case "Hibernation":
            {
                var (e, _, err) = backend.RunSystemTool("powercfg.exe", ["/hibernate", "off"], TimeSpan.FromSeconds(30));
                if (e != 0) failures.Add($"powercfg /hibernate off: {err}");
                extraApplied["Hibernation"] = "off";
                return RuntimeText.T("tw.f.hibernateOff", "Hibernation disabled.");
            }

            case "BitLocker":
            {
                var (e, stdout, err) = backend.RunSystemTool("manage-bde.exe", ["-status", "C:"], TimeSpan.FromSeconds(30));
                if (e == 0 && (stdout.Contains("Fully Decrypted", StringComparison.OrdinalIgnoreCase) || stdout.Contains("Protection Off", StringComparison.OrdinalIgnoreCase)))
                    return RuntimeText.T("tw.bitlockerAlready", "BitLocker is already disabled on C:.");
                var (e2, _, err2) = backend.RunSystemTool("manage-bde.exe", ["-off", "C:"], TimeSpan.FromSeconds(60));
                if (e2 != 0)
                {
                    failures.Add(StepFailed(RuntimeText.T("tw.f.s.bitlocker", "BitLocker disable"), e2, $"{err2} {err}"));
                    return RuntimeText.T("tw.bitlockerFailed", "Failed to disable BitLocker on C:.");
                }
                extraApplied["BitLocker"] = "off";
                return RuntimeText.T("tw.bitlockerDecrypt", "BitLocker decryption requested on C:.");
            }

            case "CreateRestorePoint":
            {
                var rp = backend.AttemptCreateRestorePoint("Revifox Manual Restore Point", enableProtectionIfOff: true);
                if (!rp.RestorePointCreated) failures.Add(rp.Explanation);
                return rp.Explanation;
            }

            case "DiskCleanup":
            {
                _ = backend.RunSystemTool("cleanmgr.exe", ["/d", "C:", "/VERYLOWDISK"], TimeSpan.FromMinutes(10));
                var (e, _, err) = backend.RunSystemTool("dism.exe", ["/Online", "/Cleanup-Image", "/StartComponentCleanup", "/ResetBase"], TimeSpan.FromMinutes(15));
                if (e != 0 && e != 3010) failures.Add(StepFailed(RuntimeText.T("tw.f.s.cleanup", "Component cleanup"), e, err));
                return RuntimeText.T("tw.cleanupDone", "Disk Cleanup and component cleanup completed.");
            }

            case "DeleteTempFiles":
            {
                var (freed, deleted, skipped) = backend.CleanSafeTempAndCaches();
                return RuntimeText.T("tw.f.freed", "Freed {0} ({1} files deleted, {2} in-use skipped).", FormatBytes(freed), deleted, skipped);
            }

            case "RemoveWidgets":
            {
                var ok1 = backend.RemoveAppxPackage("Microsoft.WidgetsPlatformRuntime");
                var ok2 = backend.RemoveAppxPackage("MicrosoftWindows.Client.WebExperience");
                if (!ok1 && !ok2)
                    failures.Add(RuntimeText.T("tw.widgetsFailed", "Widgets packages could not be removed (protected or unavailable)."));
                return RuntimeText.T("tw.widgetsDone", "Windows Widgets packages removed.");
            }

            case "ExplorerAutoDiscovery":
            {
                if (backend is LiveWindowsBackend)
                    InteractiveUserResolver.DeleteSubKeyTreeSafe("HKCU", @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU", backend.InteractiveUser);
                return RuntimeText.T("tw.folderDiscovery", "File Explorer automatic folder discovery disabled.");
            }

            case "TelemetryExtra":
            {
                if (backend is LiveWindowsBackend)
                {
                    try { Environment.SetEnvironmentVariable("POWERSHELL_TELEMETRY_OPTOUT", "1", EnvironmentVariableTarget.Machine); } catch { }
                }
                extraApplied["PsTelemetryOptOut"] = "1";
                return RuntimeText.T("tw.telemetry", "Windows telemetry policies and services disabled.");
            }

            case "SvcHostSplitting":
            {
                var totalKb = GetTotalPhysicalMemoryKb();
                var target = Math.Max(totalKb, 67_108_864u);
                if (!backend.WriteRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB", "DWord", target.ToString(CultureInfo.InvariantCulture)))
                    failures.Add("SvcHostSplitThresholdInKB");
                return RuntimeText.T("tw.svchost", "svchost.exe split threshold set to {0} KB (restart required).", target);
            }

            case "ReservedStorage":
            {
                var (e, _, err) = backend.RunSystemTool("dism.exe", ["/Online", "/Set-ReservedStorageState", "/State:Disabled"], TimeSpan.FromMinutes(5));
                if (e != 0 && e != 3010) failures.Add(StepFailed(RuntimeText.T("tw.f.s.reserved", "Reserved Storage (DISM)"), e, err));
                extraApplied["ReservedStorage"] = "Disabled";
                return RuntimeText.T("tw.reservedStorage", "Reserved Storage disabled.");
            }

            case "DisableIPv6":
            {
                var (e, _, err) = backend.RunSystemTool("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "Disable-NetAdapterBinding -Name '*' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue"], TimeSpan.FromSeconds(30));
                if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.ipv6Off", "Disable IPv6"), e, err));
                extraApplied["IPv6Binding"] = "Disabled";
                return RuntimeText.T("tw.f.ipv6Done", "IPv6 disabled.");
            }

            case "Teredo":
            {
                var (e, _, err) = backend.RunSystemTool("netsh.exe", ["interface", "teredo", "set", "state", "disabled"], TimeSpan.FromSeconds(15));
                if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.teredoOff", "Disable Teredo"), e, err));
                extraApplied["Teredo"] = "disabled";
                return RuntimeText.T("tw.f.teredoDone", "Teredo disabled.");
            }

            case "RemoveEdge":
            {
                if (backend is not LiveWindowsBackend)
                {
                    extraApplied["EdgeRemoved"] = "1";
                    return RuntimeText.T("tw.f.edgeSim", "Microsoft Edge uninstaller ran (simulated).");
                }
                var ok = TryUninstallEdge();
                if (!ok)
                {
                    var edgeFailed = RuntimeText.T("tw.f.edgeFailed", "The Microsoft Edge uninstaller was not found or failed.");
                    failures.Add(edgeFailed);
                    return edgeFailed;
                }
                extraApplied["EdgeRemoved"] = "1";
                return RuntimeText.T("tw.f.edgeDone", "Microsoft Edge uninstaller ran.");
            }

            case "RemoveOneDrive":
            {
                var (e, _, err) = backend.RunSystemTool("OneDriveSetup.exe", ["/uninstall"], TimeSpan.FromMinutes(3));
                if (e != 0)
                    failures.Add(StepFailed(RuntimeText.T("tw.f.s.oneDrive", "OneDrive uninstall"), e, err));
                else
                    extraApplied["OneDriveRemoved"] = "1";
                return e == 0 ? RuntimeText.T("tw.oneDriveDone", "OneDrive uninstalled (personal files preserved).") : RuntimeText.T("tw.oneDriveFailed", "OneDrive installer not found or uninstall failed.");
            }

            case "WindowsAI":
            {
                _ = backend.RemoveAppxPackage("*Copilot*");
                _ = backend.RemoveAppxPackage("MicrosoftWindows.Client.CoreAI");
                _ = backend.RunSystemTool("dism.exe", ["/Online", "/Disable-Feature", "/FeatureName:Recall", "/NoRestart"], TimeSpan.FromMinutes(5));
                extraApplied["WindowsAI"] = "1";
                return RuntimeText.T("tw.ai", "Windows AI components and Copilot disabled/removed.");
            }

            case "RazerBlock":
            {
                var path = RazerBlockFolder();
                if (backend is LiveWindowsBackend) Directory.CreateDirectory(path);
                var (e, _, err) = backend.RunSystemTool("icacls.exe", [path, "/deny", "*S-1-1-0:(W)"], TimeSpan.FromSeconds(15));
                if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.razer", "Blocking the Razer folder"), e, err));
                extraApplied["RazerBlockPath"] = path;
                return RuntimeText.T("tw.razer", "Razer auto-install folder blocked.");
            }

            case "LogiBlock":
            {
                var path = LogiBlockFolder();
                if (backend is LiveWindowsBackend) Directory.CreateDirectory(path);
                var (e, _, err) = backend.RunSystemTool("icacls.exe", [path, "/deny", "*S-1-1-0:(W)"], TimeSpan.FromSeconds(15));
                if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.logi", "Blocking the Logitech folder"), e, err));
                extraApplied["LogiBlockPath"] = path;
                return RuntimeText.T("tw.logitech", "Logitech Download Assistant auto-install blocked.");
            }

            case "AdobeBlock":
            {
                if (backend is LiveWindowsBackend)
                {
                    var hosts = HostsPath();
                    const string startMarker = "# Revifox Adobe Block List START";
                    const string endMarker = "# Revifox Adobe Block List END";
                    var current = File.Exists(hosts) ? File.ReadAllText(hosts) : "";
                    if (!current.Contains(startMarker, StringComparison.Ordinal))
                    {
                        var block = "\r\n" + startMarker + "\r\n" +
                                    "0.0.0.0 ic.adobe.io\r\n" +
                                    "0.0.0.0 cc-api-data.adobe.io\r\n" +
                                    "0.0.0.0 genuine.adobe.com\r\n" +
                                    "0.0.0.0 prod.adobegenuine.com\r\n" +
                                    endMarker + "\r\n";
                        File.AppendAllText(hosts, block);
                    }
                }
                var (e, _, err) = backend.RunSystemTool("ipconfig.exe", ["/flushdns"], TimeSpan.FromSeconds(15));
                if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.dnsFlush", "DNS cache flush"), e, err));
                extraApplied["AdobeBlock"] = "1";
                return RuntimeText.T("tw.adobe", "Adobe telemetry hosts entries applied and DNS flushed.");
            }

            case "ClassicRightClick":
                extraApplied["ClassicRightClick"] = "1";
                return RuntimeText.T("tw.classicMenu", "Classic Windows 11 right-click menu enabled.");

            case "EnableUltimatePerformance":
            {
                var (_, listOut, _) = backend.RunSystemTool("powercfg.exe", ["/list"], TimeSpan.FromSeconds(15));
                var existingGuid = FindUltimatePerfGuid(listOut);
                if (existingGuid is null)
                {
                    var (eDup, dupOut, err) = backend.RunSystemTool("powercfg.exe", ["/duplicatescheme", UltimatePerfTemplateGuid], TimeSpan.FromSeconds(15));
                    if (eDup != 0) { failures.Add($"powercfg duplicate: {err}"); return RuntimeText.T("tw.upFailed", "Failed to create Ultimate Performance scheme."); }
                    existingGuid = ExtractFirstGuid(dupOut) ?? UltimatePerfTemplateGuid;
                }
                var (eAct, _, errAct) = backend.RunSystemTool("powercfg.exe", ["/setactive", existingGuid], TimeSpan.FromSeconds(15));
                if (eAct != 0) failures.Add($"powercfg setactive: {errAct}");
                extraApplied["PowerSchemeGuid"] = existingGuid;
                return RuntimeText.T("tw.upDone", "Ultimate Performance power plan enabled and activated.");
            }

            case "DisableUltimatePerformance":
            {
                var (eAct, _, errAct) = backend.RunSystemTool("powercfg.exe", ["/setactive", BalancedGuid], TimeSpan.FromSeconds(15));
                if (eAct != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.balanced", "Switching to the Balanced power plan"), eAct, errAct));
                var (_, listOut, _) = backend.RunSystemTool("powercfg.exe", ["/list"], TimeSpan.FromSeconds(15));
                var ult = FindUltimatePerfGuid(listOut);
                if (ult is not null)
                {
                    var (eDel, _, errDel) = backend.RunSystemTool("powercfg.exe", ["/delete", ult], TimeSpan.FromSeconds(15));
                    if (eDel != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.ultDelete", "Deleting the Ultimate Performance power plan"), eDel, errDel));
                }
                extraApplied["PowerSchemeGuid"] = BalancedGuid;
                return RuntimeText.T("tw.upRevert", "Switched to Balanced power plan and removed Ultimate Performance scheme.");
            }

            default:
                return "";
        }
    }

    /// <summary>
    /// Undoes one journaled Revifox action by <paramref name="actionId"/>.
    /// Checks live Windows state against the recorded applied snapshot first: if the user manually modified
    /// any setting outside Revifox, preserves the user's newer value and reports a clear conflict!
    /// </summary>
    public UndoActionResult UndoAction(string actionId)
    {
        var rec = journal.GetAction(actionId);
        if (rec is null)
            return new(actionId, actionId, false, false, false, RuntimeText.T("undo.notFound", "Action not found in Revifox history."), ActionRecordState.Failed);

        if (rec.Reversibility == ActionReversibility.NotReversible || rec.State == ActionRecordState.NotReversible)
            return new(actionId, rec.Title, false, false, true, RuntimeText.T("undo.notReversible", "This action cannot be automatically undone by Revifox."), ActionRecordState.NotReversible);

        var origSnap = ActionStateSnapshot.FromJson(rec.OriginalSnapshotJson);
        var appSnap = ActionStateSnapshot.FromJson(rec.AppliedSnapshotJson);
        if (origSnap is null)
            return new(actionId, rec.Title, false, false, true, RuntimeText.T("undo.noSnapshot", "No original state snapshot is available for this action."), ActionRecordState.NotReversible);

        // 0. A history row is only ever replayed for targets Revifox itself changes (a tampered or corrupted row is refused, never partly run).
        var unsafeTargets = UndoGuard.Violations(actionId, origSnap, appSnap);
        if (unsafeTargets.Count > 0)
        {
            var refused = RuntimeText.T("undo.refused", "Undo refused: this history entry names something Revifox does not change ({0}). Nothing was modified.", string.Join("; ", unsafeTargets));
            journal.UpdateState(actionId, ActionRecordState.Failed, refused);
            return new(actionId, rec.Title, false, false, false, refused, ActionRecordState.Failed);
        }

        // 1. External-edit conflict detection: check if the user manually changed any value after Revifox applied it.
        var conflicts = DetectExternalConflicts(origSnap, appSnap);
        if (conflicts.Count > 0)
        {
            var conflictMsg = RuntimeText.T("undo.conflict", "External modification detected — your newer Windows setting was preserved: {0}", string.Join("; ", conflicts));
            journal.UpdateState(actionId, ActionRecordState.Conflict, conflictMsg);
            return new(actionId, rec.Title, false, true, false, conflictMsg, ActionRecordState.Conflict);
        }

        // 2. Restore original registry, service, scheduled task, startup, and special state.
        var failures = new List<string>();
        foreach (var r in origSnap.Registry)
        {
            var ok = r.Existed
                ? backend.WriteRegistry(r.Hive, r.Path, r.Name, r.ValueKind, r.Value, removeValue: false)
                : backend.WriteRegistry(r.Hive, r.Path, r.Name, "Remove", null, removeValue: true);
            if (!ok) failures.Add(RuntimeText.T("tw.f.reg", "Registry {0}", $"{r.Hive}\\{r.Path}\\{r.Name}"));
        }

        foreach (var s in origSnap.Services)
        {
            if (!s.Existed) continue;
            if (!backend.SetServiceStartType(s.ServiceName, s.StartType, startIfEnabling: s.StartType == 2, delayedAutoStart: s.DelayedAutoStart))
                failures.Add(RuntimeText.T("tw.f.svc", "Service {0}", s.ServiceName));
        }

        foreach (var t in origSnap.Tasks)
        {
            if (!t.Existed) continue;
            if (!backend.SetScheduledTaskEnabled(t.TaskPath, t.Enabled))
                failures.Add(RuntimeText.T("tw.f.task", "Task {0}", t.TaskPath));
        }

        foreach (var st in origSnap.Startups)
        {
            if (!st.Existed) continue;
            if (!backend.SetStartupEnabled(st.Scope, st.Name, st.Enabled))
                failures.Add(RuntimeText.T("tw.f.startup", "Startup {0}", st.Name));
        }

        UndoSpecialHandler(actionId, origSnap, appSnap, failures);
        backend.BroadcastSettingsChange();

        if (failures.Count > 0)
        {
            var msg = RuntimeText.T("undo.partial", "Undo failed partially: {0}", string.Join("; ", failures));
            journal.UpdateState(actionId, ActionRecordState.Failed, msg);
            return new(actionId, rec.Title, false, false, false, msg, ActionRecordState.Failed);
        }

        var doneMsg = RuntimeText.T("undo.done", "Reverted to original pre-Revifox Windows state.");
        journal.UpdateState(actionId, ActionRecordState.Reverted, doneMsg);
        return new(actionId, rec.Title, true, false, false, doneMsg, ActionRecordState.Reverted);
    }

    /// <summary>
    /// Global Undo All / Revert All: reverts ONLY active changes made by Revifox.
    /// Continues independent operations if one fails or has a conflict, reporting each outcome accurately.
    /// </summary>
    public UndoAllSummary UndoAll()
    {
        // Applied rows, plus rows a failed or partial apply left behind (they still hold the original to go back to). Rows with no snapshot cannot be undone.
        var actions = journal.GetLatestActions()
            .Where(a => a.State == ActionRecordState.Applied
                || (a.State is ActionRecordState.Failed or ActionRecordState.Conflict && a.OriginalSnapshotJson is { Length: > 0 } && a.Reversibility != ActionReversibility.NotReversible))
            .ToList();

        var items = new List<UndoActionResult>(actions.Count);
        int restored = 0, conflicts = 0, skipped = 0, failed = 0;

        foreach (var action in actions)
        {
            if (action.Reversibility == ActionReversibility.NotReversible)
            {
                skipped++;
                items.Add(new(action.ActionId, action.Title, false, false, true, RuntimeText.T("undo.skipped", "Not reversible (skipped)."), ActionRecordState.NotReversible));
                continue;
            }

            try
            {
                var res = UndoAction(action.ActionId);
                items.Add(res);
                if (res.Restored) restored++;
                else if (res.ConflictDetected) conflicts++;
                else if (res.NotReversible) skipped++;
                else failed++;
            }
            catch (Exception ex)
            {
                failed++;
                items.Add(new(action.ActionId, action.Title, false, false, false, RuntimeText.T("undo.error", "Error: {0}", ex.Message), ActionRecordState.Failed));
            }
        }

        return new UndoAllSummary(restored, conflicts, skipped, failed, items);
    }

    private List<string> DetectExternalConflicts(ActionStateSnapshot orig, ActionStateSnapshot? applied)
    {
        var conflicts = new List<string>();
        if (applied is null) return conflicts;

        for (var i = 0; i < applied.Registry.Count; i++)
        {
            var expected = applied.Registry[i];
            var original = i < orig.Registry.Count ? orig.Registry[i] : null;
            var live = backend.ReadRegistry(expected.Hive, expected.Path, expected.Name);

            var matchesApplied = live.Existed == expected.Existed
                && string.Equals(live.Value, expected.Value, StringComparison.OrdinalIgnoreCase);
            var matchesOriginal = original is not null
                && live.Existed == original.Existed
                && string.Equals(live.Value, original.Value, StringComparison.OrdinalIgnoreCase);

            if (!matchesApplied && !matchesOriginal)
                conflicts.Add(RuntimeText.T("undo.ext.value", "{0} changed externally to '{1}'", expected.Name, live.Value ?? "<removed>"));
        }

        for (var i = 0; i < applied.Services.Count; i++)
        {
            var expected = applied.Services[i];
            if (!expected.Existed) continue;
            var original = i < orig.Services.Count ? orig.Services[i] : null;
            var live = backend.ReadService(expected.ServiceName);
            if (!live.Existed) continue;

            // Windows 11 SCM dynamically transitions BITS between Manual (3) and Auto Delayed (2);
            // treat 2 <-> 3 as equivalent enabled states while still flagging any enable <-> disable (4) conflict.
            var isBitsEnabledTransition = expected.ServiceName.Equals("bits", StringComparison.OrdinalIgnoreCase)
                && expected.StartType is 2 or 3
                && live.StartType is 2 or 3;

            if (!isBitsEnabledTransition
                && live.StartType != expected.StartType
                && (original is null || live.StartType != original.StartType))
                conflicts.Add(RuntimeText.T("undo.ext.service", "Service {0} changed externally to start type {1}", expected.ServiceName, live.StartType));
        }

        for (var i = 0; i < applied.Tasks.Count; i++)
        {
            var expected = applied.Tasks[i];
            if (!expected.Existed) continue;
            var original = i < orig.Tasks.Count ? orig.Tasks[i] : null;
            var live = backend.ReadScheduledTask(expected.TaskPath);
            if (!live.Existed) continue;

            if (live.Enabled != expected.Enabled && (original is null || live.Enabled != original.Enabled))
                conflicts.Add(RuntimeText.T("undo.ext.task", "Scheduled task {0} changed externally", expected.TaskPath));
        }

        for (var i = 0; i < applied.Startups.Count; i++)
        {
            var expected = applied.Startups[i];
            if (!expected.Existed) continue;
            var original = i < orig.Startups.Count ? orig.Startups[i] : null;
            var live = backend.ReadStartupState(expected.Scope, expected.Name);
            if (!live.Existed) continue;

            if (live.Enabled != expected.Enabled && (original is null || live.Enabled != original.Enabled))
                conflicts.Add(RuntimeText.T("undo.ext.startup", "Startup item {0} changed externally", expected.Name));
        }

        if (applied.Extra is { } ax && !ax.ContainsKey("DnsPartial") && ax.TryGetValue("DnsAdapters", out var dnsIds))
        {
            var live = backend.ReadDnsAdapters();
            foreach (var id in dnsIds.Split('|', StringSplitOptions.RemoveEmptyEntries))
            {
                var adapter = live.FirstOrDefault(a => a.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
                if (adapter is null) continue;
                foreach (var family in new[] { "v4", "v6" })
                {
                    var current = string.Join(",", family == "v4" ? adapter.V4 : adapter.V6);
                    ax.TryGetValue($"Dns.{id}.{family}", out var expected);
                    string? original = null;
                    orig.Extra?.TryGetValue($"Dns.{id}.{family}", out original);
                    if (!string.Equals(current, expected ?? "", StringComparison.OrdinalIgnoreCase) && !string.Equals(current, original ?? "", StringComparison.OrdinalIgnoreCase))
                        conflicts.Add(RuntimeText.T("undo.ext.dns", "DNS on {0} changed externally to '{1}'", adapter.Name, current));
                }
            }
        }

        return conflicts;
    }

    private void UndoSpecialHandler(string actionId, ActionStateSnapshot orig, ActionStateSnapshot? applied, List<string> failures)
    {
        if (actionId == "tweak.WPFTweaksRightClickMenu")
        {
            if (backend is LiveWindowsBackend)
                InteractiveUserResolver.DeleteSubKeyTreeSafe("HKCU", @"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}", backend.InteractiveUser);
        }

        if (actionId.StartsWith("feature.", StringComparison.Ordinal) && orig.Extra is not null && orig.Extra.TryGetValue("FeatureName", out var feat))
        {
            var prior = orig.Extra.TryGetValue("PriorEnabled", out var pe) && pe == "true";
            var (ok, _, detail) = backend.SetOptionalFeatureEnabled(feat, prior);
            if (!ok) failures.Add(RuntimeText.T("tw.f.feature", "Optional feature {0}: {1}", feat, detail));
        }

        var extra = applied?.Extra;
        if (extra is null) return;

        if (extra.ContainsKey("Hibernation"))
        {
            var (e, _, err) = backend.RunSystemTool("powercfg.exe", ["/hibernate", "on"], TimeSpan.FromSeconds(30));
            if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.restoreHibernate", "Restoring hibernation"), e, err));
        }

        if (extra.ContainsKey("BitLocker"))
        {
            failures.Add(RuntimeText.T("tw.f.bitlockerNoUndo", "BitLocker encryption cannot be turned back on automatically; turn it on again in Windows Security or the BitLocker settings."));
        }

        if (extra.ContainsKey("EdgeRemoved"))
        {
            var (e, _, err) = backend.RunSystemTool("winget.exe",
                ["install", "--id", "Microsoft.Edge", "--exact", "--source", "winget", "--silent", "--accept-package-agreements", "--accept-source-agreements"],
                TimeSpan.FromMinutes(5));
            if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.edgeReinstall", "Reinstalling Microsoft Edge with WinGet"), e, err));
        }

        if (extra.ContainsKey("ReservedStorage"))
        {
            var (e, _, err) = backend.RunSystemTool("dism.exe", ["/Online", "/Set-ReservedStorageState", "/State:Enabled"], TimeSpan.FromMinutes(5));
            if (e != 0 && e != 3010) failures.Add(StepFailed(RuntimeText.T("tw.f.s.restoreReserved", "Restoring Reserved Storage"), e, err));
        }

        if (extra.ContainsKey("Teredo"))
        {
            var (e, _, err) = backend.RunSystemTool("netsh.exe", ["interface", "teredo", "set", "state", "default"], TimeSpan.FromSeconds(15));
            if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.restoreTeredo", "Restoring Teredo"), e, err));
        }

        if (extra.ContainsKey("IPv6Binding"))
        {
            var (e, _, err) = backend.RunSystemTool("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "Enable-NetAdapterBinding -Name '*' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue"], TimeSpan.FromSeconds(30));
            if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.restoreIpv6", "Restoring IPv6"), e, err));
        }

        if (extra.ContainsKey("PsTelemetryOptOut") && backend is LiveWindowsBackend)
        {
            try { Environment.SetEnvironmentVariable("POWERSHELL_TELEMETRY_OPTOUT", null, EnvironmentVariableTarget.Machine); }
            catch (Exception ex) { failures.Add(RuntimeText.T("tw.f.psEnv", "Restoring the PowerShell telemetry setting: {0}", ex.Message)); }
        }

        if (extra.TryGetValue("RazerBlockPath", out var razerPath) && (backend is not LiveWindowsBackend || Directory.Exists(razerPath)))
        {
            var (e, _, err) = backend.RunSystemTool("icacls.exe", [razerPath, "/remove:d", "*S-1-1-0"], TimeSpan.FromSeconds(15));
            if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.restoreRazer", "Unblocking the Razer folder"), e, err));
        }

        if (extra.TryGetValue("LogiBlockPath", out var logiPath) && (backend is not LiveWindowsBackend || Directory.Exists(logiPath)))
        {
            var (e, _, err) = backend.RunSystemTool("icacls.exe", [logiPath, "/remove:d", "*S-1-1-0"], TimeSpan.FromSeconds(15));
            if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.restoreLogi", "Unblocking the Logitech folder"), e, err));
        }

        if (extra.ContainsKey("AdobeBlock"))
        {
            if (backend is LiveWindowsBackend)
            {
                var hosts = HostsPath();
                if (File.Exists(hosts))
                {
                    var lines = File.ReadAllLines(hosts);
                    var filtered = new List<string>(lines.Length);
                    var inside = false;
                    foreach (var line in lines)
                    {
                        if (line.Trim() == "# Revifox Adobe Block List START") { inside = true; continue; }
                        if (line.Trim() == "# Revifox Adobe Block List END") { inside = false; continue; }
                        if (!inside) filtered.Add(line);
                    }
                    File.WriteAllLines(hosts, filtered);
                }
            }
            var (e, _, err) = backend.RunSystemTool("ipconfig.exe", ["/flushdns"], TimeSpan.FromSeconds(15));
            if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.dnsFlush", "DNS cache flush"), e, err));
        }

        if (extra.ContainsKey("DnsPreset"))
            RestoreDns(orig, failures);

        if (extra.ContainsKey("PowerSchemeGuid"))
        {
            var origGuid = orig.Extra is not null && orig.Extra.TryGetValue("ActiveSchemeRaw", out var raw)
                ? ExtractFirstGuid(raw) ?? BalancedGuid
                : BalancedGuid;
            var (e, _, err) = backend.RunSystemTool("powercfg.exe", ["/setactive", origGuid], TimeSpan.FromSeconds(15));
            if (e != 0) failures.Add(StepFailed(RuntimeText.T("tw.f.s.restorePower", "Restoring the power plan"), e, err));
        }
    }

    /// <summary>Puts every adapter back to the servers it had. Records from 1.0.0 only knew adapter names and always restored automatic DNS; they still do.</summary>
    private void RestoreDns(ActionStateSnapshot orig, List<string> failures)
    {
        var live = backend.ReadDnsAdapters();
        var extra = orig.Extra;
        if (extra is not null && extra.TryGetValue("DnsAdapters", out var ids))
        {
            foreach (var id in ids.Split('|', StringSplitOptions.RemoveEmptyEntries))
            {
                if (!live.Any(a => a.Id.Equals(id, StringComparison.OrdinalIgnoreCase))) continue; // adapter is gone: nothing to restore
                if (!backend.SetDnsServers(id, SplitServers(extra, $"Dns.{id}.v4"), SplitServers(extra, $"Dns.{id}.v6")))
                    failures.Add(RuntimeText.T("dns.restoreFailed", "Restore DNS on adapter {0}", live.First(a => a.Id.Equals(id, StringComparison.OrdinalIgnoreCase)).Name));
            }
        }
        else if (extra is not null && extra.TryGetValue("Adapters", out var names))
        {
            foreach (var name in names.Split('|', StringSplitOptions.RemoveEmptyEntries))
            {
                var match = live.FirstOrDefault(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
                if (match is null) continue;
                if (!backend.SetDnsServers(match.Id, [], [])) failures.Add(RuntimeText.T("dns.restoreFailed", "Restore DNS on adapter {0}", name));
            }
        }
    }

    private static string[] SplitServers(IReadOnlyDictionary<string, string> extra, string key) =>
        extra.TryGetValue(key, out var v) ? v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : [];

    /// <summary>True only for the two folders the Razer and Logitech blocks create, so a history row cannot point Undo at another path.</summary>
    internal static bool IsKnownBlockPath(string path) =>
        string.Equals(path, RazerBlockFolder(), StringComparison.OrdinalIgnoreCase) || string.Equals(path, LogiBlockFolder(), StringComparison.OrdinalIgnoreCase);

    private static string RazerBlockFolder() => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Installer", "Razer");
    private static string LogiBlockFolder() => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "LogiDownloadAssistant");

    private uint ReadSvcHostSplitThreshold()
    {
        var snap = backend.ReadRegistry("HKLM", @"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB");
        return uint.TryParse(snap.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var val) ? val : 3_670_016u;
    }

    private static uint GetTotalPhysicalMemoryKb()
    {
        try
        {
            var info = GC.GetGCMemoryInfo();
            var kb = (ulong)(info.TotalAvailableMemoryBytes / 1024);
            return kb > uint.MaxValue ? uint.MaxValue : (uint)kb;
        }
        catch { return 33_554_432u; }
    }

    private static bool TryUninstallEdge()
    {
        try
        {
            var baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft", "Edge", "Application");
            if (!Directory.Exists(baseDir)) return false;
            var setup = Directory.EnumerateFiles(baseDir, "setup.exe", SearchOption.AllDirectories)
                .LastOrDefault(p => p.EndsWith(@"\Installer\setup.exe", StringComparison.OrdinalIgnoreCase));
            if (setup is null) return false;
            var psi = new System.Diagnostics.ProcessStartInfo(setup)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.ArgumentList.Add("--uninstall");
            psi.ArgumentList.Add("--system-level");
            psi.ArgumentList.Add("--force-uninstall");
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null) return false;
            return proc.WaitForExit(120_000) && proc.ExitCode == 0;
        }
        catch { return false; }
    }

    private static string HostsPath() =>
        Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");

    private static bool FileContainsMarker(string path, string marker)
    {
        try { return File.Exists(path) && File.ReadAllText(path).Contains(marker, StringComparison.Ordinal); }
        catch { return false; }
    }

    private static string? FindUltimatePerfGuid(string powercfgList)
    {
        foreach (var line in powercfgList.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.Contains("Ultimate Performance", StringComparison.OrdinalIgnoreCase))
                return ExtractFirstGuid(line);
        }
        return null;
    }

    private static string? ExtractFirstGuid(string text)
    {
        var m = System.Text.RegularExpressions.Regex.Match(text, @"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
        return m.Success ? m.Value : null;
    }

    // One wording for a failed Windows tool step; the tool's own error text stays as the tool wrote it.
    private static string StepFailed(string step, int exitCode, string error) => RuntimeText.T("tw.f.step", "{0} (exit {1}): {2}", step, exitCode, error).Trim();

    public static string FormatBytes(long bytes)
    {
        if (bytes < 0) bytes = 0;
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024L * 1024) return $"{(bytes / 1024d).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture)} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{(bytes / (1024d * 1024d)).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture)} MB";
        return $"{(bytes / (1024d * 1024d * 1024d)).ToString("0.00", System.Globalization.CultureInfo.InvariantCulture)} GB";
    }
}
