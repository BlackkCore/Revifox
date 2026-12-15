using System.Text.RegularExpressions;

namespace Revifox.Engine.Windows.V1;

/// <summary>
/// Undo replays a stored snapshot as the elevated user, so a tampered or corrupted history row must never be able to name a target Revifox does not change itself.
/// This checks every registry value, service, scheduled task, optional feature and path in a row against the targets the tweak, Scan &amp; Boost
/// and Config &amp; Updates catalogs define. Nothing here changes Windows or deletes a row.
/// </summary>
internal static partial class UndoGuard
{
    private static readonly HashSet<string> Registry = BuildRegistry();
    private static readonly HashSet<string> Services = BuildServices();
    private static readonly HashSet<string> Tasks = new(ScanBoostEngine.KnownTasks.Concat(ConfigUpdatesEngine.WindowsUpdateTasks), StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> Features = new(ConfigUpdatesEngine.FeatureSpecs.Select(f => f.FeatureName), StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> Kinds = new(["String", "ExpandString", "MultiString", "Binary", "DWord", "QWord"], StringComparer.OrdinalIgnoreCase);

    private static string RegKey(string hive, string path, string name) => $"{hive}\\{path}\\{name}";

    private static HashSet<string> BuildRegistry()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in WinUtilTweakCatalog.All)
            foreach (var r in t.Registry) set.Add(RegKey(r.Hive, r.Path, r.Name));
        foreach (var r in ScanBoostEngine.KnownRegistryTargets.Concat(ConfigUpdatesEngine.TrackedUpdateRegs)) set.Add(RegKey(r.Hive, r.Path, r.Name));
        // Written by special handlers, not listed in a tweak's declarative registry list.
        set.Add(RegKey("HKLM", @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode"));
        set.Add(RegKey("HKLM", @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "DisableOverlays"));
        set.Add(RegKey("HKLM", @"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB"));
        return set;
    }

    private static HashSet<string> BuildServices()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in WinUtilTweakCatalog.All)
            foreach (var s in t.Services) set.Add(s.ServiceName);
        foreach (var s in ScanBoostEngine.KnownServices.Concat(ConfigUpdatesEngine.WindowsUpdateServices)) set.Add(s);
        return set;
    }

    [GeneratedRegex(@"^\{[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}$")]
    private static partial Regex AdapterId();

    [GeneratedRegex(@"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")]
    private static partial Regex GuidShape();

    /// <summary>Why <paramref name="orig"/> must not be replayed for <paramref name="actionId"/>, or an empty list when it is safe.</summary>
    public static IReadOnlyList<string> Violations(string actionId, ActionStateSnapshot orig, ActionStateSnapshot? applied)
    {
        var bad = new List<string>();
        var known = actionId.StartsWith("scan.", StringComparison.Ordinal)
            || actionId.StartsWith("feature.", StringComparison.Ordinal)
            || actionId == "config.updateprofile"
            || (actionId.StartsWith("tweak.", StringComparison.Ordinal) && WinUtilTweakCatalog.FindById(actionId["tweak.".Length..]) is not null);
        if (!known) bad.Add($"unknown action '{actionId}'");

        foreach (var snap in new[] { orig, applied })
        {
            if (snap is null) continue;
            foreach (var r in snap.Registry)
            {
                if (!Registry.Contains(RegKey(r.Hive, r.Path, r.Name))) bad.Add($"registry {r.Hive}\\{r.Path}\\{r.Name}");
                else if (r.Existed && !Kinds.Contains(r.ValueKind)) bad.Add($"registry kind {r.ValueKind}");
                // A COM server value names code to load: the only one Revifox writes (the classic context menu) is empty, so nothing else is replayed there.
                else if (r.Existed && r.Path.EndsWith(@"\InprocServer32", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(r.Value)) bad.Add($"registry value {r.Path}");
            }
            foreach (var s in snap.Services)
                if (!Services.Contains(s.ServiceName)) bad.Add($"service {s.ServiceName}");
            foreach (var t in snap.Tasks)
                if (!Tasks.Contains(t.TaskPath) && !ConfigUpdatesEngine.IsUpdateTask(t.TaskPath)) bad.Add($"task {t.TaskPath}");
            foreach (var st in snap.Startups)
                if (st.Scope is not ("HKCU" or "HKLM") || string.IsNullOrWhiteSpace(st.Name)) bad.Add($"startup {st.Scope}\\{st.Name}");
            if (snap.Extra is { } extra) ValidateExtra(extra, bad);
        }
        return bad;
    }

    private static void ValidateExtra(IReadOnlyDictionary<string, string> extra, List<string> bad)
    {
        if (extra.TryGetValue("FeatureName", out var f) && !Features.Contains(f)) bad.Add($"feature {f}");
        if (extra.TryGetValue("RazerBlockPath", out var razer) && !WinUtilTweakEngine.IsKnownBlockPath(razer)) bad.Add($"path {razer}");
        if (extra.TryGetValue("LogiBlockPath", out var logi) && !WinUtilTweakEngine.IsKnownBlockPath(logi)) bad.Add($"path {logi}");
        if (extra.TryGetValue("PowerSchemeGuid", out var g) && !GuidShape().IsMatch(g)) bad.Add("power scheme id");
        if (extra.TryGetValue("DnsAdapters", out var ids) && ids.Split('|', StringSplitOptions.RemoveEmptyEntries).Any(id => !AdapterId().IsMatch(id))) bad.Add("dns adapter id");
        foreach (var (key, value) in extra)
        {
            if (!key.StartsWith("Dns.", StringComparison.Ordinal)) continue;
            var dot = key.LastIndexOf('.');
            var id = dot > 4 ? key[4..dot] : "";
            if (!AdapterId().IsMatch(id) || key[(dot + 1)..] is not ("v4" or "v6")
                || value.Split(',', StringSplitOptions.RemoveEmptyEntries).Any(a => !System.Net.IPAddress.TryParse(a, out _)))
                bad.Add($"dns value {key}");
        }
        if (extra.TryGetValue("DnsPreset", out var preset) && !WinUtilTweakEngine.DnsPresetNames.Contains(preset, StringComparer.OrdinalIgnoreCase)) bad.Add($"dns preset {preset}");
    }
}
