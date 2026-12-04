using System.Globalization;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>The three places installed programs are listed; each is read (and can fail) on its own.</summary>
public enum InstalledAppView { Hklm64, Hklm32, Hkcu }

/// <param name="ViewStatuses">One entry per <see cref="InstalledAppView"/>; Ok includes "key absent". Only a view that is not Ok makes <see cref="Apps"/> a partial list.</param>
public sealed record InstalledAppReadResult(SourceStatus Status, IReadOnlyList<InstalledApp> Apps, IReadOnlyDictionary<InstalledAppView, SourceStatus> ViewStatuses)
{
    /// <summary>True when every view was read (or is absent): safe to treat <see cref="Apps"/> as the full list and diff it against the last one.</summary>
    public bool IsComplete => ViewStatuses.Values.All(s => s == SourceStatus.Ok);

    /// <summary>True when all machine-wide HKLM views (64-bit and 32-bit) were read cleanly (used when running as LOCAL SERVICE, T16).</summary>
    public bool IsMachineComplete =>
        ViewStatuses.TryGetValue(InstalledAppView.Hklm64, out var h64) && h64 == SourceStatus.Ok
        && ViewStatuses.TryGetValue(InstalledAppView.Hklm32, out var h32) && h32 == SourceStatus.Ok;
}

/// <summary>
/// Programs from the Uninstall keys (HKLM 64-bit view, HKLM 32-bit view, HKCU). Entries without a usable DisplayName are skipped;
/// SystemComponent=1 entries and update-style entries (ParentKeyName / ReleaseType present) are flagged, not dropped.
/// A key name present in both HKLM views is listed once (native view wins). Id is <c>hklm:&lt;key&gt;</c> / <c>hkcu:&lt;key&gt;</c>, case-folded.
/// A view whose Uninstall key does not exist (<see cref="IRegistryReader"/> reports a missing key as NotAvailable) is Ok and empty: nothing is installed
/// there. Access denied and read errors (I/O failures, also on one entry's DisplayName) make a view not Ok, so the list is incomplete; an exception from the
/// registry reader escapes (the caller treats it as an incomplete read). Name, Publisher, Version are capped at 256 characters.
/// </summary>
public static class InstalledAppReader
{
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    /// <summary>Ok when at least one view was read, else AccessDenied. Does not say whether the list is complete: use <see cref="ReadDetailed"/> for that.</summary>
    public static ReaderResult<IReadOnlyList<InstalledApp>> Read(IRegistryReader registry, string? profileDir = null)
    {
        var r = ReadDetailed(registry, profileDir);
        return new ReaderResult<IReadOnlyList<InstalledApp>>(r.Status, r.Apps);
    }

    /// <summary>The apps of every readable view plus the status of each view, so a partial list can be told from a complete one.</summary>
    public static InstalledAppReadResult ReadDetailed(IRegistryReader registry, string? profileDir = null, bool includeUserView = true)
    {
        var apps = new List<InstalledApp>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var statuses = new Dictionary<InstalledAppView, SourceStatus>
        {
            [InstalledAppView.Hklm64] = ReadView(registry, RegistryHive.LocalMachine, RegistryView.Registry64, "hklm", true, apps, seen, profileDir),
            [InstalledAppView.Hklm32] = ReadView(registry, RegistryHive.LocalMachine, RegistryView.Registry32, "hklm", true, apps, seen, profileDir),
            [InstalledAppView.Hkcu] = includeUserView
                ? ReadView(registry, RegistryHive.CurrentUser, RegistryView.Registry64, "hkcu", false, apps, seen, profileDir)
                : SourceStatus.NotAvailable,
        };
        var status = statuses.Values.Contains(SourceStatus.Ok) ? SourceStatus.Ok
            : statuses.Values.Contains(SourceStatus.AccessDenied) ? SourceStatus.AccessDenied : SourceStatus.ReadError;
        return new InstalledAppReadResult(status, apps, statuses);
    }

    private static SourceStatus ReadView(IRegistryReader reg, RegistryHive hive, RegistryView view, string prefix, bool machineWide,
        List<InstalledApp> apps, HashSet<string> seen, string? profileDir)
    {
        var keys = reg.SubKeyNames(hive, view, UninstallKey);
        if (keys.Status == SourceStatus.NotAvailable) return SourceStatus.Ok; // key absent: nothing installed in this view
        if (keys.Status != SourceStatus.Ok) return keys.Status;
        var result = SourceStatus.Ok;
        foreach (var key in keys.Data)
        {
            var id = PathPrivacy.Sanitize($"{prefix}:{key}", profileDir).ToLowerInvariant();
            if (seen.Contains(id)) continue;
            var sub = $@"{UninstallKey}\{key}";
            var nameResult = reg.ReadString(hive, view, sub, "DisplayName");
            // NotAvailable = no/wrong-typed DisplayName (or the key vanished): skipped. Any other failure hides an app, so the view is incomplete.
            if (nameResult.Status is SourceStatus.AccessDenied or SourceStatus.ReadError && result == SourceStatus.Ok) result = nameResult.Status;
            var name = nameResult.Data?.Trim();
            if (string.IsNullOrEmpty(name)) continue;
            seen.Add(id);
            apps.Add(new InstalledApp(id, EventTimeline.Cap(PathPrivacy.Sanitize(name, profileDir)),
                Text(reg, hive, view, sub, "Publisher", profileDir), Text(reg, hive, view, sub, "DisplayVersion", profileDir),
                ParseDate(reg.ReadString(hive, view, sub, "InstallDate").Data), machineWide,
                reg.ReadNumber(hive, view, sub, "SystemComponent").Data == 1,
                Has(reg, hive, view, sub, "ParentKeyName") || Has(reg, hive, view, sub, "ReleaseType")));
        }
        return result;
    }

    private static string? Text(IRegistryReader reg, RegistryHive hive, RegistryView view, string sub, string value, string? profileDir) =>
        reg.ReadString(hive, view, sub, value).Data is { } s && !string.IsNullOrWhiteSpace(s) ? EventTimeline.Cap(PathPrivacy.Sanitize(s.Trim(), profileDir)) : null;

    private static bool Has(IRegistryReader reg, RegistryHive hive, RegistryView view, string sub, string value) =>
        !string.IsNullOrWhiteSpace(reg.ReadString(hive, view, sub, value).Data);

    private static DateTimeOffset? ParseDate(string? raw) =>
        raw is { Length: 8 } && DateTime.TryParseExact(raw, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            ? new DateTimeOffset(d, TimeSpan.Zero)
            : null;
}
