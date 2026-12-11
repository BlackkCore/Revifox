using System.Text.RegularExpressions;

namespace Revifox.Core;

/// <summary>
/// Read-only installed software inventory and package attribution analyzer.
/// Associates installed Win32 ARP/MSI, AppX/MSIX, provisioned packages, and WinGet entries with Windows services,
/// startup entries, and scheduled tasks only when verified, unambiguous evidence supports attribution.
/// Preserves shared-host and multi-match uncertainty instead of guessing, protects system/framework/driver/security
/// software, never infers "unused" from missing samples, and never preselects removals or mutates the system.
/// </summary>
public static partial class SoftwareAttributionAnalyzer
{
    private static readonly HashSet<string> SharedHostExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe",
        "rundll32.exe",
        "dllhost.exe",
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "conhost.exe",
        "taskhostw.exe",
        "wscript.exe",
        "cscript.exe",
        "msiexec.exe",
        "backgroundtaskhost.exe",
        "runtimebroker.exe",
        "sihost.exe",
        "explorer.exe",
        "mmc.exe",
        "regsvr32.exe",
        "schtasks.exe",
        "dotnet.exe",
        "javaw.exe",
        "java.exe",
        "python.exe",
        "pythonw.exe",
        "node.exe",
    };

    private static readonly HashSet<string> GenericTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "windows", "app", "application", "client", "service", "helper", "updater", "update",
        "launcher", "manager", "runtime", "installer", "setup", "tool", "tools", "utility", "desktop",
        "system", "software", "inc", "corp", "corporation", "llc", "ltd", "gmbh", "technologies", "core",
        "agent", "host", "sync", "cloud", "drive", "pro", "plus", "home", "edition", "x64", "x86", "arm64",
    };

    private static readonly string[] FrameworkMarkers =
    [
        "microsoft.vclibs", "microsoft.net", "microsoft.ui.xaml", "windowsappruntime",
        "microsoft.directx", "microsoft.services.store.engagement", "microsoft.advertising",
        "visual c++", ".net runtime", ".net desktop runtime", "windows desktop runtime",
        "asp.net core", "webview2 runtime", "edge webview2", "vc++ redistributable", "winappruntime", "microsoft.winjs",
    ];

    private static readonly string[] StoreAndPackageManagerMarkers =
    [
        "microsoft.windowsstore", "microsoft.desktopappinstaller", "microsoft store",
        "app installer", "windows package manager", "winget",
    ];

    private static readonly string[] DriverAndHardwareMarkers =
    [
        "nvidia", "amd software", "amd chipset", "radeon", "intel(r) graphics", "intel graphics",
        "intel(r) wireless", "intel(r) management engine", "realtek", "dolby", "nahimic",
        "synaptics", "elan ", "logitech g hub", "razer synapse", "corsair icue",
        "dell command", "lenovo vantage", "hp support assistant", "asus armoury", "msi center",
        "driver", "firmware", "chipset", "bluetooth", "audio console", "thunderbolt",
    ];

    private static readonly string[] SecurityAndServicingMarkers =
    [
        "windows defender", "microsoft defender", "bitlocker", "crowdstrike", "sentinelone",
        "malwarebytes", "bitdefender", "kaspersky", "eset", "norton", "mcafee", "avast", "avg ",
        "windows update", "servicing", "revifox", "antivirus", "endpoint protection", "firewall", "sechealthui",
    ];

    private static readonly string[] AccessibilityAndInputMarkers =
    [
        "nvda", "jaws", "narrator", "magnifier", "screen reader", "braille",
        "accessibility", "voice access", "ime ", "input method", "keyboard layout", "ink.handwriting", "languageexperiencepack",
    ];

    public static SoftwareInventoryAttributionReport Analyze(
        ExpandedInventorySnapshot inventory,
        IReadOnlyList<StartupItem>? startupItems = null,
        IReadOnlyList<AppXPackageDescriptor>? appXPackages = null,
        IReadOnlyList<WinGetPackageDescriptor>? winGetPackages = null,
        IReadOnlySet<string>? userExcludedPackageIds = null)
    {
        ArgumentNullException.ThrowIfNull(inventory);

        var candidates = BuildUnifiedPackages(
            inventory.Apps,
            appXPackages ?? [],
            winGetPackages ?? [],
            userExcludedPackageIds);

        var servicesByApp = candidates.ToDictionary(c => c.PackageId, _ => new List<SoftwareComponentLink>(), StringComparer.OrdinalIgnoreCase);
        var startupsByApp = candidates.ToDictionary(c => c.PackageId, _ => new List<SoftwareComponentLink>(), StringComparer.OrdinalIgnoreCase);
        var tasksByApp = candidates.ToDictionary(c => c.PackageId, _ => new List<SoftwareComponentLink>(), StringComparer.OrdinalIgnoreCase);
        var uncertainByApp = candidates.ToDictionary(c => c.PackageId, _ => new List<SoftwareComponentLink>(), StringComparer.OrdinalIgnoreCase);
        var globalUncertain = new List<SoftwareComponentLink>();

        // 1. Attribute services (never guess across shared hosts or multiple apps).
        foreach (var svc in inventory.Services)
        {
            var isAuto = svc.StartTypeCode is 2; // SERVICE_AUTO_START
            AttributeComponent(
                kind: SoftwareComponentKind.Service,
                componentId: svc.ServiceName,
                displayName: svc.ServiceName,
                executable: svc.ExecutableFileName,
                publisherHint: null,
                isEnabledOrAutoStart: isAuto,
                activity: svc.Activity,
                candidates: candidates,
                verifiedTargetMap: servicesByApp,
                uncertainTargetMap: uncertainByApp,
                globalUncertain: globalUncertain);
        }

        // 2. Attribute startup entries.
        foreach (var st in startupItems ?? [])
        {
            var exe = ExtractExeName(st.CommandPath);
            AttributeComponent(
                kind: SoftwareComponentKind.StartupEntry,
                componentId: st.Id,
                displayName: st.Name,
                executable: exe,
                publisherHint: st.Publisher,
                isEnabledOrAutoStart: st.Enabled,
                activity: ObservedActivityState.NotObservedInSample,
                candidates: candidates,
                verifiedTargetMap: startupsByApp,
                uncertainTargetMap: uncertainByApp,
                globalUncertain: globalUncertain);
        }

        // 3. Attribute scheduled tasks.
        foreach (var task in inventory.ScheduledTasks)
        {
            AttributeComponent(
                kind: SoftwareComponentKind.ScheduledTask,
                componentId: task.TaskPathHash,
                displayName: task.DisplayName,
                executable: null,
                publisherHint: null,
                isEnabledOrAutoStart: null,
                activity: ObservedActivityState.NotObservedInSample,
                candidates: candidates,
                verifiedTargetMap: tasksByApp,
                uncertainTargetMap: uncertainByApp,
                globalUncertain: globalUncertain);
        }

        // 4. Build final read-only records with honest recommendations and zero preselection.
        var records = new List<SoftwarePackageRecord>(candidates.Count);
        foreach (var c in candidates)
        {
            var svcs = servicesByApp[c.PackageId];
            var sts = startupsByApp[c.PackageId];
            var tks = tasksByApp[c.PackageId];
            var unc = uncertainByApp[c.PackageId];

            var activity = ResolveActivity(svcs, inventory.ProcessCountersStatus);
            var (rec, reason) = ClassifyRecommendation(c, svcs, sts, tks, unc);

            records.Add(new SoftwarePackageRecord(
                PackageId: c.PackageId,
                DisplayName: c.DisplayName,
                Publisher: c.Publisher,
                Version: c.Version,
                Kind: c.Kind,
                IsMachineWide: c.IsMachineWide,
                OwnerSidHash: c.OwnerSidHash,
                IsProvisionedForFutureUsers: c.IsProvisionedForFutureUsers,
                InstallDateUtc: c.InstallDateUtc,
                EstimatedReclaimableBytes: c.EstimatedReclaimableBytes,
                Protection: c.Protection,
                Recommendation: rec,
                RecommendationReason: reason,
                Activity: activity,
                LinkedServices: svcs,
                LinkedStartupEntries: sts,
                LinkedScheduledTasks: tks,
                UncertainComponents: unc,
                IsRegisteredForCurrentUser: c.IsRegisteredForCurrentUser));
        }

        return new SoftwareInventoryAttributionReport(
            ObservedAtUtc: inventory.ObservedAtUtc,
            Packages: records,
            UnattributedOrSharedComponents: globalUncertain,
            AppsSourceStatus: inventory.AppsStatus,
            ServicesSourceStatus: inventory.ServicesStatus,
            TasksSourceStatus: inventory.TasksStatus,
            ReadOnly: true);
    }

    private static List<CandidatePackage> BuildUnifiedPackages(
        IReadOnlyList<InstalledApp> arpApps,
        IReadOnlyList<AppXPackageDescriptor> appXPackages,
        IReadOnlyList<WinGetPackageDescriptor> winGetPackages,
        IReadOnlySet<string>? userExcluded)
    {
        var list = new List<CandidatePackage>(arpApps.Count + appXPackages.Count);
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var winGetByName = winGetPackages
            .Where(w => !string.IsNullOrWhiteSpace(w.Name))
            .GroupBy(w => w.Name.Trim(), StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() == 1)
            .ToDictionary(g => g.Key, g => g.Single(), StringComparer.OrdinalIgnoreCase);
        var sharedNames = arpApps.GroupBy(x => x.Name.Trim(), StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var app in arpApps)
        {
            if (string.IsNullOrWhiteSpace(app.Id) || !seenIds.Add(app.Id)) continue;
            var isMsi = LooksLikeMsiGuid(app.Id);
            var kind = isMsi ? SoftwarePackageKind.Win32Msi : SoftwarePackageKind.Win32Arp;
            if (!isMsi && winGetByName.ContainsKey(app.Name.Trim()) && !sharedNames.Contains(app.Name.Trim()))
                kind = SoftwarePackageKind.WinGetMapped;

            var protection = ClassifyProtection(app.Id, app.Name, app.Publisher, app.IsSystemComponent, app.IsUpdate, isFramework: false, userExcluded);
            list.Add(new CandidatePackage(
                PackageId: app.Id,
                DisplayName: app.Name,
                Publisher: app.Publisher,
                Version: app.Version,
                Kind: kind,
                IsMachineWide: app.IsMachineWide,
                OwnerSidHash: null,
                IsProvisionedForFutureUsers: false,
                InstallDateUtc: app.InstallDateUtc,
                EstimatedReclaimableBytes: null,
                Protection: protection,
                Tokens: ExtractSignificantTokens(app.Name, app.Id)));
        }

        foreach (var appx in appXPackages)
        {
            var id = string.IsNullOrWhiteSpace(appx.PackageFamilyName) ? appx.PackageFullName : appx.PackageFamilyName;
            if (string.IsNullOrWhiteSpace(id) || !seenIds.Add(id)) continue;

            var kind = appx.IsProvisionedForFutureUsers ? SoftwarePackageKind.ProvisionedAppX : SoftwarePackageKind.AppXMsix;
            var protection = ClassifyProtection(id, appx.DisplayName, appx.Publisher, appx.IsSystem, isUpdate: false, appx.IsFramework, userExcluded);
            list.Add(new CandidatePackage(
                PackageId: id,
                DisplayName: appx.DisplayName,
                Publisher: appx.Publisher,
                Version: appx.Version,
                Kind: kind,
                IsMachineWide: appx.IsProvisionedForFutureUsers && appx.IsRegisteredForCurrentUser == false,
                OwnerSidHash: appx.OwnerSidHash,
                IsProvisionedForFutureUsers: appx.IsProvisionedForFutureUsers,
                InstallDateUtc: null,
                EstimatedReclaimableBytes: appx.EstimatedReclaimableBytes,
                Protection: protection,
                // A packaged app does not use Run keys or services under its own name, so a shared word is not evidence.
                Tokens: [],
                IsRegisteredForCurrentUser: appx.IsRegisteredForCurrentUser));
        }

        return list;
    }

    private static void AttributeComponent(
        SoftwareComponentKind kind,
        string componentId,
        string displayName,
        string? executable,
        string? publisherHint,
        bool? isEnabledOrAutoStart,
        ObservedActivityState activity,
        IReadOnlyList<CandidatePackage> candidates,
        Dictionary<string, List<SoftwareComponentLink>> verifiedTargetMap,
        Dictionary<string, List<SoftwareComponentLink>> uncertainTargetMap,
        List<SoftwareComponentLink> globalUncertain)
    {
        // Shared-host executables (svchost.exe, rundll32.exe, runtimebroker.exe, etc.) must NEVER be guessed onto one app.
        if (!string.IsNullOrWhiteSpace(executable) && SharedHostExecutables.Contains(executable))
        {
            var sharedLink = new SoftwareComponentLink(
                kind, componentId, displayName, executable, isEnabledOrAutoStart, activity,
                AttributionConfidence.SharedHostUncertain,
                $"Hosted by shared process '{executable}'; ownership preserved as uncertain.");

            var nameMatches = FindMatchingPackages(displayName, exeBase: null, publisherHint, candidates);
            if (nameMatches.Count == 1)
                uncertainTargetMap[nameMatches[0].PackageId].Add(sharedLink);
            else
                globalUncertain.Add(sharedLink);
            return;
        }

        var exeBase = string.IsNullOrWhiteSpace(executable) ? null : Path.GetFileNameWithoutExtension(executable);
        var matches = FindMatchingPackages(displayName, exeBase, publisherHint, candidates);

        if (matches.Count == 1)
        {
            verifiedTargetMap[matches[0].PackageId].Add(new SoftwareComponentLink(
                kind, componentId, displayName, executable, isEnabledOrAutoStart, activity,
                AttributionConfidence.Verified,
                $"Unambiguously matched to '{matches[0].DisplayName}'."));
        }
        else if (matches.Count > 1)
        {
            var ambiguousLink = new SoftwareComponentLink(
                kind, componentId, displayName, executable, isEnabledOrAutoStart, activity,
                AttributionConfidence.AmbiguousUnknown,
                $"Ambiguous match across {matches.Count} installed packages; ownership not guessed.");
            foreach (var m in matches)
                uncertainTargetMap[m.PackageId].Add(ambiguousLink);
            globalUncertain.Add(ambiguousLink);
        }
        else
        {
            globalUncertain.Add(new SoftwareComponentLink(
                kind, componentId, displayName, executable, isEnabledOrAutoStart, activity,
                AttributionConfidence.Unattributed,
                "No installed package matched this component."));
        }
    }

    private static List<CandidatePackage> FindMatchingPackages(
        string displayName,
        string? exeBase,
        string? publisherHint,
        IReadOnlyList<CandidatePackage> candidates)
    {
        var compTokens = ExtractSignificantTokens(displayName, exeBase ?? "");
        if (compTokens.Count == 0) return [];

        var matched = new List<CandidatePackage>();
        foreach (var pkg in candidates)
        {
            if (pkg.Tokens.Count == 0) continue;

            // Exact significant token intersection, or unambiguous prefix on compound exe/service names (>=5 chars).
            var overlap = compTokens.Any(ct => pkg.Tokens.Contains(ct)
                || pkg.Tokens.Any(pt => pt.Length >= 5 && ct.StartsWith(pt, StringComparison.OrdinalIgnoreCase)));
            if (!overlap) continue;

            // If both sides declare a non-empty publisher and they clearly conflict, do not falsely join.
            if (!string.IsNullOrWhiteSpace(publisherHint)
                && !string.IsNullOrWhiteSpace(pkg.Publisher)
                && !PublishersCompatible(publisherHint, pkg.Publisher))
                continue;

            matched.Add(pkg);
        }

        return matched;
    }

    private static (SoftwareRecommendationKind Kind, string Reason) ClassifyRecommendation(
        CandidatePackage pkg,
        IReadOnlyList<SoftwareComponentLink> services,
        IReadOnlyList<SoftwareComponentLink> startups,
        IReadOnlyList<SoftwareComponentLink> tasks,
        IReadOnlyList<SoftwareComponentLink> uncertain)
    {
        if (pkg.Protection != SoftwareProtectionCategory.None)
        {
            return (SoftwareRecommendationKind.Protected,
                $"Protected ({pkg.Protection}); never recommended for automatic removal or startup disable.");
        }

        var enabledStartups = startups.Where(s => s.Confidence == AttributionConfidence.Verified && s.IsEnabledOrAutoStart != false).ToList();
        if (enabledStartups.Count > 0)
        {
            return (SoftwareRecommendationKind.OptimizeStartupFirst,
                $"Verified startup attribution ({enabledStartups.Count} entry/entries); prefer reversible startup optimization before removal.");
        }

        if (uncertain.Count > 0 && services.Count == 0 && startups.Count == 0 && tasks.Count == 0)
        {
            return (SoftwareRecommendationKind.KeepOrUnknownAttribution,
                "Associated component runs in a shared host or matches multiple packages; attribution preserved as uncertain.");
        }

        return (SoftwareRecommendationKind.EligibleManualRemoval,
            "Optional non-protected software eligible for user-initiated manual review (unselected by default; read-only).");
    }

    private static ObservedActivityState ResolveActivity(IReadOnlyList<SoftwareComponentLink> services, SourceStatus procStatus)
    {
        if (services.Any(s => s.Activity == ObservedActivityState.ObservedActive))
            return ObservedActivityState.ObservedActive;
        if (procStatus == SourceStatus.AccessDenied || services.Any(s => s.Activity == ObservedActivityState.CountersDenied))
            return ObservedActivityState.CountersDenied;
        return ObservedActivityState.NotObservedInSample;
    }

    private static SoftwareProtectionCategory ClassifyProtection(
        string id,
        string name,
        string? publisher,
        bool isSystemComponent,
        bool isUpdate,
        bool isFramework,
        IReadOnlySet<string>? userExcluded)
    {
        if (userExcluded is not null && userExcluded.Contains(id))
            return SoftwareProtectionCategory.UserExcluded;
        if (isUpdate)
            return SoftwareProtectionCategory.WindowsUpdate;
        if (isSystemComponent)
            return SoftwareProtectionCategory.SystemComponent;
        if (isFramework)
            return SoftwareProtectionCategory.AppFramework;

        var combined = $"{id} {name} {publisher}".ToLowerInvariant();
        if (StoreAndPackageManagerMarkers.Any(m => combined.Contains(m, StringComparison.Ordinal)))
            return SoftwareProtectionCategory.StoreOrPackageManager;
        if (FrameworkMarkers.Any(m => combined.Contains(m, StringComparison.Ordinal)))
            return SoftwareProtectionCategory.AppFramework;
        if (SecurityAndServicingMarkers.Any(m => combined.Contains(m, StringComparison.Ordinal)))
            return SoftwareProtectionCategory.SecurityOrServicing;
        if (DriverAndHardwareMarkers.Any(m => combined.Contains(m, StringComparison.Ordinal)))
            return SoftwareProtectionCategory.DriverOrHardwareUtility;
        if (AccessibilityAndInputMarkers.Any(m => combined.Contains(m, StringComparison.Ordinal)))
            return SoftwareProtectionCategory.AccessibilityOrInput;

        return SoftwareProtectionCategory.None;
    }

    private static HashSet<string> ExtractSignificantTokens(string primary, string secondary)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var source in new[] { primary, secondary })
        {
            if (string.IsNullOrWhiteSpace(source)) continue;
            foreach (Match m in TokenRegex().Matches(source))
            {
                var tok = m.Value;
                if (tok.Length < 4 || GenericTokens.Contains(tok)) continue;
                if (tok.All(char.IsDigit)) continue;
                set.Add(tok);
            }
        }
        return set;
    }

    private static bool PublishersCompatible(string a, string b)
    {
        var ta = ExtractSignificantTokens(a, "");
        var tb = ExtractSignificantTokens(b, "");
        if (ta.Count == 0 || tb.Count == 0) return true;
        return ta.Overlaps(tb);
    }

    private static string? ExtractExeName(string? commandPath)
    {
        if (string.IsNullOrWhiteSpace(commandPath)) return null;
        var m = ExeNameRegex().Match(commandPath);
        return m.Success ? Path.GetFileName(m.Value) : null;
    }

    private static bool LooksLikeMsiGuid(string id) =>
        id.Contains('{') && id.Contains('}');

    [GeneratedRegex(@"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[0-9]+", RegexOptions.CultureInvariant)]
    private static partial Regex TokenRegex();

    [GeneratedRegex(@"[^\\/\s""']+\.exe", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ExeNameRegex();

    private sealed record CandidatePackage(
        string PackageId,
        string DisplayName,
        string? Publisher,
        string? Version,
        SoftwarePackageKind Kind,
        bool IsMachineWide,
        string? OwnerSidHash,
        bool IsProvisionedForFutureUsers,
        DateTimeOffset? InstallDateUtc,
        long? EstimatedReclaimableBytes,
        SoftwareProtectionCategory Protection,
        HashSet<string> Tokens,
        bool? IsRegisteredForCurrentUser = true);
}
