namespace Revifox.Core;

/// <summary>
/// Read-only hardware and driver fault diagnostic advisor.
/// Correlates PnP error codes, signed driver metadata, GPU adapters, platform/OEM identity, and crash/driver-install
/// timeline events. Resolves official OEM support first for tuned laptops and hybrid graphics, offers official silicon
/// vendor links only on user request, preserves offline/missing telemetry honesty, and never downloads or installs drivers
/// or links to third-party driver updaters.
/// </summary>
public static class DriverFaultAdvisor
{
    private static readonly (string Marker, string Name, string OfficialUrl)[] OfficialOemPortals =
    [
        ("dell", "Dell Official Support", "https://www.dell.com/support/home"),
        ("lenovo", "Lenovo Official Support", "https://pcsupport.lenovo.com/"),
        ("hp", "HP Official Support", "https://support.hp.com/drivers"),
        ("hewlett-packard", "HP Official Support", "https://support.hp.com/drivers"),
        ("asus", "ASUS Official Support", "https://www.asus.com/support/download-center/"),
        ("asustek", "ASUS Official Support", "https://www.asus.com/support/download-center/"),
        ("acer", "Acer Official Support", "https://www.acer.com/support/drivers-and-manuals"),
        ("msi", "MSI Official Support", "https://www.msi.com/support/download"),
        ("micro-star", "MSI Official Support", "https://www.msi.com/support/download"),
        ("microsoft", "Microsoft Surface Official Support", "https://support.microsoft.com/surface"),
        ("gigabyte", "GIGABYTE Official Support", "https://www.gigabyte.com/Support"),
        ("samsung", "Samsung Official Support", "https://www.samsung.com/support/"),
        ("framework", "Framework Official Support", "https://knowledgebase.frame.work/"),
        ("razer", "Razer Official Support", "https://mysupport.razer.com/"),
    ];

    private static readonly Dictionary<string, (string Name, string OfficialUrl)> OfficialSiliconPortals =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["8086"] = ("Intel Official Download Center", "https://www.intel.com/content/www/us/en/download-center/home.html"),
            ["1002"] = ("AMD Official Drivers & Support", "https://www.amd.com/en/support/download/drivers.html"),
            ["1022"] = ("AMD Official Chipset & Platform Drivers", "https://www.amd.com/en/support/download/drivers.html"),
            ["10DE"] = ("NVIDIA Official Driver Downloads", "https://www.nvidia.com/en-us/drivers/"),
            ["10EC"] = ("Realtek Official Downloads", "https://www.realtek.com/Download/Index"),
            ["17CB"] = ("Qualcomm Official Support", "https://www.qualcomm.com/support"),
            ["14C3"] = ("MediaTek Official Support", "https://www.mediatek.com/"),
        };

    private const string WindowsUpdateOfficialUrl = "https://support.microsoft.com/windows/update-windows";

    public static DriverDiagnosticsReport Analyze(
        DateTimeOffset observedAtUtc,
        SourceStatus pnpStatus,
        IReadOnlyList<PnpDeviceFaultInfo> pnpDevices,
        SourceStatus gpuStatus,
        IReadOnlyList<GpuAdapterInfo> gpus,
        FirmwareAndSleepInfo? firmware = null,
        SourceStatus crashLogStatus = SourceStatus.NotAvailable,
        IReadOnlyList<TimelineEvent>? reliabilityEvents = null)
    {
        ArgumentNullException.ThrowIfNull(pnpDevices);
        ArgumentNullException.ThrowIfNull(gpus);

        var events = reliabilityEvents ?? [];
        var oemManufacturer = NormalizeNonGeneric(firmware?.BaseboardManufacturer) ?? NormalizeNonGeneric(firmware?.BiosVendor);
        var baseboardProduct = NormalizeNonGeneric(firmware?.BaseboardProduct);

        var distinctHardwareGpuVendors = gpus
            .Where(g => !g.IsSoftwareOrRemote && !string.IsNullOrWhiteSpace(g.VendorId))
            .Select(g => g.VendorId!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();

        var isTunedLaptopOrHybrid =
            firmware?.LidPresent == true
            || firmware?.SystemBatteriesPresent == true
            || distinctHardwareGpuVendors >= 2;

        var advisories = new List<DriverAdvisoryItem>();
        var seenFingerprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var recentCrashes = events
            .Where(e => e.Kind is TimelineEventKind.BlueScreen or TimelineEventKind.UnexpectedShutdown or TimelineEventKind.AppCrash)
            .OrderByDescending(e => e.TimeUtc)
            .Take(20)
            .ToList();

        var recentDriverInstalls = events
            .Where(e => e.Kind == TimelineEventKind.DriverInstalled)
            .OrderByDescending(e => e.TimeUtc)
            .Take(20)
            .ToList();

        // 1. Evaluate all PnP devices with faults or notable hardware classes (Display/Net/Audio/Storage).
        foreach (var dev in pnpDevices)
        {
            if (string.IsNullOrWhiteSpace(dev.DeviceFingerprint) || !seenFingerprints.Add(dev.DeviceFingerprint))
                continue;

            var hasPnpFault = dev.ConfigManagerErrorCode is > 0;
            var evidence = new List<string>();
            if (hasPnpFault)
                evidence.Add($"PnP ConfigManagerErrorCode={dev.ConfigManagerErrorCode} ({DescribePnpError(dev.ConfigManagerErrorCode!.Value)}).");

            var matchedEvents = CorrelateEvents(dev.DeviceName, dev.DriverProvider, dev.InfName, recentCrashes, recentDriverInstalls);
            evidence.AddRange(matchedEvents);

            if (!hasPnpFault && matchedEvents.Count == 0 && !IsKeyHardwareClass(dev.DeviceClass))
                continue;

            var severity = hasPnpFault || matchedEvents.Count > 0
                ? DriverAdvisorySeverity.CorrelatedFault
                : DriverAdvisorySeverity.HealthyNoFaultObserved;

            var sources = BuildOfficialSources(oemManufacturer, dev.VendorId, dev.DriverProvider, isTunedLaptopOrHybrid);
            var summary = severity == DriverAdvisorySeverity.CorrelatedFault
                ? $"Observed hardware/driver fault signal for '{dev.DeviceName}'. Check official {(isTunedLaptopOrHybrid ? "OEM" : "vendor")} release notes before updating manually."
                : $"No PnP fault or correlated crash observed for '{dev.DeviceName}'. Offline check cannot verify whether a newer compatible version exists.";

            advisories.Add(new DriverAdvisoryItem(
                DeviceFingerprint: dev.DeviceFingerprint,
                DeviceName: dev.DeviceName,
                DeviceClass: dev.DeviceClass,
                VendorId: dev.VendorId,
                DriverVersion: dev.DriverVersion,
                DriverProvider: dev.DriverProvider,
                InfName: dev.InfName,
                ConfigManagerErrorCode: dev.ConfigManagerErrorCode,
                Severity: severity,
                Summary: summary,
                CorrelatedEvidence: evidence,
                RecommendedSources: sources,
                IsDocumentedFixVerified: false));
        }

        // 2. Include hardware GPUs not already covered by PnP records (e.g. when PnP query was partial).
        foreach (var gpu in gpus)
        {
            if (gpu.IsSoftwareOrRemote) continue;
            var gpuFp = string.IsNullOrWhiteSpace(gpu.AdapterFingerprint) ? gpu.AdapterId : gpu.AdapterFingerprint;
            if (!seenFingerprints.Add(gpuFp)) continue;

            var matchedEvents = CorrelateEvents(gpu.Description, VendorNameFromId(gpu.VendorId), null, recentCrashes, recentDriverInstalls);
            var severity = matchedEvents.Count > 0
                ? DriverAdvisorySeverity.CorrelatedFault
                : DriverAdvisorySeverity.HealthyNoFaultObserved;

            var sources = BuildOfficialSources(oemManufacturer, gpu.VendorId, VendorNameFromId(gpu.VendorId), isTunedLaptopOrHybrid);
            var summary = severity == DriverAdvisorySeverity.CorrelatedFault
                ? $"Correlated crash/driver event near GPU '{gpu.Description}'. Prefer official {(isTunedLaptopOrHybrid ? "OEM" : "GPU vendor")} driver support."
                : $"No GPU fault observed for '{gpu.Description}'. Offline diagnostics do not auto-download or verify remote driver versions.";

            advisories.Add(new DriverAdvisoryItem(
                DeviceFingerprint: gpuFp,
                DeviceName: gpu.Description,
                DeviceClass: "Display",
                VendorId: gpu.VendorId,
                DriverVersion: gpu.DriverVersion,
                DriverProvider: VendorNameFromId(gpu.VendorId),
                InfName: null,
                ConfigManagerErrorCode: null,
                Severity: severity,
                Summary: summary,
                CorrelatedEvidence: matchedEvents,
                RecommendedSources: sources,
                IsDocumentedFixVerified: false));
        }

        // 3. Honest uncertainty when both PnP and GPU telemetry are unavailable/denied.
        if (advisories.Count == 0 && pnpStatus != SourceStatus.Ok && gpuStatus != SourceStatus.Ok)
        {
            advisories.Add(new DriverAdvisoryItem(
                DeviceFingerprint: "telemetry-unavailable",
                DeviceName: "Hardware and driver telemetry unavailable",
                DeviceClass: null,
                VendorId: null,
                DriverVersion: null,
                DriverProvider: null,
                InfName: null,
                ConfigManagerErrorCode: null,
                Severity: DriverAdvisorySeverity.UncertainOrOffline,
                Summary: $"Unable to inspect PnP ({pnpStatus}) or GPU ({gpuStatus}) state. Revifox will not guess driver health or recommend blind updates.",
                CorrelatedEvidence: [$"PnP status={pnpStatus}", $"GPU status={gpuStatus}", $"Crash log status={crashLogStatus}"],
                RecommendedSources: BuildOfficialSources(oemManufacturer, null, null, isTunedLaptopOrHybrid),
                IsDocumentedFixVerified: false));
        }

        var ordered = advisories
            .OrderByDescending(a => a.Severity)
            .ThenBy(a => a.DeviceName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var notice = "Read-only offline hardware & driver diagnostics. No automatic driver downloads, installations, firmware flashes, or third-party driver updaters.";

        return new DriverDiagnosticsReport(
            ObservedAtUtc: observedAtUtc,
            OemManufacturer: oemManufacturer,
            BaseboardProduct: baseboardProduct,
            IsTunedLaptopOrHybrid: isTunedLaptopOrHybrid,
            Advisories: ordered,
            PnpSourceStatus: pnpStatus,
            GpuSourceStatus: gpuStatus,
            CrashLogStatus: crashLogStatus,
            OnlineLookupAvailable: false,
            ReadOnly: true,
            Notice: notice);
    }

    private static IReadOnlyList<OfficialDriverSourceLink> BuildOfficialSources(
        string? oemManufacturer,
        string? vendorId,
        string? driverProvider,
        bool isTunedLaptopOrHybrid)
    {
        var links = new List<OfficialDriverSourceLink>(3);
        var oemLink = ResolveOemPortal(oemManufacturer);
        var siliconLink = ResolveSiliconPortal(vendorId, driverProvider);

        if (isTunedLaptopOrHybrid && oemLink is not null)
        {
            links.Add(new OfficialDriverSourceLink(
                oemLink.Value.Name,
                oemLink.Value.OfficialUrl,
                DriverSourcePriority.OfficialOemFirst,
                "Official OEM support is preferred first for tuned laptops and hybrid graphics."));
        }

        if (siliconLink is not null)
        {
            links.Add(new OfficialDriverSourceLink(
                siliconLink.Value.Name,
                siliconLink.Value.OfficialUrl,
                DriverSourcePriority.OfficialSiliconVendor,
                isTunedLaptopOrHybrid
                    ? "Official silicon vendor portal (check OEM-tuned driver guidance first)."
                    : "Official silicon vendor driver download portal."));
        }

        if (!isTunedLaptopOrHybrid && oemLink is not null)
        {
            links.Add(new OfficialDriverSourceLink(
                oemLink.Value.Name,
                oemLink.Value.OfficialUrl,
                DriverSourcePriority.OfficialOemFirst,
                "Official motherboard/system OEM support portal."));
        }

        links.Add(new OfficialDriverSourceLink(
            "Microsoft Windows Update (Optional Driver Updates)",
            WindowsUpdateOfficialUrl,
            DriverSourcePriority.WindowsUpdateOfficial,
            "Official Windows Update driver channel; verify whether a documented fix applies before installing."));

        return links;
    }

    private static (string Name, string OfficialUrl)? ResolveOemPortal(string? manufacturer)
    {
        if (string.IsNullOrWhiteSpace(manufacturer)) return null;
        var lower = manufacturer.ToLowerInvariant();
        foreach (var (marker, name, url) in OfficialOemPortals)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
                return (name, url);
        }
        return null;
    }

    private static (string Name, string OfficialUrl)? ResolveSiliconPortal(string? vendorId, string? provider)
    {
        if (!string.IsNullOrWhiteSpace(vendorId) && OfficialSiliconPortals.TryGetValue(vendorId.Trim(), out var byId))
            return byId;

        if (string.IsNullOrWhiteSpace(provider)) return null;
        var lower = provider.ToLowerInvariant();
        if (lower.Contains("nvidia", StringComparison.Ordinal)) return OfficialSiliconPortals["10DE"];
        if (lower.Contains("advanced micro devices", StringComparison.Ordinal) || lower.Contains("amd", StringComparison.Ordinal))
            return OfficialSiliconPortals["1002"];
        if (lower.Contains("intel", StringComparison.Ordinal)) return OfficialSiliconPortals["8086"];
        if (lower.Contains("realtek", StringComparison.Ordinal)) return OfficialSiliconPortals["10EC"];
        if (lower.Contains("qualcomm", StringComparison.Ordinal)) return OfficialSiliconPortals["17CB"];
        if (lower.Contains("mediatek", StringComparison.Ordinal)) return OfficialSiliconPortals["14C3"];
        return null;
    }

    private static List<string> CorrelateEvents(
        string deviceName,
        string? provider,
        string? infName,
        IReadOnlyList<TimelineEvent> crashes,
        IReadOnlyList<TimelineEvent> driverInstalls)
    {
        var matches = new List<string>();
        var tokens = new List<string>();
        if (!string.IsNullOrWhiteSpace(provider) && provider.Length >= 3) tokens.Add(provider);
        if (!string.IsNullOrWhiteSpace(infName) && infName.Length >= 4) tokens.Add(Path.GetFileNameWithoutExtension(infName));
        foreach (var word in deviceName.Split([' ', '-', '_', '(', ')'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (word.Length >= 5 && !word.Equals("Microsoft", StringComparison.OrdinalIgnoreCase) && !word.Equals("Windows", StringComparison.OrdinalIgnoreCase))
                tokens.Add(word);
        }

        if (tokens.Count == 0) return matches;

        foreach (var c in crashes)
        {
            var text = $"{c.Title} {c.Detail}";
            if (tokens.Any(t => text.Contains(t, StringComparison.OrdinalIgnoreCase))
                || (c.Kind == TimelineEventKind.BlueScreen && text.Contains("0x00000116", StringComparison.OrdinalIgnoreCase) && deviceName.Contains("Display", StringComparison.OrdinalIgnoreCase)))
            {
                matches.Add($"Correlated {c.Kind} at {c.TimeUtc:u}: {c.Title}");
                if (matches.Count >= 3) break;
            }
        }

        foreach (var d in driverInstalls)
        {
            var text = $"{d.Title} {d.Detail}";
            if (tokens.Any(t => text.Contains(t, StringComparison.OrdinalIgnoreCase)))
            {
                matches.Add($"Recent driver install at {d.TimeUtc:u}: {d.Title}");
                if (matches.Count >= 5) break;
            }
        }

        return matches;
    }

    private static bool IsKeyHardwareClass(string? deviceClass) =>
        deviceClass is not null && (
            deviceClass.Equals("Display", StringComparison.OrdinalIgnoreCase)
            || deviceClass.Equals("Net", StringComparison.OrdinalIgnoreCase)
            || deviceClass.Equals("MEDIA", StringComparison.OrdinalIgnoreCase)
            || deviceClass.Equals("SCSIAdapter", StringComparison.OrdinalIgnoreCase)
            || deviceClass.Equals("DiskDrive", StringComparison.OrdinalIgnoreCase));

    private static string? VendorNameFromId(string? vendorId) => vendorId?.ToUpperInvariant() switch
    {
        "8086" => "Intel",
        "1002" or "1022" => "AMD",
        "10DE" => "NVIDIA",
        "10EC" => "Realtek",
        "17CB" => "Qualcomm",
        "14C3" => "MediaTek",
        _ => null,
    };

    private static string? NormalizeNonGeneric(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var trimmed = text.Trim();
        if (trimmed.Equals("To be filled by O.E.M.", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("Default string", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("System manufacturer", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("System Product Name", StringComparison.OrdinalIgnoreCase))
            return null;
        return trimmed;
    }

    private static string DescribePnpError(int code) => code switch
    {
        1 => "Device is not configured correctly",
        10 => "Device cannot start",
        12 => "Not enough free resources",
        18 => "Reinstall the drivers for this device",
        22 => "Device is disabled",
        28 => "Drivers for this device are not installed",
        31 => "Device is not working properly because Windows cannot load required drivers",
        39 => "Windows cannot load the device driver (corrupted or missing)",
        43 => "Windows has stopped this device because it has reported problems",
        45 => "Hardware device is not connected",
        52 => "Windows cannot verify the digital signature for the drivers",
        _ => $"PnP problem code {code}",
    };
}
