namespace Revifox.Core;

/// <summary>Priority tier for an official read-only driver support link.</summary>
public enum DriverSourcePriority
{
    /// <summary>Official laptop/PC OEM support portal — preferred first for tuned laptops and hybrid graphics.</summary>
    OfficialOemFirst = 0,

    /// <summary>Official silicon/component vendor portal (Intel, AMD, NVIDIA, Realtek, Qualcomm, MediaTek).</summary>
    OfficialSiliconVendor = 1,

    /// <summary>Official Microsoft Windows Update / Optional Driver Updates channel.</summary>
    WindowsUpdateOfficial = 2,
}

/// <summary>Diagnostic severity of a hardware/driver advisory.</summary>
public enum DriverAdvisorySeverity
{
    /// <summary>No PnP error code or correlated crash/fault observed.</summary>
    HealthyNoFaultObserved = 0,

    /// <summary>Telemetry unavailable/denied or offline comparison cannot determine whether a newer fix exists.</summary>
    UncertainOrOffline = 1,

    /// <summary>Observed PnP error code and/or correlated crash, bugcheck, or recent driver-install fault.</summary>
    CorrelatedFault = 2,
}

/// <summary>Data-minimized PnP device and signed driver snapshot (no raw serials or user paths).</summary>
public sealed record PnpDeviceFaultInfo(
    string DeviceFingerprint,
    string DeviceName,
    string? DeviceClass,
    string? VendorId,
    string? DeviceId,
    int? ConfigManagerErrorCode,
    string? DriverVersion,
    string? DriverProvider,
    string? InfName,
    DateTimeOffset? DriverDateUtc,
    EvidenceQuality Quality);

/// <summary>One official, read-only HTTPS support portal link (never a third-party driver updater).</summary>
public sealed record OfficialDriverSourceLink(
    string SourceName,
    string OfficialUrl,
    DriverSourcePriority Priority,
    string Reason);

/// <summary>Read-only driver diagnostic advisory for a hardware device.</summary>
public sealed record DriverAdvisoryItem(
    string DeviceFingerprint,
    string DeviceName,
    string? DeviceClass,
    string? VendorId,
    string? DriverVersion,
    string? DriverProvider,
    string? InfName,
    int? ConfigManagerErrorCode,
    DriverAdvisorySeverity Severity,
    string Summary,
    IReadOnlyList<string> CorrelatedEvidence,
    IReadOnlyList<OfficialDriverSourceLink> RecommendedSources,
    bool IsDocumentedFixVerified)
{
    /// <summary>Revifox NEVER downloads, flashes, or installs drivers automatically.</summary>
    public bool AutoDownloadOrInstallAllowed => false;
}

/// <summary>Complete read-only hardware and driver fault diagnostic report.</summary>
public sealed record DriverDiagnosticsReport(
    DateTimeOffset ObservedAtUtc,
    string? OemManufacturer,
    string? BaseboardProduct,
    bool IsTunedLaptopOrHybrid,
    IReadOnlyList<DriverAdvisoryItem> Advisories,
    SourceStatus PnpSourceStatus,
    SourceStatus GpuSourceStatus,
    SourceStatus CrashLogStatus,
    bool OnlineLookupAvailable,
    bool ReadOnly,
    string Notice);
