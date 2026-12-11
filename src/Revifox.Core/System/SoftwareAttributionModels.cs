namespace Revifox.Core;

/// <summary>Installed software package domain.</summary>
public enum SoftwarePackageKind
{
    Win32Arp = 0,
    Win32Msi = 1,
    AppXMsix = 2,
    ProvisionedAppX = 3,
    WinGetMapped = 4,
}

/// <summary>Kind of Windows execution surface linked to an installed application.</summary>
public enum SoftwareComponentKind
{
    Service = 0,
    StartupEntry = 1,
    ScheduledTask = 2,
}

/// <summary>Confidence of attributing a service, startup entry, or scheduled task to an installed application.</summary>
public enum AttributionConfidence
{
    /// <summary>Unambiguous unique match supported by package/executable/publisher identity.</summary>
    Verified = 0,

    /// <summary>Component runs inside a shared host (e.g. svchost.exe, rundll32.exe, runtimebroker.exe); ownership is preserved as uncertain.</summary>
    SharedHostUncertain = 1,

    /// <summary>Multiple installed apps matched the same token or evidence was insufficient; never guessed.</summary>
    AmbiguousUnknown = 2,

    /// <summary>No installed application matched this component.</summary>
    Unattributed = 3,
}

/// <summary>Protection classification preventing unsafe debloat or startup recommendations.</summary>
public enum SoftwareProtectionCategory
{
    None = 0,
    SystemComponent = 1,
    WindowsUpdate = 2,
    AppFramework = 3,
    StoreOrPackageManager = 4,
    DriverOrHardwareUtility = 5,
    SecurityOrServicing = 6,
    AccessibilityOrInput = 7,
    UserExcluded = 8,
}

/// <summary>Read-only recommendation outcome for an installed application.</summary>
public enum SoftwareRecommendationKind
{
    /// <summary>Protected by OS, framework, driver, security, accessibility, or user exclusion policy.</summary>
    Protected = 0,

    /// <summary>Reversible startup optimization is preferred first when verified startup attribution exists.</summary>
    OptimizeStartupFirst = 1,

    /// <summary>Optional non-protected software eligible for user-initiated manual review/removal (never preselected).</summary>
    EligibleManualRemoval = 2,

    /// <summary>Shared-host or ambiguous attribution, or insufficient evidence; keep and surface uncertainty.</summary>
    KeepOrUnknownAttribution = 3,
}

/// <summary>Optional AppX/MSIX or provisioned package descriptor supplied alongside Win32 ARP inventory.</summary>
public sealed record AppXPackageDescriptor(
    string PackageFamilyName,
    string PackageFullName,
    string DisplayName,
    string? Publisher,
    string? Version,
    string? OwnerSidHash,
    bool IsProvisionedForFutureUsers,
    bool IsFramework = false,
    bool IsSystem = false,
    long? EstimatedReclaimableBytes = null,
    bool? IsRegisteredForCurrentUser = true);

/// <summary>Optional read-only WinGet mapping descriptor (from LiveAppData.WinGet / Revifox.WinGet).</summary>
public sealed record WinGetPackageDescriptor(
    string Id,
    string Name,
    string? InstalledVersion,
    string? AvailableVersion);

/// <summary>One service, startup entry, or scheduled task linked (or flagged as uncertain) for an app.</summary>
public sealed record SoftwareComponentLink(
    SoftwareComponentKind Kind,
    string ComponentId,
    string DisplayName,
    string? ExecutableFileName,
    bool? IsEnabledOrAutoStart,
    ObservedActivityState Activity,
    AttributionConfidence Confidence,
    string Reason);

/// <summary>Read-only attributed software inventory entry. Never preselects removal or mutates system state.</summary>
public sealed record SoftwarePackageRecord(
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
    SoftwareRecommendationKind Recommendation,
    string RecommendationReason,
    ObservedActivityState Activity,
    IReadOnlyList<SoftwareComponentLink> LinkedServices,
    IReadOnlyList<SoftwareComponentLink> LinkedStartupEntries,
    IReadOnlyList<SoftwareComponentLink> LinkedScheduledTasks,
    IReadOnlyList<SoftwareComponentLink> UncertainComponents,
    bool? IsRegisteredForCurrentUser = true)
{
    /// <summary>Removals are NEVER preselected by default.</summary>
    public bool IsSelectedByDefault => false;
}

/// <summary>Complete read-only software inventory and package attribution report.</summary>
public sealed record SoftwareInventoryAttributionReport(
    DateTimeOffset ObservedAtUtc,
    IReadOnlyList<SoftwarePackageRecord> Packages,
    IReadOnlyList<SoftwareComponentLink> UnattributedOrSharedComponents,
    SourceStatus AppsSourceStatus,
    SourceStatus ServicesSourceStatus,
    SourceStatus TasksSourceStatus,
    bool ReadOnly,
    SourceStatus StoreAppsStatus = SourceStatus.NotAvailable,
    SourceStatus ProvisionedStatus = SourceStatus.NotAvailable);
