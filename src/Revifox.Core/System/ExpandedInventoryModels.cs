namespace Revifox.Core;

/// <summary>Observed activity state; absence of a sample NEVER infers "unused".</summary>
public enum ObservedActivityState
{
    NotObservedInSample = 0,
    ObservedActive = 1,
    CountersDenied = 2,
}

/// <summary>Inventory eligibility classification: unsupported/missing target scopes stay strictly read-only.</summary>
public enum InventoryActionScope
{
    ReadOnlyDiagnostic = 0,
    CatalogMappedOnly = 1,
}

/// <summary>Read-only Windows service inventory item. Raw image paths are fingerprinted, never stored in evidence.</summary>
public sealed record ServiceInventoryItem(
    string ServiceName,
    int? StartTypeCode,
    bool DelayedAutoStart,
    string? ImageFingerprint,
    string? ExecutableFileName,
    ObservedActivityState Activity,
    InventoryActionScope ActionScope,
    EvidenceQuality Quality);

/// <summary>Read-only scheduled task registration item.</summary>
public sealed record ScheduledTaskInventoryItem(
    string TaskPathHash,
    string DisplayName,
    InventoryActionScope ActionScope,
    EvidenceQuality Quality);

/// <summary>Bounded expanded inventory snapshot beyond the startup slice.</summary>
public sealed record ExpandedInventorySnapshot(
    string ScanId,
    DateTimeOffset ObservedAtUtc,
    TimeSpan Duration,
    bool Canceled,
    SourceStatus ServicesStatus,
    IReadOnlyList<ServiceInventoryItem> Services,
    SourceStatus TasksStatus,
    IReadOnlyList<ScheduledTaskInventoryItem> ScheduledTasks,
    SourceStatus AppsStatus,
    IReadOnlyList<InstalledApp> Apps,
    SourceStatus ProcessCountersStatus,
    int ObservedProcessCount,
    IReadOnlyList<EvidenceRecord> Evidence);
