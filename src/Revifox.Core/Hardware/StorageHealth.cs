namespace Revifox.Core;

public enum StorageMediaType { Unknown, Hdd, Ssd, Scm }

public enum StorageBusType { Unknown, Sata, Nvme, Usb, Other }

/// <summary>
/// One physical drive. <see cref="Id"/> is an anonymous index like <c>disk0</c> (never a serial number or friendly name).
/// The reliability fields are only meaningful when <see cref="ReliabilityStatus"/> is Ok (standard user: AccessDenied).
/// </summary>
public sealed record StorageHealth(
    string Id,
    StorageMediaType Media,
    StorageBusType Bus,
    long SizeBytes,
    int? WearPercentUsed,
    int? TemperatureC,
    long? ReadErrorsTotal,
    SourceStatus ReliabilityStatus)
{
    public bool? DeviceReportedHealthy { get; init; }
}
