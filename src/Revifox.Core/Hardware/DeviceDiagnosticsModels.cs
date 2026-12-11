namespace Revifox.Core;

/// <summary>Explicit three-state hardware/OS capability: Unknown is never coerced to Unsupported or Supported.</summary>
public enum TriStateCapability
{
    Unknown = 0,
    Supported = 1,
    Unsupported = 2,
}

/// <summary>
/// Read-only GPU adapter identity and reported memory/driver metadata.
/// <see cref="HagsStatus"/> stays <see cref="TriStateCapability.Unknown"/> without supported OS/driver proof.
/// </summary>
public sealed record GpuAdapterInfo(
    string AdapterId,
    string? AdapterFingerprint,
    string? VendorId,
    string? DeviceId,
    string Description,
    long? DedicatedVideoMemoryBytes,
    string? DriverVersion,
    bool IsSoftwareOrRemote,
    TriStateCapability HagsStatus,
    EvidenceQuality Quality,
    string Source,
    string? Reason = null);

/// <summary>
/// Read-only storage TRIM capability for one disk/volume, keeping hardware device TRIM capability
/// (<see cref="DeviceTrimSupported"/>) strictly separate from OS filesystem policy (<see cref="OsTrimEnabled"/>).
/// USB, RAID, or inaccessible volumes remain <see cref="TriStateCapability.Unknown"/>.
/// </summary>
public sealed record StorageTrimCapabilityInfo(
    string DiskId,
    string? VolumeMount,
    StorageBusType BusType,
    StorageMediaType MediaType,
    TriStateCapability DeviceTrimSupported,
    bool? OsTrimEnabled,
    EvidenceQuality Quality,
    string Source,
    string? Reason = null);

/// <summary>Combined device inventory snapshot with hardware/driver invalidation fingerprint.</summary>
public sealed record DeviceInventorySnapshot(
    IReadOnlyList<GpuAdapterInfo> Gpus,
    IReadOnlyList<StorageTrimCapabilityInfo> StorageTrim,
    PowerState Power,
    DateTimeOffset ObservedAtUtc)
{
    public string DeviceFingerprint =>
        EvidenceRecord.PrivacySafeFingerprint(
            "device-inv-v1",
            string.Join("|", Gpus.Select(g => $"{g.AdapterFingerprint}:{g.DriverVersion}"))
            + "||"
            + string.Join("|", StorageTrim.Select(s => $"{s.DiskId}:{s.BusType}:{s.DeviceTrimSupported}:{s.OsTrimEnabled}")));
}
