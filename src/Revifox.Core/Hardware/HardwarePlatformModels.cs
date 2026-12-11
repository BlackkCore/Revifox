namespace Revifox.Core;

/// <summary>Firmware boot mode reported by Windows <c>GetFirmwareType</c>.</summary>
public enum FirmwareMode
{
    Unknown = 0,
    LegacyBios = 1,
    Uefi = 2,
}

/// <summary>Core count breakdown for one hardware efficiency class (e.g. hybrid x64 P-cores vs E-cores or ARM64 big.LITTLE).</summary>
public sealed record CpuEfficiencyClassSummary(byte EfficiencyClass, int PhysicalCores, int LogicalProcessors);

/// <summary>
/// Read-only CPU topology snapshot from <c>GetLogicalProcessorInformationEx</c>.
/// </summary>
public sealed record CpuTopologyInfo(
    string Architecture,
    int PhysicalCores,
    int LogicalProcessors,
    int ProcessorGroups,
    int NumaNodes,
    bool HasSmt,
    bool IsHybrid,
    IReadOnlyList<CpuEfficiencyClassSummary> EfficiencyClasses,
    EvidenceQuality Quality,
    string Source = "GetLogicalProcessorInformationEx",
    string? Reason = null);

/// <summary>One populated physical memory module reported by CIM <c>Win32_PhysicalMemory</c> (no serial numbers).</summary>
public sealed record MemoryModuleInfo(
    long? CapacityBytes,
    int? ConfiguredSpeedMHzReported,
    int? RatedSpeedMHzReported,
    string SpeedUnit,
    int? SmbiosMemoryType,
    int? FormFactor);

/// <summary>
/// Bounded RAM configuration from CIM <c>Win32_PhysicalMemory</c> / <c>Win32_PhysicalMemoryArray</c>.
/// Speed values are labeled strictly as reported API values with no unverified transfer-rate conversion.
/// </summary>
public sealed record MemoryConfigurationInfo(
    long? TotalReportedBytes,
    int OccupiedSlots,
    int? TotalSlots,
    IReadOnlyList<MemoryModuleInfo> Modules,
    bool TopologyIncomplete,
    EvidenceQuality Quality,
    string Source = "CIM:Win32_PhysicalMemory",
    string? Reason = null);

/// <summary>
/// Firmware mode, non-identifying BIOS/baseboard strings (no serials), and OS-reported sleep state capabilities.
/// </summary>
public sealed record FirmwareAndSleepInfo(
    FirmwareMode FirmwareMode,
    string? BiosVendor,
    string? BiosVersion,
    string? BaseboardManufacturer,
    string? BaseboardProduct,
    bool? SupportsModernStandbyS0Ix,
    bool? SupportsS3Sleep,
    bool? SupportsS4Hibernate,
    bool? SupportsFastS4,
    bool? LidPresent,
    bool? SystemBatteriesPresent,
    EvidenceQuality Quality,
    string Source = "GetFirmwareType+GetPwrCapabilities+CIM",
    string? Reason = null);

/// <summary>Combined hardware platform snapshot with explicit per-domain quality and cache invalidation fingerprint.</summary>
public sealed record HardwarePlatformSnapshot(
    CpuTopologyInfo Cpu,
    MemoryConfigurationInfo Memory,
    FirmwareAndSleepInfo FirmwareAndSleep,
    DateTimeOffset ObservedAtUtc)
{
    public string HardwareFingerprint =>
        EvidenceRecord.PrivacySafeFingerprint(
            "hw-platform-v1",
            $"{Cpu.Architecture}|{Cpu.PhysicalCores}|{Cpu.LogicalProcessors}|{Cpu.IsHybrid}|{Memory.TotalReportedBytes}|{Memory.OccupiedSlots}|{FirmwareAndSleep.FirmwareMode}|{FirmwareAndSleep.BiosVersion}");
}
