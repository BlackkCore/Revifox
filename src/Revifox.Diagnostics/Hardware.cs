using Revifox.Core;
using Revifox.Windows;

namespace Revifox.Diagnostics;

/// <summary>
/// Pre-collected hardware facts. Drives come from the WMI storage reader, which lives in the non-AOT Wmi project and is run by the caller; this project never references it.
/// <paramref name="SystemDiskId"/> is the anonymous id (<c>disk0</c>) of the system drive's physical disk when the caller knows it, else null.
/// </summary>
public sealed record HardwareInfo(SourceStatus DriveStatus, IReadOnlyList<StorageHealth> Drives, string? SystemDiskId, long? PhysicalRamBytes);

public interface IHardwareInfoSource
{
    HardwareInfo Read();
}

/// <summary>Hardware classes for the health-score bands; null means unknown (never a guess, see <see cref="HealthScoreInput"/>).</summary>
public sealed record HardwareClass(HealthScoreStorageClass? Storage, HealthScoreRamClass? Ram);

public static class HardwareClassifier
{
    public static HardwareClass Classify(HardwareInfo info) => new(ClassifyStorage(info), ClassifyRam(info.PhysicalRamBytes));

    private static HealthScoreRamClass? ClassifyRam(long? bytes) =>
        bytes is > 0 ? HealthScoreHardware.RamClassFromGigabytes(bytes.Value / (1024.0 * 1024 * 1024)) : null;

    private static HealthScoreStorageClass? ClassifyStorage(HardwareInfo info)
    {
        if (info.DriveStatus != SourceStatus.Ok || info.Drives.Count == 0) return null;
        if (info.SystemDiskId is { } id)
            return info.Drives.FirstOrDefault(d => d.Id == id) is { } system ? ClassOf(system) : null;

        // Which physical disk holds Windows is unknown: external (USB) drives cannot be the system disk, and several internal disks of
        // different classes are ambiguous, so the class is unknown rather than disk0 by default.
        var classes = info.Drives.Where(d => d.Bus != StorageBusType.Usb).Select(ClassOf).Distinct().ToList();
        return classes.Count == 1 ? classes[0] : null;
    }

    /// <summary>HDD stays HDD; NVMe bus is NVMe unless the media says HDD; SATA only with SSD media. Storage-class memory, "other" buses and unknown media: no class.</summary>
    public static HealthScoreStorageClass? ClassOf(StorageHealth d) => d switch
    {
        { Media: StorageMediaType.Hdd } => HealthScoreStorageClass.Hdd,
        { Bus: StorageBusType.Nvme, Media: StorageMediaType.Ssd or StorageMediaType.Unknown } => HealthScoreStorageClass.Nvme,
        { Bus: StorageBusType.Sata, Media: StorageMediaType.Ssd } => HealthScoreStorageClass.SataSsd,
        _ => null,
    };
}

/// <summary>The real source: drives pre-collected by the caller (WMI, possibly denied), RAM read here from the OS.</summary>
public sealed class HardwareInfoSource(ReaderResult<IReadOnlyList<StorageHealth>> drives, string? systemDiskId = null) : IHardwareInfoSource
{
    public HardwareInfo Read()
    {
        var ram = PhysicalMemoryReader.ReadTotalBytes();
        return new HardwareInfo(drives.Status, drives.Data ?? [], systemDiskId, ram.Status == SourceStatus.Ok ? ram.Data : null);
    }
}
