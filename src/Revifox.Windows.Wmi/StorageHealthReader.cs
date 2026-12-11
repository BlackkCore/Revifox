namespace Revifox.Windows.Wmi;

/// <summary>
/// Physical drive list plus the anonymous <see cref="StorageHealth.Id"/> of the Windows system disk when
/// resolved unambiguously from the OS disk number via <c>MSFT_Disk</c> and <c>MSFT_PhysicalDisk</c> (<c>UniqueId</c> + <c>UniqueIdFormat</c>).
/// Hardware unique IDs are used transiently in memory for matching and are never returned or stored.
/// </summary>
public sealed record StorageInventory(ReaderResult<IReadOnlyList<StorageHealth>> Drives, string? SystemDiskId);

/// <summary>
/// Drive type/bus/size from <c>MSFT_PhysicalDisk</c> (readable as standard user) joined by <c>DeviceId</c> to
/// <c>MSFT_StorageReliabilityCounter</c> (admin only: standard user gives each disk <c>ReliabilityStatus = AccessDenied</c>).
/// Serial numbers and friendly names are never queried.
/// </summary>
public static class StorageHealthReader
{
    public const string Namespace = @"root\Microsoft\Windows\Storage";
    public const string PhysicalDiskClass = "MSFT_PhysicalDisk";
    public const string ReliabilityClass = "MSFT_StorageReliabilityCounter";
    public const string DiskClass = "MSFT_Disk";

    public static ReaderResult<IReadOnlyList<StorageHealth>> Read(IWmiQuery wmi)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> disks;
        try { disks = wmi.Select(Namespace, PhysicalDiskClass, ["DeviceId", "MediaType", "BusType", "Size"]); }
        catch (WmiQueryException e)
        {
            return new(e.Kind.ToStatus(), []);
        }
        catch (Exception)
        {
            return ReaderResult<IReadOnlyList<StorageHealth>>.ReadError([]);
        }

        var (counters, reliabilityFailure) = ReadReliabilityCounters(wmi);
        var entries = BuildEntries(disks, counters, reliabilityFailure, includeUniqueKeys: false);
        return ReaderResult<IReadOnlyList<StorageHealth>>.Ok(entries.Select(e => e.Health).ToList());
    }

    /// <summary>
    /// Reads physical drives and resolves <paramref name="systemDiskNumber"/> (from <c>IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS</c>)
    /// to the matching physical drive's anonymous <see cref="StorageHealth.Id"/> via the documented <c>MSFT_Disk.Number</c> →
    /// <c>(UniqueId, UniqueIdFormat)</c> → <c>MSFT_PhysicalDisk</c> join. Returns a null <see cref="StorageInventory.SystemDiskId"/>
    /// whenever the match is missing, unreadable, or ambiguous.
    /// </summary>
    public static StorageInventory ReadWithSystemDisk(IWmiQuery wmi, int? systemDiskNumber)
    {
        if (systemDiskNumber is not { } diskNumber || diskNumber < 0)
            return new(Read(wmi), null);

        IReadOnlyList<IReadOnlyDictionary<string, object?>> disks;
        try { disks = wmi.Select(Namespace, PhysicalDiskClass, ["DeviceId", "MediaType", "BusType", "Size", "UniqueId", "UniqueIdFormat", "HealthStatus"]); }
        catch (WmiQueryException e)
        {
            return new(new(e.Kind.ToStatus(), []), null);
        }
        catch (Exception)
        {
            return new(ReaderResult<IReadOnlyList<StorageHealth>>.ReadError([]), null);
        }

        var (counters, reliabilityFailure) = ReadReliabilityCounters(wmi);
        var entries = BuildEntries(disks, counters, reliabilityFailure, includeUniqueKeys: true);
        var drives = entries.Select(e => e.Health).ToList();
        var systemDiskId = ResolveSystemDiskId(wmi, diskNumber, entries);
        return new(ReaderResult<IReadOnlyList<StorageHealth>>.Ok(drives), systemDiskId);
    }

    private readonly record struct UniqueKey(int Format, string Id);
    private readonly record struct DiskEntry(StorageHealth Health, UniqueKey? Key);

    private static (Dictionary<string, IReadOnlyDictionary<string, object?>>? Counters, SourceStatus Failure) ReadReliabilityCounters(IWmiQuery wmi)
    {
        try
        {
            var counters = wmi.Select(Namespace, ReliabilityClass, ["DeviceId", "Wear", "Temperature", "ReadErrorsTotal"])
                .GroupBy(r => WmiValue.ToText(r.GetValueOrDefault("DeviceId")) ?? "")
                .ToDictionary(g => g.Key, g => g.First());
            return (counters, SourceStatus.Ok);
        }
        catch (WmiQueryException e)
        {
            return (null, e.Kind.ToStatus());
        }
        catch (Exception)
        {
            return (null, SourceStatus.ReadError);
        }
    }

    private static List<DiskEntry> BuildEntries(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> disks,
        Dictionary<string, IReadOnlyDictionary<string, object?>>? counters,
        SourceStatus reliabilityFailure,
        bool includeUniqueKeys)
    {
        // Id is the numeric DeviceId when non-negative, else a non-colliding fallback index: never a serial, unique id, or name.
        var ordered = disks
            .Select((d, i) => (
                Row: d,
                DeviceId: WmiValue.ToText(d.GetValueOrDefault("DeviceId")) ?? "",
                ParsedId: int.TryParse(WmiValue.ToText(d.GetValueOrDefault("DeviceId")), out var n) && n >= 0 ? (int?)n : null,
                Position: i))
            .OrderBy(x => x.ParsedId ?? int.MaxValue)
            .ThenBy(x => x.Position)
            .ToList();

        var usedIndices = ordered.Where(x => x.ParsedId is not null).Select(x => x.ParsedId!.Value).ToHashSet();
        var nextFallback = 0;

        var list = new List<DiskEntry>(ordered.Count);
        foreach (var x in ordered)
        {
            int index;
            if (x.ParsedId is { } parsed)
            {
                index = parsed;
            }
            else
            {
                while (usedIndices.Contains(nextFallback)) nextFallback++;
                index = nextFallback++;
                usedIndices.Add(index);
            }

            var health = ToHealth(x.Row, index, counters?.GetValueOrDefault(x.DeviceId), reliabilityFailure) with
            {
                DeviceReportedHealthy = WmiValue.ToInt(x.Row.GetValueOrDefault("HealthStatus")) switch
                {
                    0 => true,
                    1 or 2 => false,
                    _ => null,
                },
            };
            list.Add(new DiskEntry(health, includeUniqueKeys ? UniqueKeyOf(x.Row) : null));
        }
        return list;
    }

    private static string? ResolveSystemDiskId(IWmiQuery wmi, int diskNumber, IReadOnlyList<DiskEntry> physicalDisks)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> osDisks;
        try { osDisks = wmi.Select(Namespace, DiskClass, ["Number", "UniqueId", "UniqueIdFormat"]); }
        catch (WmiQueryException) { return null; }
        catch (Exception) { return null; }

        var matchingOsDisks = osDisks
            .Where(r => WmiValue.ToInt(r.GetValueOrDefault("Number")) == diskNumber)
            .ToList();
        if (matchingOsDisks.Count != 1) return null;

        if (UniqueKeyOf(matchingOsDisks[0]) is not { } targetKey) return null;

        var matchingPhysical = physicalDisks
            .Where(d => d.Key is { } k
                && k.Format == targetKey.Format
                && string.Equals(k.Id, targetKey.Id, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (matchingPhysical.Count != 1) return null;

        var matchedId = matchingPhysical[0].Health.Id;
        return physicalDisks.Count(d => d.Health.Id == matchedId) == 1 ? matchedId : null;
    }

    private static UniqueKey? UniqueKeyOf(IReadOnlyDictionary<string, object?> row)
    {
        var format = WmiValue.ToInt(row.GetValueOrDefault("UniqueIdFormat"));
        var id = WmiValue.ToText(row.GetValueOrDefault("UniqueId"))?.Trim();
        return format is { } f && !string.IsNullOrEmpty(id) ? new UniqueKey(f, id) : null;
    }

    private static StorageHealth ToHealth(IReadOnlyDictionary<string, object?> disk, int index, IReadOnlyDictionary<string, object?>? counter, SourceStatus failure)
    {
        var media = MapMedia(WmiValue.ToInt(disk.GetValueOrDefault("MediaType")));
        var bus = MapBus(WmiValue.ToInt(disk.GetValueOrDefault("BusType")));
        var size = WmiValue.ToLong(disk.GetValueOrDefault("Size")) is { } s and > 0 ? s : 0;
        var id = "disk" + index;

        if (failure != SourceStatus.Ok) return new(id, media, bus, size, null, null, null, failure);
        if (counter is null) return new(id, media, bus, size, null, null, null, SourceStatus.NotAvailable);

        int? wear = WmiValue.ToInt(counter.GetValueOrDefault("Wear")) is { } w and >= 0 and <= 100 ? w : null;
        var temp = WmiValue.ToInt(counter.GetValueOrDefault("Temperature"));
        var errors = WmiValue.ToLong(counter.GetValueOrDefault("ReadErrorsTotal"));
        return new(id, media, bus, size, wear, temp, errors, SourceStatus.Ok);
    }

    // MSFT_PhysicalDisk.MediaType: 0 Unspecified, 3 HDD, 4 SSD, 5 SCM.
    internal static StorageMediaType MapMedia(int? code) => code switch
    {
        3 => StorageMediaType.Hdd,
        4 => StorageMediaType.Ssd,
        5 => StorageMediaType.Scm,
        _ => StorageMediaType.Unknown,
    };

    // MSFT_PhysicalDisk.BusType: 0 Unknown, 3 ATA, 7 USB, 11 SATA, 17 NVMe; 1..16 other defined buses; beyond that unknown.
    internal static StorageBusType MapBus(int? code) => code switch
    {
        3 or 11 => StorageBusType.Sata,
        17 => StorageBusType.Nvme,
        7 => StorageBusType.Usb,
        >= 1 and <= 16 => StorageBusType.Other,
        _ => StorageBusType.Unknown,
    };
}
