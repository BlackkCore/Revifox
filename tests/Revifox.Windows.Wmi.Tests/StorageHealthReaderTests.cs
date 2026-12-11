using static Revifox.Windows.Wmi.Tests.FakeWmiQuery;

namespace Revifox.Windows.Wmi.Tests;

public class StorageHealthReaderTests
{
    private const string Ns = StorageHealthReader.Namespace;
    private const string Disk = StorageHealthReader.PhysicalDiskClass;
    private const string Rel = StorageHealthReader.ReliabilityClass;

    private static IReadOnlyDictionary<string, object?> D(string id, object? media, object? bus, object? size) =>
        Bag(("DeviceId", id), ("MediaType", media), ("BusType", bus), ("Size", size));

    private static IReadOnlyDictionary<string, object?> R(string id, object? wear, object? temp, object? readErr) =>
        Bag(("DeviceId", id), ("Wear", wear), ("Temperature", temp), ("ReadErrorsTotal", readErr));

    [Theory]
    [InlineData((ushort)3, StorageMediaType.Hdd)]
    [InlineData((ushort)4, StorageMediaType.Ssd)]
    [InlineData((ushort)5, StorageMediaType.Scm)]
    [InlineData((ushort)0, StorageMediaType.Unknown)]
    [InlineData((ushort)99, StorageMediaType.Unknown)]
    [InlineData(null, StorageMediaType.Unknown)]
    public void Media_type_codes_map(object? code, StorageMediaType expected)
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk, D("0", code, (ushort)17, 1UL)).Rows(Ns, Rel);
        Assert.Equal(expected, StorageHealthReader.Read(wmi).Data.Single().Media);
    }

    [Theory]
    [InlineData((ushort)11, StorageBusType.Sata)]
    [InlineData((ushort)3, StorageBusType.Sata)]
    [InlineData((ushort)17, StorageBusType.Nvme)]
    [InlineData((ushort)7, StorageBusType.Usb)]
    [InlineData((ushort)10, StorageBusType.Other)]
    [InlineData((ushort)0, StorageBusType.Unknown)]
    [InlineData((ushort)200, StorageBusType.Unknown)]
    [InlineData(null, StorageBusType.Unknown)]
    public void Bus_type_codes_map(object? code, StorageBusType expected)
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk, D("0", (ushort)4, code, 1UL)).Rows(Ns, Rel);
        Assert.Equal(expected, StorageHealthReader.Read(wmi).Data.Single().Bus);
    }

    [Fact]
    public void Joins_reliability_to_disks_by_device_id()
    {
        var wmi = new FakeWmiQuery()
            .Rows(Ns, Disk, D("1", (ushort)4, (ushort)17, 256_000_000_000UL), D("0", (ushort)3, (ushort)11, 1_000_000_000_000UL))
            .Rows(Ns, Rel, R("0", null, (byte)34, 5UL), R("1", (byte)7, (byte)41, null));

        var result = StorageHealthReader.Read(wmi);

        Assert.Equal(SourceStatus.Ok, result.Status);
        Assert.Collection(result.Data,
            hdd =>
            {
                Assert.Equal("disk0", hdd.Id);
                Assert.Equal(StorageMediaType.Hdd, hdd.Media);
                Assert.Equal(1_000_000_000_000L, hdd.SizeBytes);
                Assert.Null(hdd.WearPercentUsed);
                Assert.Equal(34, hdd.TemperatureC);
                Assert.Equal(5L, hdd.ReadErrorsTotal);
                Assert.Equal(SourceStatus.Ok, hdd.ReliabilityStatus);
            },
            ssd =>
            {
                Assert.Equal("disk1", ssd.Id);
                Assert.Equal(7, ssd.WearPercentUsed);
                Assert.Equal(41, ssd.TemperatureC);
                Assert.Null(ssd.ReadErrorsTotal);
                Assert.Equal(SourceStatus.Ok, ssd.ReliabilityStatus);
            });
    }

    [Fact]
    public void Disk_without_a_counter_row_is_not_available()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk, D("0", (ushort)4, (ushort)17, 1UL), D("1", (ushort)4, (ushort)17, 1UL))
            .Rows(Ns, Rel, R("1", (byte)1, (byte)30, null));

        var disks = StorageHealthReader.Read(wmi).Data;

        Assert.Equal(SourceStatus.NotAvailable, disks[0].ReliabilityStatus);
        Assert.Equal(SourceStatus.Ok, disks[1].ReliabilityStatus);
    }

    [Fact]
    public void Reliability_denied_still_lists_disks_with_denied_status()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk, D("0", (ushort)4, (ushort)17, 1UL)).Fail(Ns, Rel, WmiFailure.AccessDenied);

        var result = StorageHealthReader.Read(wmi);

        Assert.Equal(SourceStatus.Ok, result.Status);
        var disk = Assert.Single(result.Data);
        Assert.Equal(SourceStatus.AccessDenied, disk.ReliabilityStatus);
        Assert.Null(disk.WearPercentUsed);
        Assert.Null(disk.TemperatureC);
    }

    [Fact]
    public void Reliability_class_missing_marks_reliability_not_available()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk, D("0", (ushort)4, (ushort)17, 1UL)).Fail(Ns, Rel, WmiFailure.NotAvailable);
        Assert.Equal(SourceStatus.NotAvailable, StorageHealthReader.Read(wmi).Data.Single().ReliabilityStatus);
    }

    [Theory]
    [InlineData(WmiFailure.AccessDenied, SourceStatus.AccessDenied)]
    [InlineData(WmiFailure.NotAvailable, SourceStatus.NotAvailable)]
    [InlineData(WmiFailure.ReadError, SourceStatus.ReadError)]
    public void Physical_disk_failure_maps_to_status_without_throwing(WmiFailure failure, SourceStatus expected)
    {
        var result = StorageHealthReader.Read(new FakeWmiQuery().Fail(Ns, Disk, failure));
        Assert.Equal(expected, result.Status);
        Assert.Empty(result.Data);
    }

    [Fact]
    public void Reliability_timeout_marks_reliability_read_error_not_absent()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk, D("0", (ushort)4, (ushort)17, 1UL)).Fail(Ns, Rel, WmiFailure.ReadError);
        var result = StorageHealthReader.Read(wmi);
        Assert.Equal(SourceStatus.Ok, result.Status);
        Assert.Equal(SourceStatus.ReadError, result.Data.Single().ReliabilityStatus);
    }

    [Fact]
    public void Unclassified_exceptions_become_read_error_instead_of_escaping()
    {
        var disks = StorageHealthReader.Read(new FakeWmiQuery().Throw(Ns, Disk, new InvalidOperationException("boom")));
        Assert.Equal(SourceStatus.ReadError, disks.Status);
        Assert.Empty(disks.Data);

        var rel = new FakeWmiQuery().Rows(Ns, Disk, D("0", (ushort)4, (ushort)17, 1UL)).Throw(Ns, Rel, new InvalidCastException("boom"));
        Assert.Equal(SourceStatus.ReadError, StorageHealthReader.Read(rel).Data.Single().ReliabilityStatus);
    }

    [Fact]
    public void Requests_exactly_the_pinned_properties_and_never_serial_or_name()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk).Rows(Ns, Rel);
        StorageHealthReader.Read(wmi);
        Assert.Collection(wmi.Requested,
            a => { Assert.Equal(Disk, a.Class); Assert.Equal(["BusType", "DeviceId", "MediaType", "Size"], a.Properties.Order()); },
            b => { Assert.Equal(Rel, b.Class); Assert.Equal(["DeviceId", "ReadErrorsTotal", "Temperature", "Wear"], b.Properties.Order()); });
        Assert.DoesNotContain(wmi.Requested.SelectMany(r => r.Properties),
            p => p.Contains("Serial", StringComparison.OrdinalIgnoreCase) || p.Contains("Name", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Id_never_uses_anything_but_the_device_index()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk, D("not-a-number", (ushort)4, (ushort)17, 1UL)).Rows(Ns, Rel);
        Assert.Equal("disk0", StorageHealthReader.Read(wmi).Data.Single().Id);
    }

    [Fact]
    public void Out_of_range_wear_is_dropped_and_odd_value_types_do_not_throw()
    {
        var wmi = new FakeWmiQuery().Rows(Ns, Disk, D("0", "garbage", (ushort)17, "huge"))
            .Rows(Ns, Rel, R("0", (byte)255, "warm", 3UL));

        var disk = StorageHealthReader.Read(wmi).Data.Single();

        Assert.Null(disk.WearPercentUsed);
        Assert.Null(disk.TemperatureC);
        Assert.Equal(0L, disk.SizeBytes);
        Assert.Equal(StorageMediaType.Unknown, disk.Media);
    }

    [Fact]
    public void ReadWithSystemDisk_matches_via_documented_unique_id_when_provider_id_differs_from_windows_disk_number_and_returns_null_when_ambiguous()
    {
        const string OsDisk = StorageHealthReader.DiskClass;
        static IReadOnlyDictionary<string, object?> Phys(string id, object? media, object? bus, object? size, object? uniqueId, object? format, ushort? health = null) =>
            Bag(("DeviceId", id), ("MediaType", media), ("BusType", bus), ("Size", size), ("UniqueId", uniqueId), ("UniqueIdFormat", format), ("HealthStatus", health));
        static IReadOnlyDictionary<string, object?> LogicalDisk(object? number, object? uniqueId, object? format) =>
            Bag(("Number", number), ("UniqueId", uniqueId), ("UniqueIdFormat", format));

        // Windows OS disk number is 2 (NVMe SSD), but the storage provider assigned it DeviceId "10" while assigning DeviceId "2" to a SATA HDD.
        var wmi = new FakeWmiQuery()
            .Rows(Ns, Disk,
                Phys("2", (ushort)3, (ushort)11, 1_000_000_000_000UL, "50014E2E11F9CAEB", (ushort)3, health: 1),
                Phys("10", (ushort)4, (ushort)17, 256_000_000_000UL, "eui.000000000000000100A075192368588C", (ushort)8, health: 0))
            .Rows(Ns, OsDisk,
                LogicalDisk((uint)0, "50014E2E11F9CAEB", (ushort)3),
                LogicalDisk((uint)2, "EUI.000000000000000100A075192368588C", (ushort)8))
            .Fail(Ns, Rel, WmiFailure.AccessDenied);

        var matched = StorageHealthReader.ReadWithSystemDisk(wmi, systemDiskNumber: 2);
        Assert.Equal(SourceStatus.Ok, matched.Drives.Status);
        Assert.Equal("disk10", matched.SystemDiskId);
        var systemDrive = Assert.Single(matched.Drives.Data, d => d.Id == matched.SystemDiskId);
        Assert.Equal(StorageMediaType.Ssd, systemDrive.Media);
        Assert.Equal(StorageBusType.Nvme, systemDrive.Bus);
        Assert.True(systemDrive.DeviceReportedHealthy);
        Assert.Equal(SourceStatus.AccessDenied, systemDrive.ReliabilityStatus);
        Assert.False(Assert.Single(matched.Drives.Data, d => d.Id != matched.SystemDiskId).DeviceReportedHealthy);
        Assert.DoesNotContain(wmi.Requested.SelectMany(r => r.Properties),
            p => p.Contains("Serial", StringComparison.OrdinalIgnoreCase) || p.Contains("Name", StringComparison.OrdinalIgnoreCase));

        // Ambiguous: duplicate (UniqueId, UniqueIdFormat) across physical disks -> SystemDiskId stays null.
        var duplicateUniqueId = new FakeWmiQuery()
            .Rows(Ns, Disk,
                Phys("2", (ushort)3, (ushort)11, 1_000_000_000_000UL, "shared-id", (ushort)8),
                Phys("10", (ushort)4, (ushort)17, 256_000_000_000UL, "shared-id", (ushort)8))
            .Rows(Ns, OsDisk, LogicalDisk((uint)2, "shared-id", (ushort)8))
            .Fail(Ns, Rel, WmiFailure.AccessDenied);
        Assert.Null(StorageHealthReader.ReadWithSystemDisk(duplicateUniqueId, systemDiskNumber: 2).SystemDiskId);

        // Ambiguous: mismatched UniqueIdFormat (even with identical UniqueId string) -> SystemDiskId stays null.
        var formatMismatch = new FakeWmiQuery()
            .Rows(Ns, Disk,
                Phys("2", (ushort)3, (ushort)11, 1_000_000_000_000UL, "50014E2E11F9CAEB", (ushort)3),
                Phys("10", (ushort)4, (ushort)17, 256_000_000_000UL, "same-id", (ushort)3))
            .Rows(Ns, OsDisk, LogicalDisk((uint)2, "same-id", (ushort)8))
            .Fail(Ns, Rel, WmiFailure.AccessDenied);
        Assert.Null(StorageHealthReader.ReadWithSystemDisk(formatMismatch, systemDiskNumber: 2).SystemDiskId);

        // Ambiguous: duplicate MSFT_Disk rows with the same OS disk number -> SystemDiskId stays null.
        var duplicateOsDisk = new FakeWmiQuery()
            .Rows(Ns, Disk,
                Phys("2", (ushort)3, (ushort)11, 1_000_000_000_000UL, "id-a", (ushort)3),
                Phys("10", (ushort)4, (ushort)17, 256_000_000_000UL, "id-b", (ushort)8))
            .Rows(Ns, OsDisk,
                LogicalDisk((uint)2, "id-a", (ushort)3),
                LogicalDisk((uint)2, "id-b", (ushort)8))
            .Fail(Ns, Rel, WmiFailure.AccessDenied);
        Assert.Null(StorageHealthReader.ReadWithSystemDisk(duplicateOsDisk, systemDiskNumber: 2).SystemDiskId);
    }
}
