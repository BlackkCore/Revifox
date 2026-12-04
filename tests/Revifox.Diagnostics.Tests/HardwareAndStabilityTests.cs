using Revifox.Core;

namespace Revifox.Diagnostics;

public class HardwareClassifierTests
{
    private static StorageHealth Drive(string id, StorageMediaType m, StorageBusType b) => new(id, m, b, 1, null, null, null, SourceStatus.AccessDenied);
    private const long Gb = 1024L * 1024 * 1024;

    [Theory]
    [InlineData(StorageMediaType.Hdd, StorageBusType.Sata, HealthScoreStorageClass.Hdd)]
    [InlineData(StorageMediaType.Ssd, StorageBusType.Sata, HealthScoreStorageClass.SataSsd)]
    [InlineData(StorageMediaType.Ssd, StorageBusType.Nvme, HealthScoreStorageClass.Nvme)]
    [InlineData(StorageMediaType.Unknown, StorageBusType.Nvme, HealthScoreStorageClass.Nvme)]
    public void Known_drives_get_their_class(StorageMediaType media, StorageBusType bus, HealthScoreStorageClass expected) =>
        Assert.Equal(expected, HardwareClassifier.ClassOf(Drive("disk0", media, bus)));

    [Theory]
    [InlineData(StorageMediaType.Unknown, StorageBusType.Sata)]
    [InlineData(StorageMediaType.Ssd, StorageBusType.Other)]
    [InlineData(StorageMediaType.Ssd, StorageBusType.Unknown)]
    [InlineData(StorageMediaType.Scm, StorageBusType.Nvme)]
    [InlineData(StorageMediaType.Unknown, StorageBusType.Unknown)]
    public void Everything_else_is_unknown_never_guessed(StorageMediaType media, StorageBusType bus) =>
        Assert.Null(HardwareClassifier.ClassOf(Drive("disk0", media, bus)));

    [Fact]
    public void One_internal_drive_is_the_system_drive_and_a_usb_stick_does_not_confuse_it()
    {
        var info = new HardwareInfo(SourceStatus.Ok, [Drive("disk0", StorageMediaType.Ssd, StorageBusType.Nvme), Drive("disk1", StorageMediaType.Hdd, StorageBusType.Usb)], null, null);
        Assert.Equal(HealthScoreStorageClass.Nvme, HardwareClassifier.Classify(info).Storage);
    }

    [Fact]
    public void Several_internal_drives_of_different_classes_are_unknown_unless_the_system_disk_is_named()
    {
        var drives = new[] { Drive("disk0", StorageMediaType.Ssd, StorageBusType.Nvme), Drive("disk1", StorageMediaType.Hdd, StorageBusType.Sata) };
        Assert.Null(HardwareClassifier.Classify(new HardwareInfo(SourceStatus.Ok, drives, null, null)).Storage);
        Assert.Equal(HealthScoreStorageClass.Hdd, HardwareClassifier.Classify(new HardwareInfo(SourceStatus.Ok, drives, "disk1", null)).Storage);
        Assert.Null(HardwareClassifier.Classify(new HardwareInfo(SourceStatus.Ok, drives, "disk9", null)).Storage);
    }

    [Fact]
    public void Same_class_drives_agree()
    {
        var drives = new[] { Drive("disk0", StorageMediaType.Ssd, StorageBusType.Nvme), Drive("disk1", StorageMediaType.Ssd, StorageBusType.Nvme) };
        Assert.Equal(HealthScoreStorageClass.Nvme, HardwareClassifier.Classify(new HardwareInfo(SourceStatus.Ok, drives, null, null)).Storage);
    }

    [Theory]
    [InlineData(SourceStatus.AccessDenied)]
    [InlineData(SourceStatus.NotAvailable)]
    [InlineData(SourceStatus.ReadError)]
    public void An_unreadable_drive_list_is_unknown(SourceStatus status) =>
        Assert.Null(HardwareClassifier.Classify(new HardwareInfo(status, [Drive("disk0", StorageMediaType.Ssd, StorageBusType.Nvme)], null, null)).Storage);

    [Fact]
    public void No_drives_is_unknown() => Assert.Null(HardwareClassifier.Classify(new HardwareInfo(SourceStatus.Ok, [], null, null)).Storage);

    [Theory]
    [InlineData(3.9, HealthScoreRamClass.UpTo4Gb)]
    [InlineData(7.8, HealthScoreRamClass.Gb8)]
    [InlineData(15.7, HealthScoreRamClass.Gb16)]
    [InlineData(31.8, HealthScoreRamClass.Gb32Plus)]
    public void Ram_class_uses_the_os_reported_size(double gigabytes, HealthScoreRamClass expected) =>
        Assert.Equal(expected, HardwareClassifier.Classify(new HardwareInfo(SourceStatus.Ok, [], null, (long)(gigabytes * Gb))).Ram);

    [Theory]
    [InlineData(null)]
    [InlineData(0L)]
    [InlineData(-5L)]
    public void Unknown_ram_is_null(long? bytes) => Assert.Null(HardwareClassifier.Classify(new HardwareInfo(SourceStatus.Ok, [], null, bytes)).Ram);
}

