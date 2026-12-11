using Microsoft.Win32;
using Revifox.Core;
using Xunit;

namespace Revifox.Windows.Tests;

/// <summary>
/// Storage/TRIM device capability separated from OS DisableDeleteNotify policy,
/// USB/RAID/inaccessible Unknown fallback, and DeviceInventorySnapshot invalidation fingerprint.
/// </summary>
public sealed class DeviceDiagnosticsTests
{
    [Fact]
    public void Storage_trim_separates_device_capability_from_os_policy_and_keeps_usb_or_denied_unknown()
    {
        // 1. NVMe SSD: device supports TRIM, OS policy has TRIM disabled (NtfsDisableDeleteNotify = 1) -> reported separately!
        var nvmeOsOff = StorageTrimReader.EvaluateDisk(
            "disk0", @"C:\", StorageBusType.Nvme, StorageMediaType.Ssd, osTrimEnabled: false,
            deviceTrimProbe: _ => (TriStateCapability.Supported, SourceStatus.Ok, null));
        Assert.Equal(TriStateCapability.Supported, nvmeOsOff.DeviceTrimSupported);
        Assert.False(nvmeOsOff.OsTrimEnabled);
        Assert.Equal(EvidenceQuality.Measured, nvmeOsOff.Quality);

        // 2. USB drive: fails closed to Unknown even if OS TRIM is enabled.
        var usb = StorageTrimReader.EvaluateDisk("disk1", @"E:\", StorageBusType.Usb, StorageMediaType.Ssd, osTrimEnabled: true);
        Assert.Equal(TriStateCapability.Unknown, usb.DeviceTrimSupported);
        Assert.True(usb.OsTrimEnabled);
        Assert.Equal(EvidenceQuality.Unknown, usb.Quality);

        // 3. Rotating HDD: device TRIM unsupported.
        var hdd = StorageTrimReader.EvaluateDisk("disk2", @"D:\", StorageBusType.Sata, StorageMediaType.Hdd, osTrimEnabled: true);
        Assert.Equal(TriStateCapability.Unsupported, hdd.DeviceTrimSupported);
        Assert.Equal(EvidenceQuality.Reported, hdd.Quality);

        // 4. AccessDenied on volume handle: fails closed to Denied + Unknown capability.
        var denied = StorageTrimReader.EvaluateDisk(
            "disk3", @"F:\", StorageBusType.Nvme, StorageMediaType.Ssd, osTrimEnabled: true,
            deviceTrimProbe: _ => (TriStateCapability.Unknown, SourceStatus.AccessDenied, "denied"));
        Assert.Equal(TriStateCapability.Unknown, denied.DeviceTrimSupported);
        Assert.Equal(EvidenceQuality.Denied, denied.Quality);

        // 5. OS NtfsDisableDeleteNotify parsing: absent = true (default enabled), 0 = true, 1 = false, denied = null.
        Assert.Equal((true, SourceStatus.Ok), StorageTrimReader.ReadOsNtfsTrimEnabled(new FixedReg(ReaderResult<long?>.NotAvailable())));
        Assert.Equal((true, SourceStatus.Ok), StorageTrimReader.ReadOsNtfsTrimEnabled(new FixedReg(ReaderResult<long?>.Ok(0))));
        Assert.Equal((false, SourceStatus.Ok), StorageTrimReader.ReadOsNtfsTrimEnabled(new FixedReg(ReaderResult<long?>.Ok(1))));
        Assert.Equal((null, SourceStatus.AccessDenied), StorageTrimReader.ReadOsNtfsTrimEnabled(new FixedReg(ReaderResult<long?>.Denied())));
    }

    private sealed class FixedReg(ReaderResult<long?> num) : IRegistryReader
    {
        public ReaderResult<long?> ReadNumber(RegistryHive h, RegistryView v, string key, string name) => num;
        public ReaderResult<string?> ReadString(RegistryHive h, RegistryView v, string key, string name) => ReaderResult<string?>.NotAvailable();
        public ReaderResult<byte[]?> ReadBytes(RegistryHive h, RegistryView v, string key, string name) => ReaderResult<byte[]?>.NotAvailable();
        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive h, RegistryView v, string key) => ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive h, RegistryView v, string key) => ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    }
}
