using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// Read-only storage TRIM capability reader.
/// Queries hardware device TRIM support via <c>IOCTL_STORAGE_QUERY_PROPERTY</c> (<c>StorageDeviceTrimProperty</c>)
/// and reads OS NTFS TRIM enablement (<c>NtfsDisableDeleteNotify</c>) separately via <see cref="IRegistryReader"/>.
/// USB, RAID, and inaccessible volumes always stay <see cref="TriStateCapability.Unknown"/>.
/// </summary>
public static class StorageTrimReader
{
    private const string FileSystemKey = @"SYSTEM\CurrentControlSet\Control\FileSystem";
    private const uint IoctlStorageQueryProperty = 0x002D1400;
    private const uint StorageDeviceTrimProperty = 8;
    private const uint PropertyStandardQuery = 0;
    private const uint FileShareReadWrite = 0x00000003;
    private const uint OpenExisting = 3;

    /// <summary>
    /// Reads whether NTFS TRIM is enabled at the OS level (<c>NtfsDisableDeleteNotify == 0</c> or absent = enabled;
    /// <c>1</c> = disabled; denied/error = null unknown).
    /// </summary>
    public static (bool? Enabled, SourceStatus Status) ReadOsNtfsTrimEnabled(IRegistryReader registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        var res = registry.ReadNumber(RegistryHive.LocalMachine, RegistryView.Registry64, FileSystemKey, "NtfsDisableDeleteNotify");
        return res.Status switch
        {
            SourceStatus.Ok when res.Data.HasValue => (res.Data.Value == 0, SourceStatus.Ok),
            SourceStatus.NotAvailable => (true, SourceStatus.Ok), // Windows default when value is absent: TRIM enabled
            _ => (null, res.Status),
        };
    }

    /// <summary>
    /// Evaluates one disk/volume's TRIM capability, keeping hardware capability strictly separate from OS policy.
    /// USB, RAID, and unknown buses fail closed to <see cref="TriStateCapability.Unknown"/>.
    /// </summary>
    public static StorageTrimCapabilityInfo EvaluateDisk(
        string diskId,
        string? volumeMount,
        StorageBusType bus,
        StorageMediaType media,
        bool? osTrimEnabled,
        Func<string, (TriStateCapability Capability, SourceStatus Status, string? Reason)>? deviceTrimProbe = null)
    {
        if (bus is StorageBusType.Usb or StorageBusType.Other)
        {
            return new StorageTrimCapabilityInfo(
                diskId, volumeMount, bus, media,
                DeviceTrimSupported: TriStateCapability.Unknown,
                OsTrimEnabled: osTrimEnabled,
                Quality: EvidenceQuality.Unknown,
                Source: "IOCTL_STORAGE_QUERY_PROPERTY",
                Reason: $"TRIM capability is not reliably observable over bus '{bus}'.");
        }

        if (media == StorageMediaType.Hdd)
        {
            return new StorageTrimCapabilityInfo(
                diskId, volumeMount, bus, media,
                DeviceTrimSupported: TriStateCapability.Unsupported,
                OsTrimEnabled: osTrimEnabled,
                Quality: EvidenceQuality.Reported,
                Source: "StorageMediaType+FileSystem",
                Reason: "Rotating HDD media does not use SSD TRIM.");
        }

        var probe = deviceTrimProbe ?? QueryDeviceTrimProperty;
        if (string.IsNullOrWhiteSpace(volumeMount))
        {
            return new StorageTrimCapabilityInfo(
                diskId, volumeMount, bus, media,
                DeviceTrimSupported: TriStateCapability.Unknown,
                OsTrimEnabled: osTrimEnabled,
                Quality: EvidenceQuality.Unknown,
                Source: "IOCTL_STORAGE_QUERY_PROPERTY",
                Reason: "No volume or device path available to query TRIM descriptor.");
        }

        var (cap, status, reason) = probe(volumeMount);
        var quality = status switch
        {
            SourceStatus.Ok when cap != TriStateCapability.Unknown => EvidenceQuality.Measured,
            SourceStatus.AccessDenied => EvidenceQuality.Denied,
            _ => EvidenceQuality.Unknown,
        };

        return new StorageTrimCapabilityInfo(
            diskId, volumeMount, bus, media,
            DeviceTrimSupported: cap,
            OsTrimEnabled: osTrimEnabled,
            Quality: quality,
            Source: "IOCTL_STORAGE_QUERY_PROPERTY",
            Reason: reason);
    }

    /// <summary>
    /// Live read-only Win32 <c>IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceTrimProperty)</c> using metadata-only
    /// handle access (<c>dwDesiredAccess = 0</c>, no elevation required).
    /// </summary>
    public static (TriStateCapability Capability, SourceStatus Status, string? Reason) QueryDeviceTrimProperty(string volumeOrDevicePath)
    {
        if (!OperatingSystem.IsWindows())
            return (TriStateCapability.Unknown, SourceStatus.NotAvailable, "non-windows");

        var devicePath = NormalizeDevicePath(volumeOrDevicePath);
        if (devicePath is null)
            return (TriStateCapability.Unknown, SourceStatus.NotAvailable, "invalid-volume-path");

        using var handle = CreateFileW(devicePath, 0, FileShareReadWrite, nint.Zero, OpenExisting, 0, nint.Zero);
        if (handle.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            return err == 5
                ? (TriStateCapability.Unknown, SourceStatus.AccessDenied, "device-handle-access-denied")
                : (TriStateCapability.Unknown, SourceStatus.NotAvailable, $"device-handle-open-error-{err}");
        }

        var query = new StoragePropertyQuery
        {
            PropertyId = StorageDeviceTrimProperty,
            QueryType = PropertyStandardQuery,
        };

        if (!DeviceIoControl(
            handle,
            IoctlStorageQueryProperty,
            ref query,
            Marshal.SizeOf<StoragePropertyQuery>(),
            out DeviceTrimDescriptor desc,
            Marshal.SizeOf<DeviceTrimDescriptor>(),
            out _,
            nint.Zero))
        {
            var err = Marshal.GetLastWin32Error();
            return err == 5
                ? (TriStateCapability.Unknown, SourceStatus.AccessDenied, "ioctl-access-denied")
                : (TriStateCapability.Unknown, SourceStatus.NotAvailable, $"ioctl-storage-trim-error-{err}");
        }

        return (desc.TrimEnabled != 0 ? TriStateCapability.Supported : TriStateCapability.Unsupported, SourceStatus.Ok, null);
    }

    private static string? NormalizeDevicePath(string input)
    {
        if (string.IsNullOrWhiteSpace(input)) return null;
        var t = input.Trim();
        if (t.StartsWith(@"\\.\", StringComparison.Ordinal)) return t;
        if (t.Length >= 2 && char.IsAsciiLetter(t[0]) && t[1] == ':')
            return $@"\\.\{char.ToUpperInvariant(t[0])}:";
        return null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StoragePropertyQuery
    {
        public uint PropertyId;
        public uint QueryType;
        public byte AdditionalParameters;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceTrimDescriptor
    {
        public uint Version;
        public uint Size;
        public byte TrimEnabled;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        ref StoragePropertyQuery lpInBuffer,
        int nInBufferSize,
        out DeviceTrimDescriptor lpOutBuffer,
        int nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);
}
