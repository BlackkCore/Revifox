using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Revifox.Windows;

/// <summary>
/// Resolves the Windows system volume (e.g. <c>\\.\C:</c>) to its Windows OS disk number (<c>DISK_EXTENT.DiskNumber</c>)
/// using a zero-access, read-only <c>IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS</c> query.
/// Returns null whenever the volume cannot be resolved unambiguously to a single physical disk.
/// </summary>
public static partial class SystemVolumeDiskReader
{
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint FileShareDelete = 0x00000004;
    private const uint OpenExisting = 3;
    private const uint IoctlVolumeGetVolumeDiskExtents = 0x00560000;

    // VOLUME_DISK_EXTENTS: DWORD NumberOfDiskExtents (4 bytes) + 4-byte alignment padding + DISK_EXTENT[].
    // DISK_EXTENT: DWORD DiskNumber (4 bytes) + 4-byte padding + LARGE_INTEGER StartingOffset (8) + LARGE_INTEGER ExtentLength (8) = 24 bytes.
    private const int HeaderSize = 8;
    private const int ExtentSize = 24;
    private const int MaxSupportedExtents = 16;

    public static int? ReadSystemDiskNumber(string? systemDirectory = null)
    {
        var volumePath = TryBuildVolumeDevicePath(systemDirectory ?? Environment.SystemDirectory);
        if (volumePath is null) return null;

        try
        {
            using var handle = CreateFile(
                volumePath,
                dwDesiredAccess: 0,
                FileShareRead | FileShareWrite | FileShareDelete,
                nint.Zero,
                OpenExisting,
                dwFlagsAndAttributes: 0,
                nint.Zero);
            if (handle.IsInvalid) return null;

            Span<byte> buffer = stackalloc byte[HeaderSize + MaxSupportedExtents * ExtentSize];
            if (DeviceIoControl(
                handle,
                IoctlVolumeGetVolumeDiskExtents,
                nint.Zero,
                0,
                ref MemoryMarshal.GetReference(buffer),
                (uint)buffer.Length,
                out var bytesReturned,
                nint.Zero) == 0)
                return null;

            if (bytesReturned > (uint)buffer.Length) return null;
            return ParseVolumeDiskNumber(buffer[..(int)bytesReturned]);
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or Win32Exception or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal static string? TryBuildVolumeDevicePath(string? systemDirectory)
    {
        if (string.IsNullOrWhiteSpace(systemDirectory)) return null;
        string? root;
        try { root = Path.GetPathRoot(systemDirectory); }
        catch (ArgumentException) { return null; }

        if (string.IsNullOrEmpty(root) || root.Length < 2 || !char.IsAsciiLetter(root[0]) || root[1] != ':')
            return null;
        if (root.Length > 2 && root[2] is not ('\\' or '/'))
            return null;

        return $@"\\.\{char.ToUpperInvariant(root[0])}:";
    }

    /// <summary>
    /// Parses a <c>VOLUME_DISK_EXTENTS</c> buffer. Returns the Windows OS disk number only when every extent belongs to
    /// the same physical disk; returns null for zero extents, truncated buffers, or multi-disk (ambiguous) volumes.
    /// </summary>
    public static int? ParseVolumeDiskNumber(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < HeaderSize) return null;

        var count = BinaryPrimitives.ReadUInt32LittleEndian(buffer);
        if (count == 0) return null;

        long requiredBytes = HeaderSize + (long)count * ExtentSize;
        if (buffer.Length < requiredBytes) return null;

        uint? singleDisk = null;
        for (uint i = 0; i < count; i++)
        {
            var offset = HeaderSize + (int)i * ExtentSize;
            var diskNumber = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset, 4));
            if (diskNumber > int.MaxValue) return null;
            if (singleDisk is null) singleDisk = diskNumber;
            else if (singleDisk.Value != diskNumber) return null;
        }

        return singleDisk is { } n ? (int)n : null;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeFileHandle CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        nint lpInBuffer,
        uint nInBufferSize,
        ref byte lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);
}
