using System.Runtime.InteropServices;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// Read-only Windows firmware type (<c>GetFirmwareType</c>) and OS sleep state capability reader
/// (<c>GetPwrCapabilities</c>). No elevation, no serial numbers, graceful Unknown fallback.
/// </summary>
public static class FirmwareAndSleepReader
{
    public static FirmwareAndSleepInfo Read(
        string? biosVendor = null,
        string? biosVersion = null,
        string? baseboardManufacturer = null,
        string? baseboardProduct = null)
    {
        if (!OperatingSystem.IsWindows())
            return new FirmwareAndSleepInfo(FirmwareMode.Unknown, biosVendor, biosVersion, baseboardManufacturer, baseboardProduct,
                null, null, null, null, null, null, EvidenceQuality.Unsupported, Reason: "non-windows");

        var mode = ReadFirmwareMode();
        var hasPwr = TryReadPowerCapabilities(out var pwr);

        var quality = mode == FirmwareMode.Unknown && !hasPwr
            ? EvidenceQuality.Unknown
            : EvidenceQuality.Reported;
        var reason = !hasPwr ? "GetPwrCapabilities unavailable" : (mode == FirmwareMode.Unknown ? "GetFirmwareType unknown" : null);

        return new FirmwareAndSleepInfo(
            FirmwareMode: mode,
            BiosVendor: NormalizeNonIdentifying(biosVendor),
            BiosVersion: NormalizeNonIdentifying(biosVersion),
            BaseboardManufacturer: NormalizeNonIdentifying(baseboardManufacturer),
            BaseboardProduct: NormalizeNonIdentifying(baseboardProduct),
            SupportsModernStandbyS0Ix: hasPwr ? pwr.AoAc != 0 : null,
            SupportsS3Sleep: hasPwr ? pwr.SystemS3 != 0 : null,
            SupportsS4Hibernate: hasPwr ? pwr.SystemS4 != 0 : null,
            SupportsFastS4: hasPwr ? pwr.FastS4 != 0 : null,
            LidPresent: hasPwr ? pwr.LidPresent != 0 : null,
            SystemBatteriesPresent: hasPwr ? pwr.SystemBatteriesPresent != 0 : null,
            Quality: quality,
            Reason: reason);
    }

    private static string? NormalizeNonIdentifying(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var t = raw.Trim();
        return t.Length <= 128 ? t : t[..128];
    }

    private static FirmwareMode ReadFirmwareMode()
    {
        try
        {
            if (!GetFirmwareType(out var type)) return FirmwareMode.Unknown;
            return type switch
            {
                1 => FirmwareMode.LegacyBios,
                2 => FirmwareMode.Uefi,
                _ => FirmwareMode.Unknown,
            };
        }
        catch (Exception)
        {
            return FirmwareMode.Unknown;
        }
    }

    private static bool TryReadPowerCapabilities(out SystemPowerCapabilities caps)
    {
        try { return GetPwrCapabilities(out caps); }
        catch (Exception)
        {
            caps = default;
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerCapabilities
    {
        public byte PowerButtonPresent;
        public byte SleepButtonPresent;
        public byte LidPresent;
        public byte SystemS1;
        public byte SystemS2;
        public byte SystemS3;
        public byte SystemS4;
        public byte SystemS5;
        public byte HiberFilePresent;
        public byte FullWake;
        public byte VideoDimPresent;
        public byte ApmPresent;
        public byte UpsPresent;
        public byte ThermalControl;
        public byte ProcessorThrottle;
        public byte ProcessorMinThrottle;
        public byte ProcessorMaxThrottle;
        public byte FastS4;
        public byte Hiberboot;
        public byte WakeAlarmPresent;
        public byte AoAc;
        public byte DiskSpinDown;
        public byte HiberFileType;
        public byte AoAcConnectivitySupported;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] spare3;
        public byte SystemBatteriesPresent;
        public byte BatteriesAreShortTerm;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 3 * 12)]
        public byte[] BatteryScale;
        public int AcOnLineWake;
        public int SoftLidWake;
        public int RtcWake;
        public int MinDeviceWakeState;
        public int DefaultLowLatencyWake;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFirmwareType(out uint firmwareType);

    [DllImport("powrprof.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetPwrCapabilities(out SystemPowerCapabilities systemPowerCapabilities);
}
