using Revifox.Core;

namespace Revifox.Windows.Wmi;

/// <summary>Non-identifying BIOS/BaseBoard strings read from CIM without serial numbers.</summary>
public sealed record FirmwareCimInfo(
    string? BiosVendor,
    string? BiosVersion,
    string? BaseboardManufacturer,
    string? BaseboardProduct,
    SourceStatus Status);

/// <summary>
/// Bounded CIM/WMI readers for memory configuration (<c>Win32_PhysicalMemory</c>,
/// <c>Win32_PhysicalMemoryArray</c>) and non-identifying firmware/baseboard facts (<c>Win32_BIOS</c>,
/// <c>Win32_BaseBoard</c>). Never queries serial numbers or part numbers; labels reported API speeds
/// strictly as <c>"MHz (reported)"</c> with no unverified transfer-rate conversion.
/// </summary>
public static class MemoryAndFirmwareReader
{
    private const string CimV2 = @"root\cimv2";
    private const int MaxModules = 64;

    private static readonly string[] PhysicalMemoryProps =
        ["Capacity", "ConfiguredClockSpeed", "Speed", "SMBIOSMemoryType", "FormFactor"];

    private static readonly string[] MemoryArrayProps = ["MemoryDevices"];
    private static readonly string[] BiosProps = ["Manufacturer", "SMBIOSBIOSVersion"];
    private static readonly string[] BaseboardProps = ["Manufacturer", "Product"];

    public static MemoryConfigurationInfo ReadMemoryConfiguration(IWmiQuery wmi)
    {
        ArgumentNullException.ThrowIfNull(wmi);
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows;
        try
        {
            rows = wmi.Select(CimV2, "Win32_PhysicalMemory", PhysicalMemoryProps);
        }
        catch (WmiQueryException ex)
        {
            var qual = ex.Kind == WmiFailure.AccessDenied ? EvidenceQuality.Denied : EvidenceQuality.Unknown;
            return new MemoryConfigurationInfo(null, 0, null, [], TopologyIncomplete: true, qual, Reason: ex.Message);
        }

        int? totalSlots = null;
        try
        {
            var arrays = wmi.Select(CimV2, "Win32_PhysicalMemoryArray", MemoryArrayProps);
            var sum = 0;
            var any = false;
            foreach (var row in arrays)
            {
                if (GetInt(row, "MemoryDevices") is { } n and > 0)
                {
                    sum += n;
                    any = true;
                }
            }
            if (any) totalSlots = sum;
        }
        catch (WmiQueryException)
        {
            // Optional slot count; missing on some ARM64 / soldered-RAM firmware.
        }

        var modules = new List<MemoryModuleInfo>(Math.Min(rows.Count, MaxModules));
        long totalBytes = 0;
        var hasAnyCapacity = false;
        var incomplete = rows.Count == 0 || totalSlots is null;

        for (var i = 0; i < rows.Count && modules.Count < MaxModules; i++)
        {
            var row = rows[i];
            var cap = GetLong(row, "Capacity");
            if (cap is > 0)
            {
                totalBytes += cap.Value;
                hasAnyCapacity = true;
            }
            else
            {
                incomplete = true;
            }

            var cfgSpeed = PositiveInt(GetInt(row, "ConfiguredClockSpeed"));
            var ratedSpeed = PositiveInt(GetInt(row, "Speed"));
            if (cfgSpeed is null && ratedSpeed is null) incomplete = true;

            modules.Add(new MemoryModuleInfo(
                CapacityBytes: cap is > 0 ? cap : null,
                ConfiguredSpeedMHzReported: cfgSpeed,
                RatedSpeedMHzReported: ratedSpeed,
                SpeedUnit: "MHz (reported)",
                SmbiosMemoryType: GetInt(row, "SMBIOSMemoryType"),
                FormFactor: GetInt(row, "FormFactor")));
        }

        if (modules.Count == 0)
        {
            return new MemoryConfigurationInfo(
                TotalReportedBytes: null,
                OccupiedSlots: 0,
                TotalSlots: totalSlots,
                Modules: [],
                TopologyIncomplete: true,
                Quality: EvidenceQuality.Unknown,
                Reason: "Win32_PhysicalMemory returned no modules (common on some ARM64 or virtualized firmware).");
        }

        return new MemoryConfigurationInfo(
            TotalReportedBytes: hasAnyCapacity ? totalBytes : null,
            OccupiedSlots: modules.Count,
            TotalSlots: totalSlots,
            Modules: modules,
            TopologyIncomplete: incomplete,
            Quality: EvidenceQuality.Reported,
            Reason: incomplete ? "Some SMBIOS/CIM module fields were absent or incomplete." : null);
    }

    public static FirmwareCimInfo ReadFirmwareStrings(IWmiQuery wmi)
    {
        ArgumentNullException.ThrowIfNull(wmi);
        string? biosVendor = null, biosVersion = null, boardVendor = null, boardProduct = null;
        var status = SourceStatus.Ok;

        try
        {
            var biosRows = wmi.Select(CimV2, "Win32_BIOS", BiosProps);
            if (biosRows.Count > 0)
            {
                biosVendor = GetText(biosRows[0], "Manufacturer");
                biosVersion = GetText(biosRows[0], "SMBIOSBIOSVersion");
            }
        }
        catch (WmiQueryException ex) { status = ex.Kind.ToStatus(); }

        try
        {
            var boardRows = wmi.Select(CimV2, "Win32_BaseBoard", BaseboardProps);
            if (boardRows.Count > 0)
            {
                boardVendor = GetText(boardRows[0], "Manufacturer");
                boardProduct = GetText(boardRows[0], "Product");
            }
        }
        catch (WmiQueryException ex) { if (status == SourceStatus.Ok) status = ex.Kind.ToStatus(); }

        if (biosVendor is null && biosVersion is null && boardVendor is null && boardProduct is null && status == SourceStatus.Ok)
            status = SourceStatus.NotAvailable;

        return new FirmwareCimInfo(biosVendor, biosVersion, boardVendor, boardProduct, status);
    }

    private static object? Get(IReadOnlyDictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out var v) ? v : null;

    private static long? GetLong(IReadOnlyDictionary<string, object?> row, string key) => WmiValue.ToLong(Get(row, key));
    private static int? GetInt(IReadOnlyDictionary<string, object?> row, string key) => WmiValue.ToInt(Get(row, key));
    private static string? GetText(IReadOnlyDictionary<string, object?> row, string key) => WmiValue.ToText(Get(row, key));
    private static int? PositiveInt(int? v) => v is > 0 ? v : null;
}
