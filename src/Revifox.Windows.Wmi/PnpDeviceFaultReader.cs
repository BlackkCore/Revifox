using System.Globalization;
using System.Text.RegularExpressions;
using Revifox.Core;

namespace Revifox.Windows.Wmi;

/// <summary>
/// Bounded read-only CIM reader for PnP device problem codes (<c>Win32_PnPEntity</c>) and signed driver metadata
/// (<c>Win32_PnPSignedDriver</c>) for diagnostics. Hashes PnP IDs into local non-identifying fingerprints
/// and never writes or modifies device state.
/// </summary>
public static partial class PnpDeviceFaultReader
{
    private const string CimV2 = @"root\cimv2";
    private const int MaxDevices = 256;

    private static readonly string[] EntityProps = ["Name", "PNPClass", "PNPDeviceID", "ConfigManagerErrorCode"];
    private static readonly string[] DriverProps = ["DeviceID", "DriverVersion", "DriverProviderName", "InfName", "DriverDate"];

    public static ReaderResult<IReadOnlyList<PnpDeviceFaultInfo>> Read(IWmiQuery wmi)
    {
        ArgumentNullException.ThrowIfNull(wmi);
        IReadOnlyList<IReadOnlyDictionary<string, object?>> entityRows;
        try
        {
            entityRows = wmi.Select(CimV2, "Win32_PnPEntity", EntityProps);
        }
        catch (WmiQueryException ex)
        {
            return new ReaderResult<IReadOnlyList<PnpDeviceFaultInfo>>(ex.Kind.ToStatus(), []);
        }

        var driverMap = new Dictionary<string, (string? Version, string? Provider, string? Inf, DateTimeOffset? Date)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var driverRows = wmi.Select(CimV2, "Win32_PnPSignedDriver", DriverProps);
            foreach (var row in driverRows)
            {
                var id = GetText(row, "DeviceID")?.Trim();
                if (string.IsNullOrWhiteSpace(id)) continue;
                driverMap[id] = (
                    GetText(row, "DriverVersion")?.Trim(),
                    GetText(row, "DriverProviderName")?.Trim(),
                    GetText(row, "InfName")?.Trim(),
                    ParseCimDate(GetText(row, "DriverDate")));
            }
        }
        catch (WmiQueryException)
        {
            // Signed driver metadata is best-effort; PnP error codes still surface honestly.
        }

        var list = new List<PnpDeviceFaultInfo>(Math.Min(entityRows.Count, MaxDevices));
        foreach (var row in entityRows)
        {
            if (list.Count >= MaxDevices) break;

            var name = GetText(row, "Name")?.Trim();
            var pnp = GetText(row, "PNPDeviceID")?.Trim();
            var devClass = GetText(row, "PNPClass")?.Trim();
            var errCode = GetInt(row, "ConfigManagerErrorCode");

            // Keep bounded to faulty devices or key hardware classes (Display/Net/MEDIA/SCSIAdapter/DiskDrive).
            if (errCode is not > 0 && !IsKeyClass(devClass)) continue;

            var fp = string.IsNullOrWhiteSpace(pnp)
                ? EvidenceRecord.PrivacySafeFingerprint("pnp-name", name ?? "unknown")
                : EvidenceRecord.PrivacySafeFingerprint("pnp-dev", pnp);

            (string? Version, string? Provider, string? Inf, DateTimeOffset? Date) drv = default;
            var hasDriver = pnp is not null && driverMap.TryGetValue(pnp, out drv);

            list.Add(new PnpDeviceFaultInfo(
                DeviceFingerprint: fp,
                DeviceName: string.IsNullOrWhiteSpace(name) ? "Unknown Device" : (name.Length <= 128 ? name : name[..128]),
                DeviceClass: devClass,
                VendorId: MatchGroup(VendorRegex(), pnp),
                DeviceId: MatchGroup(DeviceRegex(), pnp),
                ConfigManagerErrorCode: errCode,
                DriverVersion: hasDriver ? drv.Version : null,
                DriverProvider: hasDriver ? drv.Provider : null,
                InfName: hasDriver ? drv.Inf : null,
                DriverDateUtc: hasDriver ? drv.Date : null,
                Quality: EvidenceQuality.Reported));
        }

        return ReaderResult<IReadOnlyList<PnpDeviceFaultInfo>>.Ok(list);
    }

    private static bool IsKeyClass(string? devClass) =>
        devClass is not null && (
            devClass.Equals("Display", StringComparison.OrdinalIgnoreCase)
            || devClass.Equals("Net", StringComparison.OrdinalIgnoreCase)
            || devClass.Equals("MEDIA", StringComparison.OrdinalIgnoreCase)
            || devClass.Equals("SCSIAdapter", StringComparison.OrdinalIgnoreCase)
            || devClass.Equals("DiskDrive", StringComparison.OrdinalIgnoreCase));

    private static DateTimeOffset? ParseCimDate(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length < 8) return null;
        return DateTimeOffset.TryParseExact(raw[..8], "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
            ? dt
            : null;
    }

    private static string? MatchGroup(Regex rx, string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var m = rx.Match(text);
        return m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;
    }

    private static string? GetText(IReadOnlyDictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out var v) ? WmiValue.ToText(v) : null;

    private static int? GetInt(IReadOnlyDictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out var v) && WmiValue.ToLong(v) is { } n and >= int.MinValue and <= int.MaxValue ? (int)n : null;

    [GeneratedRegex(@"VEN_([0-9A-Fa-f]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex VendorRegex();

    [GeneratedRegex(@"DEV_([0-9A-Fa-f]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex DeviceRegex();
}
