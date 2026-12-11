using System.Text.RegularExpressions;
using Revifox.Core;

namespace Revifox.Windows.Wmi;

/// <summary>
/// Bounded read-only GPU adapter inventory reader via CIM <c>Win32_VideoController</c>.
/// Identifies software/remote adapters, extracts PCI VEN/DEV IDs, hashes PnP IDs into local non-identifying
/// fingerprints, and keeps <see cref="GpuAdapterInfo.HagsStatus"/> strictly <see cref="TriStateCapability.Unknown"/>
/// unless supported OS/driver proof is provided separately.
/// </summary>
public static partial class GpuAdapterReader
{
    private const string CimV2 = @"root\cimv2";
    private const int MaxAdapters = 16;

    private static readonly string[] Props = ["Name", "AdapterRAM", "DriverVersion", "PNPDeviceID"];

    public static ReaderResult<IReadOnlyList<GpuAdapterInfo>> Read(IWmiQuery wmi)
    {
        ArgumentNullException.ThrowIfNull(wmi);
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows;
        try
        {
            rows = wmi.Select(CimV2, "Win32_VideoController", Props);
        }
        catch (WmiQueryException ex)
        {
            return new ReaderResult<IReadOnlyList<GpuAdapterInfo>>(ex.Kind.ToStatus(), []);
        }

        var list = new List<GpuAdapterInfo>(Math.Min(rows.Count, MaxAdapters));
        for (var i = 0; i < rows.Count && list.Count < MaxAdapters; i++)
        {
            var row = rows[i];
            var name = GetText(row, "Name")?.Trim() ?? "Unknown GPU";
            var vram = GetLong(row, "AdapterRAM");
            var driver = GetText(row, "DriverVersion")?.Trim();
            var pnp = GetText(row, "PNPDeviceID")?.Trim();

            var ven = MatchGroup(VendorRegex(), pnp);
            var dev = MatchGroup(DeviceRegex(), pnp);
            var isSoftOrRemote = IsSoftwareOrRemoteAdapter(name, pnp);
            var fp = string.IsNullOrWhiteSpace(pnp)
                ? EvidenceRecord.PrivacySafeFingerprint("gpu-name", name)
                : EvidenceRecord.PrivacySafeFingerprint("gpu-pnp", pnp);

            list.Add(new GpuAdapterInfo(
                AdapterId: $"gpu{i}",
                AdapterFingerprint: fp,
                VendorId: ven,
                DeviceId: dev,
                Description: name.Length <= 128 ? name : name[..128],
                DedicatedVideoMemoryBytes: vram is > 0 ? vram : null,
                DriverVersion: string.IsNullOrWhiteSpace(driver) ? null : driver,
                IsSoftwareOrRemote: isSoftOrRemote,
                HagsStatus: TriStateCapability.Unknown, // HAGS stays unknown without supported proof
                Quality: EvidenceQuality.Reported,
                Source: "CIM:Win32_VideoController",
                Reason: isSoftOrRemote ? "Software or remote display adapter; hardware GPU metrics unavailable." : null));
        }

        return list.Count == 0
            ? ReaderResult<IReadOnlyList<GpuAdapterInfo>>.NotAvailable([])
            : ReaderResult<IReadOnlyList<GpuAdapterInfo>>.Ok(list);
    }

    private static bool IsSoftwareOrRemoteAdapter(string name, string? pnp)
    {
        if (name.Contains("Microsoft Basic", StringComparison.OrdinalIgnoreCase)
            || name.Contains("Remote Desktop", StringComparison.OrdinalIgnoreCase)
            || name.Contains("RDPDD", StringComparison.OrdinalIgnoreCase)
            || name.Contains("Virtual Display", StringComparison.OrdinalIgnoreCase))
            return true;
        return !string.IsNullOrWhiteSpace(pnp) && pnp.StartsWith(@"ROOT\", StringComparison.OrdinalIgnoreCase);
    }

    private static string? MatchGroup(Regex rx, string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var m = rx.Match(text);
        return m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;
    }

    private static long? GetLong(IReadOnlyDictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out var v) ? WmiValue.ToLong(v) : null;

    private static string? GetText(IReadOnlyDictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out var v) ? WmiValue.ToText(v) : null;

    [GeneratedRegex(@"VEN_([0-9A-Fa-f]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex VendorRegex();

    [GeneratedRegex(@"DEV_([0-9A-Fa-f]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex DeviceRegex();
}
