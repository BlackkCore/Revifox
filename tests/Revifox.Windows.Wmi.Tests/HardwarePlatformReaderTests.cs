using Revifox.Core;
using Xunit;

namespace Revifox.Windows.Wmi.Tests;

/// <summary>
/// T- (CIM/WMI): Bounded CIM RAM configuration (reported speed units, incomplete ARM64/soldered
/// topology, no serials), firmware/baseboard strings without serials, and denied/absent fallbacks.
/// </summary>
public sealed class HardwarePlatformReaderTests
{
    [Fact]
    public void Memory_configuration_reports_exact_api_units_never_queries_serials_and_handles_arm64_incomplete_or_denied()
    {
        var queriedProps = new List<(string ClassName, IReadOnlyList<string> Props)>();
        var wmi = new ScriptedWmi((_, cls, props) =>
        {
            queriedProps.Add((cls, props));
            return cls switch
            {
                "Win32_PhysicalMemory" => [
                    new Dictionary<string, object?> { ["Capacity"] = 17_179_869_184L, ["ConfiguredClockSpeed"] = 5600, ["Speed"] = 5600, ["SMBIOSMemoryType"] = 34, ["FormFactor"] = 12 },
                    new Dictionary<string, object?> { ["Capacity"] = 17_179_869_184L, ["ConfiguredClockSpeed"] = 5600, ["Speed"] = 5600, ["SMBIOSMemoryType"] = 34, ["FormFactor"] = 12 },
                ],
                "Win32_PhysicalMemoryArray" => [new Dictionary<string, object?> { ["MemoryDevices"] = 4 }],
                "Win32_BIOS" => [new Dictionary<string, object?> { ["Manufacturer"] = "Contoso", ["SMBIOSBIOSVersion"] = "1.2.3" }],
                "Win32_BaseBoard" => [new Dictionary<string, object?> { ["Manufacturer"] = "Contoso", ["Product"] = "Mainboard-X" }],
                _ => [],
            };
        });

        var mem = MemoryAndFirmwareReader.ReadMemoryConfiguration(wmi);
        Assert.Equal(EvidenceQuality.Reported, mem.Quality);
        Assert.Equal(34_359_738_368L, mem.TotalReportedBytes);
        Assert.Equal(2, mem.OccupiedSlots);
        Assert.Equal(4, mem.TotalSlots);
        Assert.False(mem.TopologyIncomplete);
        Assert.All(mem.Modules, m => Assert.Equal("MHz (reported)", m.SpeedUnit));

        var fw = MemoryAndFirmwareReader.ReadFirmwareStrings(wmi);
        Assert.Equal(SourceStatus.Ok, fw.Status);
        Assert.Equal("Contoso", fw.BiosVendor);
        Assert.Equal("1.2.3", fw.BiosVersion);
        Assert.Equal("Mainboard-X", fw.BaseboardProduct);

        // Privacy guarantee: SerialNumber is NEVER requested from any WMI class!
        Assert.All(queriedProps, q => Assert.DoesNotContain(q.Props, p => p.Contains("Serial", StringComparison.OrdinalIgnoreCase)));

        // ARM64 / soldered firmware returning empty Win32_PhysicalMemory degrades gracefully to Unknown + TopologyIncomplete.
        var armEmpty = MemoryAndFirmwareReader.ReadMemoryConfiguration(new ScriptedWmi((_, _, _) => []));
        Assert.Equal(EvidenceQuality.Unknown, armEmpty.Quality);
        Assert.True(armEmpty.TopologyIncomplete);

        // AccessDenied degrades cleanly to Denied without throwing.
        var denied = MemoryAndFirmwareReader.ReadMemoryConfiguration(new ScriptedWmi((_, _, _) => throw new WmiQueryException(WmiFailure.AccessDenied, "denied")));
        Assert.Equal(EvidenceQuality.Denied, denied.Quality);
        Assert.True(denied.TopologyIncomplete);
    }

    [Fact]
    public void Gpu_adapter_reader_classifies_hardware_vs_remote_keeps_hags_unknown_and_handles_denied()
    {
        var wmi = new ScriptedWmi((_, cls, _) => cls == "Win32_VideoController"
            ? [
                new Dictionary<string, object?> { ["Name"] = "NVIDIA GeForce RTX 4070", ["AdapterRAM"] = 4_293_918_720L, ["DriverVersion"] = "32.0.15.6603", ["PNPDeviceID"] = @"PCI\VEN_10DE&DEV_2786&SUBSYS_000010DE&REV_A1\4&1234" },
                new Dictionary<string, object?> { ["Name"] = "Microsoft Basic Display Adapter", ["AdapterRAM"] = 0L, ["DriverVersion"] = "10.0.26200.1", ["PNPDeviceID"] = @"ROOT\BASICDISPLAY\0000" },
            ]
            : []);

        var res = GpuAdapterReader.Read(wmi);
        Assert.Equal(SourceStatus.Ok, res.Status);
        Assert.Equal(2, res.Data.Count);

        var hw = res.Data[0];
        Assert.Equal("10DE", hw.VendorId);
        Assert.Equal("2786", hw.DeviceId);
        Assert.False(hw.IsSoftwareOrRemote);
        Assert.Equal(TriStateCapability.Unknown, hw.HagsStatus); // HAGS stays unknown without supported proof!
        Assert.DoesNotContain("SUBSYS", hw.AdapterFingerprint ?? "");

        var sw = res.Data[1];
        Assert.True(sw.IsSoftwareOrRemote);
        Assert.Equal(TriStateCapability.Unknown, sw.HagsStatus);

        var denied = GpuAdapterReader.Read(new ScriptedWmi((_, _, _) => throw new WmiQueryException(WmiFailure.AccessDenied, "denied")));
        Assert.Equal(SourceStatus.AccessDenied, denied.Status);
        Assert.Empty(denied.Data);
    }

    private sealed class ScriptedWmi(Func<string, string, IReadOnlyList<string>, IReadOnlyList<IReadOnlyDictionary<string, object?>>> handler) : IWmiQuery
    {
        public IReadOnlyList<IReadOnlyDictionary<string, object?>> Select(string wmiNamespace, string className, IReadOnlyList<string> properties) =>
            handler(wmiNamespace, className, properties);
    }
}
