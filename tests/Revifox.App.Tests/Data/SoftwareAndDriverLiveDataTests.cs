using System.IO;
using Revifox.App.Data;
using Revifox.Core;
using Revifox.Windows;
using Revifox.Windows.Wmi;
using Xunit;

namespace Revifox.App.Tests.Data;

public sealed class SoftwareAndDriverLiveDataTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-app01-04-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void LiveAppData_LoadSoftwareAttribution_returns_read_only_report_with_zero_preselected_removals()
    {
        var db = Path.Combine(_dir, "measurements.db");
        var data = new LiveAppData(
            db,
            readStorage: () => ReaderResult<IReadOnlyList<StorageHealth>>.NotAvailable([]),
            readStartup: () => new StartupReadResult(SourceStatus.Ok, [], new Dictionary<StartupSource, SourceStatus>()));

        var report = data.LoadSoftwareAttribution();

        Assert.True(report.ReadOnly);
        Assert.All(report.Packages, p => Assert.False(p.IsSelectedByDefault));
    }

    [Fact]
    public void LiveAppData_LoadDriverDiagnostics_correlates_pnp_fault_with_official_OEM_first_and_stays_read_only()
    {
        var db = Path.Combine(_dir, "measurements-drv.db");
        var fakeWmi = new FakeWmiQuery(new Dictionary<string, IReadOnlyList<IReadOnlyDictionary<string, object?>>>(StringComparer.OrdinalIgnoreCase)
        {
            ["Win32_PnPEntity"] =
            [
                new Dictionary<string, object?>
                {
                    ["Name"] = "Intel(R) Wi-Fi 6E AX211 160MHz",
                    ["PNPClass"] = "Net",
                    ["PNPDeviceID"] = @"PCI\VEN_8086&DEV_51F0&SUBSYS_00948086&REV_01\3&11583659&0&A3",
                    ["ConfigManagerErrorCode"] = 10,
                },
            ],
            ["Win32_PnPSignedDriver"] =
            [
                new Dictionary<string, object?>
                {
                    ["DeviceID"] = @"PCI\VEN_8086&DEV_51F0&SUBSYS_00948086&REV_01\3&11583659&0&A3",
                    ["DriverVersion"] = "23.40.0.4",
                    ["DriverProviderName"] = "Intel Corporation",
                    ["InfName"] = "oem19.inf",
                    ["DriverDate"] = "20240501000000.000000+000",
                },
            ],
            ["Win32_VideoController"] = [],
            ["Win32_BIOS"] = [new Dictionary<string, object?> { ["Manufacturer"] = "Dell Inc.", ["SMBIOSBIOSVersion"] = "1.18.0" }],
            ["Win32_BaseBoard"] = [new Dictionary<string, object?> { ["Manufacturer"] = "Dell Inc.", ["Product"] = "0X8Y9Z" }],
        });

        var data = new LiveAppData(
            db,
            readStorage: () => ReaderResult<IReadOnlyList<StorageHealth>>.NotAvailable([]),
            events: new EmptyEventSource())
        {
            WmiQueryOverride = fakeWmi,
        };

        var report = data.LoadDriverDiagnostics();

        Assert.True(report.ReadOnly);
        Assert.False(report.OnlineLookupAvailable);
        Assert.Equal("Dell Inc.", report.OemManufacturer);
        var item = Assert.Single(report.Advisories);
        Assert.Equal(DriverAdvisorySeverity.CorrelatedFault, item.Severity);
        Assert.Equal(10, item.ConfigManagerErrorCode);
        Assert.Equal("23.40.0.4", item.DriverVersion);
        Assert.False(item.AutoDownloadOrInstallAllowed);
        Assert.Contains(item.RecommendedSources, s => s.OfficialUrl.Contains("dell.com", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(item.RecommendedSources, s => s.OfficialUrl.Contains("intel.com", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class FakeWmiQuery(Dictionary<string, IReadOnlyList<IReadOnlyDictionary<string, object?>>> tables) : IWmiQuery
    {
        public IReadOnlyList<IReadOnlyDictionary<string, object?>> Select(string wmiNamespace, string className, IReadOnlyList<string> properties) =>
            tables.TryGetValue(className, out var rows) ? rows : [];
    }

    private sealed class EmptyEventSource : IEventSource
    {
        public EventQueryResult Query(string logName, string xpath, IReadOnlyList<string> dataFields, int maxEvents) =>
            new(SourceStatus.Ok, []);
    }
}
