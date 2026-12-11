using Revifox.Core;
using Revifox.Windows;
using Revifox.Windows.Wmi;

namespace Revifox.App.Data;

public sealed partial class LiveAppData
{
    internal IWmiQuery? WmiQueryOverride { get; init; }

    /// <summary>
    /// Read-only hardware and driver fault diagnostics with official OEM-first advisory links.
    /// Correlates bounded CIM PnP/GPU/firmware reads with crash and driver-install events.
    /// Strictly read-only: never downloads or installs drivers, never flashes firmware, and never links to third-party updaters.
    /// </summary>
    public DriverDiagnosticsReport LoadDriverDiagnostics()
    {
        var wmi = WmiQueryOverride ?? new WmiQuery();
        var pnp = PnpDeviceFaultReader.Read(wmi);
        var gpus = GpuAdapterReader.Read(wmi);

        FirmwareAndSleepInfo? firmware = null;
        try
        {
            var fwCim = MemoryAndFirmwareReader.ReadFirmwareStrings(wmi);
            firmware = FirmwareAndSleepReader.Read(
                fwCim.BiosVendor,
                fwCim.BiosVersion,
                fwCim.BaseboardManufacturer,
                fwCim.BaseboardProduct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            firmware = null;
        }

        var crashes = CrashEventReader.Read(_events, maxEvents: 100);
        var driverInstalls = DriverInstallEventReader.Read(_events, maxEvents: 100);
        var combinedEvents = new List<TimelineEvent>(crashes.Data.Count + driverInstalls.Data.Count);
        combinedEvents.AddRange(crashes.Data);
        combinedEvents.AddRange(driverInstalls.Data);

        return DriverFaultAdvisor.Analyze(
            observedAtUtc: _clock.GetUtcNow(),
            pnpStatus: pnp.Status,
            pnpDevices: pnp.Data,
            gpuStatus: gpus.Status,
            gpus: gpus.Data,
            firmware: firmware,
            crashLogStatus: crashes.Status,
            reliabilityEvents: combinedEvents);
    }
}
