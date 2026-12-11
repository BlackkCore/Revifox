using System.Globalization;
using System.IO;
using Microsoft.Win32;
using Revifox.Core;
using Revifox.Windows;
using Revifox.Windows.Wmi;

namespace Revifox.App.Data;

public sealed partial class LiveAppData
{
    /// <summary>Unelevated, read-only: WMI SELECTs, the local adapter list and the power status. No probe leaves this PC.</summary>
    public HardwareModel LoadHardware()
    {
        var wmi = WmiQueryOverride ?? new WmiQuery();
        var firmware = MemoryAndFirmwareReader.ReadFirmwareStrings(wmi);
        static string? Join(string? a, string? b) => $"{a} {b}".Trim() is { Length: > 0 } both ? both : null;
        return new(_clock.GetUtcNow(), GpuAdapterReader.Read(wmi).Data, Hardware().Read().Drives, NetworkDiagnosticsReader.ReadLocalInventory(_clock).Adapters,
            Join(firmware.BaseboardManufacturer, firmware.BaseboardProduct), Join(firmware.BiosVendor, firmware.BiosVersion),
            PowerStateReader.Read().Data ?? new PowerState(null, null, null, null), OsInfoReader.Read(_registry, _uptimeSeconds).Data?.Build ?? 0);
    }

    /// <summary>Cheap unelevated facts shown on Home. A fact that cannot be read is left out, never guessed.</summary>
    public IReadOnlyList<SystemFact> LoadSystemFacts()
    {
        var facts = new List<SystemFact>();
        if (OsInfoReader.Read(_registry, _uptimeSeconds).Data is { } os)
            facts.Add(new("SystemWindows", $"Windows {(os.Build >= 22000 ? "11" : "10")} {os.Edition} {os.DisplayVersion} ({os.Build}.{os.Ubr})"));
        if (_registry.ReadString(RegistryHive.LocalMachine, RegistryView.Registry64, @"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString").Data is { Length: > 0 } cpu)
            facts.Add(new("SystemProcessor", cpu.Trim()));
        const double gib = 1024d * 1024 * 1024;
        facts.Add(new("SystemMemory", string.Create(CultureInfo.InvariantCulture, $"{Math.Round(GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / gib):0} GB")));
        try
        {
            var drive = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory)!);
            if (drive.IsReady)
                facts.Add(new("SystemDrive", string.Create(CultureInfo.InvariantCulture, $"{drive.Name.TrimEnd('\\')} {drive.AvailableFreeSpace / gib:0} / {drive.TotalSize / gib:0} GB")));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { }
        return facts;
    }
}
