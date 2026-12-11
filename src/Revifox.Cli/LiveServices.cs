using System.Text.RegularExpressions;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Engine;
using Revifox.Storage;
using Revifox.Windows;
using Revifox.Windows.Wmi;

namespace Revifox.Cli;

/// <summary>The real wiring: read-only readers for the PC facts a plan is judged against, and the same scan the app runs (it writes only the app's own measurement database).</summary>
internal static partial class LiveServices
{
    public static CliServices Create() => new(CatalogSource.ResolveDirectory, ReadPc, Scan);

    [GeneratedRegex(@"^[0-9]{2}H[12]\z", RegexOptions.CultureInvariant)]
    private static partial Regex DisplayVersion();

    // Mirrors Revifox.Engine.Windows.WindowsPcEnvironment (read-only registry readers); this program cannot reference that assembly, so the few lines are repeated here.
    private static (PcProfile, string) ReadPc()
    {
        var registry = new WindowsRegistryReader();
        var os = OsInfoReader.Read(registry);
        var managed = ManagedPcReader.ReadThisPc(registry);
        ManagedPcAssessment? assessment = managed.Data is not null ? ManagedPcClassifier.Classify(managed.Data) : null;
        if (os.Status != SourceStatus.Ok || os.Data is null) return (new PcProfile(null, null, assessment), "");
        var feature = os.Data.Build > 0 && DisplayVersion().IsMatch(os.Data.DisplayVersion ?? "") ? $"{(os.Data.Build >= 22000 ? "11" : "10")}-{os.Data.DisplayVersion}" : "";
        return (PcProfile.From(os.Data, assessment), feature);
    }

    // Same stores and paths as the app's Scan: results go to the user-state database, history is read from the shared one (read-only when it is a separate file).
    private static ScanReport Scan(CancellationToken ct)
    {
        var mode = AppPaths.DetectRuntimeMode(Environment.ProcessPath);
        var shared = AppPaths.ResolveAppDatabasePath(mode, Environment.GetEnvironmentVariable("REVIFOX_DB"));
        var userState = AppPaths.ResolveUserStateDatabasePath(mode, shared, Environment.GetEnvironmentVariable("REVIFOX_USER_DB"));
        var split = !string.Equals(Path.GetFullPath(shared), Path.GetFullPath(userState), StringComparison.OrdinalIgnoreCase);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(userState))!);
        using var store = MeasurementStore.Open(userState);
        using var sharedRead = split && File.Exists(shared) ? MeasurementStore.Open(shared, readOnly: true) : null;
        IMeasurementReader history = sharedRead is not null ? sharedRead : store;

        var counters = new PdhCounterReader();
        var inventory = StorageHealthReader.ReadWithSystemDisk(new WmiQuery(), SystemVolumeDiskReader.ReadSystemDiskNumber());
        var scan = new ScanRunner(store, counters, new WindowsEventSource(), new SystemDriveSpaceSource(),
            new HardwareInfoSource(inventory.Drives, inventory.SystemDiskId),
            new ProbeRunner(new ProcessLauncher(), new CounterIdleGate(counters), AppContext.BaseDirectory),
            new SystemConditionsSource(new WindowsRegistryReader(), history), historyReader: history).Run(ct);

        var stored = new HealthScoreService(store).Compute(scan.RunAtUtc);
        if (stored is null) return new ScanReport(null, 0, scan.Items, []);
        var findings = FindingsEngine.Evaluate(new FindingsInput(Health: stored.Result, StorageClass: stored.Hardware.Storage, RamClass: stored.Hardware.Ram))
            .Where(f => !f.Suppressed).Select(f => $"{f.Kind} ({f.Severity}, {f.Actionability})").ToList();
        return new ScanReport(stored.Result.Overall, stored.Result.BasedOn, scan.Items, findings);
    }
}
