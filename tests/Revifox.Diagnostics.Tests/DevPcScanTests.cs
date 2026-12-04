using Revifox.Core;
using Revifox.Storage;
using Revifox.Windows;

namespace Revifox.Diagnostics;

/// <summary>
/// Read-only smoke run of the real scan on the PC the tests run on (temp database; the probe exe is only launched when its published build exists).
/// Excluded from the default run by its category: <c>dotnet test --filter "Category=DevPc"</c>.
/// </summary>
[Trait("Category", "DevPc")]
public sealed class DevPcScanTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "RevifoxScanDevPc-" + Guid.NewGuid().ToString("N"));

    public DevPcScanTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private static string? ProbesPublishDir()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
        {
            var p = Path.Combine(d.FullName, "src", "Revifox.Probes", "bin", "Release", "net10.0-windows", "win-x64", "publish");
            if (Directory.Exists(p)) return p;
        }
        return null;
    }

    [Fact]
    public void Real_scan_completes_stores_only_what_it_measured_and_scores_from_the_store()
    {
        using var store = MeasurementStore.Open(Path.Combine(_dir, "m.db"));
        var counters = new PdhCounterReader();
        var runner = new ScanRunner(store, counters, new WindowsEventSource(), new SystemDriveSpaceSource(),
            new HardwareInfoSource(ReaderResult<IReadOnlyList<StorageHealth>>.NotAvailable([])), // drives need WMI, which this project never references
            new ProbeRunner(new ProcessLauncher(), new CounterIdleGate(counters), ProbesPublishDir() ?? _dir),
            new SystemConditionsSource(new WindowsRegistryReader(), store));
        var scan = runner.Run(TestContext.Current.CancellationToken);
        foreach (var i in scan.Items) TestContext.Current.SendDiagnosticMessage($"{i.Input}: {i.Status} {i.Reason}");

        Assert.Equal(ScanItemStatus.Collected, scan.Items.Single(i => i.Input == ScanRunner.InputFreeSpace).Status);
        var score = new HealthScoreService(store).Compute();
        Assert.NotNull(score);
        TestContext.Current.SendDiagnosticMessage($"overall={score.Result.Overall} basedOn={score.Result.BasedOn} storage={score.Hardware.Storage} ram={score.Hardware.Ram}");
        Assert.Equal(scan.RunAtUtc, score.RunAtUtc);
        Assert.Equal(MetricNames.All.Sum(n => store.GetMetrics(n).Count), scan.SamplesStored);

        // M3 acceptance #4 (healthy-PC rule on the dev PC): evaluate real findings from the real scan and assert the invariant.
        var reg = new WindowsRegistryReader();
        var managedRead = ManagedPcReader.Read(reg);
        var managed = managedRead.Status == SourceStatus.Ok ? ManagedPcClassifier.Classify(managedRead.Data) : null;
        var findings = FindingsEngine.Evaluate(new FindingsInput(
            Health: score.Result,
            SystemDriveFreePercent: store.GetMetrics(MetricNames.FreePercent).LastOrDefault()?.Value,
            StorageClass: score.Hardware.Storage,
            RamClass: score.Hardware.Ram,
            Managed: managed));
        foreach (var f in findings.Where(f => f.Actionability == FindingActionability.Actionable))
        {
            Assert.False(string.IsNullOrWhiteSpace(f.MetricItCanMove));
            Assert.True(Enum.TryParse<HealthScoreKind>(f.MetricItCanMove, ignoreCase: false, out var kind),
                $"Actionable finding '{f.Id}' must name a valid HealthScoreKind, got '{f.MetricItCanMove}'.");
            var namedSubScore = Assert.Single(score.Result.SubScores, s => s.Kind == kind);
            Assert.True(namedSubScore.Score is < 100,
                $"Actionable finding '{f.Id}' targets '{kind}' whose sub-score is {namedSubScore.Score?.ToString() ?? "null"}, not < 100.");
        }
    }
}
