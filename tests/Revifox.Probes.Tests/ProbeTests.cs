using Revifox.Core;

namespace Revifox.Probes;

public class ProbeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "RevifoxProbeTests-" + Guid.NewGuid().ToString("N"));

    public ProbeTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Theory]
    [InlineData(new double[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }, 0.95, 10)]
    [InlineData(new double[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }, 0.5, 5)]
    [InlineData(new double[] { 7 }, 0.95, 7)]
    public void Percentile_is_nearest_rank(double[] values, double p, double expected) => Assert.Equal(expected, ProbeOutput.Percentile(values, p));

    [Fact]
    public void Percentile_of_nothing_is_null() => Assert.Null(ProbeOutput.Percentile([], 0.95));

    [Fact]
    public void Output_uses_the_invariant_culture_and_core_parses_it_back()
    {
        var old = Thread.CurrentThread.CurrentCulture;
        try
        {
            Thread.CurrentThread.CurrentCulture = new System.Globalization.CultureInfo("de-DE");
            var line = ProbeOutput.Format(12.3456, 0.5);
            Assert.Equal("ms=12.346 p95ms=0.500", line);
            var r = ResponsivenessIndex.ParseReading(line);
            Assert.Equal(new ProbeReading(12.346, 0.5), r);
            Assert.Equal(new ProbeReading(3, null), ResponsivenessIndex.ParseReading(ProbeOutput.Format(3)));
        }
        finally { Thread.CurrentThread.CurrentCulture = old; }
    }

    [Fact]
    public void Start_time_is_the_distance_to_process_creation_and_never_negative()
    {
        Assert.Equal(25.0, StartProbe.Compute(1_000_000, 1_250_000));
        Assert.Null(StartProbe.Compute(2_000_000, 1_000_000));
    }

    [Fact]
    public void File_probe_measures_and_leaves_nothing_behind()
    {
        Assert.True(FileProbe.TryRun(_root, out var total, out var p95));
        Assert.True(total > 0);
        Assert.True(p95 >= 0 && p95 < total);
        Assert.Empty(Directory.GetFileSystemEntries(_root));
    }

    [Fact]
    public void File_probe_fails_without_a_trace_on_an_unusable_folder()
    {
        var missingParent = Path.Combine(_root, "file-not-folder");
        File.WriteAllText(missingParent, "x");
        Assert.False(FileProbe.TryRun(missingParent, out _, out _));
        Assert.Single(Directory.GetFileSystemEntries(_root));
    }

    [Fact]
    [Trait("Category", "DevPc")] // needs an interactive desktop; excluded from the default headless run
    public void Window_probe_gets_a_first_paint_on_an_interactive_desktop()
    {
        var ms = WindowProbe.Measure();
        Assert.NotNull(ms);
        Assert.InRange(ms.Value, 0, WindowProbe.TimeoutMs);
    }
}
