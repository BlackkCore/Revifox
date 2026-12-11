namespace Revifox.Core;

public class ResponsivenessIndexTests
{
    [Theory]
    [InlineData("ms=12.345", 12.345, null)]
    [InlineData("ms=206.013 p95ms=0.152\r\n", 206.013, 0.152)]
    [InlineData("  ms=0.000  ", 0.0, null)]
    public void Parses_valid_lines(string line, double ms, double? p95)
    {
        var r = ResponsivenessIndex.ParseReading(line);
        Assert.NotNull(r);
        Assert.Equal(ms, r.Ms, 6);
        Assert.Equal(p95, r.ReadP95Ms);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("error=window")]
    [InlineData("ms=abc")]
    [InlineData("ms=-1")]
    [InlineData("ms=NaN")]
    [InlineData("ms=Infinity")]
    [InlineData("ms=1 ms=2")]
    [InlineData("ms=1 other=2")]
    [InlineData("p95ms=1")]
    [InlineData("ms=1,5")]
    [InlineData("hello ms=1")]
    public void Failed_or_garbled_output_is_never_a_number(string? line) => Assert.Null(ResponsivenessIndex.ParseReading(line));

    [Fact]
    public void Summary_needs_three_valid_runs()
    {
        Assert.Null(ResponsivenessIndex.Summarize([1, 2]));
        var s = ResponsivenessIndex.Summarize([10, 12, 11, 40, 11]);
        Assert.NotNull(s);
        Assert.Equal(11, s.Median);
        Assert.Equal(5, s.Samples);
        Assert.True(s.Spread > 0);
    }

    [Fact]
    public void Total_is_the_sum_of_medians_and_spread_is_conservative()
    {
        var r = ResponsivenessIndex.Combine(new(30, 2, 5), new(10, 1, 4), new(200, 5, 3), HealthScoreStorageClass.Nvme);
        Assert.Equal(240, r.TotalMs);
        Assert.Equal(8, r.SpreadMs);
        Assert.Equal(3, r.Samples);
    }

    [Fact]
    public void Inside_the_class_band_scores_100_and_the_poor_edge_scores_0()
    {
        var healthy = HealthScoreBands.Nvme.ResponsivenessHealthy;
        var poor = HealthScoreBands.Nvme.ResponsivenessPoor;
        var a = ResponsivenessIndex.Combine(new(healthy / 3, 0, 5), new(healthy / 3, 0, 5), new(healthy / 3, 0, 5), HealthScoreStorageClass.Nvme);
        Assert.Equal(100, a.Score);
        Assert.Equal(1.0, a.RelativeToHealthy!.Value, 6);
        var b = ResponsivenessIndex.Combine(new(poor, 0, 5), new(0, 0, 5), new(0, 0, 5), HealthScoreStorageClass.Nvme);
        Assert.Equal(0, b.Score);
    }

    [Fact]
    public void Same_total_scores_differently_per_hardware_class()
    {
        ProbeSummary s(double ms) => new(ms, 0, 5);
        var hdd = ResponsivenessIndex.Combine(s(500), s(500), s(500), HealthScoreStorageClass.Hdd);
        var nvme = ResponsivenessIndex.Combine(s(500), s(500), s(500), HealthScoreStorageClass.Nvme);
        Assert.Equal(100, hdd.Score); // 1500 ms is the healthy edge of an HDD PC: a slower-but-healthy old PC is not penalised
        Assert.True(nvme.Score < 100);
    }

    // M-5: the index score and the health-score responsiveness sub-score share one rounding rule (AwayFromZero), including exact .5 ties.
    [Theory]
    [InlineData(HealthScoreStorageClass.Hdd)]
    [InlineData(HealthScoreStorageClass.SataSsd)]
    [InlineData(HealthScoreStorageClass.Nvme)]
    public void Index_score_rounds_exactly_like_the_health_score(HealthScoreStorageClass storage)
    {
        var band = HealthScoreBands.ForStorage(storage).Responsiveness;
        var ties = 0;
        for (var total = band.Healthy; total <= band.Poor; total += 0.25)
        {
            var index = ResponsivenessIndex.Combine(new(total, 0, 5), new(0, 0, 5), new(0, 0, 5), storage).Score;
            var health = HealthScoreCalculator.Compute(new HealthScoreInput(storage, null, ResponsivenessMs: new HealthScoreMetric(total, 5)))
                .SubScores.Single(x => x.Kind == HealthScoreKind.Responsiveness).Score;
            Assert.Equal(health, index);
            var exact = band.Score(total);
            if (exact - Math.Floor(exact) == 0.5)
            {
                ties++;
                Assert.Equal((int)Math.Floor(exact) + 1, index); // 4.5 shows as 5, never 4
            }
        }
        Assert.True(ties > 0, "the sweep must contain at least one exact tie to be meaningful");
    }

    [Fact]
    public void Unknown_class_gives_the_total_but_no_score()
    {
        var r = ResponsivenessIndex.Combine(new(1, 0, 5), new(2, 0, 5), new(3, 0, 5), null);
        Assert.Equal(6, r.TotalMs);
        Assert.Null(r.Score);
        Assert.Null(r.RelativeToHealthy);
    }

    [Fact]
    public void Probe_arguments_are_fixed()
    {
        Assert.Equal(["start", "file", "window"], Enum.GetValues<ProbeKind>().Select(ResponsivenessIndex.Argument));
    }
}
