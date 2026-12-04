namespace Revifox.Core;

public class StepChangeDetectorTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);
    private static readonly StepChangeOptions Opt = new();

    private static DateTimeOffset At(int i) => T0.AddDays(i);

    private static List<(DateTimeOffset Time, double Value)> Series(params double[] v) =>
        v.Select((x, i) => (At(i), x)).ToList();

    private static double[] Flat(double value, int count) => Enumerable.Repeat(value, count).ToArray();

    private static List<(DateTimeOffset Time, double Value)> Join(params double[][] parts) => Series(parts.SelectMany(p => p).ToArray());

    [Fact]
    public void Empty_series_has_no_step_change() => Assert.Empty(StepChangeDetector.Detect([], Opt));

    [Theory]
    [InlineData(1)]
    [InlineData(9)]
    public void Series_shorter_than_two_windows_has_none(int n) =>
        Assert.Empty(StepChangeDetector.Detect(Join(Flat(60, n / 2), Flat(80, n - n / 2)), Opt));

    [Fact]
    public void Exactly_two_windows_can_still_detect()
    {
        var c = Assert.Single(StepChangeDetector.Detect(Join(Flat(60, 5), Flat(70, 5)), Opt));
        Assert.Equal(At(5), c.Time);
    }

    [Fact]
    public void Flat_series_has_none() => Assert.Empty(StepChangeDetector.Detect(Series(Flat(60, 30)), Opt));

    [Theory]
    [MemberData(nameof(SpikePositions))]
    public void Single_triple_spike_is_not_a_step_change(int position)
    {
        var v = Flat(60, 20);
        v[position] = 180;
        Assert.Empty(StepChangeDetector.Detect(Series(v), Opt));
    }

    public static TheoryData<int> SpikePositions() => new(Enumerable.Range(0, 20));

    [Fact]
    public void Single_dip_is_not_a_step_change()
    {
        var v = Flat(60, 20);
        v[10] = 20;
        Assert.Empty(StepChangeDetector.Detect(Series(v), Opt));
    }

    [Fact]
    public void Sustained_shift_gives_exactly_one_change_at_the_right_index()
    {
        var c = Assert.Single(StepChangeDetector.Detect(Join(Flat(60, 10), Flat(70, 10)), Opt));
        Assert.Equal(At(10), c.Time);
        Assert.Equal(At(9), c.LastBeforeTime);
        Assert.Equal(At(11), c.NextAfterTime);
        Assert.Equal(60, c.BeforeMedian);
        Assert.Equal(70, c.AfterMedian);
        Assert.Equal(10, c.Delta);
        Assert.Equal(StepDirection.Degradation, c.Direction);
        Assert.True(c.Strength > 1);
    }

    [Fact]
    public void Sustained_drop_is_an_improvement()
    {
        var c = Assert.Single(StepChangeDetector.Detect(Join(Flat(60, 10), Flat(45, 10)), Opt));
        Assert.Equal(At(10), c.Time);
        Assert.Equal(-15, c.Delta);
        Assert.Equal(StepDirection.Improvement, c.Direction);
    }

    [Fact]
    public void Two_separate_steps_are_ordered_by_time()
    {
        var r = StepChangeDetector.Detect(Join(Flat(60, 12), Flat(80, 12), Flat(55, 12)), Opt);
        Assert.Equal(2, r.Count);
        Assert.Equal(At(12), r[0].Time);
        Assert.Equal(StepDirection.Degradation, r[0].Direction);
        Assert.Equal(At(24), r[1].Time);
        Assert.Equal(StepDirection.Improvement, r[1].Direction);
    }

    [Fact]
    public void A_short_plateau_up_then_back_gives_two_opposite_changes()
    {
        var r = StepChangeDetector.Detect(Join(Flat(60, 10), Flat(80, 5), Flat(60, 10)), Opt);
        Assert.Equal([StepDirection.Degradation, StepDirection.Improvement], r.Select(x => x.Direction));
    }

    [Fact]
    public void Noisy_but_flat_series_has_none()
    {
        var rnd = new Random(42);
        var v = Enumerable.Range(0, 60).Select(_ => 60 + (rnd.NextDouble() * 4 - 2)).ToArray();
        Assert.Empty(StepChangeDetector.Detect(Series(v), Opt));
    }

    [Fact]
    public void Noisy_series_with_a_real_step_finds_it_near_the_split()
    {
        var rnd = new Random(7);
        var v = Enumerable.Range(0, 40).Select(i => (i < 20 ? 60 : 80) + (rnd.NextDouble() * 2 - 1)).ToArray();
        var c = Assert.Single(StepChangeDetector.Detect(Series(v), Opt));
        Assert.InRange((c.Time - T0).TotalDays, 19, 21);
    }

    [Fact]
    public void Slow_gradual_drift_is_not_a_step_change()
    {
        // Documented: +0.5 s per boot never clears the relative/absolute thresholds within one window pair.
        Assert.Empty(StepChangeDetector.Detect(Series(Enumerable.Range(0, 40).Select(i => 60 + 0.5 * i).ToArray()), Opt));
    }

    [Fact]
    public void Fast_drift_is_reported_only_as_degradations()
    {
        var r = StepChangeDetector.Detect(Series(Enumerable.Range(0, 30).Select(i => 60 + 4.0 * i).ToArray()), Opt);
        Assert.NotEmpty(r);
        Assert.All(r, c => Assert.Equal(StepDirection.Degradation, c.Direction));
    }

    [Fact]
    public void Documented_fast_drift_30_to_45_over_15_samples_is_one_degradation()
    {
        var c = Assert.Single(StepChangeDetector.Detect(Series(Enumerable.Range(0, 15).Select(i => 30.0 + i).ToArray()), Opt));
        Assert.Equal(StepDirection.Degradation, c.Direction);
    }

    // Thresholds are strict: equal does not exceed.
    [Theory]
    [InlineData(13, false)]   // abs = 3.0 (relative 30%)
    [InlineData(13.5, true)]
    public void Absolute_threshold_boundary(double after, bool expected) =>
        Assert.Equal(expected, StepChangeDetector.Detect(Join(Flat(10, 5), Flat(after, 5)), Opt).Count == 1);

    [Theory]
    [InlineData(220, false)]   // relative = 10.0%
    [InlineData(220.5, true)]
    public void Relative_threshold_boundary(double after, bool expected) =>
        Assert.Equal(expected, StepChangeDetector.Detect(Join(Flat(200, 5), Flat(after, 5)), Opt).Count == 1);

    [Theory]
    [InlineData(60, false)]    // delta equals the window spread (IQR 60)
    [InlineData(61, true)]
    public void Spread_boundary(double shift, bool expected)
    {
        double[] before = [40, 70, 100, 130, 160];
        var after = before.Select(x => x + shift).ToArray();
        Assert.Equal(expected, StepChangeDetector.Detect(Join(before, after), Opt).Count == 1);
    }

    [Fact]
    public void Spread_of_the_after_window_also_counts()
    {
        double[] before = Flat(100, 5);
        double[] after = [100, 130, 160, 190, 220]; // median 160, IQR 60, delta 60
        Assert.Empty(StepChangeDetector.Detect(Join(before, after), Opt));
        Assert.Single(StepChangeDetector.Detect(Join(before, after.Select(x => x + 1).ToArray()), Opt));
    }

    [Fact]
    public void Custom_window_size_is_honoured()
    {
        var s = Join(Flat(60, 3), Flat(80, 3));
        Assert.Empty(StepChangeDetector.Detect(s, Opt));
        var c = Assert.Single(StepChangeDetector.Detect(s, new StepChangeOptions { WindowSize = 3 }));
        Assert.Equal(At(3), c.Time);
    }

    [Fact]
    public void Custom_thresholds_are_honoured()
    {
        var s = Join(Flat(60, 5), Flat(62, 5));
        Assert.Empty(StepChangeDetector.Detect(s, Opt));
        Assert.Single(StepChangeDetector.Detect(s, new StepChangeOptions { AbsoluteThresholdSeconds = 1, RelativeThreshold = 0.01 }));
    }

    [Fact]
    public void Window_size_below_one_throws() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => StepChangeDetector.Detect(Series(Flat(1, 5)), new StepChangeOptions { WindowSize = 0 }));

    [Fact]
    public void Unsorted_input_is_sorted_by_time()
    {
        var sorted = Join(Flat(60, 10), Flat(70, 10));
        var shuffled = sorted.OrderBy(p => p.Time.Day * 7 % 13).ThenBy(p => p.Time).ToList();
        Assert.NotEqual(sorted, shuffled);
        Assert.Equal(StepChangeDetector.Detect(sorted, Opt), StepChangeDetector.Detect(shuffled, Opt));
        Assert.Equal(At(10), Assert.Single(StepChangeDetector.Detect(shuffled, Opt)).Time);
    }

    [Fact]
    public void Input_is_not_mutated()
    {
        var s = Join(Flat(60, 10), Flat(70, 10));
        s.Reverse();
        var copy = s.ToList();
        StepChangeDetector.Detect(s, Opt);
        Assert.Equal(copy, s);
    }

    [Fact]
    public void Non_finite_values_are_ignored()
    {
        var s = Join(Flat(60, 10), [double.NaN], Flat(70, 10));
        var c = Assert.Single(StepChangeDetector.Detect(s, Opt));
        Assert.Equal(At(11), c.Time);
    }

    [Fact]
    public void Next_after_time_is_the_split_time_when_there_is_no_later_sample()
    {
        var c = Assert.Single(StepChangeDetector.Detect(Series(60, 70), new StepChangeOptions { WindowSize = 1 }));
        Assert.Equal(At(1), c.Time);
        Assert.Equal(c.Time, c.NextAfterTime);
    }

    [Fact]
    public void Bigger_shift_is_stronger()
    {
        var small = Assert.Single(StepChangeDetector.Detect(Join(Flat(60, 10), Flat(70, 10)), Opt));
        var big = Assert.Single(StepChangeDetector.Detect(Join(Flat(60, 10), Flat(90, 10)), Opt));
        Assert.True(big.Strength > small.Strength);
    }

    [Fact]
    public void Same_input_gives_same_output()
    {
        var rnd = new Random(3);
        var v = Enumerable.Range(0, 50).Select(i => (i < 25 ? 55 : 75) + rnd.NextDouble() * 3).ToArray();
        Assert.Equal(StepChangeDetector.Detect(Series(v), Opt), StepChangeDetector.Detect(Series(v), Opt));
    }

    [Fact]
    public void Times_with_different_offsets_are_compared_as_instants()
    {
        var s = Join(Flat(60, 10), Flat(70, 10)).Select(p => (p.Time.ToOffset(TimeSpan.FromHours(5)), p.Value)).ToList();
        Assert.Equal(At(10), Assert.Single(StepChangeDetector.Detect(s, Opt)).Time);
    }
}
