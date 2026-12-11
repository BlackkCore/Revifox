namespace Revifox.Core.Tests;

public class ComparisonTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static MeasurementConditions Cond(bool? ac = true, string? mode = "Balanced", bool servicing = false, int build = 26300, bool fast = false) =>
        new(ac, mode, 100, servicing, build, fast);

    private static List<ComparisonSample> Series(double[] values, string unit = "s", MeasurementConditions? c = null) =>
        values.Select((v, i) => new ComparisonSample(T0.AddDays(i), v, unit, c ?? Cond())).ToList();

    private static ComparisonResult Run(double[] before, double[] after, ComparisonDirection d = ComparisonDirection.LowerIsBetter, MeasurementKind k = MeasurementKind.Measured) =>
        Comparison.Compare(Series(before), Series(after), d, k);

    // ---- outcome rule: |delta| must exceed the larger spread ----
    [Theory]
    [InlineData(new double[] { 90, 92, 94 }, new double[] { 30, 31, 32 }, ComparisonOutcome.Improved)]       // delta -61, spread 2
    [InlineData(new double[] { 30, 31, 32 }, new double[] { 90, 92, 94 }, ComparisonOutcome.Regressed)]
    [InlineData(new double[] { 90, 100, 110 }, new double[] { 85, 95, 105 }, ComparisonOutcome.NoMeasurableChange)] // delta -5, spread 10
    [InlineData(new double[] { 90, 100, 110 }, new double[] { 95, 105, 115 }, ComparisonOutcome.NoMeasurableChange)] // worse within spread is not a regression
    [InlineData(new double[] { 50, 50, 50 }, new double[] { 50, 50, 50 }, ComparisonOutcome.NoMeasurableChange)]   // zero spread, zero delta
    [InlineData(new double[] { 90, 100, 110 }, new double[] { 80, 90, 100 }, ComparisonOutcome.NoMeasurableChange)] // |delta| == spread is not "exceeds"
    [InlineData(new double[] { 90, 100, 110 }, new double[] { 79, 89, 99 }, ComparisonOutcome.Improved)]
    public void Outcome_LowerIsBetter(double[] before, double[] after, ComparisonOutcome expected) =>
        Assert.Equal(expected, Run(before, after).Outcome);

    [Theory]
    [InlineData(new double[] { 10, 11, 12 }, new double[] { 40, 41, 42 }, ComparisonOutcome.Improved)]
    [InlineData(new double[] { 40, 41, 42 }, new double[] { 10, 11, 12 }, ComparisonOutcome.Regressed)]
    [InlineData(new double[] { 10, 20, 30 }, new double[] { 15, 25, 35 }, ComparisonOutcome.NoMeasurableChange)]
    public void Outcome_HigherIsBetter(double[] before, double[] after, ComparisonOutcome expected) =>
        Assert.Equal(expected, Run(before, after, ComparisonDirection.HigherIsBetter).Outcome);

    [Fact]
    public void ClearImprovement_ReportsMediansSpreadsAndDelta()
    {
        var r = Run([88, 92, 96], [30, 31, 35]);
        Assert.Equal(92, r.BeforeMedian);
        Assert.Equal(31, r.AfterMedian);
        Assert.Equal(4, r.BeforeSpread);
        Assert.Equal(2.5, r.AfterSpread);
        Assert.Equal(-61, r.Delta);
        Assert.Equal(ComparisonOutcome.Improved, r.Outcome);
        Assert.False(r.IsRegression);
        Assert.Equal("s", r.Unit);
    }

    [Fact]
    public void Threshold_IsTheLargerOfTheTwoSpreads()
    {
        // before spread 1, after spread 20; delta -15 is beyond the small spread but not the large one.
        var r = Run([100, 101, 102], [75, 85, 115]);
        Assert.Equal(ComparisonOutcome.NoMeasurableChange, r.Outcome);
        Assert.Equal(20, r.AfterSpread);
    }

    [Fact]
    public void Regression_IsFlagged()
    {
        var r = Run([30, 31, 32], [60, 61, 62]);
        Assert.True(r.IsRegression);
        Assert.Equal(ComparisonOutcome.Regressed, r.Outcome);
        Assert.Equal(30, r.Delta);
    }

    [Fact]
    public void HigherIsBetter_Drop_IsRegression() =>
        Assert.True(Run([40, 41, 42], [10, 11, 12], ComparisonDirection.HigherIsBetter).IsRegression);

    // ---- preliminary vs confirmed ----
    [Theory]
    [InlineData(2, ComparisonConfidence.Preliminary)]
    [InlineData(3, ComparisonConfidence.Confirmed)]
    [InlineData(4, ComparisonConfidence.Confirmed)]
    public void Confidence_BoundaryAtThreeAfterSamples(int afterCount, ComparisonConfidence expected)
    {
        var after = Enumerable.Repeat(30.0, afterCount).ToArray();
        Assert.Equal(expected, Run([90, 92, 94], after).Confidence);
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(2, true)]
    [InlineData(3, false)]
    public void LimitedBaseline_WhenFewerThanThreeBeforeSamples(int beforeCount, bool expected)
    {
        var before = Enumerable.Repeat(90.0, beforeCount).ToArray();
        Assert.Equal(expected, Run(before, [30, 31, 32]).LimitedBaseline);
    }

    // ---- I-1: an unknown spread (fewer than 2 samples) is never treated as zero ----
    [Theory]
    [InlineData(new double[] { 60.0 }, new double[] { 59.9 })]
    [InlineData(new double[] { 60.0 }, new double[] { 59.9, 59.9, 59.9 })]
    [InlineData(new double[] { 60.0, 60.0, 60.0 }, new double[] { 59.9 })]
    [InlineData(new double[] { 90 }, new double[] { 30 })]
    public void FewerThanTwoSamplesOnEitherSide_NeverImprovedOrRegressed(double[] before, double[] after)
    {
        var r = Run(before, after);
        Assert.Equal(ComparisonOutcome.NotEnoughData, r.Outcome);
        Assert.False(r.IsRegression);
        Assert.Equal(ComparisonConfidence.Preliminary, r.Confidence);
        Assert.Null(r.Delta);
        Assert.Equal(Comparison.Keys.NotEnoughData, Comparison.Describe(r).Key);
        Assert.Equal(ComparisonOutcome.NotEnoughData, Run(after, before).Outcome);
    }

    [Fact]
    public void TwoSamplesEachSide_SpreadIsKnown_SoComparisonProceeds() =>
        Assert.Equal(ComparisonOutcome.Improved, Run([90, 92], [30, 31]).Outcome);

    [Fact]
    public void LimitedBaseline_IsNeverConfirmed_ButStillReportsOutcome()
    {
        var r = Run([90, 92], [30, 31, 32]);
        Assert.Equal(ComparisonOutcome.Improved, r.Outcome);
        Assert.Equal(ComparisonConfidence.Preliminary, r.Confidence);
        Assert.True(r.LimitedBaseline);
    }

    [Fact]
    public void Estimated_IsNeverConfirmed()
    {
        var r = Run([90, 92, 94], [30, 31, 32], k: MeasurementKind.Estimated);
        Assert.Equal(MeasurementKind.Estimated, r.Kind);
        Assert.Equal(ComparisonConfidence.Preliminary, r.Confidence);
        Assert.Equal(ComparisonOutcome.Improved, r.Outcome);
    }

    [Fact]
    public void Measured_IsDefaultKind() =>
        Assert.Equal(MeasurementKind.Measured, Comparison.Compare(Series([1, 2, 3]), Series([1, 2, 3])).Kind);

    // ---- empty / single ----
    [Fact]
    public void EmptyAfter_NotEnoughData()
    {
        var r = Run([90, 92, 94], []);
        Assert.Equal(ComparisonOutcome.NotEnoughData, r.Outcome);
        Assert.Null(r.AfterMedian);
        Assert.Null(r.Delta);
        Assert.False(r.IsRegression);
        Assert.Equal(ComparisonConfidence.Preliminary, r.Confidence);
    }

    [Fact]
    public void EmptyBefore_NotEnoughData_AndLimitedBaseline()
    {
        var r = Run([], [30, 31, 32]);
        Assert.Equal(ComparisonOutcome.NotEnoughData, r.Outcome);
        Assert.True(r.LimitedBaseline);
    }

    [Fact]
    public void BothEmpty_NotEnoughData() => Assert.Equal(ComparisonOutcome.NotEnoughData, Run([], []).Outcome);

    [Fact]
    public void OneSampleEach_NotEnoughData_NoClaim()
    {
        var r = Run([90], [30]);
        Assert.Equal(ComparisonOutcome.NotEnoughData, r.Outcome);
        Assert.Equal(ComparisonConfidence.Preliminary, r.Confidence);
        Assert.True(r.LimitedBaseline);
        Assert.Null(r.BeforeSpread);
        Assert.Equal(1, r.BeforeCount);
        Assert.Equal(1, r.AfterCount);
    }

    // ---- conditions ----
    [Fact]
    public void ConditionMismatch_ChargerVsBattery_IsWarned()
    {
        var r = Comparison.Compare(
            Series([90, 92, 94], c: Cond(ac: true)),
            Series([30, 31, 32], c: Cond(ac: false)));
        var w = Assert.Single(r.ConditionWarnings);
        Assert.Contains("charger", w);
        Assert.Contains("battery", w);
    }

    [Fact]
    public void SameConditions_NoWarnings() =>
        Assert.Empty(Run([90, 92, 94], [30, 31, 32]).ConditionWarnings);

    [Fact]
    public void UnknownConditions_NoWarnings()
    {
        var before = Series([90, 92, 94]).Select(s => s with { Conditions = null }).ToList();
        Assert.Empty(Comparison.Compare(before, Series([30, 31, 32])).ConditionWarnings);
    }

    [Fact]
    public void Warnings_UseLatestSampleWithKnownConditions()
    {
        var before = Series([90, 92, 94], c: Cond(build: 100));
        before.Add(new ComparisonSample(T0.AddDays(10), 93, "s", Cond(build: 200)));
        before.Add(new ComparisonSample(T0.AddDays(11), 93, "s", null)); // newest, conditions unknown: skipped
        var r = Comparison.Compare(before, Series([30, 31, 32], c: Cond(build: 200)));
        Assert.Empty(r.ConditionWarnings);
    }

    [Fact]
    public void ConditionMismatch_DoesNotChangeOutcome()
    {
        var r = Comparison.Compare(Series([90, 92, 94], c: Cond(ac: true)), Series([30, 31, 32], c: Cond(ac: false)));
        Assert.Equal(ComparisonOutcome.Improved, r.Outcome);
        Assert.Equal(ComparisonConfidence.Confirmed, r.Confidence);
    }

    // ---- update servicing exclusion ----
    [Fact]
    public void UpdateServicingSamples_AreExcludedFromMedians_AndCounted()
    {
        var servicing = Cond(servicing: true);
        var before = Series([90, 92, 94]);
        before.Add(new ComparisonSample(T0.AddDays(9), 400, "s", servicing));
        var after = Series([30, 31, 32]);
        after.Add(new ComparisonSample(T0.AddDays(9), 300, "s", servicing));
        var r = Comparison.Compare(before, after);
        Assert.Equal(92, r.BeforeMedian);
        Assert.Equal(31, r.AfterMedian);
        Assert.Equal(2, r.ExcludedSamples);
        Assert.Equal(3, r.BeforeCount);
        Assert.Equal(3, r.AfterCount);
    }

    [Fact]
    public void ServicingSamples_DoNotCountTowardConfirmed()
    {
        var after = Series([30, 31]);
        after.Add(new ComparisonSample(T0.AddDays(9), 300, "s", Cond(servicing: true)));
        Assert.Equal(ComparisonConfidence.Preliminary, Comparison.Compare(Series([90, 92, 94]), after).Confidence);
    }

    [Fact]
    public void AllSamplesServicing_NotEnoughData()
    {
        var after = Series([30, 31, 32], c: Cond(servicing: true));
        var r = Comparison.Compare(Series([90, 92, 94]), after);
        Assert.Equal(ComparisonOutcome.NotEnoughData, r.Outcome);
        Assert.Equal(3, r.ExcludedSamples);
    }

    // ---- bad input ----
    [Fact]
    public void NonFiniteSamples_AreIgnoredAndCounted()
    {
        var before = Series([90, 92, 94]);
        before.Add(new ComparisonSample(T0.AddDays(9), double.NaN, "s", Cond()));
        before.Add(new ComparisonSample(T0.AddDays(10), double.PositiveInfinity, "s", Cond(servicing: true)));
        var after = Series([30, 31, 32]);
        after.Add(new ComparisonSample(T0.AddDays(9), double.NegativeInfinity, "s", Cond()));
        var r = Comparison.Compare(before, after);
        Assert.Equal(3, r.IgnoredSamples);
        Assert.Equal(0, r.ExcludedSamples); // a non-finite servicing sample is counted once, as ignored
        Assert.Equal(92, r.BeforeMedian);
        Assert.Equal(31, r.AfterMedian);
    }

    [Fact]
    public void DefaultOutcome_IsNotEnoughData_TheSafeValue() =>
        Assert.Equal(ComparisonOutcome.NotEnoughData, default(ComparisonOutcome));

    [Fact]
    public void MixedUnits_NotEnoughData_WithWarningKeyAndUnitArgs()
    {
        var after = Series([30, 31, 32]);
        after[1] = after[1] with { Unit = "ms" };
        var r = Comparison.Compare(Series([90, 92, 94]), after);
        Assert.Equal(ComparisonOutcome.NotEnoughData, r.Outcome);
        Assert.Equal("comparison.warning.mixedUnits", r.MixedUnitsWarning!.Key);
        Assert.Equal(["s", "ms"], r.MixedUnitsWarning.Args);
        Assert.Empty(r.ConditionWarnings); // no English text in the warnings list for this case
        Assert.Null(Run([90, 92, 94], [30, 31, 32]).MixedUnitsWarning);
    }

    [Fact]
    public void UnsortedInput_GivesSameResult()
    {
        var before = Series([90, 92, 94, 96]);
        var after = Series([30, 31, 32, 33]);
        var expected = Comparison.Compare(before, after);
        before.Reverse();
        after.Reverse();
        var r = Comparison.Compare(before, after);
        Assert.Equal(expected.BeforeMedian, r.BeforeMedian);
        Assert.Equal(expected.AfterSpread, r.AfterSpread);
        Assert.Equal(expected.Outcome, r.Outcome);
    }

    [Fact]
    public void UnsortedInput_PicksRepresentativeConditionsByTimestamp()
    {
        var before = new List<ComparisonSample>
        {
            new(T0.AddDays(2), 92, "s", Cond(ac: false)), // newest first in list order
            new(T0.AddDays(0), 90, "s", Cond(ac: true)),
            new(T0.AddDays(1), 91, "s", Cond(ac: true)),
        };
        var r = Comparison.Compare(before, Series([30, 31, 32], c: Cond(ac: false)));
        Assert.Empty(r.ConditionWarnings);
    }

    [Fact]
    public void InputLists_AreNotMutated()
    {
        var before = new List<ComparisonSample> { new(T0.AddDays(2), 92, "s", Cond()), new(T0, 90, "s", Cond()), new(T0.AddDays(1), double.NaN, "s", Cond()) };
        var after = Series([31, 30, 32]);
        var bSnap = before.ToList();
        var aSnap = after.ToList();
        Comparison.Compare(before, after);
        Assert.Equal(bSnap, before);
        Assert.Equal(aSnap, after);
    }

    [Fact]
    public void NullInput_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => Comparison.Compare(null!, []));
        Assert.Throws<ArgumentNullException>(() => Comparison.Compare([], null!));
    }

    // ---- Describe: keys and numbers only ----
    [Fact]
    public void Describe_ConfirmedImprovement()
    {
        var t = Comparison.Describe(Run([88, 92, 96], [30, 31, 35]));
        Assert.Equal(Comparison.Keys.Improved, t.Key);
        Assert.Equal(["92", "31", "s", "3", "4", "confirmed", "measured", "false"], t.Args);
    }

    [Fact]
    public void Describe_PreliminaryEstimatedLimitedBaseline_Tokens()
    {
        var t = Comparison.Describe(Run([90, 92], [30, 31], k: MeasurementKind.Estimated));
        Assert.Equal(Comparison.Keys.Improved, t.Key);
        Assert.Equal(["91", "30.5", "s", "2", "1", "preliminary", "estimated", "true"], t.Args);
    }

    [Fact]
    public void Describe_NoMeasurableChange()
    {
        var t = Comparison.Describe(Run([90, 100, 110], [85, 95, 105]));
        Assert.Equal(Comparison.Keys.NoMeasurableChange, t.Key);
        Assert.Equal("10", t.Args[4]); // larger spread
    }

    [Fact]
    public void Describe_Regression()
    {
        Assert.Equal(Comparison.Keys.Regressed, Comparison.Describe(Run([30, 31, 32], [60, 61, 62])).Key);
    }

    [Fact]
    public void Describe_NotEnoughData_CarriesCounts()
    {
        var t = Comparison.Describe(Run([90, 92], []));
        Assert.Equal(Comparison.Keys.NotEnoughData, t.Key);
        Assert.Equal(["2", "0"], t.Args);
    }

    [Fact]
    public void Describe_FormatsNumbersCultureInvariant()
    {
        var old = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("de-DE");
            var t = Comparison.Describe(Run([92.46, 92.46, 92.46], [31.04, 31.04, 31.04]));
            Assert.Equal("92.5", t.Args[0]);
            Assert.Equal("31", t.Args[1]);
        }
        finally { System.Globalization.CultureInfo.CurrentCulture = old; }
    }
}
