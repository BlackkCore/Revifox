namespace Revifox.Core.Tests;

public class StatsTests
{
    [Fact] public void Median_Empty_IsNull() => Assert.Null(Stats.Median([]));
    [Fact] public void Median_Odd() => Assert.Equal(2.0, Stats.Median([3, 1, 2]));
    [Fact] public void Median_Even() => Assert.Equal(2.5, Stats.Median([4, 1, 3, 2]));
    [Fact] public void Spread_Empty_IsNull() => Assert.Null(Stats.Spread([]));
    [Fact] public void Spread_Single_IsZero() => Assert.Equal(0.0, Stats.Spread([10]));
    [Fact] public void Spread_FewerThan5_IsHalfRange() => Assert.Equal(10.0, Stats.Spread([10, 20, 30]));
    [Fact] public void Spread_5OrMore_IsInterquartileRange() => Assert.Equal(3.5, Stats.Spread([1, 2, 3, 4, 5, 6, 7, 8]));
}
