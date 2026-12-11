namespace Revifox.Core.Tests;

public class BootSelectorTests
{
    private static readonly DateTimeOffset T = new(2026, 11, 28, 8, 0, 0, TimeSpan.Zero);

    private static BootRecord Boot(DateTimeOffset at, BootType type = BootType.Cold, int? totalMs = 30000) =>
        new(at, type, totalMs, null, null, null);

    [Fact]
    public void SelectComparable_KeepsColdWithDuration() =>
        Assert.Single(BootSelector.SelectComparable([Boot(T)], []));

    [Fact]
    public void SelectComparable_ExcludesUnknown() =>
        Assert.Empty(BootSelector.SelectComparable([Boot(T, BootType.Unknown)], []));

    [Fact]
    public void SelectComparable_ExcludesMissingDuration() =>
        Assert.Empty(BootSelector.SelectComparable([Boot(T, totalMs: null)], []));

    [Fact]
    public void SelectComparable_ExcludesBoot30MinAfterUpdate() =>
        Assert.Empty(BootSelector.SelectComparable([Boot(T.AddMinutes(30))], [T]));

    [Fact]
    public void SelectComparable_KeepsBoot3HoursAfterUpdate() =>
        Assert.Single(BootSelector.SelectComparable([Boot(T.AddHours(3))], [T]));

    [Fact]
    public void SelectComparable_KeepsBootBeforeUpdate() =>
        Assert.Single(BootSelector.SelectComparable([Boot(T)], [T.AddMinutes(30)]));

    [Fact]
    public void SelectComparable_WindowBoundary_120MinExcluded_121MinKept()
    {
        Assert.Empty(BootSelector.SelectComparable([Boot(T.AddMinutes(120))], [T]));
        Assert.Single(BootSelector.SelectComparable([Boot(T.AddMinutes(121))], [T]));
    }

    [Fact]
    public void SelectComparable_OrdersByBootTimeAscending_WithoutMutatingInput()
    {
        var boots = new List<BootRecord> { Boot(T.AddDays(1)), Boot(T) };

        var result = BootSelector.SelectComparable(boots, []);

        Assert.True(result[0].BootTimeUtc < result[1].BootTimeUtc);
        Assert.Equal(T.AddDays(1), boots[0].BootTimeUtc);
    }
}
