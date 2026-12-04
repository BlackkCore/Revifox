namespace Revifox.Core.Tests;

public class ServicingRuleTests
{
    private static readonly DateTimeOffset Boot = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void NoUpdates_DoesNotOverlap() => Assert.False(ServicingRule.OverlapsBoot([], Boot));

    [Fact]
    public void UpdateExactlyAtBoot_Overlaps() => Assert.True(ServicingRule.OverlapsBoot([Boot], Boot));

    [Fact]
    public void Exactly120MinutesBefore_Overlaps() =>
        Assert.True(ServicingRule.OverlapsBoot([Boot - BootSelector.UpdateServicingWindow], Boot));

    [Fact]
    public void OneMinutePastWindow_DoesNotOverlap() =>
        Assert.False(ServicingRule.OverlapsBoot([Boot - BootSelector.UpdateServicingWindow - TimeSpan.FromMinutes(1)], Boot));

    [Fact]
    public void WindowIs120Minutes() => Assert.Equal(TimeSpan.FromMinutes(120), BootSelector.UpdateServicingWindow);

    [Fact]
    public void UpdateAfterBoot_DoesNotOverlap() =>
        Assert.False(ServicingRule.OverlapsBoot([Boot + TimeSpan.FromMinutes(1)], Boot));

    [Fact]
    public void AnyOneOfSeveralUpdates_Suffices() =>
        Assert.True(ServicingRule.OverlapsBoot([Boot - TimeSpan.FromDays(3), Boot + TimeSpan.FromHours(1), Boot - TimeSpan.FromMinutes(30)], Boot));

    [Fact]
    public void DifferentOffsets_CompareByInstant() =>
        Assert.True(ServicingRule.OverlapsBoot([new DateTimeOffset(2026, 11, 29, 16, 0, 0, TimeSpan.FromHours(5))], Boot));
}
