namespace Revifox.Core.Tests;

public class BatteryHealthTests
{
    [Theory]
    [InlineData(50000, 40000, 20.0)]
    [InlineData(50000, 50000, 0.0)]
    [InlineData(50000, 60000, 0.0)]   // full > design (new battery calibration): clamped to 0
    [InlineData(50000, -10000, 100.0)] // corrupt negative full capacity: would be 120, clamped at 100
    public void Wear_is_one_minus_full_over_design_clamped(int design, int full, double expected) =>
        Assert.Equal(expected, BatteryHealth.ComputeWearPercent(design, full)!.Value, 6);

    [Theory]
    [InlineData(null, 40000)]
    [InlineData(50000, null)]
    [InlineData(null, null)]
    [InlineData(0, 40000)]
    [InlineData(50000, 0)]
    [InlineData(-5, 40000)]
    public void Wear_is_null_when_an_input_is_missing_or_zero_or_design_negative(int? design, int? full) =>
        Assert.Null(BatteryHealth.ComputeWearPercent(design, full));

    [Fact]
    public void Create_fills_wear_and_keeps_status()
    {
        var b = BatteryHealth.Create(100, 75, SourceStatus.Ok);
        Assert.Equal(25.0, b.WearPercent!.Value, 6);
        Assert.Equal(SourceStatus.Ok, b.Status);
    }
}
