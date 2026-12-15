namespace Revifox.Core.Tests;

public class MeasurementConditionsTests
{
    private static MeasurementConditions Base() => new(true, "Balanced", 1000, false, 26300, true);

    [Fact]
    public void Differences_IdenticalConditions_IsEmpty_UptimeIsNotACondition() =>
        Assert.Empty(MeasurementConditions.Differences(Base(), Base() with { UptimeSeconds = 99999 }));

    [Fact]
    public void Differences_PowerSource_IsReadable() =>
        Assert.Equal(["before was on charger, after on battery"], MeasurementConditions.Differences(Base(), Base() with { OnAc = false }));

    [Fact]
    public void Differences_BatteryToCharger_IsReadable() =>
        Assert.Equal(["before was on battery, after on charger"], MeasurementConditions.Differences(Base() with { OnAc = false }, Base()));

    [Fact]
    public void Differences_UnknownPowerSourceOrMode_IsNotReportedAsADifference() =>
        Assert.Empty(MeasurementConditions.Differences(Base(), Base() with { OnAc = null, PowerMode = null }));

    [Fact]
    public void Differences_ReportsEveryChangedCondition()
    {
        var after = new MeasurementConditions(false, "Best performance", 5, true, 26301, false);
        var d = MeasurementConditions.Differences(Base(), after);
        Assert.Equal(5, d.Count);
        Assert.Contains("before was on charger, after on battery", d);
        Assert.Contains(d, x => x.Contains("Balanced") && x.Contains("Best performance"));
        Assert.Contains(d, x => x.Contains("update"));
        Assert.Contains(d, x => x.Contains("26300") && x.Contains("26301"));
        Assert.Contains(d, x => x.Contains("fast startup", StringComparison.OrdinalIgnoreCase));
    }
}
