using Revifox.Core;

namespace Revifox.Windows.Tests;

public class ConditionsReaderTests
{
    private static readonly DateTimeOffset Boot = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
    private static readonly OsInfo Os = new(26300, 9457, "26H2", "Professional", "X64", 4000, true, true);
    private static readonly PowerState Ps = new(true, null, false, "Balanced");

    [Fact]
    public void Assembles_FromOsPowerAndBoot()
    {
        var c = ConditionsReader.Read(Os, Ps, [], Boot);
        Assert.Equal(new MeasurementConditions(true, "Balanced", 4000, false, 26300, true), c);
    }

    [Fact]
    public void UpdateWithinWindowBeforeBoot_SetsServicingFlag() =>
        Assert.True(ConditionsReader.Read(Os, Ps, [Boot - TimeSpan.FromMinutes(90)], Boot).UpdateServicingDuringBoot);

    [Fact]
    public void Exactly120Minutes_Servicing_121_NotServicing()
    {
        Assert.True(ConditionsReader.Read(Os, Ps, [Boot - TimeSpan.FromMinutes(120)], Boot).UpdateServicingDuringBoot);
        Assert.False(ConditionsReader.Read(Os, Ps, [Boot - TimeSpan.FromMinutes(121)], Boot).UpdateServicingDuringBoot);
    }

    [Fact]
    public void UpdateAfterBoot_NotServicing() =>
        Assert.False(ConditionsReader.Read(Os, Ps, [Boot + TimeSpan.FromMinutes(5)], Boot).UpdateServicingDuringBoot);

    [Fact]
    public void UnknownPower_StaysNull()
    {
        var c = ConditionsReader.Read(Os, new PowerState(null, null, null, null), [], Boot);
        Assert.Null(c.OnAc);
        Assert.Null(c.PowerMode);
    }

    [Fact]
    public void FastStartupEffective_ComesFromOsInfo()
    {
        Assert.True(ConditionsReader.Read(Os, Ps, [], Boot).FastStartupEffective);
        Assert.False(ConditionsReader.Read(Os with { HibernateEnabled = false }, Ps, [], Boot).FastStartupEffective);
    }

    [Fact]
    public void DifferentBuilds_ProduceADifference()
    {
        var a = ConditionsReader.Read(Os, Ps, [], Boot);
        var b = ConditionsReader.Read(Os with { Build = 26301 }, Ps, [], Boot);
        Assert.Single(MeasurementConditions.Differences(a, b));
    }
}
