using Revifox.Core;

namespace Revifox.Windows.Tests;

public class PowerStateReaderTests
{
    private static readonly Guid Balanced = Guid.Empty;

    [Theory]
    [InlineData((byte)1, true)]
    [InlineData((byte)0, false)]
    [InlineData((byte)255, null)]
    [InlineData((byte)7, null)]
    public void AcLineStatus_Maps(byte raw, bool? expected) =>
        Assert.Equal(expected, PowerStateReader.Interpret(raw, 0, 100, 0, Balanced).OnAc);

    [Theory]
    [InlineData((byte)0, 0)]
    [InlineData((byte)57, 57)]
    [InlineData((byte)100, 100)]
    public void BatteryPercent_InRange_IsPassedThrough(byte raw, int expected) =>
        Assert.Equal(expected, PowerStateReader.Interpret(0, 0, raw, 0, Balanced).BatteryPercent);

    [Theory]
    [InlineData((byte)255)]
    [InlineData((byte)101)]
    public void BatteryPercent_UnknownOrOutOfRange_IsNull(byte raw) =>
        Assert.Null(PowerStateReader.Interpret(0, 0, raw, 0, Balanced).BatteryPercent);

    [Fact]
    public void NoSystemBattery_FlagMeansNoPercent() =>
        Assert.Null(PowerStateReader.Interpret(1, 128, 100, 0, Balanced).BatteryPercent);

    [Theory]
    [InlineData((byte)0, false)]
    [InlineData((byte)1, true)]
    [InlineData((byte)2, null)]
    public void BatterySaver_Maps(byte raw, bool? expected) =>
        Assert.Equal(expected, PowerStateReader.Interpret(1, 0, 100, raw, Balanced).BatterySaver);

    // Only the all-zero GUID was observed on the dev PC; the other two names are widely reported, NOT observed here.
    [Theory]
    [InlineData("00000000-0000-0000-0000-000000000000", "Balanced")]
    [InlineData("961cc777-2547-4f9d-8174-7d86181b8a7a", "BestPowerEfficiency")]
    [InlineData("ded574b5-45a0-4f42-8737-46345c09c238", "BestPerformance")]
    public void NamedOverlayGuids_MapToNames(string guid, string expected) =>
        Assert.Equal(expected, PowerStateReader.PowerModeName(Guid.Parse(guid)));

    // Ultimate Performance is a power scheme, not a confirmed overlay; Better battery is unverified: both stay raw.
    [Theory]
    [InlineData("e9a42b02-d5df-448d-aa00-03f14749eb61")]
    [InlineData("3af9b8d9-7c97-431d-ad78-34a8bfea439f")]
    public void UnverifiedGuids_AreShownRaw(string guid) =>
        Assert.Equal(guid, PowerStateReader.PowerModeName(Guid.Parse(guid)));

    [Fact]
    public void UnknownOverlayGuid_IsRawString()
    {
        var g = Guid.Parse("12345678-1234-1234-1234-123456789abc");
        Assert.Equal("12345678-1234-1234-1234-123456789abc", PowerStateReader.PowerModeName(g));
        Assert.Equal("12345678-1234-1234-1234-123456789abc", PowerStateReader.Interpret(1, 0, 100, 0, g).PowerMode);
    }

    [Fact]
    public void OverlayUnavailable_PowerModeIsNull() =>
        Assert.Null(PowerStateReader.Interpret(1, 0, 100, 0, null).PowerMode);

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_PowerStateIsReadable_ValuesInRange()
    {
        var r = PowerStateReader.Read();
        Assert.True(r.Status is SourceStatus.Ok or SourceStatus.NotAvailable);
        if (r.Status != SourceStatus.Ok) return;
        Assert.True(r.Data.BatteryPercent is null or (>= 0 and <= 100));
        Assert.True(r.Data.PowerMode is null || r.Data.PowerMode.Length > 0);
    }
}
