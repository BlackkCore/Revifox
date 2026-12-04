namespace Revifox.Core.Tests;

public class ThermalEvidenceTests
{
    private static CounterSeries Ok(string path, params double[] v) => new(path, SourceStatus.Ok, v);
    private static CounterSeries Missing(string path) => new(path, SourceStatus.NotAvailable, []);

    // The real gate-test reading on the dev PC: 27.9 C every sample.
    private static readonly CounterSeries ConstantTemp = Ok(CounterPaths.ThermalZoneTemperature, 27.9, 27.9, 27.9, 27.9);

    [Fact]
    public void KelvinToCelsius_ConvertsBothProbedCounterUnits()
    {
        Assert.Equal(27.85, ThermalEvidence.KelvinToCelsius(301), 6);          // plain Temperature counter: whole kelvin
        Assert.Equal(27.85, ThermalEvidence.KelvinToCelsius(3010 / 10.0), 6);  // High Precision Temperature: tenths of kelvin
        Assert.Equal(0, ThermalEvidence.KelvinToCelsius(273.15), 6);
    }

    [Fact]
    public void ConstantTemperature_IsNoEvidence_AndNotInformative()
    {
        var a = ThermalEvidence.Assess(ConstantTemp, Ok(CounterPaths.ThermalZonePassiveLimit, 100, 100, 100), Ok(CounterPaths.ThermalZoneThrottleReasons, 0, 0, 0));
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, a.Level);
        Assert.False(a.TemperatureInformative);
    }

    [Fact]
    public void ConstantTemperature_AtAnyValue_IsNeverInformative()
    {
        Assert.False(ThermalEvidence.IsInformativeTemperature(Ok("t", 95, 95, 95)));
        Assert.False(ThermalEvidence.IsInformativeTemperature(Ok("t", 0, 0, 0)));
    }

    [Fact]
    public void VaryingTemperature_IsInformative_ButAloneStillNoThrottleEvidence()
    {
        var a = ThermalEvidence.Assess(Ok("t", 40, 41.5, 43), Missing("p"), Missing("r"));
        Assert.True(a.TemperatureInformative);
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, a.Level);
    }

    [Fact]
    public void SingleSample_CannotShowVariation()
        => Assert.False(ThermalEvidence.IsInformativeTemperature(Ok("t", 40)));

    [Fact]
    public void NonZeroThrottleReasons_AreReported_EvenWithConstantTemperature()
    {
        var a = ThermalEvidence.Assess(ConstantTemp, Ok("p", 100, 100), Ok("r", 0, 4));
        Assert.Equal(ThermalEvidenceLevel.ThrottleReasonReported, a.Level);
    }

    [Fact]
    public void PassiveLimitBelow100_IsPassiveLimitActive_AndOutranksThrottleReason()
    {
        var a = ThermalEvidence.Assess(ConstantTemp, Ok("p", 100, 80, 100), Ok("r", 4, 4));
        Assert.Equal(ThermalEvidenceLevel.PassiveLimitActive, a.Level);
    }

    [Fact]
    public void PassiveLimitExactly100_AndZeroReasons_IsNoEvidence()
        => Assert.Equal(ThermalEvidenceLevel.NoEvidence,
            ThermalEvidence.Assess(ConstantTemp, Ok("p", 100, 100), Ok("r", 0, 0)).Level);

    [Fact]
    public void MissingOrUnavailableSeries_NeverUpgrade()
    {
        var denied = new CounterSeries("r", SourceStatus.AccessDenied, [8]);
        var na = new CounterSeries("p", SourceStatus.NotAvailable, [50]); // values of a non-Ok series are ignored
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, ThermalEvidence.Assess(ConstantTemp, na, denied).Level);
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, ThermalEvidence.Assess(Missing("t"), Missing("p"), Missing("r")).Level);
    }

    private static CounterSeries Zone(string counter, string zone, params double[] v) => Ok(@"\Thermal Zone Information(" + zone + @")\" + counter, v);

    [Fact]
    public void Zones_TwoConstantZonesAtDifferentValues_AreNoEvidence_NotInformative()
    {
        var a = ThermalEvidence.AssessZones(
            [Zone("Temperature", "TZ0", 27.9, 27.9, 27.9), Zone("Temperature", "TZ1", 30.1, 30.1, 30.1)],
            [Zone("% Passive Limit", "TZ0", 100, 100, 100), Zone("% Passive Limit", "TZ1", 100, 100, 100)],
            [Zone("Throttle Reasons", "TZ0", 0, 0, 0), Zone("Throttle Reasons", "TZ1", 0, 0, 0)]);
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, a.Level);
        Assert.False(a.TemperatureInformative);
    }

    [Fact]
    public void Zones_OneVaryingAndOneConstant_IsInformative()
    {
        var a = ThermalEvidence.AssessZones(
            [Zone("Temperature", "TZ0", 27.9, 27.9, 27.9), Zone("Temperature", "TZ1", 40, 42, 45)], [], []);
        Assert.True(a.TemperatureInformative);
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, a.Level);
    }

    [Fact]
    public void Zones_PassiveLimitInOneZoneOnly_IsPassiveLimitActive()
    {
        var a = ThermalEvidence.AssessZones(
            [Zone("Temperature", "TZ0", 27.9, 27.9), Zone("Temperature", "TZ1", 30.1, 30.1)],
            [Zone("% Passive Limit", "TZ0", 100, 100), Zone("% Passive Limit", "TZ1", 90, 100)],
            [Zone("Throttle Reasons", "TZ0", 0, 0)]);
        Assert.Equal(ThermalEvidenceLevel.PassiveLimitActive, a.Level);
    }

    [Fact]
    public void Zones_NoSeries_IsNoEvidence()
        => Assert.Equal(ThermalEvidenceLevel.NoEvidence, ThermalEvidence.AssessZones([], [], []).Level);

    [Fact]
    public void NonFiniteValues_AreIgnored()
    {
        var a = ThermalEvidence.Assess(ConstantTemp, Ok("p", double.NaN, 100), Ok("r", double.NaN, 0));
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, a.Level);
    }
}
