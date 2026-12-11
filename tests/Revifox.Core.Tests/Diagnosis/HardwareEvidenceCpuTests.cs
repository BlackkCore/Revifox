namespace Revifox.Core.Tests;

public class HardwareEvidenceCpuTests
{
    private const double HighDemand = 90, LowDemand = 10, LowClock = 30, HighClock = 95;

    private static readonly PowerState OnBattery = new(false, 80, false, "Balanced");
    private static readonly PowerState OnAc = new(true, 80, false, "Balanced");
    private static readonly ThermalAssessment NoThermal = new(ThermalEvidenceLevel.NoEvidence, false);
    private static readonly ThermalAssessment Passive = new(ThermalEvidenceLevel.PassiveLimitActive, true);

    private static CpuEvidenceInput Slow(PowerState? power = null, ThermalAssessment? thermal = null, int? flags = null, bool fw = false, double demand = HighDemand, double clock = LowClock)
        => new(demand, clock, power, thermal, flags, fw);

    // Row 1
    [Fact]
    public void Row1_LowDemandLowClock_IsNormalScaling_Confirmed()
    {
        var f = HardwareEvidence.Assess(Slow(demand: LowDemand));
        Assert.Equal(HardwareFindingKind.NormalFrequencyScaling, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Equal([EvidenceKeys.CpuDemand, EvidenceKeys.CpuClock], f.Evidence);
        Assert.Empty(f.Missing);
    }

    // Row 2
    [Fact]
    public void Row2_OnBattery_ReadDirectly_IsConfirmedBatterySaving()
    {
        var f = HardwareEvidence.Assess(Slow(OnBattery));
        Assert.Equal(HardwareFindingKind.BatterySaving, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Contains(EvidenceKeys.PowerOnAc, f.Evidence);
    }

    [Fact]
    public void Row2_BatterySaverOn_IsConfirmed()
    {
        var f = HardwareEvidence.Assess(Slow(new PowerState(true, 50, true, "Balanced")));
        Assert.Equal(HardwareFindingKind.BatterySaving, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Contains(EvidenceKeys.PowerBatterySaver, f.Evidence);
    }

    [Fact]
    public void Row2_EfficiencyPowerMode_IsConfirmed_EvenOnAc()
    {
        var f = HardwareEvidence.Assess(Slow(new PowerState(true, null, false, "BestPowerEfficiency")));
        Assert.Equal(HardwareFindingKind.BatterySaving, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Contains(EvidenceKeys.PowerMode, f.Evidence);
    }

    [Fact]
    public void Row2_BatteryPcWithUnknownAcState_IsUnknown_NotASuspectedBatteryClaim()
    {
        var f = HardwareEvidence.Assess(Slow(new PowerState(null, 60, null, null)));
        Assert.Equal(HardwareFindingKind.RunningSlowerCauseUnknown, f.Kind);
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
        Assert.Contains(EvidenceKeys.PowerOnAc, f.Missing);
    }

    [Fact]
    public void Row2_OnAcBalanced_IsNotBatterySaving()
    {
        var f = HardwareEvidence.Assess(Slow(OnAc));
        Assert.Equal(HardwareFindingKind.RunningSlowerCauseUnknown, f.Kind);
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
    }

    [Fact]
    public void Row2_DirectCounterEvidence_BatterySaverFalse_BalancedMode_OnAc_MakesNoBatteryClaim()
    {
        var f = HardwareEvidence.Assess(Slow(new PowerState(true, 80, false, "Balanced")));
        Assert.Equal(HardwareFindingKind.RunningSlowerCauseUnknown, f.Kind);
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
        // Unknown AC state with the same direct counter-evidence still must not claim battery saving.
        var g = HardwareEvidence.Assess(Slow(new PowerState(null, 80, false, "Balanced")));
        Assert.Equal(HardwareFindingKind.RunningSlowerCauseUnknown, g.Kind);
        Assert.Equal(EvidenceLabel.Unknown, g.Label);
    }

    [Fact]
    public void Row2_RemovingTheOnAcFact_NeverRaisesUnknownToSuspected()
    {
        var withAc = HardwareEvidence.Assess(Slow(new PowerState(true, 60, null, null)));
        var withoutAc = HardwareEvidence.Assess(Slow(new PowerState(null, 60, null, null)));
        Assert.Equal(EvidenceLabel.Unknown, withAc.Label);
        Assert.True(HardwareEvidence.Strength(withoutAc.Label) <= HardwareEvidence.Strength(withAc.Label));
    }

    [Fact]
    public void Row6_DesktopWithUnknownAcState_ListsOnAcAsMissing()
    {
        var f = HardwareEvidence.Assess(Slow(new PowerState(null, null, null, "Balanced")));
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
        Assert.Contains(EvidenceKeys.PowerOnAc, f.Missing);
    }

    [Fact]
    public void EvidenceLabel_DefaultValue_IsUnknown()
        => Assert.Equal(EvidenceLabel.Unknown, default(EvidenceLabel));

    // Row 3
    [Theory]
    [InlineData(ThermalEvidenceLevel.PassiveLimitActive)]
    [InlineData(ThermalEvidenceLevel.ThrottleReasonReported)]
    public void Row3_ThermalEvidence_IsConfirmedThermalThrottling(ThermalEvidenceLevel level)
    {
        var f = HardwareEvidence.Assess(Slow(thermal: new ThermalAssessment(level, true)));
        Assert.Equal(HardwareFindingKind.ThermalThrottling, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Contains(EvidenceKeys.Thermal, f.Evidence);
    }

    [Fact]
    public void Row3_ConstantTemperature27_9_IsNoEvidence_NeverThermalThrottling()
    {
        // The dev PC's real reading: a stuck 27.9 C, passive limit 100, no throttle reasons.
        var temp = new CounterSeries(CounterPaths.ThermalZoneTemperature, SourceStatus.Ok, [27.9, 27.9, 27.9, 27.9]);
        var limit = new CounterSeries(CounterPaths.ThermalZonePassiveLimit, SourceStatus.Ok, [100, 100, 100]);
        var reasons = new CounterSeries(CounterPaths.ThermalZoneThrottleReasons, SourceStatus.Ok, [0, 0, 0]);
        var thermal = ThermalEvidence.Assess(temp, limit, reasons);
        Assert.Equal(ThermalEvidenceLevel.NoEvidence, thermal.Level);

        var f = HardwareEvidence.Assess(Slow(thermal: thermal));
        Assert.NotEqual(HardwareFindingKind.ThermalThrottling, f.Kind);
        Assert.Equal(HardwareFindingKind.RunningSlowerCauseUnknown, f.Kind);
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
    }

    [Fact]
    public void Row3_InformativeTemperatureAlone_IsNotThermalEvidence()
    {
        var f = HardwareEvidence.Assess(Slow(thermal: new ThermalAssessment(ThermalEvidenceLevel.NoEvidence, true)));
        Assert.NotEqual(HardwareFindingKind.ThermalThrottling, f.Kind);
    }

    [Fact]
    public void Row3_ThermalOutranksBatteryAndFlags_WhenAllPresent()
    {
        var f = HardwareEvidence.Assess(Slow(OnBattery, Passive, flags: 4));
        Assert.Equal(HardwareFindingKind.ThermalThrottling, f.Kind);
    }

    // Row 4
    [Fact]
    public void Row4_NonZeroFlags_NoThermalEvidence_IsSuspectedPowerLimit_NeverConfirmed()
    {
        var f = HardwareEvidence.Assess(Slow(OnAc, NoThermal, flags: 4));
        Assert.Equal(HardwareFindingKind.PowerLimitThrottling, f.Kind);
        Assert.Equal(EvidenceLabel.Suspected, f.Label);
        Assert.Contains(EvidenceKeys.PerformanceLimitFlagsMeaning, f.Missing);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(255)]
    [InlineData(int.MaxValue)]
    [InlineData(-1)]
    public void Row4_AnyNonZeroFlags_NeverReachConfirmed_BecauseBitMeaningsAreUnverified(int flags)
    {
        var f = HardwareEvidence.Assess(Slow(flags: flags));
        Assert.Equal(EvidenceLabel.Suspected, f.Label);
    }

    [Fact]
    public void Row4_ZeroFlags_AreNotAPowerLimit()
    {
        var f = HardwareEvidence.Assess(Slow(OnAc, NoThermal, flags: 0));
        Assert.Equal(HardwareFindingKind.RunningSlowerCauseUnknown, f.Kind);
    }

    [Fact]
    public void Row4_FlagsWithThermalNotRead_ListsThermalAsMissing()
    {
        var f = HardwareEvidence.Assess(Slow(flags: 2));
        Assert.Contains(EvidenceKeys.Thermal, f.Missing);
    }

    // Row 5
    [Fact]
    public void Row5_FirmwareEvent_IsConfirmedFirmwareLimit()
    {
        var f = HardwareEvidence.Assess(Slow(fw: true));
        Assert.Equal(HardwareFindingKind.FirmwareLimit, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Equal([EvidenceKeys.FirmwareLimitEvent], f.Evidence);
    }

    [Fact]
    public void Row5_FirmwareEvent_NeedsNoDemandOrClock()
    {
        var f = HardwareEvidence.Assess(new CpuEvidenceInput(null, null, null, null, null, true));
        Assert.Equal(HardwareFindingKind.FirmwareLimit, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
    }

    // Row 6
    [Fact]
    public void Row6_HighDemandLowClock_NothingAvailable_IsUnknownCause()
    {
        var f = HardwareEvidence.Assess(Slow());
        Assert.Equal(HardwareFindingKind.RunningSlowerCauseUnknown, f.Kind);
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
        Assert.Contains(EvidenceKeys.Thermal, f.Missing);
        Assert.Contains(EvidenceKeys.PowerOnAc, f.Missing);
        Assert.Contains(EvidenceKeys.PerformanceLimitFlags, f.Missing);
    }

    [Fact]
    public void Row6_EverythingReadAndClean_IsStillUnknown_WithNothingMissing()
    {
        var f = HardwareEvidence.Assess(Slow(OnAc, NoThermal, flags: 0));
        Assert.Equal(HardwareFindingKind.RunningSlowerCauseUnknown, f.Kind);
        Assert.Empty(f.Missing);
    }

    // Thresholds: low demand < 30, high demand >= 70, low clock < 60.
    [Fact]
    public void Boundary_Demand_JustBelow30_IsLow_At30_IsIndeterminate()
    {
        Assert.Equal(HardwareFindingKind.NormalFrequencyScaling, HardwareEvidence.Assess(Slow(demand: 29.99)).Kind);
        var f = HardwareEvidence.Assess(Slow(demand: 30));
        Assert.Equal(HardwareFindingKind.Indeterminate, f.Kind);
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
    }

    [Fact]
    public void Boundary_Demand_JustBelow70_IsIndeterminate_At70_IsHigh()
    {
        Assert.Equal(HardwareFindingKind.Indeterminate, HardwareEvidence.Assess(Slow(OnBattery, demand: 69.99)).Kind);
        Assert.Equal(HardwareFindingKind.BatterySaving, HardwareEvidence.Assess(Slow(OnBattery, demand: 70)).Kind);
    }

    [Fact]
    public void Boundary_Clock_JustBelow60_IsLow_At60_IsNotLow()
    {
        Assert.Equal(HardwareFindingKind.BatterySaving, HardwareEvidence.Assess(Slow(OnBattery, clock: 59.99)).Kind);
        var f = HardwareEvidence.Assess(Slow(OnBattery, clock: 60));
        Assert.Equal(HardwareFindingKind.NoSlowdownObserved, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
    }

    [Fact]
    public void ClockAbove100_ProcessorPerformanceTurbo_IsNotLow()
        => Assert.Equal(HardwareFindingKind.NoSlowdownObserved, HardwareEvidence.Assess(Slow(clock: 140)).Kind);

    [Fact]
    public void ThresholdConstants_AreTheDocumentedV0Values()
    {
        Assert.Equal(30, HardwareEvidence.LowDemandBelowPercent);
        Assert.Equal(70, HardwareEvidence.HighDemandAtLeastPercent);
        Assert.Equal(60, HardwareEvidence.LowClockBelowPercent);
    }

    // Null / NaN handling
    [Fact]
    public void MissingDemandOrClock_IsInsufficientData_ListingWhatIsMissing()
    {
        var a = HardwareEvidence.Assess(new CpuEvidenceInput(null, LowClock, OnBattery, Passive, 4, false));
        Assert.Equal(HardwareFindingKind.InsufficientData, a.Kind);
        Assert.Equal(EvidenceLabel.Unknown, a.Label);
        Assert.Equal([EvidenceKeys.CpuDemand], a.Missing);

        var b = HardwareEvidence.Assess(new CpuEvidenceInput(null, null, null, null, null, false));
        Assert.Equal([EvidenceKeys.CpuDemand, EvidenceKeys.CpuClock], b.Missing);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    [InlineData(-1.0)]
    public void InvalidDemandOrClock_IsTreatedAsNotAvailable(double bad)
    {
        Assert.Equal(HardwareFindingKind.InsufficientData, HardwareEvidence.Assess(Slow(OnBattery, demand: bad)).Kind);
        Assert.Equal(HardwareFindingKind.InsufficientData, HardwareEvidence.Assess(Slow(OnBattery, clock: bad)).Kind);
    }

    [Fact]
    public void ZeroDemand_IsAValidReading_NotMissing()
        => Assert.Equal(HardwareFindingKind.NormalFrequencyScaling, HardwareEvidence.Assess(Slow(demand: 0, clock: 0)).Kind);

    [Fact]
    public void Evidence_ListsOnlyKeysActuallyUsed()
    {
        var f = HardwareEvidence.Assess(Slow(OnBattery, NoThermal, flags: 4));
        Assert.DoesNotContain(EvidenceKeys.Thermal, f.Evidence);
        Assert.DoesNotContain(EvidenceKeys.PerformanceLimitFlags, f.Evidence);
    }

    [Fact]
    public void Strength_OrdersConfirmedAboveSuspectedAboveUnknown()
    {
        Assert.True(HardwareEvidence.Strength(EvidenceLabel.Confirmed) > HardwareEvidence.Strength(EvidenceLabel.Suspected));
        Assert.True(HardwareEvidence.Strength(EvidenceLabel.Suspected) > HardwareEvidence.Strength(EvidenceLabel.Unknown));
    }

    // Property: missing evidence downgrades, never upgrades. Every scenario (a "full" set of inputs) is checked over every pair of
    // availability subsets S subset-of T: removing inputs never increases label strength.
    [Fact]
    public void Property_RemovingInputs_NeverIncreasesLabelStrength_OverAllSubsets()
    {
        PowerState?[] powers = [OnBattery, OnAc, new PowerState(null, 60, null, null), new PowerState(true, 10, true, "BestPowerEfficiency")];
        ThermalAssessment[] thermals = [NoThermal, Passive, new ThermalAssessment(ThermalEvidenceLevel.ThrottleReasonReported, false)];
        var scenarios = 0;
        foreach (var demand in new[] { 5.0, 50.0, 90.0 })
        foreach (var clock in new[] { 20.0, 80.0 })
        foreach (var power in powers)
        foreach (var thermal in thermals)
        foreach (var flags in new[] { 0, 4 })
        foreach (var fw in new[] { false, true })
        {
            scenarios++;
            var full = new CpuEvidenceInput(demand, clock, power, thermal, flags, fw);
            for (var t = 0; t < 64; t++)
            for (var s = 0; s < 64; s++)
            {
                if ((s & t) != s) continue; // s must be a subset of t
                var strongT = HardwareEvidence.Strength(HardwareEvidence.Assess(Restrict(full, t)).Label);
                var strongS = HardwareEvidence.Strength(HardwareEvidence.Assess(Restrict(full, s)).Label);
                Assert.True(strongS <= strongT, $"removing inputs raised the label: demand={demand} clock={clock} power={power} thermal={thermal.Level} flags={flags} fw={fw} t={t} s={s}");
            }
        }
        Assert.Equal(3 * 2 * powers.Length * thermals.Length * 2 * 2, scenarios);
    }

    // Field-level property: every combination where each PowerState field is its observed value or missing (null).
    // Removing a field must never raise the label (Unknown < Suspected < Confirmed).
    [Fact]
    public void Property_RemovingPowerStateFields_NeverIncreasesLabelStrength()
    {
        PowerState[] observed =
        [
            OnBattery, OnAc,
            new(true, 60, false, "Balanced"),
            new(false, 60, false, "Balanced"),
            new(true, 10, true, "BestPowerEfficiency"),
            new(true, 60, null, "Balanced"),
            new(false, null, true, "BestPerformance"),
        ];
        ThermalAssessment?[] thermals = [null, NoThermal, Passive];
        var checkedPairs = 0;
        foreach (var full in observed)
        foreach (var demand in new[] { 50.0, 90.0 })
        foreach (var clock in new[] { 20.0, 80.0 })
        foreach (var thermal in thermals)
        foreach (var flags in new int?[] { null, 0, 4 })
        for (var t = 0; t < 16; t++)
        for (var s = 0; s < 16; s++)
        {
            if ((s & t) != s) continue; // s must be a subset of t
            var strongT = HardwareEvidence.Strength(HardwareEvidence.Assess(new CpuEvidenceInput(demand, clock, RestrictPower(full, t), thermal, flags, false)).Label);
            var strongS = HardwareEvidence.Strength(HardwareEvidence.Assess(new CpuEvidenceInput(demand, clock, RestrictPower(full, s), thermal, flags, false)).Label);
            Assert.True(strongS <= strongT, $"removing power fields raised the label: power={full} demand={demand} clock={clock} thermal={thermal?.Level} flags={flags} t={t} s={s}");
            checkedPairs++;
        }
        Assert.True(checkedPairs > 0);
    }

    private static PowerState RestrictPower(PowerState p, int mask) => new(
        (mask & 1) != 0 ? p.OnAc : null,
        (mask & 2) != 0 ? p.BatteryPercent : null,
        (mask & 4) != 0 ? p.BatterySaver : null,
        (mask & 8) != 0 ? p.PowerMode : null);

    private static CpuEvidenceInput Restrict(CpuEvidenceInput i, int mask) => new(
        (mask & 1) != 0 ? i.CpuDemandPercent : null,
        (mask & 2) != 0 ? i.ClockPercentOfMax : null,
        (mask & 4) != 0 ? i.Power : null,
        (mask & 8) != 0 ? i.Thermal : null,
        (mask & 16) != 0 ? i.PerformanceLimitFlags : null,
        (mask & 32) != 0 && i.FirmwareLimitEventSeen);

    [Fact]
    public void Assess_IsDeterministic()
    {
        var input = Slow(OnBattery, Passive, 4);
        var a = HardwareEvidence.Assess(input);
        var b = HardwareEvidence.Assess(input);
        Assert.Equal(a.Kind, b.Kind);
        Assert.Equal(a.Label, b.Label);
        Assert.Equal(a.Evidence, b.Evidence);
        Assert.Equal(a.Missing, b.Missing);
    }
}
