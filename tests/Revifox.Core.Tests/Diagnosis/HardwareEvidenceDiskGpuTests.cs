namespace Revifox.Core.Tests;

public class HardwareEvidenceDiskGpuTests
{
    // ---- Disk ----
    [Fact]
    public void Disk_HddWithoutLatency_IsEstimatedAdvice_NotConfirmed()
    {
        var f = HardwareEvidence.Assess(new DiskEvidenceInput(true, null, null));
        Assert.Equal(DiskFindingKind.HardwareAdvice, f.Kind);
        Assert.Equal(EvidenceLabel.Suspected, f.Label);
        Assert.True(f.IsEstimated);
        Assert.Contains(EvidenceKeys.DiskReadLatency, f.Missing);
        Assert.NotEqual(DiskFindingKind.SlowDisk, f.Kind);
    }

    [Fact]
    public void Disk_LatencyAboveBand_IsConfirmedSlow_NotEstimated()
    {
        var f = HardwareEvidence.Assess(new DiskEvidenceInput(false, 0.080, 0.002));
        Assert.Equal(DiskFindingKind.SlowDisk, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.False(f.IsEstimated);
    }

    [Fact]
    public void Disk_HddWithSlowLatency_IsConfirmedSlow()
        => Assert.Equal(EvidenceLabel.Confirmed, HardwareEvidence.Assess(new DiskEvidenceInput(true, 0.05, 0.05)).Label);

    [Fact]
    public void Disk_LatencyBoundary_JustBelow25ms_IsNormal_At25ms_IsSlow()
    {
        Assert.Equal(DiskFindingKind.LatencyNormal, HardwareEvidence.Assess(new DiskEvidenceInput(null, 0.02499, 0.001)).Kind);
        Assert.Equal(DiskFindingKind.SlowDisk, HardwareEvidence.Assess(new DiskEvidenceInput(null, 0.025, 0.001)).Kind);
        Assert.Equal(DiskFindingKind.SlowDisk, HardwareEvidence.Assess(new DiskEvidenceInput(null, 0.001, 0.025)).Kind);
    }

    [Fact]
    public void Disk_BothLatenciesNormal_IsConfirmedNormal_EvenOnHdd()
    {
        var f = HardwareEvidence.Assess(new DiskEvidenceInput(true, 0.012, 0.010));
        Assert.Equal(DiskFindingKind.LatencyNormal, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.False(f.IsEstimated);
    }

    [Fact]
    public void Disk_OnlyOneLatencyAndNormal_IsOnlySuspected()
    {
        var f = HardwareEvidence.Assess(new DiskEvidenceInput(false, 0.001, null));
        Assert.Equal(DiskFindingKind.LatencyNormal, f.Kind);
        Assert.Equal(EvidenceLabel.Suspected, f.Label);
        Assert.Equal([EvidenceKeys.DiskWriteLatency], f.Missing);
    }

    [Fact]
    public void Disk_SsdOrUnknownWithoutLatency_IsUnknown()
    {
        foreach (bool? hdd in new bool?[] { false, null })
        {
            var f = HardwareEvidence.Assess(new DiskEvidenceInput(hdd, null, null));
            Assert.Equal(DiskFindingKind.InsufficientData, f.Kind);
            Assert.Equal(EvidenceLabel.Unknown, f.Label);
            Assert.False(f.IsEstimated);
        }
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(-0.5)]
    [InlineData(double.PositiveInfinity)]
    public void Disk_InvalidLatency_IsNotAvailable(double bad)
    {
        Assert.Equal(DiskFindingKind.HardwareAdvice, HardwareEvidence.Assess(new DiskEvidenceInput(true, bad, bad)).Kind);
        Assert.Equal(DiskFindingKind.InsufficientData, HardwareEvidence.Assess(new DiskEvidenceInput(null, bad, bad)).Kind);
    }

    [Fact]
    public void Disk_RemovingInputs_NeverIncreasesLabelStrength()
    {
        foreach (var hdd in new bool?[] { true, false })
        foreach (var r in new[] { 0.001, 0.2 })
        foreach (var w in new[] { 0.001, 0.2 })
        for (var t = 0; t < 8; t++)
        for (var s = 0; s < 8; s++)
        {
            if ((s & t) != s) continue;
            DiskEvidenceInput Restrict(int m) => new((m & 1) != 0 ? hdd : null, (m & 2) != 0 ? r : null, (m & 4) != 0 ? w : null);
            Assert.True(HardwareEvidence.Strength(HardwareEvidence.Assess(Restrict(s)).Label) <= HardwareEvidence.Strength(HardwareEvidence.Assess(Restrict(t)).Label));
        }
    }

    // ---- GPU ----
    private const double Gib = 1024.0 * 1024 * 1024;

    [Fact]
    public void Gpu_VramAtOrAbove90Percent_IsConfirmedPressure()
    {
        var f = HardwareEvidence.Assess(new GpuEvidenceInput(9 * Gib, 10 * Gib, 10));
        Assert.Equal(GpuFindingKind.VramPressure, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Contains(EvidenceKeys.GpuVramUsage, f.Evidence);
    }

    [Fact]
    public void Gpu_VramJustBelow90Percent_IsNoPressure()
    {
        var f = HardwareEvidence.Assess(new GpuEvidenceInput(8.99 * Gib, 10 * Gib, 10));
        Assert.Equal(GpuFindingKind.NoPressure, f.Kind);
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
    }

    [Fact]
    public void Gpu_EngineBoundary_95IsSaturated_JustBelowIsNot()
    {
        Assert.Equal(GpuFindingKind.EngineSaturated, HardwareEvidence.Assess(new GpuEvidenceInput(1 * Gib, 8 * Gib, 95)).Kind);
        Assert.Equal(GpuFindingKind.NoPressure, HardwareEvidence.Assess(new GpuEvidenceInput(1 * Gib, 8 * Gib, 94.9)).Kind);
    }

    [Fact]
    public void Gpu_PressureWithEngineMissing_StaysConfirmed_ListingMissing()
    {
        var f = HardwareEvidence.Assess(new GpuEvidenceInput(8 * Gib, 8 * Gib, null));
        Assert.Equal(EvidenceLabel.Confirmed, f.Label);
        Assert.Equal([EvidenceKeys.GpuEngineUtilization], f.Missing);
    }

    [Fact]
    public void Gpu_NoPressureWithOneSignalMissing_IsOnlySuspected()
    {
        var f = HardwareEvidence.Assess(new GpuEvidenceInput(null, null, 20));
        Assert.Equal(GpuFindingKind.NoPressure, f.Kind);
        Assert.Equal(EvidenceLabel.Suspected, f.Label);
    }

    [Fact]
    public void Gpu_UsageWithoutCapacity_IsUnknown_NoRatioGuessed()
    {
        var f = HardwareEvidence.Assess(new GpuEvidenceInput(8 * Gib, null, null));
        Assert.Equal(GpuFindingKind.InsufficientData, f.Kind);
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
        Assert.Contains(EvidenceKeys.GpuVramCapacity, f.Missing);
    }

    [Fact]
    public void Gpu_NothingAvailable_IsUnknown_AndTemperatureIsNeverRequired()
    {
        var f = HardwareEvidence.Assess(new GpuEvidenceInput(null, null, null));
        Assert.Equal(EvidenceLabel.Unknown, f.Label);
        Assert.DoesNotContain(f.Missing, k => k.Contains("temp", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(-1.0)]
    public void Gpu_InvalidOrZeroCapacity_IsNotAvailable(double bad)
    {
        Assert.Equal(GpuFindingKind.InsufficientData, HardwareEvidence.Assess(new GpuEvidenceInput(1 * Gib, bad, null)).Kind);
        Assert.Equal(GpuFindingKind.InsufficientData, HardwareEvidence.Assess(new GpuEvidenceInput(1 * Gib, 0, null)).Kind);
    }

    [Fact]
    public void Gpu_InvalidEngineValue_IsNotAvailable()
        => Assert.Equal(GpuFindingKind.InsufficientData, HardwareEvidence.Assess(new GpuEvidenceInput(null, null, double.NaN)).Kind);

    [Fact]
    public void Gpu_RemovingInputs_NeverIncreasesLabelStrength()
    {
        foreach (var usage in new[] { 1 * Gib, 8 * Gib })
        foreach (var engine in new[] { 10.0, 99.0 })
        for (var t = 0; t < 8; t++)
        for (var s = 0; s < 8; s++)
        {
            if ((s & t) != s) continue;
            GpuEvidenceInput Restrict(int m) => new((m & 1) != 0 ? usage : null, (m & 2) != 0 ? 8 * Gib : null, (m & 4) != 0 ? engine : null);
            Assert.True(HardwareEvidence.Strength(HardwareEvidence.Assess(Restrict(s)).Label) <= HardwareEvidence.Strength(HardwareEvidence.Assess(Restrict(t)).Label));
        }
    }
}
