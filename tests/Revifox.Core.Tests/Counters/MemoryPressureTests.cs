namespace Revifox.Core.Tests;

public class MemoryPressureTests
{
    private const long Gb = 1L << 30;

    [Fact]
    public void LowCommitAndNoPaging_IsNormal()
    {
        var r = MemoryPressure.Compute(8 * Gb, 32 * Gb, 0);
        Assert.Equal(0.25, r.CommitRatio, 6);
        Assert.Equal(MemoryPressureLevel.Normal, r.Level);
    }

    [Fact]
    public void CommitRatioBoundaries()
    {
        Assert.Equal(MemoryPressureLevel.Normal, MemoryPressure.Compute(849, 1000, 0).Level);
        Assert.Equal(MemoryPressureLevel.Elevated, MemoryPressure.Compute(850, 1000, 0).Level);
        Assert.Equal(MemoryPressureLevel.Elevated, MemoryPressure.Compute(949, 1000, 0).Level);
        Assert.Equal(MemoryPressureLevel.High, MemoryPressure.Compute(950, 1000, 0).Level);
    }

    [Fact]
    public void PagingAlone_IsAtMostElevated()
    {
        Assert.Equal(MemoryPressureLevel.Normal, MemoryPressure.Compute(Gb, 32 * Gb, MemoryPressure.ElevatedPagesInputPerSec - 1).Level);
        Assert.Equal(MemoryPressureLevel.Elevated, MemoryPressure.Compute(Gb, 32 * Gb, MemoryPressure.ElevatedPagesInputPerSec).Level);
        Assert.Equal(MemoryPressureLevel.Elevated, MemoryPressure.Compute(Gb, 32 * Gb, 100_000).Level);
    }

    [Fact]
    public void ElevatedCommitPlusHeavyPaging_IsHigh()
    {
        Assert.Equal(MemoryPressureLevel.High, MemoryPressure.Compute(850, 1000, MemoryPressure.HighPagesInputPerSec).Level);
        Assert.Equal(MemoryPressureLevel.Elevated, MemoryPressure.Compute(850, 1000, MemoryPressure.HighPagesInputPerSec - 1).Level);
    }

    [Fact]
    public void InvalidInputs()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => MemoryPressure.Compute(1, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => MemoryPressure.Compute(-1, 10, 0));
        Assert.Equal(MemoryPressureLevel.Normal, MemoryPressure.Compute(1, 10, -5).Level); // negative rate = bad sample, treated as 0
    }

    [Fact]
    public void PagingRate_IsMeasuredOnlyWhenItWasActuallyGiven()
    {
        Assert.True(MemoryPressure.Compute(1, 10, 0).PagingMeasured);   // a measured zero is a measurement
        Assert.True(MemoryPressure.Compute(1, 10, 250).PagingMeasured);
        foreach (double? bad in new double?[] { null, double.NaN, -5, double.PositiveInfinity })
        {
            var r = MemoryPressure.Compute(1, 10, bad);
            Assert.False(r.PagingMeasured);                       // missing stays missing, it is never turned into "0 faults"
            Assert.Equal(MemoryPressureLevel.Normal, r.Level);    // and it can only lower the level (commit ratio alone decides)
        }
        Assert.Equal(MemoryPressureLevel.High, MemoryPressure.Compute(950, 1000, null).Level);
    }

    [Fact]
    public void FreeOrAvailableMemory_IsNotAnInput_ByConstruction()
    {
        // Spec section 6: free RAM is not a health metric. Pin the signature so nobody adds it later.
        var p = typeof(MemoryPressure).GetMethod(nameof(MemoryPressure.Compute))!.GetParameters();
        Assert.Equal(["committedBytes", "commitLimitBytes", "pagesInputPerSec", "policy"], p.Select(x => x.Name!).ToArray());
    }

    [Fact]
    public void DefaultPolicy_EqualsTheV0Constants_AndNullPolicyUsesIt()
    {
        var d = new MemoryPressurePolicy();
        Assert.Equal((MemoryPressure.ElevatedCommitRatio, MemoryPressure.HighCommitRatio, MemoryPressure.ElevatedPagesInputPerSec, MemoryPressure.HighPagesInputPerSec),
            (d.ElevatedCommitRatio, d.HighCommitRatio, d.ElevatedPagesInputPerSec, d.HighPagesInputPerSec));
        Assert.Equal(MemoryPressure.Compute(900, 1000, 0).Level, MemoryPressure.Compute(900, 1000, 0, d).Level);
    }

    [Fact]
    public void CustomPolicy_ChangesTheBoundaries()
    {
        var strict = new MemoryPressurePolicy(ElevatedCommitRatio: 0.5, HighCommitRatio: 0.6, ElevatedPagesInputPerSec: 10, HighPagesInputPerSec: 20);
        Assert.Equal(MemoryPressureLevel.Normal, MemoryPressure.Compute(700, 1000, 0).Level);
        Assert.Equal(MemoryPressureLevel.High, MemoryPressure.Compute(700, 1000, 0, strict).Level);
        Assert.Equal(MemoryPressureLevel.Elevated, MemoryPressure.Compute(100, 1000, 10, strict).Level);
        Assert.Equal(MemoryPressureLevel.High, MemoryPressure.Compute(500, 1000, 20, strict).Level);
    }
}
