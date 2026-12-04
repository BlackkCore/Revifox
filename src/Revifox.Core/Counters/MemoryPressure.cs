namespace Revifox.Core;

public enum MemoryPressureLevel { Normal, Elevated, High }

/// <param name="PagingMeasured">False when the hard-fault rate was missing or invalid: the level then rests on the commit ratio alone (a missing rate can only lower it, never raise it),
/// and a "nothing wrong" claim must not treat the memory as fully checked.</param>
public sealed record MemoryPressureResult(double CommitRatio, MemoryPressureLevel Level, bool PagingMeasured = true);

/// <summary>
/// Thresholds for <see cref="MemoryPressure.Compute"/>. Defaults are the v0 values; the scan can pass fleet-calibrated ones later.
/// Callers must keep Elevated at or below High (not validated: the policy is fixed code, not user input).
/// </summary>
public sealed record MemoryPressurePolicy(
    double ElevatedCommitRatio = MemoryPressure.ElevatedCommitRatio,
    double HighCommitRatio = MemoryPressure.HighCommitRatio,
    double ElevatedPagesInputPerSec = MemoryPressure.ElevatedPagesInputPerSec,
    double HighPagesInputPerSec = MemoryPressure.HighPagesInputPerSec);

/// <summary>
/// Memory pressure from committed memory against the commit limit and the hard-fault (pages input) rate.
/// Free or available RAM is deliberately NOT an input: Windows fills spare RAM with cache, so it is not a health metric (spec section 6).
/// </summary>
public static class MemoryPressure
{
    // v0 assumption: tuned on one idle dev PC; calibrate on the test fleet.
    // Commit ratio at or above 85% is elevated, at or above 95% is high (the dev PC idles near 80% of its commit limit, so lower values would flag a normal PC).
    public const double ElevatedCommitRatio = 0.85;
    public const double HighCommitRatio = 0.95;

    // v0 assumption: tuned on one idle dev PC; calibrate on the test fleet.
    // Sustained hard faults (pages read from disk) of 100/s are elevated; 500/s on top of an elevated commit ratio is high.
    public const double ElevatedPagesInputPerSec = 100;
    public const double HighPagesInputPerSec = 500;

    /// <param name="pagesInputPerSec">Null, negative or non-finite (missing or bad sample): not measured; the level then ignores paging and <see cref="MemoryPressureResult.PagingMeasured"/> is false.</param>
    /// <param name="policy">Null means the v0 defaults.</param>
    public static MemoryPressureResult Compute(long committedBytes, long commitLimitBytes, double? pagesInputPerSec, MemoryPressurePolicy? policy = null)
    {
        policy ??= new MemoryPressurePolicy();
        ArgumentOutOfRangeException.ThrowIfNegative(committedBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(commitLimitBytes);
        var measured = pagesInputPerSec is { } p && double.IsFinite(p) && p >= 0;
        var pages = measured ? pagesInputPerSec!.Value : 0;
        var ratio = (double)committedBytes / commitLimitBytes;

        var level = MemoryPressureLevel.Normal;
        if (ratio >= policy.ElevatedCommitRatio || pages >= policy.ElevatedPagesInputPerSec) level = MemoryPressureLevel.Elevated;
        // Paging alone never reaches High: a short burst of hard faults is normal when an app starts.
        if (ratio >= policy.HighCommitRatio || (ratio >= policy.ElevatedCommitRatio && pages >= policy.HighPagesInputPerSec)) level = MemoryPressureLevel.High;
        return new MemoryPressureResult(ratio, level, measured);
    }
}
