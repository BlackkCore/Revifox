using System.Globalization;

namespace Revifox.Engine.Windows.V1;

public enum ComparisonOutcome
{
    Improved,
    Worse,
    Unchanged,
    Informational,
    Inconclusive,
    Unavailable,
}

public sealed record PersistedWindowsSnapshot(
    DateTimeOffset CapturedAtUtc,
    double CpuUsagePercent,
    double RamUsedGb,
    double RamTotalGb,
    double RamUsagePercent,
    int BackgroundProcessCount,
    double? BootTimeSeconds,
    double SystemDriveFreeGb,
    double SystemDriveTotalGb,
    long ReclaimedBytesTotal = 0,
    string? Note = null)
{
    public static PersistedWindowsSnapshot FromDiagnostics(DiagnosticsSnapshot d, long reclaimedBytes = 0, string? note = null) =>
        new(
            DateTimeOffset.UtcNow,
            d.CpuUsagePercent,
            d.RamUsedGb,
            d.RamTotalGb,
            d.RamUsagePercent,
            d.BackgroundProcessCount,
            d.BootTimeSeconds,
            d.SystemDriveFreeGb,
            d.SystemDriveTotalGb,
            reclaimedBytes,
            note);
}

public sealed record MetricComparisonResult(
    string BeforeText,
    string AfterText,
    string ChangeText,
    ComparisonOutcome Outcome);

/// <summary>
/// Pure numeric formatting and Before-vs-After comparison calculator.
/// Always computes from raw numeric values (never formatted strings) and uses
/// invariant decimal formats ("0.0" / "0.00") so values like 9.9 GB or 345.2 GB
/// are never mangled by invalid custom format strings.
/// </summary>
public static class PerformanceComparisonCalculator
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static string FormatPercent(double value, int decimals = 1) =>
        decimals <= 0
            ? $"{value.ToString("0", Inv)}%"
            : $"{value.ToString("0.0", Inv)}%";

    public static string FormatGb(double gb) =>
        $"{gb.ToString("0.0", Inv)} GB";

    public static string FormatRam(double usedGb, double usagePercent) =>
        $"{usedGb.ToString("0.0", Inv)} GB ({usagePercent.ToString("0", Inv)}%)";

    public static string FormatRamOfTotal(double usedGb, double totalGb, double usagePercent) =>
        $"{usedGb.ToString("0.0", Inv)} / {totalGb.ToString("0.0", Inv)} GB ({usagePercent.ToString("0", Inv)}%)";

    public static string FormatDiskFree(double freeGb) =>
        $"{freeGb.ToString("0.0", Inv)} GB free";

    public static string FormatSeconds(double seconds) =>
        $"{seconds.ToString("0.0", Inv)} s";

    public static MetricComparisonResult CompareCpu(double beforePct, double afterPct, string unchangedLabel)
    {
        var beforeText = FormatPercent(beforePct, 1);
        var afterText = FormatPercent(afterPct, 1);
        var diff = afterPct - beforePct;

        // Small fluctuations within +-1.5 percentage points are normal OS background noise.
        if (Math.Abs(diff) < 1.5)
            return new(beforeText, afterText, unchangedLabel, ComparisonOutcome.Unchanged);

        if (diff <= -1.5)
        {
            var change = beforePct >= 5.0
                ? $"{diff.ToString("0.0", Inv)}% ({(diff / beforePct * 100.0).ToString("0.0", Inv)}%)"
                : $"{diff.ToString("0.0", Inv)}%";
            return new(beforeText, afterText, change, ComparisonOutcome.Improved);
        }

        return new(beforeText, afterText, $"+{diff.ToString("0.0", Inv)}%", ComparisonOutcome.Worse);
    }

    public static MetricComparisonResult CompareRam(
        double beforeUsedGb, double beforePct,
        double afterUsedGb, double afterPct,
        string unchangedLabel)
    {
        var beforeText = FormatRam(beforeUsedGb, beforePct);
        var afterText = FormatRam(afterUsedGb, afterPct);
        var diffGb = afterUsedGb - beforeUsedGb;

        // Fluctuations smaller than +-0.15 GB are normal working-set jitter.
        if (Math.Abs(diffGb) < 0.15)
            return new(beforeText, afterText, unchangedLabel, ComparisonOutcome.Unchanged);

        if (diffGb <= -0.15)
        {
            var change = beforeUsedGb >= 0.5
                ? $"{diffGb.ToString("0.0", Inv)} GB ({(diffGb / beforeUsedGb * 100.0).ToString("0.0", Inv)}%)"
                : $"{diffGb.ToString("0.0", Inv)} GB";
            return new(beforeText, afterText, change, ComparisonOutcome.Improved);
        }

        return new(beforeText, afterText, $"+{diffGb.ToString("0.0", Inv)} GB", ComparisonOutcome.Worse);
    }

    /// <summary>
    /// Process count alone is NOT proof of better or worse performance;
    /// always reported as Unchanged or Informational with no artificial improvement percentage.
    /// </summary>
    public static MetricComparisonResult CompareProcessCount(
        int beforeCount, int afterCount,
        string unchangedLabel, string informationalLabel, string unavailableLabel)
    {
        if (beforeCount <= 0 || afterCount <= 0)
            return new(
                beforeCount > 0 ? beforeCount.ToString(Inv) : unavailableLabel,
                afterCount > 0 ? afterCount.ToString(Inv) : unavailableLabel,
                unavailableLabel,
                ComparisonOutcome.Unavailable);

        var diff = afterCount - beforeCount;
        if (diff == 0)
            return new(beforeCount.ToString(Inv), afterCount.ToString(Inv), unchangedLabel, ComparisonOutcome.Unchanged);

        var sign = diff > 0 ? "+" : "";
        return new(
            beforeCount.ToString(Inv),
            afterCount.ToString(Inv),
            $"{sign}{diff.ToString(Inv)} ({informationalLabel})",
            ComparisonOutcome.Informational);
    }

    public static MetricComparisonResult CompareBootTime(
        double? beforeSeconds, double? afterSeconds,
        string unchangedLabel, string unavailableLabel)
    {
        var beforeText = beforeSeconds.HasValue ? FormatSeconds(beforeSeconds.Value) : unavailableLabel;
        var afterText = afterSeconds.HasValue ? FormatSeconds(afterSeconds.Value) : unavailableLabel;

        if (!beforeSeconds.HasValue || !afterSeconds.HasValue)
            return new(beforeText, afterText, unavailableLabel, ComparisonOutcome.Unavailable);

        var diff = afterSeconds.Value - beforeSeconds.Value;
        if (Math.Abs(diff) < 0.2)
            return new(beforeText, afterText, unchangedLabel, ComparisonOutcome.Unchanged);

        if (diff <= -0.2)
        {
            var change = beforeSeconds.Value >= 1.0
                ? $"{diff.ToString("0.0", Inv)} s ({(diff / beforeSeconds.Value * 100.0).ToString("0.0", Inv)}%)"
                : $"{diff.ToString("0.0", Inv)} s";
            return new(beforeText, afterText, change, ComparisonOutcome.Improved);
        }

        return new(beforeText, afterText, $"+{diff.ToString("0.0", Inv)} s", ComparisonOutcome.Worse);
    }

    /// <summary>
    /// Storage recovery is tracked separately from CPU/RAM/Boot performance improvement.
    /// </summary>
    public static MetricComparisonResult CompareStorageRecovery(
        double beforeFreeGb, double afterFreeGb, long reclaimedBytes,
        string unchangedLabel, string reclaimedSuffix)
    {
        var beforeText = FormatDiskFree(beforeFreeGb);
        var afterText = FormatDiskFree(afterFreeGb);

        if (reclaimedBytes > 0)
        {
            return new(
                beforeText,
                afterText,
                $"+{WinUtilTweakEngine.FormatBytes(reclaimedBytes)} {reclaimedSuffix}",
                ComparisonOutcome.Informational);
        }

        return new(beforeText, afterText, unchangedLabel, ComparisonOutcome.Unchanged);
    }

    /// <summary>
    /// Compares a persistent Before baseline against a later After snapshot taken after normal PC usage.
    /// If system load conditions differ drastically (e.g., process count shifted by >40% and >40 processes),
    /// CPU/RAM comparisons are flagged as Inconclusive rather than claiming an improvement.
    /// </summary>
    public static (bool ConditionsComparable, string ComparabilityNote) AssessComparability(
        PersistedWindowsSnapshot baseline, PersistedWindowsSnapshot after)
    {
        if (baseline.BackgroundProcessCount > 0 && after.BackgroundProcessCount > 0)
        {
            var procDiff = Math.Abs(after.BackgroundProcessCount - baseline.BackgroundProcessCount);
            var ratio = procDiff / (double)Math.Max(1, baseline.BackgroundProcessCount);
            if (procDiff > 40 && ratio > 0.40)
            {
                return (false, $"Inconclusive: workload differs significantly ({baseline.BackgroundProcessCount} vs {after.BackgroundProcessCount} background processes).");
            }
        }
        return (true, "");
    }

    public static MetricComparisonResult CompareCpuWithConditions(
        PersistedWindowsSnapshot baseline, PersistedWindowsSnapshot after,
        string unchangedLabel, string inconclusiveLabel)
    {
        var (comparable, _) = AssessComparability(baseline, after);
        if (!comparable)
            return new(FormatPercent(baseline.CpuUsagePercent, 1), FormatPercent(after.CpuUsagePercent, 1), inconclusiveLabel, ComparisonOutcome.Inconclusive);
        return CompareCpu(baseline.CpuUsagePercent, after.CpuUsagePercent, unchangedLabel);
    }

    public static MetricComparisonResult CompareRamWithConditions(
        PersistedWindowsSnapshot baseline, PersistedWindowsSnapshot after,
        string unchangedLabel, string inconclusiveLabel)
    {
        var (comparable, _) = AssessComparability(baseline, after);
        if (!comparable)
            return new(FormatRam(baseline.RamUsedGb, baseline.RamUsagePercent), FormatRam(after.RamUsedGb, after.RamUsagePercent), inconclusiveLabel, ComparisonOutcome.Inconclusive);
        return CompareRam(baseline.RamUsedGb, baseline.RamUsagePercent, after.RamUsedGb, after.RamUsagePercent, unchangedLabel);
    }

    public static MetricComparisonResult CompareGamingMetric(
        double? before, double? after, bool comparable,
        string unit, int decimals, bool higherIsBetter, double deadband,
        string unchangedLabel, string unavailableLabel)
    {
        var fmt = decimals == 2 ? "0.00" : "0.0";
        var sep = unit == "%" ? "" : " ";
        var beforeText = before.HasValue ? $"{before.Value.ToString(fmt, Inv)}{sep}{unit}" : unavailableLabel;
        var afterText = after.HasValue ? $"{after.Value.ToString(fmt, Inv)}{sep}{unit}" : unavailableLabel;

        if (!comparable || !before.HasValue || !after.HasValue)
            return new(beforeText, afterText, unavailableLabel, ComparisonOutcome.Unavailable);

        var diff = after.Value - before.Value;
        if (Math.Abs(diff) < deadband)
            return new(beforeText, afterText, unchangedLabel, ComparisonOutcome.Unchanged);

        var improved = higherIsBetter ? diff > 0 : diff < 0;
        var sign = diff > 0 ? "+" : "";
        if (Math.Abs(before.Value) > 0.1)
        {
            var pct = (diff / before.Value) * 100.0;
            var pctSign = pct > 0 ? "+" : "";
            var text = $"{sign}{diff.ToString(fmt, Inv)}{sep}{unit} ({pctSign}{pct.ToString("0.0", Inv)}%)";
            return new(beforeText, afterText, text, improved ? ComparisonOutcome.Improved : ComparisonOutcome.Worse);
        }

        return new(
            beforeText,
            afterText,
            $"{sign}{diff.ToString(fmt, Inv)}{sep}{unit}",
            improved ? ComparisonOutcome.Improved : ComparisonOutcome.Worse);
    }
}
