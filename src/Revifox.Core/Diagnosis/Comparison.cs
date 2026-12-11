using System.Globalization;

namespace Revifox.Core;

public enum ComparisonDirection { LowerIsBetter, HigherIsBetter }

/// <summary>NotEnoughData is first on purpose: <c>default</c> must be the safe "no claim" value, never Improved.</summary>
public enum ComparisonOutcome { NotEnoughData, Improved, Regressed, NoMeasurableChange }

public enum ComparisonConfidence { Preliminary, Confirmed }

/// <summary>Measured values and estimates must stay visually distinct everywhere.</summary>
public enum MeasurementKind { Measured, Estimated }

public sealed record ComparisonSample(DateTimeOffset At, double Value, string Unit, MeasurementConditions? Conditions);

/// <summary>Resource-ready text: a key plus invariant-culture formatted arguments; the UI owns the wording.</summary>
public sealed record ComparisonText(string Key, IReadOnlyList<string> Args);

/// <param name="BeforeCount">Usable before samples (finite, not update-servicing).</param>
/// <param name="ExcludedSamples">Finite samples dropped because their boot included update servicing (both series).</param>
/// <param name="IgnoredSamples">NaN/Infinity samples dropped (both series).</param>
/// <param name="MixedUnitsWarning">Key <see cref="Comparison.Keys.MixedUnits"/> with the units found as args when the series disagree on unit (outcome is then NotEnoughData); otherwise null.</param>
public sealed record ComparisonResult(
    double? BeforeMedian, double? AfterMedian, double? BeforeSpread, double? AfterSpread, double? Delta,
    ComparisonOutcome Outcome, ComparisonConfidence Confidence, bool LimitedBaseline,
    IReadOnlyList<string> ConditionWarnings, bool IsRegression, MeasurementKind Kind,
    string? Unit, int BeforeCount, int AfterCount, int ExcludedSamples, int IgnoredSamples, ComparisonText? MixedUnitsWarning = null);

/// <summary>Before/after comparison: median vs median, never single boots; pure and deterministic.</summary>
public static class Comparison
{
    // v0 assumption: ~3 comparable boots make a median.
    public const int MinSamples = 3;

    // Below 2 samples the spread is unknown (not zero), so no Improved/Regressed claim can be made.
    private const int MinSamplesForSpread = 2;

    public static class Keys
    {
        public const string Improved = "comparison.improved";
        public const string Regressed = "comparison.regressed";
        public const string NoMeasurableChange = "comparison.noMeasurableChange";
        public const string NotEnoughData = "comparison.notEnoughData";
        public const string MixedUnits = "comparison.warning.mixedUnits";
    }

    /// <summary>
    /// "Exceeds the spread": |median delta| must be strictly greater than the LARGER of the two spreads
    /// (the noisier series sets the bar, so a change inside either series' normal variation is never claimed).
    /// NotEnoughData when either series has fewer than 2 usable samples (spread unknown).
    /// Preliminary unless BOTH series have at least <see cref="MinSamples"/> usable samples and the kind is Measured;
    /// <see cref="ComparisonResult.LimitedBaseline"/> additionally names the before-side shortfall.
    /// Warnings never change the outcome; they flag mismatched conditions between the newest usable samples that carry conditions.
    /// </summary>
    public static ComparisonResult Compare(
        IReadOnlyList<ComparisonSample> before, IReadOnlyList<ComparisonSample> after,
        ComparisonDirection direction = ComparisonDirection.LowerIsBetter, MeasurementKind kind = MeasurementKind.Measured,
        double practicalEffectThreshold = 0.0)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);
        if (!double.IsFinite(practicalEffectThreshold) || practicalEffectThreshold < 0)
            throw new ArgumentOutOfRangeException(nameof(practicalEffectThreshold), "Practical effect threshold must be finite and non-negative.");

        int ignored = 0, excluded = 0;
        var b = Usable(before, ref ignored, ref excluded);
        var a = Usable(after, ref ignored, ref excluded);
        var limited = b.Count < MinSamples;

        var warnings = new List<string>();
        var units = b.Concat(a).Select(s => s.Unit).Distinct(StringComparer.Ordinal).ToList();
        var mixedUnits = units.Count > 1;
        var mixedWarning = mixedUnits ? new ComparisonText(Keys.MixedUnits, units) : null;

        if (b.Count < MinSamplesForSpread || a.Count < MinSamplesForSpread || mixedUnits)
            return new ComparisonResult(null, null, null, null, null, ComparisonOutcome.NotEnoughData, ComparisonConfidence.Preliminary,
                limited, warnings, false, kind, units.Count == 1 ? units[0] : null, b.Count, a.Count, excluded, ignored, mixedWarning);

        var bv = b.Select(s => s.Value).ToList();
        var av = a.Select(s => s.Value).ToList();
        var bMed = Stats.Median(bv)!.Value;
        var aMed = Stats.Median(av)!.Value;
        var bSpread = Stats.Spread(bv)!.Value;
        var aSpread = Stats.Spread(av)!.Value;
        var delta = aMed - bMed;

        var exceedsNoise = Math.Abs(delta) > Math.Max(bSpread, aSpread);
        var meetsPractical = practicalEffectThreshold == 0.0 || Math.Abs(delta) >= practicalEffectThreshold;
        var outcome = exceedsNoise && meetsPractical
            ? ((delta < 0) == (direction == ComparisonDirection.LowerIsBetter) ? ComparisonOutcome.Improved : ComparisonOutcome.Regressed)
            : ComparisonOutcome.NoMeasurableChange;

        if (Representative(b) is { } bc && Representative(a) is { } ac)
            warnings.AddRange(MeasurementConditions.Differences(bc, ac));

        var confirmed = kind == MeasurementKind.Measured && a.Count >= MinSamples && !limited;
        return new ComparisonResult(bMed, aMed, bSpread, aSpread, delta, outcome,
            confirmed ? ComparisonConfidence.Confirmed : ComparisonConfidence.Preliminary,
            limited, warnings, outcome == ComparisonOutcome.Regressed, kind, units[0], b.Count, a.Count, excluded, ignored);
    }

    public static ComparisonText Describe(ComparisonResult r)
    {
        ArgumentNullException.ThrowIfNull(r);
        if (r.Outcome == ComparisonOutcome.NotEnoughData)
            return new ComparisonText(Keys.NotEnoughData, [N(r.BeforeCount), N(r.AfterCount)]);

        var key = r.Outcome switch
        {
            ComparisonOutcome.Improved => Keys.Improved,
            ComparisonOutcome.Regressed => Keys.Regressed,
            _ => Keys.NoMeasurableChange,
        };
        // Args: before median, after median, unit, after sample count, larger spread, confidence/kind tokens, limited-baseline flag.
        return new ComparisonText(key,
        [
            Num(r.BeforeMedian!.Value), Num(r.AfterMedian!.Value), r.Unit ?? "", N(r.AfterCount),
            Num(Math.Max(r.BeforeSpread!.Value, r.AfterSpread!.Value)),
            r.Confidence == ComparisonConfidence.Confirmed ? "confirmed" : "preliminary",
            r.Kind == MeasurementKind.Measured ? "measured" : "estimated",
            r.LimitedBaseline ? "true" : "false",
        ]);
    }

    // Non-finite values are counted as ignored first, so a non-finite servicing sample is not double counted.
    private static List<ComparisonSample> Usable(IReadOnlyList<ComparisonSample> series, ref int ignored, ref int excluded)
    {
        var usable = new List<ComparisonSample>(series.Count);
        foreach (var s in series)
        {
            if (!double.IsFinite(s.Value)) ignored++;
            else if (s.Conditions is { UpdateServicingDuringBoot: true }) excluded++;
            else usable.Add(s);
        }
        return usable.OrderBy(s => s.At).ToList(); // stable: equal timestamps keep input order
    }

    private static MeasurementConditions? Representative(List<ComparisonSample> sortedUsable)
    {
        for (var i = sortedUsable.Count - 1; i >= 0; i--)
            if (sortedUsable[i].Conditions is { } c) return c;
        return null;
    }

    private static string N(int n) => n.ToString(CultureInfo.InvariantCulture);

    // v0 assumption: one decimal is the finest precision worth showing for boot-time-like metrics.
    private static string Num(double v) => Math.Round(v, 1, MidpointRounding.AwayFromZero).ToString("0.#", CultureInfo.InvariantCulture);
}
