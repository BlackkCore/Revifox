namespace Revifox.Core;

public static class Stats
{
    private const int IqrMinSamples = 5;

    public static double? Median(IReadOnlyList<double> values) =>
        values.Count == 0 ? null : Quantile(Sorted(values), 0.5);

    /// <summary>n = 0: null; n &lt; 5: half-range; n &gt;= 5: interquartile range (Q3 - Q1).</summary>
    public static double? Spread(IReadOnlyList<double> values)
    {
        if (values.Count == 0) return null;
        var s = Sorted(values);
        return s.Length < IqrMinSamples ? (s[^1] - s[0]) / 2 : Quantile(s, 0.75) - Quantile(s, 0.25);
    }

    private static double[] Sorted(IReadOnlyList<double> values)
    {
        var a = new double[values.Count];
        for (var i = 0; i < a.Length; i++) a[i] = values[i];
        Array.Sort(a);
        return a;
    }

    // Linear interpolation between closest ranks, position = p * (n - 1).
    private static double Quantile(double[] sorted, double p)
    {
        var pos = p * (sorted.Length - 1);
        var lo = (int)Math.Floor(pos);
        var hi = (int)Math.Ceiling(pos);
        return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
    }
}
