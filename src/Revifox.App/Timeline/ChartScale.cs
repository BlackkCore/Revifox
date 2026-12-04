namespace Revifox.App.Timeline;

public static class ChartScale
{
    /// <summary>Linear map of <paramref name="value"/> from [min, max] to [outFrom, outTo]; a degenerate range maps to the middle.</summary>
    public static double Map(double value, double min, double max, double outFrom, double outTo) =>
        max <= min ? (outFrom + outTo) / 2 : outFrom + (value - min) / (max - min) * (outTo - outFrom);

    /// <summary>
    /// Y-axis tick labels bottom to top: 0, the middle and the top. The middle tick is dropped when its rounded
    /// label would repeat the one below or above it (small maximum, e.g. 0.5 s would read "1" next to a top of "1").
    /// </summary>
    public static IReadOnlyList<(double Value, string Label)> TickLabels(double yMax, IFormatProvider? provider = null)
    {
        provider ??= System.Globalization.CultureInfo.CurrentCulture;
        var zero = (0.0, 0.0.ToString("0", provider));
        var top = (yMax, yMax.ToString("0", provider));
        var middle = (yMax / 2, (yMax / 2).ToString("0", provider));
        return middle.Item2 == zero.Item2 || middle.Item2 == top.Item2 || zero.Item2 == top.Item2
            ? (zero.Item2 == top.Item2 ? [zero] : [zero, top])
            : [zero, middle, top];
    }
}
