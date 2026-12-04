using System.Globalization;

namespace Revifox.Core;

public enum ProbeKind { Start, File, Window }

/// <summary>One probe run: its time in ms; the file probe also reports the 95th-percentile read latency of its run.</summary>
public sealed record ProbeReading(double Ms, double? ReadP95Ms);

/// <summary>A probe's runs after the warm-up: median, spread (half-range or IQR, see <see cref="Stats.Spread"/>) and how many runs were valid.</summary>
public sealed record ProbeSummary(double Median, double Spread, int Samples);

/// <summary>
/// The responsiveness index v0 (spec section 22): the sum of the three probe medians (start, window, file) in ms, shown relative to the healthy band of the PC's storage class.
/// The band itself is <see cref="HealthScoreBands"/> (one place for every band number); this type only adds the probe protocol and the combination rule.
/// </summary>
public sealed record ResponsivenessIndexResult(double TotalMs, double SpreadMs, int Samples, double? RelativeToHealthy, int? Score);

public static class ResponsivenessIndex
{
    // v0 assumption: spec section 22 asks for the median of 5 runs after 1 discarded warm-up; at least 3 valid runs are needed, fewer is "missing", never an estimate.
    public const int WarmupRuns = 1, MeasuredRuns = 5, MinValidRuns = 3;

    public static string Argument(ProbeKind kind) => kind switch
    {
        ProbeKind.Start => "start",
        ProbeKind.File => "file",
        ProbeKind.Window => "window",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    /// <summary>
    /// Parses a probe's single output line <c>ms=12.345</c> or <c>ms=12.345 p95ms=0.321</c> (invariant culture). Anything else, including <c>error=...</c>, other keys,
    /// non-finite or negative numbers, or a missing <c>ms</c>: null (a failed run is never a number).
    /// </summary>
    public static ProbeReading? ParseReading(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        double? ms = null, p95 = null;
        foreach (var token in output.Split([' ', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = token.IndexOf('=');
            if (eq <= 0) return null;
            if (!double.TryParse(token.AsSpan(eq + 1), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) || !double.IsFinite(v) || v < 0) return null;
            switch (token[..eq])
            {
                case "ms" when ms is null: ms = v; break;
                case "p95ms" when p95 is null: p95 = v; break;
                default: return null;
            }
        }
        return ms is { } m ? new ProbeReading(m, p95) : null;
    }

    /// <summary>Median and spread of the valid runs (the warm-up already dropped by the caller); null when fewer than <see cref="MinValidRuns"/>.</summary>
    public static ProbeSummary? Summarize(IReadOnlyList<double> validRuns) =>
        validRuns.Count >= MinValidRuns && Stats.Median(validRuns) is { } median
            ? new ProbeSummary(median, Stats.Spread(validRuns) ?? 0, validRuns.Count)
            : null;

    /// <summary>
    /// Sum of the three medians. The spread is the SUM of the three spreads (conservative: the probes are independent and a smaller combined spread would claim more precision than measured);
    /// samples is the smallest of the three. <paramref name="storage"/> null (unknown class): the total is still reported, but there is no relative figure and no score.
    /// </summary>
    public static ResponsivenessIndexResult Combine(ProbeSummary start, ProbeSummary window, ProbeSummary file, HealthScoreStorageClass? storage)
    {
        var total = start.Median + window.Median + file.Median;
        var spread = start.Spread + window.Spread + file.Spread;
        var samples = Math.Min(start.Samples, Math.Min(window.Samples, file.Samples));
        if (storage is not { } s) return new ResponsivenessIndexResult(total, spread, samples, null, null);
        var band = HealthScoreBands.ForStorage(s).Responsiveness;
        return new ResponsivenessIndexResult(total, spread, samples, total / band.Healthy, (int)Math.Round(band.Score(total), MidpointRounding.AwayFromZero)); // same rule as HealthScoreCalculator.Round
    }
}
