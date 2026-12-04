namespace Revifox.Core;

public enum StepDirection { Degradation, Improvement }

/// <summary>
/// A sustained shift in the median of comparable boots. <see cref="Time"/> is the first sample after the change, <see cref="LastBeforeTime"/> the last one before it,
/// <see cref="NextAfterTime"/> the sample after <see cref="Time"/> (= <see cref="Time"/> when there is none).
/// </summary>
public sealed record StepChange(
    DateTimeOffset Time, DateTimeOffset LastBeforeTime, DateTimeOffset NextAfterTime, double BeforeMedian, double AfterMedian,
    double Delta, StepDirection Direction, double Strength);

public sealed record StepChangeOptions
{
    // v0 assumption: 5 comparable boots per side is enough for a stable median yet short enough to catch changes within a week or two.
    public const int DefaultWindowSize = 5;
    // v0 assumption: boot-time moves under 3 s are not worth reporting.
    public const double DefaultAbsoluteThresholdSeconds = 3;
    // v0 assumption: and neither are moves under 10% of the preceding median.
    public const double DefaultRelativeThreshold = 0.10;

    public int WindowSize { get; init; } = DefaultWindowSize;
    public double AbsoluteThresholdSeconds { get; init; } = DefaultAbsoluteThresholdSeconds;
    public double RelativeThreshold { get; init; } = DefaultRelativeThreshold;
}

/// <summary>
/// Step changes on the median series of comparable boots (spec §4/§6). For each split index the median of the W samples before is compared with the W after;
/// a candidate must exceed the absolute threshold, the relative one (of the before median) and the larger window spread (normal variation), all strictly.
/// Consecutive same-direction candidates merge into one change: highest strength, then least in-window deviation (the true split has pure windows), then earliest.
/// NaN/�Infinity samples are dropped; negative values are not filtered (the relative test uses |median|).
/// A slow gradual drift never clears the relative threshold per window and is therefore not a step change; a fast one is reported as the step(s) it resembles.
/// </summary>
public static class StepChangeDetector
{
    private readonly record struct Candidate(StepChange Change, double Deviation);

    public static IReadOnlyList<StepChange> Detect(IReadOnlyList<(DateTimeOffset Time, double Value)> series, StepChangeOptions options)
    {
        var w = options.WindowSize;
        ArgumentOutOfRangeException.ThrowIfLessThan(w, 1, nameof(options));
        var s = series.Where(p => double.IsFinite(p.Value)).OrderBy(p => p.Time).ToArray();
        var values = s.Select(p => p.Value).ToArray();
        var result = new List<StepChange>();
        Candidate? best = null;
        var lastIndex = -2;
        for (var i = w; i + w <= values.Length; i++)
        {
            var before = values[(i - w)..i];
            var after = values[i..(i + w)];
            var mb = Stats.Median(before)!.Value;
            var ma = Stats.Median(after)!.Value;
            var spread = Math.Max(Stats.Spread(before)!.Value, Stats.Spread(after)!.Value);
            var delta = ma - mb;
            var abs = Math.Abs(delta);
            if (!(abs > options.AbsoluteThresholdSeconds && abs > options.RelativeThreshold * Math.Abs(mb) && abs > spread))
                continue;
            var change = new StepChange(s[i].Time, s[i - 1].Time, s[Math.Min(i + 1, s.Length - 1)].Time, mb, ma, delta,
                delta > 0 ? StepDirection.Degradation : StepDirection.Improvement,
                abs / Math.Max(spread, options.AbsoluteThresholdSeconds));
            var cand = new Candidate(change, before.Sum(v => Math.Abs(v - mb)) + after.Sum(v => Math.Abs(v - ma)));
            if (best is { } b && i == lastIndex + 1 && b.Change.Direction == change.Direction)
            {
                if (change.Strength > b.Change.Strength || (change.Strength == b.Change.Strength && cand.Deviation < b.Deviation))
                    best = cand;
            }
            else
            {
                if (best is { } done) result.Add(done.Change);
                best = cand;
            }
            lastIndex = i;
        }
        if (best is { } last) result.Add(last.Change);
        return result;
    }
}
