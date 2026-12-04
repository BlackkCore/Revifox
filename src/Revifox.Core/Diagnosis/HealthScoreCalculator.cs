namespace Revifox.Core;

/// <summary>Pure, deterministic v0 health score (spec section 22). No reflection, no Windows calls.</summary>
public static class HealthScoreCalculator
{
    private readonly record struct Part(double Score, double Uncertainty, HealthScoreConfidence Confidence, double MetricValue, double ObservedValue, HealthBand Band, bool Held);

    public static HealthScoreResult Compute(HealthScoreInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        // An unknown (null) class means the class-dependent sub-scores are missing, never scored against a guessed band. An undefined enum value throws here.
        (HealthBand Boot, HealthBand Responsiveness, HealthBand Latency)? storageBands = input.Storage is { } sc ? HealthScoreBands.ForStorage(sc) : null;
        HealthBand? ramBand = input.Ram is { } rc ? HealthScoreBands.ForRam(rc) : null;

        var parts = new Dictionary<HealthScoreKind, Part?>
        {
            [HealthScoreKind.Responsiveness] = FromMetric(input.ResponsivenessMs, storageBands?.Responsiveness),
            [HealthScoreKind.Boot] = FromMetric(input.BootSeconds, storageBands?.Boot),
            [HealthScoreKind.MemoryPressure] = FromMetric(input.MemoryCommitRatio, ramBand),
            [HealthScoreKind.Storage] = Storage(input, storageBands?.Latency),
            [HealthScoreKind.Stability] = Stability(input.Stability, HealthScoreBands.Stability),
            [HealthScoreKind.BackgroundLoad] = FromMetric(input.BackgroundCpuPercent, HealthScoreBands.BackgroundCpu),
        };

        // Sub-scores are rounded first so the displayed scores, contributions and overall agree with each other.
        var rounded = parts.ToDictionary(p => p.Key, p => p.Value is { } v ? (int?)Round(v.Score) : null);
        var kinds = Enum.GetValues<HealthScoreKind>();
        var availableWeight = kinds.Where(k => rounded[k] is not null).Sum(HealthScoreModel.WeightOf);
        var basedOn = kinds.Count(k => rounded[k] is not null);

        var subs = new List<HealthSubScore>(kinds.Length);
        double contributionSum = 0, uncertaintySum = 0;
        foreach (var k in kinds)
        {
            var w = HealthScoreModel.WeightOf(k);
            if (parts[k] is not { } p)
            {
                subs.Add(new HealthSubScore(k, null, w, null, 0, null, null, null, null, 0, false));
                continue;
            }
            var contribution = w * rounded[k]!.Value / (double)availableWeight;
            var uncertainty = Math.Max(p.Uncertainty, Floor(p.Confidence));
            contributionSum += contribution;
            uncertaintySum += w * uncertainty / availableWeight;
            subs.Add(new HealthSubScore(k, rounded[k], w, p.Confidence, contribution, p.MetricValue, p.ObservedValue, p.Band.Healthy, p.Band.Poor, uncertainty, p.Held));
        }

        var enough = basedOn >= HealthScoreModel.MinimumSubScores;
        return new HealthScoreResult(
            enough ? Round(contributionSum) : null,
            basedOn,
            !enough,
            subs,
            enough ? Math.Round(uncertaintySum, 1, MidpointRounding.AwayFromZero) : null,
            HealthScoreModel.Version);
    }

    /// <summary><see cref="MidpointRounding.AwayFromZero"/> (62.5 shows as 63), never banker's rounding, so displayed scores follow the usual reading.</summary>
    private static int Round(double x) => (int)Math.Round(x, MidpointRounding.AwayFromZero);

    private static bool Valid(double x) => double.IsFinite(x) && x >= 0;

    private static double Floor(HealthScoreConfidence c) => c switch
    {
        HealthScoreConfidence.Low => HealthScoreModel.LowConfidenceUncertaintyFloor,
        HealthScoreConfidence.Medium => HealthScoreModel.MediumConfidenceUncertaintyFloor,
        _ => 0,
    };

    private static HealthScoreConfidence ConfidenceOf(int samples, double spread, double value)
    {
        var relative = spread <= 0 ? 0 : value <= 0 ? double.PositiveInfinity : spread / value;
        if (samples >= HealthScoreModel.HighMinSamples && relative <= HealthScoreModel.HighMaxRelativeSpread) return HealthScoreConfidence.High;
        if (samples >= HealthScoreModel.MediumMinSamples && relative <= HealthScoreModel.MediumMaxRelativeSpread) return HealthScoreConfidence.Medium;
        return HealthScoreConfidence.Low;
    }

    private static HealthScoreConfidence Lowest(HealthScoreConfidence a, HealthScoreConfidence b) => (HealthScoreConfidence)Math.Min((int)a, (int)b);

    /// <summary>
    /// Precedence: (1) a current value inside the healthy band (score 100) ALWAYS scores 100; (2) otherwise the dead band holds the previous value
    /// when the value moved (it differs from <c>Previous</c>) by no more than its spread; (3) otherwise the current value scores.
    /// A held part is based on the previous value: <c>MetricValue</c> is the held <c>Previous</c>, <c>ObservedValue</c> is the current measurement.
    /// Uncertainty is not inflated when fewer sub-scores are available (4 of 6): the "based on N of 6" label is the signal.
    /// </summary>
    /// <param name="band">Null when the hardware class is unknown: the metric is missing, never scored against a guessed band.</param>
    /// <param name="exactReading">A direct reading with no sampling noise (free space): always High confidence.</param>
    private static Part? FromMetric(HealthScoreMetric? m, HealthBand? band, bool exactReading = false)
    {
        if (band is not { } b || m is null || !Valid(m.Value) || m.Samples < 1 || !Valid(m.Spread)) return null;
        var held = IsHeld(m, b);
        var basis = held ? m.Previous!.Value : m.Value;
        var swing = Math.Abs(b.Score(m.Value - m.Spread) - b.Score(m.Value + m.Spread)) / 2;
        var confidence = exactReading ? HealthScoreConfidence.High : ConfidenceOf(m.Samples, m.Spread, m.Value);
        return new Part(b.Score(basis), swing, confidence, basis, m.Value, b, held);
    }

    private static bool IsHeld(HealthScoreMetric m, HealthBand b) =>
        m.Previous is { } prev && Valid(prev) && m.Value != prev && Math.Abs(m.Value - prev) <= m.Spread && b.Score(m.Value) < 100;

    /// <summary>
    /// The metric value a published score of this metric is based on (the held <c>Previous</c> or the value itself); null when the metric is ignored.
    /// Store it per scan and feed it back as the next scan's <see cref="HealthScoreMetric.Previous"/> so slow creep cannot defeat the dead band.
    /// </summary>
    public static double? BasisOf(HealthScoreMetric? m, HealthBand? band)
    {
        if (band is not { } b || m is null || !Valid(m.Value) || m.Samples < 1 || !Valid(m.Spread)) return null;
        return IsHeld(m, b) ? m.Previous!.Value : m.Value;
    }

    // Storage = the worse of the free-space score and the disk-latency score: a nearly full drive or a slow drive is each a storage problem,
    // and averaging would let one hide the other. The limiting metric is reported (free space wins ties) and it alone decides Held.
    // With only one input present, confidence is capped at Medium because half of the storage evidence is missing.
    // Free space is class-independent; latency needs the storage class (latencyBand is null when it is unknown).
    private static Part? Storage(HealthScoreInput input, HealthBand? latencyBand)
    {
        var free = input.SystemDriveFreePercent is { Value: <= 100 } ? FromMetric(input.SystemDriveFreePercent, HealthScoreBands.FreeSpace, exactReading: true) : null;
        var latency = FromMetric(input.DiskLatencyMs, latencyBand);
        if (free is not { } f) return latency is { } l0 ? l0 with { Confidence = Lowest(l0.Confidence, HealthScoreConfidence.Medium) } : null;
        if (latency is not { } l) return f with { Confidence = Lowest(f.Confidence, HealthScoreConfidence.Medium) };
        var limiting = l.Score < f.Score ? l : f;
        return limiting with { Confidence = Lowest(f.Confidence, l.Confidence) };
    }

    private static Part? Stability(HealthScoreStabilityInput? s, HealthBand band)
    {
        if (s is null || s.AppCrashes < 0 || s.BlueScreens < 0 || s.UnexpectedShutdowns < 0 || s.DaysObserved < 1) return null;
        var penalty = s.AppCrashes * HealthScoreModel.AppCrashPenalty
            + s.UnexpectedShutdowns * HealthScoreModel.UnexpectedShutdownPenalty
            + s.BlueScreens * HealthScoreModel.BlueScreenPenalty;
        var confidence = s.DaysObserved >= HealthScoreModel.StabilityHighMinDays ? HealthScoreConfidence.High
            : s.DaysObserved >= HealthScoreModel.StabilityMediumMinDays ? HealthScoreConfidence.Medium
            : HealthScoreConfidence.Low;
        // Event counts are exact, so there is no spread and no dead band: equal counts already give equal scores.
        return new Part(band.Score(penalty), 0, confidence, penalty, penalty, band, false);
    }
}
