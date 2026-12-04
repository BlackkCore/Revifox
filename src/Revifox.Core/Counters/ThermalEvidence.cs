namespace Revifox.Core;

/// <summary>Ordered by strength; a higher value is stronger evidence.</summary>
public enum ThermalEvidenceLevel { NoEvidence, ThrottleReasonReported, PassiveLimitActive }

/// <param name="TemperatureInformative">False when the temperature is missing, a single sample, or never varies (stuck sensor).</param>
public sealed record ThermalAssessment(ThermalEvidenceLevel Level, bool TemperatureInformative);

/// <summary>
/// Spec section 20: missing evidence downgrades a label, never upgrades it. The gate test found a thermal-zone temperature that read a
/// constant 27.9 C: a reading that never varies counts as no evidence. Only the passive-limit and throttle-reason counters can prove
/// thermal throttling; a plausible-looking temperature alone never does.
/// </summary>
public static class ThermalEvidence
{
    // v0 assumption: a single sample below 100% passive limit is enough to call the limit active; no minimum duration or sample count yet. Calibrate on the test fleet.
    public const double PassiveLimitActiveBelowPercent = 100;

    /// <summary>
    /// Kelvin to degrees Celsius. Units, probed on the 26H2 dev PC: the plain <c>Temperature</c> counter reads whole kelvin (301 = 27.9 C) and
    /// <c>High Precision Temperature</c> reads tenths of a kelvin (3010 = 27.9 C, divide by 10 first). Neither path is used for evidence yet.
    /// </summary>
    public static double KelvinToCelsius(double kelvin) => kelvin - 273.15;

    /// <summary>
    /// Assesses ONE thermal zone: the three series must all belong to the same zone. Never pass values merged across zones
    /// (two constant zones at different values would look like a varying temperature); use <see cref="AssessZones"/> for a <c>(*)</c> sample.
    /// </summary>
    public static ThermalAssessment Assess(CounterSeries temperature, CounterSeries passiveLimit, CounterSeries throttleReasons)
    {
        var level = ThermalEvidenceLevel.NoEvidence;
        if (FiniteValues(throttleReasons).Any(v => v != 0)) level = ThermalEvidenceLevel.ThrottleReasonReported;
        if (FiniteValues(passiveLimit).Any(v => v < PassiveLimitActiveBelowPercent)) level = ThermalEvidenceLevel.PassiveLimitActive;
        return new ThermalAssessment(level, IsInformativeTemperature(temperature));
    }

    /// <summary>At least two finite samples that are not all equal. Constant at any value (27.9 or 95) is not informative.</summary>
    public static bool IsInformativeTemperature(CounterSeries temperature)
    {
        var v = FiniteValues(temperature).ToArray();
        return v.Length >= 2 && v.Max() > v.Min();
    }

    /// <summary>
    /// Assesses every thermal zone separately (series matched by the instance name in their path) and returns the strongest level;
    /// the temperature is informative if any zone's is. A zone missing a series is assessed with that series as not available.
    /// </summary>
    public static ThermalAssessment AssessZones(IReadOnlyList<CounterSeries> temperatures, IReadOnlyList<CounterSeries> passiveLimits, IReadOnlyList<CounterSeries> throttleReasons)
    {
        var zones = temperatures.Concat(passiveLimits).Concat(throttleReasons).Select(s => Instance(s.Path)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var level = ThermalEvidenceLevel.NoEvidence;
        var informative = false;
        foreach (var zone in zones)
        {
            var a = Assess(Find(temperatures, zone), Find(passiveLimits, zone), Find(throttleReasons, zone));
            if (a.Level > level) level = a.Level;
            informative |= a.TemperatureInformative;
        }
        return new ThermalAssessment(level, informative);
    }

    private static CounterSeries Find(IReadOnlyList<CounterSeries> list, string zone)
        => list.FirstOrDefault(s => string.Equals(Instance(s.Path), zone, StringComparison.OrdinalIgnoreCase))
           ?? new CounterSeries(zone, SourceStatus.NotAvailable, []);

    private static string Instance(string path)
    {
        var open = path.IndexOf('(');
        var close = path.LastIndexOf(')');
        return open >= 0 && close > open ? path[(open + 1)..close] : "";
    }

    // Values of a series that is not Ok are never used.
    private static IEnumerable<double> FiniteValues(CounterSeries s)
        => s.Status == SourceStatus.Ok ? s.Values.Where(double.IsFinite) : [];
}
