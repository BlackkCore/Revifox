namespace Revifox.Core;

/// <summary>
/// One measured metric. <see cref="Spread"/> is its measured variation in the metric's own unit (half-range or IQR of the samples); it is also the dead-band width.
/// <see cref="Previous"/> is the metric value behind the last published score, i.e. the <see cref="HealthSubScore.MetricValue"/> of the last result (feed that back, not the raw observation).
/// Dead band: if 0 &lt; |Value - Previous| &lt;= Spread the previous sub-score is kept, unless Value itself is inside the healthy band: a current value inside the healthy band ALWAYS scores 100.
/// Not finite, negative, <c>Samples &lt; 1</c> or a negative spread: the metric is ignored (treated as missing).
/// </summary>
public sealed record HealthScoreMetric(double Value, int Samples, double Spread = 0, double? Previous = null);

/// <summary>Event counts over the last 30 days; <see cref="DaysObserved"/> is how many of those days the logs cover. Negative counts or fewer than 1 day: ignored.</summary>
public sealed record HealthScoreStabilityInput(int AppCrashes, int BlueScreens, int UnexpectedShutdowns, int DaysObserved);

/// <summary>
/// Measured inputs only: hardware age, CPU model and "problems fixed" are deliberately not here, and hardware advice never reaches the score.
/// <see cref="Storage"/> and <see cref="Ram"/> only choose the healthy bands. <c>null</c> means "unknown" (eMMC, virtual or unreadable drive; RAM size not read): never a guessed class.
/// Unknown storage class: Boot, Responsiveness and the disk-latency part of Storage are missing (excluded, not scored against a guessed band); the free-space part of Storage still scores.
/// Unknown RAM class: Memory pressure is missing. An undefined enum value (a bad cast) throws <see cref="ArgumentOutOfRangeException"/>.
/// </summary>
public sealed record HealthScoreInput(
    HealthScoreStorageClass? Storage,
    HealthScoreRamClass? Ram,
    HealthScoreMetric? ResponsivenessMs = null,
    HealthScoreMetric? BootSeconds = null,
    HealthScoreMetric? MemoryCommitRatio = null,
    HealthScoreMetric? SystemDriveFreePercent = null,
    HealthScoreMetric? DiskLatencyMs = null,
    HealthScoreStabilityInput? Stability = null,
    HealthScoreMetric? BackgroundCpuPercent = null);

/// <param name="Score">0-100, null when this sub-score could not be measured.</param>
/// <param name="Contribution">Weight * Score / available weight: the points this sub-score adds to the overall (0 when missing). Contributions sum to the overall before its rounding.</param>
/// <param name="MetricValue">The metric value the published score is BASED ON: the held <c>Previous</c> when <paramref name="HeldByDeadBand"/>, else the observed value
/// (for Storage the limiting component: free % or latency; for Stability the penalty points). Feed this back as the next <c>Previous</c> so slow creep cannot defeat the dead band.</param>
/// <param name="ObservedValue">The current measurement (equals <paramref name="MetricValue"/> unless the score was held).</param>
/// <param name="HeldByDeadBand">True only when the score was actually held: the value differs from <c>Previous</c> by no more than its variation and is not inside the healthy band
/// (for Storage: only when the limiting component was held). Nothing moved (Value == Previous) is not "held".</param>
public sealed record HealthSubScore(
    HealthScoreKind Kind,
    int? Score,
    int Weight,
    HealthScoreConfidence? Confidence,
    double Contribution,
    double? MetricValue,
    double? ObservedValue,
    double? BandHealthy,
    double? BandPoor,
    double Uncertainty,
    bool HeldByDeadBand);

/// <param name="Overall">0-100; null when fewer than 4 of 6 sub-scores are available.</param>
/// <param name="BasedOn">Number of available sub-scores ("based on N of 6").</param>
/// <param name="Uncertainty">+/- points on the overall; null when there is no overall. It does not inflate for 4 of 6 sub-scores: the "based on N of 6" label is the signal.</param>
public sealed record HealthScoreResult(
    int? Overall,
    int BasedOn,
    bool NotEnoughMeasurements,
    IReadOnlyList<HealthSubScore> SubScores,
    double? Uncertainty,
    string Version);
