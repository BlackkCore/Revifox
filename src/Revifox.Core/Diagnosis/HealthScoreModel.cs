namespace Revifox.Core;

public enum HealthScoreKind { Responsiveness, Boot, MemoryPressure, Storage, Stability, BackgroundLoad }

public enum HealthScoreConfidence { Low, Medium, High }

/// <summary>Version, weights and thresholds of the v0 health score (spec section 22). Same data + same version = same score.</summary>
public static class HealthScoreModel
{
    public const string Version = "v0";
    public const int SubScoreCount = 6;
    /// <summary>Fewer available sub-scores than this: no overall score, only the sub-scores and a "not enough measurements yet" flag.</summary>
    public const int MinimumSubScores = 4;

    public const int ResponsivenessWeight = 25, BootWeight = 20, MemoryPressureWeight = 20, StorageWeight = 15, StabilityWeight = 15, BackgroundLoadWeight = 5;

    public static int WeightOf(HealthScoreKind kind) => kind switch
    {
        HealthScoreKind.Responsiveness => ResponsivenessWeight,
        HealthScoreKind.Boot => BootWeight,
        HealthScoreKind.MemoryPressure => MemoryPressureWeight,
        HealthScoreKind.Storage => StorageWeight,
        HealthScoreKind.Stability => StabilityWeight,
        HealthScoreKind.BackgroundLoad => BackgroundLoadWeight,
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    // Stability penalty points per event in the last 30 days. Count a blue screen once: do not also count its Kernel-Power unexpected shutdown.
    // v0 assumption: calibrate on the test fleet. One blue screen alone scores 76, three score 0.
    public const double AppCrashPenalty = 1, UnexpectedShutdownPenalty = 4, BlueScreenPenalty = 8;

    // Confidence from sample count and relative spread (spread / value).
    // v0 assumption: calibrate on the test fleet. High: >= 5 samples and spread <= 15% of the value. Medium: >= 3 samples and spread <= 40%. Otherwise Low.
    public const int HighMinSamples = 5, MediumMinSamples = 3;
    public const double HighMaxRelativeSpread = 0.15, MediumMaxRelativeSpread = 0.40;
    // Stability: days of the 30-day window the event logs actually cover. High >= 21 days, Medium >= 7 days, otherwise Low.
    public const int StabilityHighMinDays = 21, StabilityMediumMinDays = 7;

    // Overall uncertainty (+/- points) is the weight-normalised mean of each sub-score's uncertainty: the larger of the score swing across
    // value +/- spread and a floor by confidence (a single exact-looking sample must not read as certain).
    // v0 assumption: calibrate on the test fleet.
    public const double MediumConfidenceUncertaintyFloor = 3, LowConfidenceUncertaintyFloor = 8;
}
