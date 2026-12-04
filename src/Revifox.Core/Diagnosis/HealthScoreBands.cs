namespace Revifox.Core;

public enum HealthScoreStorageClass { Hdd, SataSsd, Nvme }

/// <summary>RAM size class; edges are on the installed size the OS reports (a "4 GB" PC reports about 3.9 GB), see <see cref="HealthScoreHardware.RamClassFromGigabytes"/>.</summary>
public enum HealthScoreRamClass { UpTo4Gb, Gb8, Gb16, Gb32Plus }

public static class HealthScoreHardware
{
    // v0 assumption: calibrate on the test fleet. Class edges sit midway between the usual retail sizes (4 | 6 | 8 | 12 | 16 | 24 | 32).
    public const double UpTo4GbBelow = 6;
    public const double Gb8Below = 12;
    public const double Gb16Below = 24;

    public static HealthScoreRamClass RamClassFromGigabytes(double gigabytes)
    {
        if (!double.IsFinite(gigabytes) || gigabytes <= 0) throw new ArgumentOutOfRangeException(nameof(gigabytes));
        return gigabytes < UpTo4GbBelow ? HealthScoreRamClass.UpTo4Gb
            : gigabytes < Gb8Below ? HealthScoreRamClass.Gb8
            : gigabytes < Gb16Below ? HealthScoreRamClass.Gb16
            : HealthScoreRamClass.Gb32Plus;
    }
}

/// <summary>
/// One metric's band. Healthy side: anywhere from the healthy edge outwards scores 100; the score falls linearly to 0 at the poor edge.
/// Works for lower-is-better (Healthy &lt; Poor) and higher-is-better (Healthy &gt; Poor) metrics.
/// </summary>
public readonly record struct HealthBand(double Healthy, double Poor)
{
    public double Score(double value) => Math.Clamp((Poor - value) / (Poor - Healthy) * 100, 0, 100);
}

/// <summary>
/// Every band number of the v0 health score, in one place (spec section 22). All values are assumptions to calibrate on the test fleet.
/// Per hardware class: storage class drives boot, responsiveness and disk latency; RAM class drives memory pressure.
/// </summary>
public sealed record HealthScoreBands(
    HealthBand ResponsivenessMs,
    HealthBand BootSeconds,
    HealthBand MemoryCommitRatio,
    HealthBand FreeSpacePercent,
    HealthBand DiskLatencyMs,
    HealthBand BackgroundCpuPercent,
    HealthBand StabilityPenalty)
{
    public static class Hdd
    {
        // v0 assumption: calibrate on the test fleet (median boot to settled desktop, seconds).
        public const double BootHealthy = 60, BootPoor = 150;
        // v0 assumption: calibrate on the test fleet (sum of the three probe medians, ms).
        public const double ResponsivenessHealthy = 1500, ResponsivenessPoor = 6000;
        // v0 assumption: calibrate on the test fleet (95th-percentile read latency, ms).
        public const double LatencyHealthy = 25, LatencyPoor = 100;
    }

    public static class SataSsd
    {
        // v0 assumption: calibrate on the test fleet.
        public const double BootHealthy = 35, BootPoor = 80;
        // v0 assumption: calibrate on the test fleet.
        public const double ResponsivenessHealthy = 600, ResponsivenessPoor = 2500;
        // v0 assumption: calibrate on the test fleet.
        public const double LatencyHealthy = 5, LatencyPoor = 30;
    }

    public static class Nvme
    {
        // v0 assumption: calibrate on the test fleet.
        public const double BootHealthy = 25, BootPoor = 45;
        // v0 assumption: calibrate on the test fleet.
        public const double ResponsivenessHealthy = 400, ResponsivenessPoor = 1500;
        // v0 assumption: calibrate on the test fleet.
        public const double LatencyHealthy = 2, LatencyPoor = 15;
    }

    // Memory pressure bands (spec sections 22 and 15). The metric is commit / commit LIMIT (what the OS reports), NOT commit versus physical RAM; hard faults per second
    // and paging activity are NOT inputs yet. Smaller RAM is stricter: the same ratio is assumed to mean real paging on a small PC and slack on a big one.
    // owner-review: v0 therefore scores a small-RAM PC lower than a big-RAM PC at the same commit ratio. Spec section 15 leaves the exact formula to the builder
    // within the section 6 rules; decide whether this class strictness stays once hard faults / paging are measured.
    public static class Ram4
    {
        // v0 assumption: calibrate on the test fleet.
        public const double CommitHealthy = 0.70, CommitPoor = 0.90;
    }

    public static class Ram8
    {
        // v0 assumption: calibrate on the test fleet.
        public const double CommitHealthy = 0.75, CommitPoor = 0.92;
    }

    public static class Ram16
    {
        // v0 assumption: calibrate on the test fleet.
        public const double CommitHealthy = 0.80, CommitPoor = 0.95;
    }

    public static class Ram32
    {
        // v0 assumption: calibrate on the test fleet (the dev PC idles near 80%).
        public const double CommitHealthy = 0.85, CommitPoor = 0.97;
    }

    // Same for every hardware class.
    // Spec section 22: >= 15% free healthy, 10-15% caution, < 10% poor; the score falls linearly to 0 at the poor edge, so 10% free scores 0.
    // Matches FindingsBaselines.FreeSpaceWarningPercent (a Warning finding below 10% goes with a 0 storage score).
    public const double FreeSpaceHealthyPercent = 15, FreeSpacePoorPercent = 10;
    // v0 assumption: calibrate on the test fleet (idle background CPU, percent of total CPU).
    public const double BackgroundCpuHealthyPercent = 3, BackgroundCpuPoorPercent = 15;
    // v0 assumption: calibrate on the test fleet (stability penalty points, see HealthScoreModel weights).
    public const double StabilityHealthyPenalty = 3, StabilityPoorPenalty = 24;

    /// <summary>Boot, responsiveness and disk-latency bands of one storage class. Throws for an undefined enum value.</summary>
    public static (HealthBand Boot, HealthBand Responsiveness, HealthBand Latency) ForStorage(HealthScoreStorageClass storage) => storage switch
    {
        HealthScoreStorageClass.Hdd => (new(Hdd.BootHealthy, Hdd.BootPoor), new(Hdd.ResponsivenessHealthy, Hdd.ResponsivenessPoor), new(Hdd.LatencyHealthy, Hdd.LatencyPoor)),
        HealthScoreStorageClass.SataSsd => (new(SataSsd.BootHealthy, SataSsd.BootPoor), new(SataSsd.ResponsivenessHealthy, SataSsd.ResponsivenessPoor), new(SataSsd.LatencyHealthy, SataSsd.LatencyPoor)),
        HealthScoreStorageClass.Nvme => (new(Nvme.BootHealthy, Nvme.BootPoor), new(Nvme.ResponsivenessHealthy, Nvme.ResponsivenessPoor), new(Nvme.LatencyHealthy, Nvme.LatencyPoor)),
        _ => throw new ArgumentOutOfRangeException(nameof(storage)),
    };

    /// <summary>Memory-pressure band of one RAM class. Throws for an undefined enum value.</summary>
    public static HealthBand ForRam(HealthScoreRamClass ram) => ram switch
    {
        HealthScoreRamClass.UpTo4Gb => new(Ram4.CommitHealthy, Ram4.CommitPoor),
        HealthScoreRamClass.Gb8 => new(Ram8.CommitHealthy, Ram8.CommitPoor),
        HealthScoreRamClass.Gb16 => new(Ram16.CommitHealthy, Ram16.CommitPoor),
        HealthScoreRamClass.Gb32Plus => new(Ram32.CommitHealthy, Ram32.CommitPoor),
        _ => throw new ArgumentOutOfRangeException(nameof(ram)),
    };

    public static HealthBand FreeSpace => new(FreeSpaceHealthyPercent, FreeSpacePoorPercent);
    public static HealthBand BackgroundCpu => new(BackgroundCpuHealthyPercent, BackgroundCpuPoorPercent);
    public static HealthBand Stability => new(StabilityHealthyPenalty, StabilityPoorPenalty);

    public static HealthScoreBands For(HealthScoreStorageClass storage, HealthScoreRamClass ram)
    {
        var (boot, responsiveness, latency) = ForStorage(storage);
        return new HealthScoreBands(responsiveness, boot, ForRam(ram), FreeSpace, latency, BackgroundCpu, Stability);
    }
}
