namespace Revifox.Core;

/// <summary>Zero value is the quietest one. Findings sort by severity descending.</summary>
public enum FindingSeverity { Info, Notice, Warning }

public enum FindingKind { StartupLoad, InstalledApps, FreeSpace, DiskLatency, MemoryPressure, BootTime, HardwareLimit, StepChange, ManagedPc, DataGap }

/// <summary>Spec section 6: measured and estimated are never mixed. ObservedCount = a plain count (startup items, apps) or an observed fact such as "this PC is managed".</summary>
public enum EvidenceBasis { Measured, Estimated, ObservedCount }

/// <summary>Zero value is the safe one: default never reads as "do something".</summary>
public enum FindingActionability { DiagnosisOnly, Actionable, HardwareAdvice }

/// <summary>One number or one key-like text with an optional unit. Never a name of an app, startup item, account or PC.</summary>
public sealed record FindingFact(string Key, double? Number = null, string? Text = null, string? Unit = null)
{
    public static FindingFact Num(string key, double value, string? unit = null) => new(key, value, null, unit);
    public static FindingFact Tag(string key, string text) => new(key, null, text, null);
}

/// <param name="Id">Stable and deterministic (the "Keep as is" suppression key): it never contains a number, severity or name.</param>
/// <param name="MetricItCanMove">A <see cref="HealthScoreKind"/> name this finding's remedy could improve, else null.</param>
/// <param name="EstimatedGain">Only when an evidence-based estimate exists (points of the metric's sub-score); never a promise.</param>
/// <param name="Label">Hardware evidence label, carried verbatim from the hardware finding it came from.</param>
/// <param name="Cause">Attribution label of a step change, carried verbatim (Confirmed/Suspected/Unknown), never upgraded.</param>
/// <param name="PolicyControlled">True when the PC is managed and the setting may belong to the organisation: the finding is then diagnosis-only.</param>
public sealed record Finding(
    string Id,
    FindingKind Kind,
    FindingSeverity Severity,
    EvidenceBasis Basis,
    IReadOnlyList<string> EvidenceKeys,
    IReadOnlyList<FindingFact> Facts,
    string? MetricItCanMove,
    FindingActionability Actionability,
    double? EstimatedGain,
    bool Suppressed,
    EvidenceLabel? Label = null,
    CauseLabel? Cause = null,
    bool PolicyControlled = false);

/// <summary>
/// Everything the engine reads. Every field is optional: null means "not available" (never "healthy").
/// Counts only: no startup item or app NAME ever enters the engine.
/// <see cref="Health"/> is read-only here; hardware advice never reaches the score.
/// <see cref="StepChange"/> is the latest comparable BOOT-TIME step change; <see cref="Attribution"/> is its attribution (null = Unknown).
/// <see cref="Suppressions"/> = ids the user chose "Keep as is" for.
/// </summary>
public sealed record FindingsInput(
    HealthScoreResult? Health = null,
    int? StartupItemCount = null,
    int? InstalledAppCount = null,
    double? SystemDriveFreePercent = null,
    double? SystemDriveLatencyMs = null,
    MemoryPressureResult? Memory = null,
    HealthScoreStorageClass? StorageClass = null,
    HealthScoreRamClass? RamClass = null,
    HardwareFinding? Cpu = null,
    DiskFinding? Disk = null,
    GpuFinding? Gpu = null,
    IReadOnlyList<StorageHealth>? Drives = null,
    BatteryHealth? Battery = null,
    ManagedPcAssessment? Managed = null,
    StepChange? StepChange = null,
    AttributionResult? Attribution = null,
    IEnumerable<string>? Suppressions = null);

/// <summary>Keys (not UI text) for the numbers the findings carry.</summary>
public static class FindingsKeys
{
    public const string StartupCount = "startup.count";
    public const string AppCount = "apps.count";
    public const string FreePercent = "storage.freePercent";
    public const string LatencyMs = "storage.latencyMs";
    public const string CommitRatio = "memory.commitRatio";
    public const string BootSeconds = "boot.seconds";
    public const string BootStepChange = "boot.stepChange";
    public const string BootCause = "boot.cause";
    public const string DriveWear = "drive.wearPercentUsed";
    public const string BatteryWear = "battery.wearPercent";
    public const string ManagedState = "managed.state";
}

/// <summary>Thresholds of the findings engine. All are assumptions to calibrate on the test fleet.</summary>
public static class FindingsBaselines
{
    // v0 assumption: calibrate on the test fleet. Expected startup items per hardware class: a slow HDD tolerates fewer; unknown class uses the SATA SSD value.
    public const int StartupBaselineHdd = 8, StartupBaselineSataSsd = 12, StartupBaselineNvme = 15, StartupBaselineUnknown = 12;
    // v0 assumption: at or above twice the baseline is a Warning instead of a Notice.
    public const double StartupWarningMultiple = 2;
    // v0 assumption: calibrate on the test fleet. More installed apps than this is worth a note, never a problem (informational only).
    public const int InstalledAppsNotable = 150;
    // v0 assumption: calibrate on the test fleet. Battery wear (percent of design capacity lost): Notice from 40, Warning from 60.
    public const double BatteryWearNoticePercent = 40, BatteryWearWarningPercent = 60;
    // v0 assumption: calibrate on the test fleet. Drive wear (percent of rated endurance used) at or above this is worth a note.
    public const int DriveWearNoticePercent = 80;
    // v0 assumption: free space below 10% is a Warning (spec section 22: 10-15% caution, below 10% poor).
    public const double FreeSpaceWarningPercent = 10;
    // v0 assumption: the smallest RAM class counts as "low RAM" for hardware advice.
    public const HealthScoreRamClass LowRamClass = HealthScoreRamClass.UpTo4Gb;

    public static int StartupBaseline(HealthScoreStorageClass? storage) => storage switch
    {
        HealthScoreStorageClass.Hdd => StartupBaselineHdd,
        HealthScoreStorageClass.SataSsd => StartupBaselineSataSsd,
        HealthScoreStorageClass.Nvme => StartupBaselineNvme,
        _ => StartupBaselineUnknown,
    };
}
