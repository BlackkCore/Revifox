namespace Revifox.Core;

/// <summary>
/// English PDH counter paths (resolved with PdhAddEnglishCounter, so locale-independent). All were probed on the 26H2 dev PC only;
/// see the "M2 counter probes" section of docs/gate-test/results.md. Paths with (*) are instance wildcards.
/// </summary>
public static class CounterPaths
{
    public const string ProcessorPerformance = @"\Processor Information(_Total)\% Processor Performance";
    public const string ProcessorMaxFrequencyPercent = @"\Processor Information(_Total)\% of Maximum Frequency";
    public const string ProcessorPerformanceLimit = @"\Processor Information(_Total)\% Performance Limit";
    public const string ProcessorPerformanceLimitFlags = @"\Processor Information(_Total)\Performance Limit Flags";
    public const string ProcessorUtility = @"\Processor Information(_Total)\% Processor Utility";

    // Temperature is in kelvin (the dev PC reads a constant 301 K = 27.9 C: stuck, see ThermalEvidence).
    public const string ThermalZoneTemperature = @"\Thermal Zone Information(*)\Temperature";
    public const string ThermalZonePassiveLimit = @"\Thermal Zone Information(*)\% Passive Limit";
    public const string ThermalZoneThrottleReasons = @"\Thermal Zone Information(*)\Throttle Reasons";

    public const string MemoryCommittedBytes = @"\Memory\Committed Bytes";
    public const string MemoryCommitLimit = @"\Memory\Commit Limit";
    public const string MemoryPagesInputPerSec = @"\Memory\Pages Input/sec";

    public const string PhysicalDiskLatencyRead = @"\PhysicalDisk(*)\Avg. Disk sec/Read";
    public const string PhysicalDiskLatencyWrite = @"\PhysicalDisk(*)\Avg. Disk sec/Write";

    // Live snapshot (M3 task 7). Disk activity is 100 minus the idle time (what Task Manager shows as disk usage); per-process paths carry raw program names:
    // aggregate and show locally only, never persist.
    public const string PhysicalDiskIdleTime = @"\PhysicalDisk(*)\% Idle Time";
    public const string PhysicalDiskQueueLength = @"\PhysicalDisk(*)\Avg. Disk Queue Length";
    public const string ProcessCpuTime = @"\Process(*)\% Processor Time";
    public const string ProcessIoDataBytes = @"\Process(*)\IO Data Bytes/sec";

    public const string GpuEngineUtilization = @"\GPU Engine(*)\Utilization Percentage";
    public const string GpuAdapterDedicatedUsage = @"\GPU Adapter Memory(*)\Dedicated Usage";
}
