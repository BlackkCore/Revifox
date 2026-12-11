namespace Revifox.Core;

public enum DiskFindingKind
{
    /// <summary>No latency and no HDD fact: nothing can be said.</summary>
    InsufficientData,
    /// <summary>Measured latency at or above the slow band.</summary>
    SlowDisk,
    /// <summary>Measured latency below the slow band.</summary>
    LatencyNormal,
    /// <summary>It is an HDD but no latency was measured: estimated upgrade advice, never a "slow disk" claim and never part of the health score.</summary>
    HardwareAdvice,
}

/// <param name="IsEstimated">True for advice whose gain is an estimate, not a measurement. Advice never lowers the health score.</param>
public sealed record DiskFinding(DiskFindingKind Kind, EvidenceLabel Label, IReadOnlyList<string> Evidence, IReadOnlyList<string> Missing, bool IsEstimated);

/// <param name="IsHdd">True for a rotational drive, false for an SSD, null when unknown.</param>
/// <param name="ReadLatencySeconds">Avg. Disk sec/Read; null (or NaN/negative) when not available.</param>
/// <param name="WriteLatencySeconds">Avg. Disk sec/Write; null (or NaN/negative) when not available.</param>
public sealed record DiskEvidenceInput(bool? IsHdd, double? ReadLatencySeconds, double? WriteLatencySeconds);

public static partial class HardwareEvidence
{
    // v0 assumption: an average latency of 25 ms or more over the snapshot is "slow" (a healthy HDD averages roughly 10-15 ms, an SSD well under 1 ms).
    public const double SlowDiskLatencySeconds = 0.025;

    /// <summary>"Slow disk" needs latency evidence; "it is an HDD" alone is only estimated advice.</summary>
    public static DiskFinding Assess(DiskEvidenceInput input)
    {
        var read = Valid(input.ReadLatencySeconds);
        var write = Valid(input.WriteLatencySeconds);
        var used = new List<string>();
        if (read is not null) used.Add(EvidenceKeys.DiskReadLatency);
        if (write is not null) used.Add(EvidenceKeys.DiskWriteLatency);

        if (used.Count > 0)
        {
            // Either measured direction above the band is enough to be slow; "normal" needs both directions measured, else only suspected.
            if (read >= SlowDiskLatencySeconds || write >= SlowDiskLatencySeconds)
                return new(DiskFindingKind.SlowDisk, EvidenceLabel.Confirmed, used, [], false);
            var missing = new List<string>();
            if (read is null) missing.Add(EvidenceKeys.DiskReadLatency);
            if (write is null) missing.Add(EvidenceKeys.DiskWriteLatency);
            return new(DiskFindingKind.LatencyNormal, missing.Count == 0 ? EvidenceLabel.Confirmed : EvidenceLabel.Suspected, used, missing, false);
        }

        if (input.IsHdd == true)
            return new(DiskFindingKind.HardwareAdvice, EvidenceLabel.Suspected, [EvidenceKeys.DiskHddKind], [EvidenceKeys.DiskReadLatency, EvidenceKeys.DiskWriteLatency], true);

        return new(DiskFindingKind.InsufficientData, EvidenceLabel.Unknown, [], [EvidenceKeys.DiskReadLatency, EvidenceKeys.DiskWriteLatency], false);
    }
}
