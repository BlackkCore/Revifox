namespace Revifox.Engine;

/// <summary>Result of evaluating or preparing a batch restore point before execution.</summary>
public sealed record BatchRestorePointResult(
    bool RestorePointCreated,
    bool RequiresNoRestorePointFlow,
    long? SequenceNumber,
    string Explanation,
    string DiskCostDisclosure);

/// <summary>
/// Pure engine-side hook for batch restore-point preparation.
/// Implementations MUST perform zero OS mutations when <paramref name="dryRun"/> is true.
/// </summary>
public interface IBatchRestorePointGate
{
    BatchRestorePointResult PrepareForBatch(string batchId, PreflightResult preflight, bool dryRun);
}
