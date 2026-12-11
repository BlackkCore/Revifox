namespace Revifox.Core.Optimization;

public enum MemoryProposalDisposition
{
    EligibleReversibleAction,
    ReadOnlyDiagnosticGuidance,
    BlockedUnsafeRecipe,
    InsufficientEvidence,
    HealthyNoAction,
}

public sealed record MemoryConsumerSample(
    string ProcessName,
    long WorkingSetBytes,
    long PrivateCommitBytes,
    bool IsStartupRegistered,
    bool IsMicrosoftOrSystem);

public sealed record MemoryWorkloadSnapshot(
    long CommittedBytes,
    long CommitLimitBytes,
    double? PagesInputPerSec,
    long? CompressedMemoryBytes,
    bool? MemoryCompressionEnabled,
    bool? SystemManagedPagefile,
    IReadOnlyList<MemoryConsumerSample> TopConsumers,
    EvidenceQuality Quality);

public sealed record MemoryOptimizationProposal(
    string ProposalId,
    string Title,
    MemoryProposalDisposition Disposition,
    string Reason,
    string? TargetHint = null);

public sealed record MemoryOptimizationAssessment(
    MemoryPressureResult Pressure,
    bool HasSufficientEvidence,
    IReadOnlyList<MemoryOptimizationProposal> Proposals);

/// <summary>
/// evidence-driven memory optimization evaluator.
/// Uses commit ratio, sustained hard-fault paging, memory compression, and workload consumers via
/// <see cref="MemoryPressure.Compute"/>. Rejects indiscriminate RAM clearing and unsupported kernel/pagefile recipes.
/// </summary>
public static class MemoryOptimizationEvaluator
{
    private const long SignificantBackgroundConsumerBytes = 256L * 1024 * 1024; // 256 MiB

    public static readonly IReadOnlyList<string> AlwaysRejectedUnsafeRecipes =
    [
        "indiscriminate-ram-cleaner-empty-working-set",
        "clear-standby-memory-list",
        "disable-windows-pagefile",
        "disable-memory-compression",
        "disable-paging-executive",
        "force-large-system-cache",
    ];

    public static MemoryOptimizationAssessment Evaluate(
        MemoryWorkloadSnapshot snapshot,
        MemoryPressurePolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var pressure = MemoryPressure.Compute(
            snapshot.CommittedBytes,
            snapshot.CommitLimitBytes,
            snapshot.PagesInputPerSec,
            policy);

        var proposals = new List<MemoryOptimizationProposal>
        {
            new(
                ProposalId: "reject-ram-clearers-and-standby-flush",
                Title: "Indiscriminate RAM / standby list clearing",
                Disposition: MemoryProposalDisposition.BlockedUnsafeRecipe,
                Reason: "Rejected: flushing standby cache or emptying working sets forces extra disk reads and stutters without reducing real commit pressure."),
            new(
                ProposalId: "reject-pagefile-and-compression-disable",
                Title: "Disable pagefile, Memory Compression, or DisablePagingExecutive",
                Disposition: MemoryProposalDisposition.BlockedUnsafeRecipe,
                Reason: "Rejected: disabling Windows pagefile, Memory Compression, or kernel paging increases out-of-memory crashes and commit failures."),
        };

        if (snapshot.Quality is EvidenceQuality.Unknown or EvidenceQuality.Denied or EvidenceQuality.Unsupported || !pressure.PagingMeasured)
        {
            proposals.Add(new MemoryOptimizationProposal(
                ProposalId: "memory-evidence-incomplete",
                Title: "Preserve safe Windows memory defaults",
                Disposition: MemoryProposalDisposition.InsufficientEvidence,
                Reason: "Paging or workload telemetry is incomplete; safe Windows memory defaults are preserved without proposing changes."));
            return new MemoryOptimizationAssessment(pressure, HasSufficientEvidence: false, proposals);
        }

        if (snapshot.SystemManagedPagefile == false && pressure.Level is MemoryPressureLevel.Elevated or MemoryPressureLevel.High)
        {
            proposals.Add(new MemoryOptimizationProposal(
                ProposalId: "restore-system-managed-pagefile",
                Title: "Manual fixed pagefile detected under elevated commit pressure",
                Disposition: MemoryProposalDisposition.ReadOnlyDiagnosticGuidance,
                Reason: $"Commit ratio is {pressure.CommitRatio:P0} while pagefile is not system-managed; restoring Windows system-managed paging is recommended."));
        }

        if (pressure.Level == MemoryPressureLevel.Normal)
        {
            proposals.Add(new MemoryOptimizationProposal(
                ProposalId: "memory-healthy-no-action",
                Title: "Memory pressure is within normal operating bounds",
                Disposition: MemoryProposalDisposition.HealthyNoAction,
                Reason: $"Commit ratio ({pressure.CommitRatio:P0}) and hard-fault paging are normal; no memory optimization is needed."));
            return new MemoryOptimizationAssessment(pressure, HasSufficientEvidence: true, proposals);
        }

        // Under genuine Elevated/High pressure, surface only third-party startup-registered heavy background consumers.
        var heavyStartupApps = snapshot.TopConsumers
            .Where(c => !c.IsMicrosoftOrSystem && c.IsStartupRegistered && c.PrivateCommitBytes >= SignificantBackgroundConsumerBytes)
            .OrderByDescending(c => c.PrivateCommitBytes)
            .Take(5)
            .ToList();

        if (heavyStartupApps.Count > 0)
        {
            foreach (var app in heavyStartupApps)
            {
                proposals.Add(new MemoryOptimizationProposal(
                    ProposalId: $"reduce-startup-memory:{app.ProcessName.ToLowerInvariant()}",
                    Title: $"Review high-memory startup app '{app.ProcessName}'",
                    Disposition: MemoryProposalDisposition.EligibleReversibleAction,
                    Reason: $"Commit ratio is {pressure.CommitRatio:P0} ({pressure.Level}) and '{app.ProcessName}' holds {app.PrivateCommitBytes / (1024 * 1024)} MiB private commit from startup.",
                    TargetHint: app.ProcessName));
            }
        }
        else
        {
            proposals.Add(new MemoryOptimizationProposal(
                ProposalId: "memory-pressure-active-workload",
                Title: "Memory pressure comes from active foreground or system workloads",
                Disposition: MemoryProposalDisposition.ReadOnlyDiagnosticGuidance,
                Reason: $"Commit ratio is {pressure.CommitRatio:P0} ({pressure.Level}) with no large third-party startup offender; close unused apps or consider RAM upgrade."));
        }

        return new MemoryOptimizationAssessment(pressure, HasSufficientEvidence: true, proposals);
    }
}
