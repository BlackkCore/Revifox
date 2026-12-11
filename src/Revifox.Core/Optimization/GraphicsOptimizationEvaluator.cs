namespace Revifox.Core.Optimization;

public enum GraphicsProposalDisposition
{
    PreviewFeasibleNeedsPhysicalProof,
    ManualGuidanceOnly,
    BlockedUnsupportedOrRisky,
    InsufficientEvidence,
}

public sealed record GraphicsOptimizationProposal(
    string ProposalId,
    string Title,
    GraphicsProposalDisposition Disposition,
    string Reason,
    string? AdapterFingerprint = null);

public sealed record GraphicsOptimizationAssessment(
    bool IsHybridGpuSystem,
    bool HasDiscreteOrHardwareGpu,
    IReadOnlyList<GraphicsOptimizationProposal> Proposals);

/// <summary>
/// graphics feasibility and configuration evaluator.
/// Evaluates stable adapter identity, hybrid-GPU topology, HAGS capability, FSO, and MPO without
/// promoting unverified hardware-dependent toggles ahead of physical verification.
/// </summary>
public static class GraphicsOptimizationEvaluator
{
    private const int MinWindows11BuildForHags = 22000;

    public static GraphicsOptimizationAssessment Evaluate(
        IReadOnlyList<GpuAdapterInfo> gpus,
        int osBuild,
        bool hagsCurrentlyEnabled = false)
    {
        ArgumentNullException.ThrowIfNull(gpus);

        var hardwareGpus = gpus.Where(g => !g.IsSoftwareOrRemote).ToList();
        var isHybrid = hardwareGpus.Count >= 2;
        var proposals = new List<GraphicsOptimizationProposal>();

        // 1. MPO disable (OverlayTestMode=5) is an undocumented DWM hack — always rejected.
        proposals.Add(new GraphicsOptimizationProposal(
            ProposalId: "reject-global-mpo-disable",
            Title: "Disable Multi-Plane Overlay (OverlayTestMode)",
            Disposition: GraphicsProposalDisposition.BlockedUnsupportedOrRisky,
            Reason: "Rejected: disabling MPO globally via OverlayTestMode is an unsupported DWM workaround that increases power draw, can break DRM/HDR playback, and is superseded by GPU driver updates."));

        // 2. Global FSO disable is deprecated/problematic on modern Windows 11 flip-model apps.
        proposals.Add(new GraphicsOptimizationProposal(
            ProposalId: "fso-per-app-guidance-only",
            Title: "Fullscreen Optimizations (FSO)",
            Disposition: GraphicsProposalDisposition.ManualGuidanceOnly,
            Reason: "Modern Windows 11 DX12/flip-model games rely on Fullscreen Optimizations for low-latency presentation; never disable globally — adjust per-executable only if troubleshooting a specific legacy DX9/DX11 title."));

        if (hardwareGpus.Count == 0)
        {
            proposals.Add(new GraphicsOptimizationProposal(
                ProposalId: "graphics-no-hardware-adapter",
                Title: "No physical hardware GPU detected",
                Disposition: GraphicsProposalDisposition.InsufficientEvidence,
                Reason: "Only software or remote display adapters were detected; hardware graphics tuning is inapplicable."));
            return new GraphicsOptimizationAssessment(false, false, proposals);
        }

        // 3. Hybrid-GPU protection: preserve per-app GPU preference instead of global overrides.
        if (isHybrid)
        {
            proposals.Add(new GraphicsOptimizationProposal(
                ProposalId: "hybrid-gpu-per-app-preference",
                Title: "Hybrid GPU detected — use Windows per-app GPU preferences",
                Disposition: GraphicsProposalDisposition.ManualGuidanceOnly,
                Reason: $"Detected {hardwareGpus.Count} hardware GPUs; keep switchable graphics defaults intact and configure high-performance GPU per application via Windows Graphics Settings."));
        }

        // 4. HAGS feasibility check (requires explicit Supported proof + build floor + physical verification).
        if (osBuild < MinWindows11BuildForHags)
        {
            proposals.Add(new GraphicsOptimizationProposal(
                ProposalId: "hags-unsupported-os-build",
                Title: "Hardware-Accelerated GPU Scheduling (HAGS)",
                Disposition: GraphicsProposalDisposition.BlockedUnsupportedOrRisky,
                Reason: $"OS build {osBuild} is below the minimum supported Windows 11 build ({MinWindows11BuildForHags})."));
        }
        else
        {
            var primary = hardwareGpus[0];
            if (primary.HagsStatus == TriStateCapability.Unsupported)
            {
                proposals.Add(new GraphicsOptimizationProposal(
                    ProposalId: "hags-adapter-unsupported",
                    Title: "Hardware-Accelerated GPU Scheduling (HAGS)",
                    Disposition: GraphicsProposalDisposition.BlockedUnsupportedOrRisky,
                    Reason: $"Adapter '{primary.Description}' reports HAGS unsupported.",
                    AdapterFingerprint: primary.AdapterFingerprint));
            }
            else if (primary.HagsStatus == TriStateCapability.Unknown || string.IsNullOrWhiteSpace(primary.DriverVersion))
            {
                proposals.Add(new GraphicsOptimizationProposal(
                    ProposalId: "hags-capability-unknown",
                    Title: "Hardware-Accelerated GPU Scheduling (HAGS)",
                    Disposition: GraphicsProposalDisposition.InsufficientEvidence,
                    Reason: "Adapter HAGS capability or driver version is unknown; kept in backlog without recommending changes.",
                    AdapterFingerprint: primary.AdapterFingerprint));
            }
            else if (!hagsCurrentlyEnabled)
            {
                proposals.Add(new GraphicsOptimizationProposal(
                    ProposalId: "hags-preview-feasible",
                    Title: "Hardware-Accelerated GPU Scheduling (HAGS) — preview only",
                    Disposition: GraphicsProposalDisposition.PreviewFeasibleNeedsPhysicalProof,
                    Reason: isHybrid
                        ? "Adapter reports HAGS support on a hybrid-GPU system; remains preview-only pending physical hybrid-GPU validation and a reboot."
                        : "Adapter reports HAGS support; remains preview-only pending physical GPU validation and a reboot.",
                    AdapterFingerprint: primary.AdapterFingerprint));
            }
        }

        return new GraphicsOptimizationAssessment(isHybrid, HasDiscreteOrHardwareGpu: true, proposals);
    }
}
