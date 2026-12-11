using Revifox.Core;
using Revifox.Core.Optimization;

namespace Revifox.Core.Tests.Optimization;

public sealed class GraphicsOptimizationTests
{
    private static GpuAdapterInfo MakeGpu(string id, string desc, TriStateCapability hags, bool software = false, string? driver = "32.0.15.6603") =>
        new(id, $"fp:{id}", "10DE", "2704", desc, 12L << 30, driver, software, hags, EvidenceQuality.Measured, "CIM:Win32_VideoController");

    [Fact]
    public void Cat02G_hybrid_gpu_preserves_per_app_guidance_keeps_HAGS_preview_only_and_rejects_MPO_hack()
    {
        var gpus = new[]
        {
            MakeGpu("gpu0", "NVIDIA GeForce RTX 4070", TriStateCapability.Supported),
            MakeGpu("gpu1", "Intel Iris Xe Graphics", TriStateCapability.Supported),
        };

        var assessment = GraphicsOptimizationEvaluator.Evaluate(gpus, osBuild: 26100, hagsCurrentlyEnabled: false);

        Assert.True(assessment.IsHybridGpuSystem);
        Assert.Contains(assessment.Proposals, p => p.ProposalId == "reject-global-mpo-disable" && p.Disposition == GraphicsProposalDisposition.BlockedUnsupportedOrRisky);
        Assert.Contains(assessment.Proposals, p => p.ProposalId == "fso-per-app-guidance-only" && p.Disposition == GraphicsProposalDisposition.ManualGuidanceOnly);
        Assert.Contains(assessment.Proposals, p => p.ProposalId == "hybrid-gpu-per-app-preference" && p.Disposition == GraphicsProposalDisposition.ManualGuidanceOnly);
        Assert.Contains(assessment.Proposals, p => p.ProposalId == "hags-preview-feasible" && p.Disposition == GraphicsProposalDisposition.PreviewFeasibleNeedsPhysicalProof && p.AdapterFingerprint == "fp:gpu0");
    }

    [Fact]
    public void Cat02G_unknown_HAGS_software_only_or_old_OS_build_never_recommends_HAGS()
    {
        var unknown = GraphicsOptimizationEvaluator.Evaluate([MakeGpu("gpu0", "Adapter", TriStateCapability.Unknown)], osBuild: 26100);
        Assert.Contains(unknown.Proposals, p => p.ProposalId == "hags-capability-unknown" && p.Disposition == GraphicsProposalDisposition.InsufficientEvidence);

        var softwareOnly = GraphicsOptimizationEvaluator.Evaluate([MakeGpu("sw0", "Microsoft Basic Display", TriStateCapability.Unsupported, software: true)], osBuild: 26100);
        Assert.False(softwareOnly.HasDiscreteOrHardwareGpu);
        Assert.Contains(softwareOnly.Proposals, p => p.ProposalId == "graphics-no-hardware-adapter" && p.Disposition == GraphicsProposalDisposition.InsufficientEvidence);

        var oldBuild = GraphicsOptimizationEvaluator.Evaluate([MakeGpu("gpu0", "Adapter", TriStateCapability.Supported)], osBuild: 19045);
        Assert.Contains(oldBuild.Proposals, p => p.ProposalId == "hags-unsupported-os-build" && p.Disposition == GraphicsProposalDisposition.BlockedUnsupportedOrRisky);
    }
}
