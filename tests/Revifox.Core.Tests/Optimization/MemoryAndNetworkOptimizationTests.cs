using Revifox.Core;
using Revifox.Core.Optimization;

namespace Revifox.Core.Tests.Optimization;

public sealed class MemoryAndNetworkOptimizationTests
{
    // ---- Memory Optimization ----

    [Fact]
    public void Cat02M_elevated_pressure_with_measured_paging_surfaces_heavy_startup_app_and_rejects_ram_clearers()
    {
        var snap = new MemoryWorkloadSnapshot(
            CommittedBytes: 14_400_000_000,
            CommitLimitBytes: 16_000_000_000,
            PagesInputPerSec: 180.0,
            CompressedMemoryBytes: 1_200_000_000,
            MemoryCompressionEnabled: true,
            SystemManagedPagefile: true,
            TopConsumers:
            [
                new("VendorTraySuite", 400L << 20, 512L << 20, IsStartupRegistered: true, IsMicrosoftOrSystem: false),
                new("MsMpEng", 350L << 20, 420L << 20, IsStartupRegistered: true, IsMicrosoftOrSystem: true),
            ],
            Quality: EvidenceQuality.Measured);

        var assessment = MemoryOptimizationEvaluator.Evaluate(snap);
        Assert.True(assessment.HasSufficientEvidence);
        Assert.Equal(MemoryPressureLevel.Elevated, assessment.Pressure.Level);
        Assert.Contains(assessment.Proposals, p => p.ProposalId == "reduce-startup-memory:vendortraysuite" && p.Disposition == MemoryProposalDisposition.EligibleReversibleAction);
        Assert.DoesNotContain(assessment.Proposals, p => p.TargetHint == "MsMpEng");
        Assert.Contains(assessment.Proposals, p => p.ProposalId == "reject-ram-clearers-and-standby-flush" && p.Disposition == MemoryProposalDisposition.BlockedUnsafeRecipe);
        Assert.Contains(assessment.Proposals, p => p.ProposalId == "reject-pagefile-and-compression-disable" && p.Disposition == MemoryProposalDisposition.BlockedUnsafeRecipe);
    }

    [Fact]
    public void Cat02M_missing_paging_or_normal_pressure_preserves_windows_defaults()
    {
        var incomplete = new MemoryWorkloadSnapshot(
            CommittedBytes: 15_000_000_000,
            CommitLimitBytes: 16_000_000_000,
            PagesInputPerSec: null,
            CompressedMemoryBytes: null,
            MemoryCompressionEnabled: true,
            SystemManagedPagefile: true,
            TopConsumers: [],
            Quality: EvidenceQuality.Measured);

        var incompleteRes = MemoryOptimizationEvaluator.Evaluate(incomplete);
        Assert.False(incompleteRes.HasSufficientEvidence);
        Assert.Contains(incompleteRes.Proposals, p => p.Disposition == MemoryProposalDisposition.InsufficientEvidence);
        Assert.DoesNotContain(incompleteRes.Proposals, p => p.Disposition == MemoryProposalDisposition.EligibleReversibleAction);

        var healthy = incomplete with { CommittedBytes = 6_000_000_000, PagesInputPerSec = 5.0 };
        var healthyRes = MemoryOptimizationEvaluator.Evaluate(healthy);
        Assert.True(healthyRes.HasSufficientEvidence);
        Assert.Contains(healthyRes.Proposals, p => p.Disposition == MemoryProposalDisposition.HealthyNoAction);
    }

    // ---- Network Optimization Evaluator ----

    [Fact]
    public void Cat02N_evaluator_blocks_VPN_policy_unreachable_and_blanket_TCP_while_allowing_verified_DNS()
    {
        var guid = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var baseNic = new NetworkDnsConfiguration(guid, "Ethernet", "Ethernet", IsUp: true, IsVpnOrTunnel: false, PolicyControlled: false, DhcpEnabled: true, [], [], "fp1");
        var plan = new NetworkDnsApplyPlan(guid, "Ethernet", SetDhcp: false, ["1.1.1.1", "1.0.0.1"], []);

        var ok = NetworkOptimizationEvaluator.EvaluateDnsProposal(baseNic, plan, reachabilityVerified: true);
        Assert.Contains(ok.Proposals, p => p.Disposition == NetworkProposalDisposition.EligibleReversibleDns);
        Assert.Contains(ok.Proposals, p => p.Disposition == NetworkProposalDisposition.BlockedUnsafeRecipe);

        var vpn = NetworkOptimizationEvaluator.EvaluateDnsProposal(baseNic with { IsVpnOrTunnel = true }, plan, reachabilityVerified: true);
        Assert.Contains(vpn.Proposals, p => p.Disposition == NetworkProposalDisposition.BlockedVpnOrPolicy);

        var gpo = NetworkOptimizationEvaluator.EvaluateDnsProposal(baseNic with { PolicyControlled = true }, plan, reachabilityVerified: true);
        Assert.Contains(gpo.Proposals, p => p.Disposition == NetworkProposalDisposition.BlockedVpnOrPolicy);

        var unreachable = NetworkOptimizationEvaluator.EvaluateDnsProposal(baseNic, plan, reachabilityVerified: false);
        Assert.Contains(unreachable.Proposals, p => p.Disposition == NetworkProposalDisposition.BlockedUnreachableOrDown);
    }
}
