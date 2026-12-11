namespace Revifox.Core.Optimization;

public enum NetworkProposalDisposition
{
    EligibleReversibleDns,
    BlockedVpnOrPolicy,
    BlockedUnreachableOrDown,
    BlockedUnsafeRecipe,
    NoChangeNeeded,
}

public sealed record NetworkDnsConfiguration(
    Guid InterfaceGuid,
    string InterfaceAlias,
    string InterfaceType,
    bool IsUp,
    bool IsVpnOrTunnel,
    bool PolicyControlled,
    bool DhcpEnabled,
    IReadOnlyList<string> Ipv4DnsServers,
    IReadOnlyList<string> Ipv6DnsServers,
    string Fingerprint);

public sealed record NetworkDnsApplyPlan(
    Guid InterfaceGuid,
    string InterfaceAlias,
    bool SetDhcp,
    IReadOnlyList<string> TargetIpv4DnsServers,
    IReadOnlyList<string> TargetIpv6DnsServers);

public sealed record NetworkOptimizationProposal(
    string ProposalId,
    string? InterfaceAlias,
    NetworkProposalDisposition Disposition,
    string Reason);

public sealed record NetworkOptimizationAssessment(
    IReadOnlyList<NetworkOptimizationProposal> Proposals);

/// <summary>
/// network optimization evaluator.
/// Validates per-interface identity, VPN/tunnel exclusion, DNS policy control, and reachability before
/// allowing reversible DNS configuration, while permanently rejecting blanket TCP/MTU/MMCSS recipes.
/// </summary>
public static class NetworkOptimizationEvaluator
{
    public static readonly IReadOnlyList<string> AlwaysRejectedUnsafeRecipes =
    [
        "tcp-ack-frequency-global",
        "tcp-nodelay-global",
        "network-throttling-index-ffffffff",
        "mmcss-system-responsiveness-zero",
        "blanket-mtu-override",
        "undocumented-ndis-registry-tweaks",
    ];

    public static NetworkOptimizationAssessment EvaluateDnsProposal(
        NetworkDnsConfiguration iface,
        NetworkDnsApplyPlan desired,
        bool reachabilityVerified)
    {
        ArgumentNullException.ThrowIfNull(iface);
        ArgumentNullException.ThrowIfNull(desired);

        var proposals = new List<NetworkOptimizationProposal>
        {
            new(
                ProposalId: "reject-blanket-tcp-mtu-mmcss",
                InterfaceAlias: null,
                Disposition: NetworkProposalDisposition.BlockedUnsafeRecipe,
                Reason: "Rejected: blanket TCP/Nagle, MTU, NetworkThrottlingIndex, and undocumented NDIS tweaks risk throughput loss, VPN breakage, and packet fragmentation."),
        };

        if (iface.InterfaceGuid != desired.InterfaceGuid)
        {
            proposals.Add(new NetworkOptimizationProposal(
                ProposalId: "dns-interface-mismatch",
                InterfaceAlias: iface.InterfaceAlias,
                Disposition: NetworkProposalDisposition.BlockedUnreachableOrDown,
                Reason: "Interface GUID mismatch; DNS change refused."));
            return new NetworkOptimizationAssessment(proposals);
        }

        if (iface.PolicyControlled)
        {
            proposals.Add(new NetworkOptimizationProposal(
                ProposalId: "dns-blocked-policy",
                InterfaceAlias: iface.InterfaceAlias,
                Disposition: NetworkProposalDisposition.BlockedVpnOrPolicy,
                Reason: "DNS configuration is managed by Group Policy / MDM."));
            return new NetworkOptimizationAssessment(proposals);
        }

        if (iface.IsVpnOrTunnel)
        {
            proposals.Add(new NetworkOptimizationProposal(
                ProposalId: "dns-blocked-vpn-tunnel",
                InterfaceAlias: iface.InterfaceAlias,
                Disposition: NetworkProposalDisposition.BlockedVpnOrPolicy,
                Reason: "VPN or tunnel interface detected; modifying DNS risks split-tunnel leaks or breaking corporate/VPN resolution."));
            return new NetworkOptimizationAssessment(proposals);
        }

        if (!iface.IsUp || !reachabilityVerified)
        {
            proposals.Add(new NetworkOptimizationProposal(
                ProposalId: "dns-blocked-down-or-unreachable",
                InterfaceAlias: iface.InterfaceAlias,
                Disposition: NetworkProposalDisposition.BlockedUnreachableOrDown,
                Reason: !iface.IsUp
                    ? "Interface is down; DNS change deferred until link is active."
                    : "Target DNS reachability check failed; DNS change refused to prevent connectivity loss."));
            return new NetworkOptimizationAssessment(proposals);
        }

        if (desired.SetDhcp && iface.DhcpEnabled && iface.Ipv4DnsServers.Count == 0 && iface.Ipv6DnsServers.Count == 0)
        {
            proposals.Add(new NetworkOptimizationProposal(
                ProposalId: "dns-already-dhcp",
                InterfaceAlias: iface.InterfaceAlias,
                Disposition: NetworkProposalDisposition.NoChangeNeeded,
                Reason: "Interface already uses automatic DHCP DNS."));
            return new NetworkOptimizationAssessment(proposals);
        }

        proposals.Add(new NetworkOptimizationProposal(
            ProposalId: $"dns-configure:{iface.InterfaceGuid:D}",
            InterfaceAlias: iface.InterfaceAlias,
            Disposition: NetworkProposalDisposition.EligibleReversibleDns,
            Reason: "Interface identity, non-VPN status, policy check, and reachability verified; exact prior DNS/DHCP state recorded for Undo."));

        return new NetworkOptimizationAssessment(proposals);
    }
}
