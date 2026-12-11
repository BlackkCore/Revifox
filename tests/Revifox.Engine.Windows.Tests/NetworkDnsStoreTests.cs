using Revifox.Core.Optimization;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class NetworkDnsStoreTests
{
    [Fact]
    public void Cat02N_store_applies_static_DNS_detects_external_drift_and_restores_exact_DHCP()
    {
        var guid = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        var current = new NetworkDnsConfiguration(guid, "Ethernet", "Ethernet", IsUp: true, IsVpnOrTunnel: false, PolicyControlled: false, DhcpEnabled: true, [], [], "fp:dhcp");
        var commands = new List<string>();

        var store = new WindowsNetworkDnsStore(
            probeImpl: g => g == guid ? current : null,
            netshRunner: args =>
            {
                commands.Add(string.Join(" ", args));
                if (args.Contains("source=static"))
                    current = current with { DhcpEnabled = false, Ipv4DnsServers = ["1.1.1.1"], Fingerprint = "fp:static-1" };
                else if (args.Contains("add"))
                    current = current with { Ipv4DnsServers = ["1.1.1.1", "1.0.0.1"], Fingerprint = "fp:static-2" };
                else if (args.Contains("source=dhcp"))
                    current = current with { DhcpEnabled = true, Ipv4DnsServers = [], Fingerprint = "fp:dhcp" };
                return (0, "");
            });

        var before = store.Probe(guid)!;
        var apply = store.Apply(new NetworkDnsApplyPlan(guid, "Ethernet", SetDhcp: false, ["1.1.1.1", "1.0.0.1"], []), before.Fingerprint);
        Assert.True(apply.Succeeded);
        Assert.Equal(["1.1.1.1", "1.0.0.1"], current.Ipv4DnsServers);

        // External edit blocks Restore with ConflictDetected.
        var afterApplyFp = current.Fingerprint;
        current = current with { Ipv4DnsServers = ["8.8.8.8"], Fingerprint = "fp:external-edit" };
        var conflict = store.Restore(before, afterApplyFp);
        Assert.False(conflict.Succeeded);
        Assert.True(conflict.ConflictDetected);

        // Matching fingerprint restores exact DHCP.
        current = current with { Ipv4DnsServers = ["1.1.1.1", "1.0.0.1"], Fingerprint = afterApplyFp };
        var restore = store.Restore(before, afterApplyFp);
        Assert.True(restore.Succeeded);
        Assert.True(current.DhcpEnabled);
        Assert.Contains(commands, c => c.Contains("source=dhcp"));
    }

    [Fact]
    public void Cat02N_store_refuses_VPN_policy_and_invalid_IP_syntax()
    {
        var guid = Guid.Parse("bbbbbbbb-cccc-dddd-eeee-ffffffffffff");
        var vpnNic = new NetworkDnsConfiguration(guid, "WireGuard", "Tunnel", true, IsVpnOrTunnel: true, PolicyControlled: false, true, [], [], "fp:vpn");
        var invoked = false;
        var vpnStore = new WindowsNetworkDnsStore(_ => vpnNic, _ => { invoked = true; return (0, ""); });

        Assert.False(vpnStore.Apply(new NetworkDnsApplyPlan(guid, "WireGuard", false, ["1.1.1.1"], []), "fp:vpn").Succeeded);
        Assert.False(invoked);

        Assert.False(vpnStore.Restore(vpnNic, "fp:vpn").Succeeded);
        Assert.False(invoked);

        var okNic = vpnNic with { InterfaceAlias = "Ethernet", IsVpnOrTunnel = false, Fingerprint = "fp:ok" };
        var okStore = new WindowsNetworkDnsStore(_ => okNic, _ => { invoked = true; return (0, ""); });
        Assert.False(okStore.Apply(new NetworkDnsApplyPlan(guid, "Ethernet", false, ["not-an-ip;whoami"], []), "fp:ok").Succeeded);
        Assert.False(invoked);
    }

    [Fact]
    public void Dns_store_refuses_unrepresentable_requests_and_requires_readback()
    {
        var guid = Guid.NewGuid();
        var current = new NetworkDnsConfiguration(guid, "Ethernet", "Ethernet", true, false, false, true, [], [], "fp:dhcp");
        var calls = 0;
        var store = new WindowsNetworkDnsStore(_ => current, _ => { calls++; return (0, ""); });
        var staticPlan = new NetworkDnsApplyPlan(guid, "Ethernet", false, ["1.1.1.1"], []);

        Assert.False(store.Apply(staticPlan with { TargetIpv4DnsServers = [] }, current.Fingerprint).Succeeded);
        Assert.False(store.Apply(staticPlan with { TargetIpv4DnsServers = ["127.1"] }, current.Fingerprint).Succeeded);
        Assert.False(store.Apply(staticPlan with { TargetIpv6DnsServers = ["::1"] }, current.Fingerprint).Succeeded);
        Assert.True(store.Apply(staticPlan with { InterfaceAlias = "Old name" }, current.Fingerprint).ConflictDetected);
        Assert.Equal(0, calls);

        var unverified = store.Apply(staticPlan, current.Fingerprint);
        Assert.False(unverified.Succeeded);
        Assert.Contains("could not be verified", unverified.Detail);
        Assert.Equal(1, calls);
    }

    [Fact]
    public void Failed_secondary_dns_write_reports_a_partial_change()
    {
        var guid = Guid.NewGuid();
        var current = new NetworkDnsConfiguration(guid, "Ethernet", "Ethernet", true, false, false, true, [], [], "fp:dhcp");
        var store = new WindowsNetworkDnsStore(_ => current, args => args.Contains("add") ? (1, "failed") : (0, ""));
        var plan = new NetworkDnsApplyPlan(guid, "Ethernet", false, ["1.1.1.1", "1.0.0.1"], []);

        var partial = store.Apply(plan, current.Fingerprint);

        Assert.False(partial.Succeeded);
        Assert.Contains("partially written", partial.Detail);
    }
}
