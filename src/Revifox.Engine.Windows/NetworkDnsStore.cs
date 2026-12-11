using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Win32;
using Revifox.Core.Optimization;

namespace Revifox.Engine.Windows;

public sealed record NetworkDnsOperationResult(bool Succeeded, bool ConflictDetected, string Detail = "");

public interface INetworkDnsStore
{
    NetworkDnsConfiguration? Probe(Guid interfaceGuid);
    NetworkDnsOperationResult Apply(NetworkDnsApplyPlan plan, string expectedFingerprint);
    NetworkDnsOperationResult Restore(NetworkDnsConfiguration originalState, string expectedCurrentFingerprint);
}

/// <summary>
/// Windows per-interface DNS configuration store.
/// Captures exact prior DHCP vs static DNS servers bound by interface GUID, refuses VPN/tunnel or
/// DNSClient Group Policy managed interfaces, validates IP syntax strictly, executes <c>netsh.exe</c>
/// with <see cref="ProcessStartInfo.ArgumentList"/> (no shell), and rejects external drift on Apply/Restore.
/// </summary>
public sealed class WindowsNetworkDnsStore : INetworkDnsStore
{
    private const string DnsClientPolicyKey = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
    private readonly Func<Guid, NetworkDnsConfiguration?> _probeImpl;
    private readonly Func<IReadOnlyList<string>, (int ExitCode, string StdErr)> _netshRunner;

    public WindowsNetworkDnsStore(
        Func<Guid, NetworkDnsConfiguration?>? probeImpl = null,
        Func<IReadOnlyList<string>, (int ExitCode, string StdErr)>? netshRunner = null)
    {
        _probeImpl = probeImpl ?? ProbeWindowsInterface;
        _netshRunner = netshRunner ?? RunNetsh;
    }

    public NetworkDnsConfiguration? Probe(Guid interfaceGuid) =>
        interfaceGuid == Guid.Empty ? null : _probeImpl(interfaceGuid);

    public NetworkDnsOperationResult Apply(NetworkDnsApplyPlan plan, string expectedFingerprint)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var current = Probe(plan.InterfaceGuid);
        if (current is null || current.InterfaceGuid != plan.InterfaceGuid)
            return new(false, false, "interface not found");
        if (current.PolicyControlled)
            return new(false, false, "DNS settings are controlled by Group Policy");
        if (current.IsVpnOrTunnel)
            return new(false, false, "VPN/tunnel interfaces are excluded from DNS modification");
        if (!current.IsUp)
            return new(false, false, "interface is down");
        if (!string.Equals(current.Fingerprint, expectedFingerprint, StringComparison.Ordinal))
            return new(false, true, "interface DNS state changed externally before Apply");
        if (!string.Equals(current.InterfaceAlias, plan.InterfaceAlias, StringComparison.OrdinalIgnoreCase))
            return new(false, true, "interface alias changed before Apply");
        if (plan.TargetIpv6DnsServers.Count != 0 || !current.DhcpEnabled && current.Ipv4DnsServers.Count == 0)
            return new(false, false, "unsupported IPv6 request or ambiguous current IPv4 DNS state");

        return WriteAndVerify(current, plan.SetDhcp, plan.TargetIpv4DnsServers);
    }

    public NetworkDnsOperationResult Restore(NetworkDnsConfiguration originalState, string expectedCurrentFingerprint)
    {
        ArgumentNullException.ThrowIfNull(originalState);
        var current = Probe(originalState.InterfaceGuid);
        if (current is null || current.InterfaceGuid != originalState.InterfaceGuid)
            return new(false, false, "interface not found for restore");
        if (current.PolicyControlled)
            return new(false, false, "DNS settings are controlled by Group Policy");
        if (current.IsVpnOrTunnel)
            return new(false, false, "VPN/tunnel interfaces are excluded from DNS restoration");
        if (!string.Equals(current.Fingerprint, expectedCurrentFingerprint, StringComparison.Ordinal))
            return new(false, true, "interface DNS state was modified externally after Apply; preserving external state");
        if (!current.Ipv6DnsServers.SequenceEqual(originalState.Ipv6DnsServers))
            return new(false, true, "IPv6 DNS changed externally after Apply");

        return WriteAndVerify(current, originalState.DhcpEnabled, originalState.DhcpEnabled ? [] : originalState.Ipv4DnsServers);
    }

    private NetworkDnsOperationResult WriteAndVerify(NetworkDnsConfiguration before, bool setDhcp, IReadOnlyList<string> ipv4Servers)
    {
        var result = WriteDns(before.InterfaceAlias, setDhcp, ipv4Servers);
        if (!result.Succeeded) return result;

        var observed = Probe(before.InterfaceGuid);
        return observed is not null && observed.InterfaceGuid == before.InterfaceGuid
            && observed.DhcpEnabled == setDhcp
            && (setDhcp || observed.Ipv4DnsServers.SequenceEqual(ipv4Servers))
            && observed.Ipv6DnsServers.SequenceEqual(before.Ipv6DnsServers)
            ? result
            : new(false, false, "DNS write was dispatched but the requested state could not be verified");
    }

    private NetworkDnsOperationResult WriteDns(string alias, bool setDhcp, IReadOnlyList<string> ipv4Servers)
    {
        if (string.IsNullOrWhiteSpace(alias))
            return new(false, false, "invalid interface alias");

        if (setDhcp != (ipv4Servers.Count == 0))
            return new(false, false, "DHCP requires no static addresses and static DNS requires at least one address");

        if (setDhcp)
        {
            var (exit, err) = _netshRunner(["interface", "ipv4", "set", "dnsservers", $"name={alias}", "source=dhcp"]);
            return exit == 0 ? new(true, false) : new(false, false, $"netsh dhcp failed ({exit}): {err.Trim()}");
        }

        foreach (var ip in ipv4Servers)
        {
            if (!IPAddress.TryParse(ip, out var parsed) || parsed.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
                || !string.Equals(parsed.ToString(), ip, StringComparison.Ordinal))
                return new(false, false, $"invalid IPv4 DNS address '{ip}'");
        }

        var (firstExit, firstErr) = _netshRunner(["interface", "ipv4", "set", "dnsservers", $"name={alias}", "source=static", $"address={ipv4Servers[0]}", "validate=no"]);
        if (firstExit != 0)
            return new(false, false, $"netsh primary dns failed ({firstExit}): {firstErr.Trim()}");

        for (var i = 1; i < ipv4Servers.Count; i++)
        {
            var (addExit, addErr) = _netshRunner(["interface", "ipv4", "add", "dnsservers", $"name={alias}", $"address={ipv4Servers[i]}", $"index={i + 1}", "validate=no"]);
            if (addExit != 0)
                return new(false, false, $"DNS was partially written. netsh secondary dns failed ({addExit}): {addErr.Trim()}");
        }

        return new(true, false);
    }

    internal static string ComputeFingerprint(Guid guid, bool dhcp, IReadOnlyList<string> v4, IReadOnlyList<string> v6, bool policy) =>
        $"nic:{guid:D},dhcp:{(dhcp ? "1" : "0")},v4:{WindowsServiceControlStore.HashToken(string.Join(",", v4))},v6:{WindowsServiceControlStore.HashToken(string.Join(",", v6))},policy:{(policy ? "gpo" : "none")}";

    private static NetworkDnsConfiguration? ProbeWindowsInterface(Guid interfaceGuid)
    {
        var nic = NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(n => Guid.TryParse(n.Id, out var g) && g == interfaceGuid);
        if (nic is null) return null;

        var props = nic.GetIPProperties();
        var v4 = props.DnsAddresses
            .Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            .Select(a => a.ToString())
            .ToArray();
        var v6 = props.DnsAddresses
            .Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            .Select(a => a.ToString())
            .ToArray();

        var isVpnOrTunnel = nic.NetworkInterfaceType is NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp
            || nic.Description.Contains("VPN", StringComparison.OrdinalIgnoreCase)
            || nic.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase)
            || nic.Description.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase)
            || nic.Description.Contains("Tailscale", StringComparison.OrdinalIgnoreCase);

        var dhcp = ReadStaticNameServerEmpty(interfaceGuid);
        if (dhcp is null) return null;
        var policy = IsDnsPolicyControlled();
        var fp = ComputeFingerprint(interfaceGuid, dhcp.Value, v4, v6, policy);

        return new NetworkDnsConfiguration(
            InterfaceGuid: interfaceGuid,
            InterfaceAlias: nic.Name,
            InterfaceType: nic.NetworkInterfaceType.ToString(),
            IsUp: nic.OperationalStatus == OperationalStatus.Up,
            IsVpnOrTunnel: isVpnOrTunnel,
            PolicyControlled: policy,
            DhcpEnabled: dhcp.Value,
            Ipv4DnsServers: v4,
            Ipv6DnsServers: v6,
            Fingerprint: fp);
    }

    private static bool? ReadStaticNameServerEmpty(Guid interfaceGuid)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{{{interfaceGuid:D}}}");
            return key is null ? null : key.GetValue("NameServer") switch
            {
                null => true,
                string staticNs => string.IsNullOrWhiteSpace(staticNs),
                _ => null,
            };
        }
        catch { return null; }
    }

    private static bool IsDnsPolicyControlled()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(DnsClientPolicyKey);
            return key is not null && key.ValueCount > 0;
        }
        catch { return true; } // fail closed
    }

    private static (int ExitCode, string StdErr) RunNetsh(IReadOnlyList<string> args)
    {
        var exe = Path.Combine(Environment.SystemDirectory, "netsh.exe");
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        var (exit, _, stderr, _) = BoundedWindowsTool.Run(psi, TimeSpan.FromSeconds(15), CancellationToken.None);
        return (exit, stderr);
    }
}
