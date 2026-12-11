using System.Net.NetworkInformation;
using System.Net.Sockets;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Testable seam for executing one bounded ICMP echo probe to an approved endpoint.</summary>
public interface IEndpointProbeBackend
{
    /// <summary>Returns roundtrip latency in milliseconds, or null on timeout/failure.</summary>
    Task<double?> PingOnceAsync(string ipAddress, TimeSpan timeout, CancellationToken cancellationToken);
}

/// <summary>Live read-only ICMP ping backend capped in timeout and payload size (no traffic payload).</summary>
public sealed class WindowsEndpointProbeBackend : IEndpointProbeBackend
{
    public async Task<double?> PingOnceAsync(string ipAddress, TimeSpan timeout, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var ping = new Ping();
        var timeoutMs = (int)Math.Clamp(timeout.TotalMilliseconds, 100, 2000);
        try
        {
            var reply = await ping.SendPingAsync(ipAddress, timeoutMs).WaitAsync(cancellationToken).ConfigureAwait(false);
            return reply.Status == IPStatus.Success ? reply.RoundtripTime : null;
        }
        catch (Exception ex) when (ex is PingException or SocketException or InvalidOperationException)
        {
            return null;
        }
    }
}

/// <summary>
/// read-only local network inventory (IP Helper / <c>NetworkInterface.GetAllNetworkInterfaces</c>)
/// and explicit-consent, strictly allowlisted endpoint diagnostic probe.
/// Never accepts arbitrary endpoints from untrusted input and never persists MAC addresses or SSIDs.
/// </summary>
public static class NetworkDiagnosticsReader
{
    public const int MaxProbeCount = 5;
    public static readonly TimeSpan MaxProbeTimeout = TimeSpan.FromSeconds(2);

    /// <summary>Compiled allowlist of approved public diagnostic endpoints (no arbitrary endpoints permitted).</summary>
    public static readonly IReadOnlyDictionary<string, string> ApprovedEndpoints = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["cloudflare-dns"] = "1.1.1.1",
        ["google-dns"] = "8.8.8.8",
        ["quad9-dns"] = "9.9.9.9",
    };

    public static NetworkInventorySnapshot ReadLocalInventory(TimeProvider? clock = null)
    {
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            var list = new List<NetworkAdapterSummary>();
            var index = 0;
            foreach (var nic in interfaces)
            {
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                    continue;
                var props = nic.GetIPProperties();
                var dns = props.DnsAddresses;
                var hasV4 = dns.Any(a => a.AddressFamily == AddressFamily.InterNetwork);
                var hasV6 = dns.Any(a => a.AddressFamily == AddressFamily.InterNetworkV6);
                list.Add(new NetworkAdapterSummary(
                    AdapterKey: $"nic{index++}",
                    InterfaceType: nic.NetworkInterfaceType.ToString(),
                    IsUp: nic.OperationalStatus == OperationalStatus.Up,
                    LinkSpeedBitsPerSecond: nic.Speed > 0 ? nic.Speed : null,
                    DnsServerCount: dns.Count,
                    HasIpv4Dns: hasV4,
                    HasIpv6Dns: hasV6));
            }
            return new NetworkInventorySnapshot(now, list, EvidenceQuality.Measured);
        }
        catch (NetworkInformationException ex)
        {
            return new NetworkInventorySnapshot(now, [], EvidenceQuality.Unknown, Reason: ex.Message);
        }
        catch (UnauthorizedAccessException)
        {
            return new NetworkInventorySnapshot(now, [], EvidenceQuality.Denied, Reason: "network-inventory-denied");
        }
    }

    public static async Task<EndpointDiagnosticResult> ProbeApprovedEndpointAsync(
        string endpointId,
        bool userConsented,
        int probeCount = 4,
        TimeSpan? perProbeTimeout = null,
        IEndpointProbeBackend? backend = null,
        CancellationToken cancellationToken = default)
    {
        if (!userConsented)
        {
            return new EndpointDiagnosticResult(
                Executed: false, endpointId ?? "", 0, 0, 0, null, null, null,
                EvidenceQuality.Denied, "Explicit user consent is required before running an external endpoint diagnostic probe.");
        }

        if (string.IsNullOrWhiteSpace(endpointId) || !ApprovedEndpoints.TryGetValue(endpointId.Trim(), out var ip))
        {
            return new EndpointDiagnosticResult(
                Executed: false, endpointId ?? "", 0, 0, 0, null, null, null,
                EvidenceQuality.Unsupported, "Endpoint is not in the compiled diagnostic allowlist; arbitrary endpoints are refused.");
        }

        var count = Math.Clamp(probeCount, 1, MaxProbeCount);
        var timeout = perProbeTimeout is { } t && t > TimeSpan.Zero && t <= MaxProbeTimeout ? t : MaxProbeTimeout;
        var probe = backend ?? new WindowsEndpointProbeBackend();

        var latencies = new List<double>(count);
        var timeouts = 0;
        for (var i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var ms = await probe.PingOnceAsync(ip, timeout, cancellationToken).ConfigureAwait(false);
            if (ms.HasValue && double.IsFinite(ms.Value) && ms.Value >= 0)
                latencies.Add(ms.Value);
            else
                timeouts++;
        }

        var succeeded = latencies.Count;
        var lossPct = (double)timeouts / count * 100.0;
        var median = Stats.Median(latencies);
        double? jitter = null;
        if (latencies.Count >= 2)
        {
            var diffs = new double[latencies.Count - 1];
            for (var i = 1; i < latencies.Count; i++)
                diffs[i - 1] = Math.Abs(latencies[i] - latencies[i - 1]);
            jitter = diffs.Average();
        }

        return new EndpointDiagnosticResult(
            Executed: true,
            EndpointId: endpointId.Trim(),
            ProbesSent: count,
            ProbesSucceeded: succeeded,
            Timeouts: timeouts,
            MedianLatencyMs: median,
            JitterMs: jitter,
            LossPercent: lossPct,
            Quality: succeeded > 0 ? EvidenceQuality.Measured : EvidenceQuality.Unknown,
            Reason: succeeded == 0 ? "all-probes-timed-out" : null);
    }
}
