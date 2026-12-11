namespace Revifox.Core;

/// <summary>Privacy-safe local network adapter summary from IP Helper / <c>GetAdaptersAddresses</c> (no MAC/SSID).</summary>
public sealed record NetworkAdapterSummary(
    string AdapterKey,
    string InterfaceType,
    bool IsUp,
    long? LinkSpeedBitsPerSecond,
    int DnsServerCount,
    bool HasIpv4Dns,
    bool HasIpv6Dns);

/// <summary>Read-only local network inventory snapshot.</summary>
public sealed record NetworkInventorySnapshot(
    DateTimeOffset ObservedAtUtc,
    IReadOnlyList<NetworkAdapterSummary> Adapters,
    EvidenceQuality Quality,
    string Source = "IPHelper:GetAdaptersAddresses",
    string? Reason = null);

/// <summary>Result of an explicitly consented, allowlisted endpoint diagnostic probe.</summary>
public sealed record EndpointDiagnosticResult(
    bool Executed,
    string EndpointId,
    int ProbesSent,
    int ProbesSucceeded,
    int Timeouts,
    double? MedianLatencyMs,
    double? JitterMs,
    double? LossPercent,
    EvidenceQuality Quality,
    string? Reason = null);
