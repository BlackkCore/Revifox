using System.Security.Cryptography;
using System.Text;

namespace Revifox.Core;

/// <summary>
/// Canonical evidence quality classification.
/// Append new values only; stored as integer in SQLite <c>evidence_records</c> and <c>startup_observations</c>.
/// </summary>
public enum EvidenceQuality
{
    Measured = 0,
    Reported = 1,
    Inferred = 2,
    Unknown = 3,
    Denied = 4,
    Unsupported = 5,
    Stale = 6,
}

/// <summary>Scope of an evidence record.</summary>
public enum EvidenceScope
{
    Unknown = 0,
    Machine = 1,
    User = 2,
    Process = 3,
}

/// <summary>Optional bounded time-series summary attached to an <see cref="EvidenceRecord"/>.</summary>
public sealed record EvidenceTimeSeriesSummary(
    int SampleCount,
    double? Median,
    double? Spread,
    double? Min,
    double? Max,
    long WindowMs);

/// <summary>
/// Canonical + evidence record:
/// <c>id, schema, scanId, observedAtUtc, duration, expiresAtUtc, collectorVersion, capability, targetRef, scope, source, value, unit, quality, reason</c>
/// plus optional time-series summary. Never persists raw command lines, usernames, emails, serials, or full traces by default.
/// </summary>
public sealed record EvidenceRecord(
    string Id,
    string Schema,
    string ScanId,
    DateTimeOffset ObservedAtUtc,
    TimeSpan Duration,
    DateTimeOffset ExpiresAtUtc,
    string CollectorVersion,
    string Capability,
    string TargetRef,
    EvidenceScope Scope,
    string Source,
    string? Value,
    string? Unit,
    EvidenceQuality Quality,
    string? Reason = null,
    EvidenceTimeSeriesSummary? TimeSeries = null,
    IReadOnlyList<string>? SourceEvidenceIds = null,
    string? RuleVersion = null)
{
    public const string CurrentSchema = "revifox.evidence.v1";

    public bool IsStaleAt(DateTimeOffset nowUtc) => nowUtc > ExpiresAtUtc || Quality == EvidenceQuality.Stale;

    /// <summary>
    /// Derives a stable, owner-bound pseudonymous key from a Windows SID without persisting raw usernames or emails.
    /// Machine scope maps to <c>"MACHINE"</c>; missing/empty SIDs fail closed to <c>"UNKNOWN"</c>.
    /// </summary>
    public static string PseudonymousOwnerKey(string? sid, bool isMachineWide = false)
    {
        if (isMachineWide) return "MACHINE";
        if (string.IsNullOrWhiteSpace(sid)) return "UNKNOWN";
        var normalized = sid.Trim().ToUpperInvariant();
        if (string.Equals(normalized, "MACHINE", StringComparison.Ordinal)) return "MACHINE";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes("revifox-owner-v1|" + normalized));
        return "user:" + Convert.ToHexStringLower(hash)[..24];
    }

    /// <summary>Computes a privacy-safe SHA-256 fingerprint for a command/target string without persisting the raw command line.</summary>
    public static string PrivacySafeFingerprint(string domain, string rawValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(domain);
        ArgumentNullException.ThrowIfNull(rawValue);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(domain + "|" + rawValue.Trim()));
        return Convert.ToHexStringLower(hash)[..24];
    }
}
