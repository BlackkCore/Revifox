namespace Revifox.Core;

/// <summary>
/// Bounded per-target startup observation persisted in the existing <c>MeasurementStore</c>.
/// Stores privacy-safe target references, owner pseudonymous keys, command fingerprints, and real measured
/// readiness/CPU/I/O counters only — never raw command lines or invented scores.
/// </summary>
public sealed record StartupObservationRecord(
    DateTimeOffset RunAtUtc,
    string BootId,
    string? LogonSessionId,
    BootType BootType,
    string OwnerPseudoKey,
    string TargetRef,
    string? CommandFingerprint,
    DateTimeOffset ObservedAtUtc,
    long WindowMs,
    double? ReadinessMs,
    string? ReadinessSource,
    double? CpuMs,
    long? ReadBytes,
    long? WriteBytes,
    bool LaunchMatched,
    DateTimeOffset? ProcessCreationUtc,
    EvidenceQuality Quality,
    string? Reason = null,
    DateTimeOffset? ExpiresAtUtc = null,
    string? ComparableContext = null);

/// <summary>Counts of expired routine observations pruned in one bounded retention pass.</summary>
public sealed record StartupObservationRetentionResult(int ObservationsPruned, int EvidencePruned);
