namespace Revifox.Core;

/// <summary>
/// Read-only process counter sample inside a fixed post-logon observation window.
/// Binds PID + process creation time + normalized executable basename + owner pseudonymous key
/// without persisting raw command lines, full paths, or usernames.
/// </summary>
public sealed record ProcessCounterSample(
    int ProcessId,
    DateTimeOffset ProcessCreationTimeUtc,
    string ExecutableFileName,
    string OwnerPseudoKey,
    double? CpuMs,
    long? ReadBytes,
    long? WriteBytes,
    SourceStatus CounterStatus = SourceStatus.Ok,
    StartupLaunchIdentity? Launch = null,
    DateTimeOffset? CounterStartUtc = null,
    DateTimeOffset? CounterEndUtc = null,
    DateTimeOffset? SampledAtUtc = null);

/// <summary>Identity from a source that observed the registration launch, including the actual logon and workload.</summary>
public sealed record StartupLaunchIdentity(
    string TargetRef,
    string OwnerPseudoKey,
    string CommandFingerprint,
    string BootId,
    string LogonSessionId,
    string WorkloadFingerprint);

/// <summary>Correlated boot/logon readiness timing sample from a declared source.</summary>
public sealed record ReadinessTimingSample(
    double? ReadinessMs,
    string SourceName,
    string BootId,
    BootType BootType,
    DateTimeOffset MeasuredAtUtc,
    SourceStatus Status = SourceStatus.Ok);

/// <summary>Joined startup target evidence with explicit attribution quality and recommendation eligibility.</summary>
public sealed record StartupTargetEvidence(
    TypedStartupTarget Target,
    StartupObservationRecord Observation,
    bool LaunchMatched,
    int? MatchedProcessId,
    DateTimeOffset? MatchedProcessCreationUtc,
    double? CpuMs,
    long? ReadBytes,
    long? WriteBytes,
    double? ReadinessMs,
    string? ReadinessSource,
    EvidenceQuality Quality,
    bool EligibleForRecommendation,
    string? BlockReason = null);

/// <summary>Complete output of one startup evidence join pass including measured collector overhead.</summary>
public sealed record StartupEvidenceJoinReport(
    string ScanId,
    DateTimeOffset ObservedAtUtc,
    long WindowMs,
    TimeSpan CollectorWallDuration,
    double CollectorCpuMs,
    bool Canceled,
    BootLogonIdentity Context,
    IReadOnlyList<StartupTargetEvidence> Targets,
    IReadOnlyList<StartupObservationRecord> Observations,
    IReadOnlyList<EvidenceRecord> Evidence);
