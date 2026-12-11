namespace Revifox.Core;

/// <summary>
/// Stable boot, logon, account, and OS/architecture context captured at discovery time.
/// Missing or denied fields stay null/Unknown and are never guessed.
/// </summary>
public sealed record BootLogonIdentity(
    string? BootId,
    DateTimeOffset? BootTimeUtc,
    BootType BootType,
    string? LogonSessionId,
    DateTimeOffset? LogonTimeUtc,
    string OwnerPseudoKey,
    bool AccountScopeKnown,
    int? OsBuild,
    int? OsUbr,
    string? OsFeatureVersion,
    string? OsEdition,
    string? Architecture,
    EvidenceQuality Quality,
    string? Reason = null)
{
    public bool HasTrustworthyBootAndLogon =>
        !string.IsNullOrWhiteSpace(BootId)
        && BootTimeUtc.HasValue
        && BootType != BootType.Unknown
        && !string.IsNullOrWhiteSpace(LogonSessionId)
        && LogonTimeUtc.HasValue
        && AccountScopeKnown
        && Quality is EvidenceQuality.Measured or EvidenceQuality.Reported;
}

/// <summary>
/// Typed, owner-bound startup target produced by discovery.
/// Target identity is bound to scope, owner pseudonymous key, hive/view/subkey, and command fingerprint —
/// never inferred from a display label or PID alone. Raw command lines are never stored.
/// </summary>
public sealed record TypedStartupTarget(
    string TargetRef,
    StartupSource Source,
    RunScope? RunScope,
    string OwnerPseudoKey,
    string HiveAndView,
    string SubKeyOrFolder,
    string DisplayName,
    string NameFingerprint,
    string? CommandFingerprint,
    string? ExecutableFileName,
    bool? ApprovalEnabled,
    EvidenceQuality Quality,
    string? Reason = null)
{
    public bool IsMachineWide => Source is StartupSource.RunKeyMachine or StartupSource.RunKey32 or StartupSource.StartupFolderMachine or StartupSource.ServiceAuto;
}

/// <summary>
/// Bounded output of one typed startup discovery pass, including per-source statuses,
/// privacy-safe typed targets, boot/logon/OS/arch identity, collector duration, and canonical <see cref="EvidenceRecord"/>s.
/// </summary>
public sealed record StartupDiscoverySnapshot(
    string ScanId,
    DateTimeOffset ObservedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    TimeSpan Duration,
    bool Canceled,
    BootLogonIdentity Context,
    IReadOnlyList<TypedStartupTarget> Targets,
    IReadOnlyDictionary<StartupSource, SourceStatus> SourceStatuses,
    IReadOnlyList<EvidenceRecord> Evidence)
{
    public bool IsStaleAt(DateTimeOffset nowUtc) => nowUtc > ExpiresAtUtc;
}
