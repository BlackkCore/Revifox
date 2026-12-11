namespace Revifox.Core;

/// <summary>
/// Explicit four-state boolean inventory value.
/// Missing or access-denied data NEVER implies <see cref="Disabled"/>.
/// </summary>
public enum KnownBoolState
{
    Unknown = 0,
    Enabled = 1,
    Disabled = 2,
    Denied = 3,
}

/// <summary>Observed Windows pending-reboot indicators.</summary>
public sealed record PendingRebootSnapshot(
    KnownBoolState CbsRebootPending,
    KnownBoolState WindowsUpdateRebootRequired,
    KnownBoolState PendingFileRenameOperations)
{
    public bool AnyRebootPending =>
        CbsRebootPending == KnownBoolState.Enabled
        || WindowsUpdateRebootRequired == KnownBoolState.Enabled
        || PendingFileRenameOperations == KnownBoolState.Enabled;

    public bool AnySignalUnknownOrDenied =>
        CbsRebootPending is KnownBoolState.Unknown or KnownBoolState.Denied
        || WindowsUpdateRebootRequired is KnownBoolState.Unknown or KnownBoolState.Denied
        || PendingFileRenameOperations is KnownBoolState.Unknown or KnownBoolState.Denied;
}

/// <summary>Observed OS security/control signals. Unknown/Denied never implies Disabled.</summary>
public sealed record SecurityControlSnapshot(
    KnownBoolState UacEnabled,
    KnownBoolState SecureBootEnabled,
    KnownBoolState HvciEnabled,
    KnownBoolState DefenderTamperProtection,
    KnownBoolState DefenderRealTimeProtection);

/// <summary>
/// Combined OS, servicing, management, pending-reboot, and security control inventory.
/// </summary>
public sealed record WindowsPolicySecurityInventory(
    string ScanId,
    DateTimeOffset ObservedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    EvidenceScope ActorScope,
    OsInfo? Os,
    ManagedPcAssessment ManagedPc,
    PendingRebootSnapshot PendingReboot,
    SecurityControlSnapshot Security,
    EvidenceQuality Quality,
    IReadOnlyList<EvidenceRecord> Evidence)
{
    public string PolicySecurityFingerprint =>
        EvidenceRecord.PrivacySafeFingerprint(
            "win-policy-sec-v1",
            $"{Os?.Build}.{Os?.Ubr}|{Os?.Edition}|{Os?.Architecture}|{ManagedPc.State}|{PendingReboot.AnyRebootPending}|{Security.UacEnabled}|{Security.SecureBootEnabled}|{Security.HvciEnabled}|{Security.DefenderTamperProtection}|{Security.DefenderRealTimeProtection}");
}
