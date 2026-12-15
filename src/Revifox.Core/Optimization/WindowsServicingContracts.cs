namespace Revifox.Core.Optimization;

public enum ServicingOperationKind
{
    CheckHealth,
    ScanHealth,
    RestoreHealth,
    VerifySystemFiles,
    EnableOptionalFeature,
    DisableOptionalFeature,
}

public enum ServicingOutcomeStatus
{
    Succeeded,
    SucceededRebootRequired,
    BlockedPrecondition,
    BlockedProtectedTarget,
    SourceUnavailable,
    Cancelled,
    Failed,
}

public sealed record ServicingPreconditions(
    bool IsElevated,
    bool ServicingOrRebootPending,
    long FreeSystemDriveBytes,
    bool RepairSourceAvailable = true);

public sealed record ServicingOperationResult(
    ServicingOperationKind Kind,
    ServicingOutcomeStatus Status,
    bool IsReversible,
    string RecoveryDisclosure,
    int ExitCode = 0,
    string? TargetFeatureName = null,
    bool? PriorFeatureEnabled = null,
    string Detail = "");

/// <summary>
/// servicing safety and precondition validator.
/// Protects Windows Update, Defender, BitLocker, Firewall, and critical servicing features while
/// enforcing elevation, servicing-conflict checks, free-space floor, and honest non-rollback disclosure.
/// </summary>
public static class WindowsServicingPolicy
{
    public const long MinFreeSpaceBytesForRepair = 2L * 1024 * 1024 * 1024; // 2 GiB

    private static readonly HashSet<string> AllowedOptionalFeatures = new(StringComparer.OrdinalIgnoreCase)
    {
        "TelnetClient",
        "TFTP",
        "Printing-XPSServices-Features",
        "WorkFolders-Client",
        "SMB1Protocol",
        "MediaPlayback",
        "WindowsMediaPlayer",
        "SearchEngine-Client-Package",
        "NetFx3",
        "Microsoft-Hyper-V-All",
        "Microsoft-Windows-Subsystem-Linux",
        "VirtualMachinePlatform",
        "Containers-DisposableClientVM",
        "LegacyComponents",
        "DirectPlay",
    };

    private static readonly string[] ProtectedFeatureTokens =
    [
        "defender", "security", "bitlocker", "firewall", "windowsupdate", "servicing", "uac", "hypervisor", "credentialguard",
    ];

    public static bool IsProtectedFeature(string? featureName)
    {
        if (string.IsNullOrWhiteSpace(featureName)) return true;
        foreach (var token in ProtectedFeatureTokens)
            if (featureName.Contains(token, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    public static bool IsSmb1(string? featureName) => string.Equals(featureName?.Trim(), "SMB1Protocol", StringComparison.OrdinalIgnoreCase);

    public static bool IsAllowedOptionalFeature(string? featureName) =>
        !string.IsNullOrWhiteSpace(featureName)
        && !IsProtectedFeature(featureName)
        && AllowedOptionalFeatures.Contains(featureName.Trim());

    public static ServicingOperationResult? ValidatePreconditions(
        ServicingOperationKind kind,
        ServicingPreconditions pre,
        string? featureName = null)
    {
        ArgumentNullException.ThrowIfNull(pre);
        var isReversible = kind is ServicingOperationKind.EnableOptionalFeature or ServicingOperationKind.DisableOptionalFeature;
        var disclosure = isReversible
            ? "Optional feature state change is reversible by restoring the captured prior enable/disable state (may require reboot)."
            : "CBS/DISM component store repairs and SFC scans cannot be rolled back by Revifox Undo.";

        if (isReversible)
        {
            if (IsProtectedFeature(featureName) || !IsAllowedOptionalFeature(featureName))
                return new(kind, ServicingOutcomeStatus.BlockedProtectedTarget, isReversible, disclosure, TargetFeatureName: featureName,
                    Detail: "Feature is protected or outside the engine-allowlisted optional features.");
            // SMB1 may be turned off, never on: not by Apply, not by Undo, not by recovery.
            if (kind == ServicingOperationKind.EnableOptionalFeature && IsSmb1(featureName))
                return new(kind, ServicingOutcomeStatus.BlockedProtectedTarget, isReversible, disclosure, TargetFeatureName: featureName,
                    Detail: "Revifox never enables SMB1. Use Windows Features if you really need it.");
        }

        if (!pre.IsElevated)
            return new(kind, ServicingOutcomeStatus.BlockedPrecondition, isReversible, disclosure, TargetFeatureName: featureName,
                Detail: "Administrator elevation is required for Windows servicing operations.");

        if (pre.ServicingOrRebootPending && kind is not ServicingOperationKind.CheckHealth)
            return new(kind, ServicingOutcomeStatus.BlockedPrecondition, isReversible, disclosure, TargetFeatureName: featureName,
                Detail: "A Windows Update or servicing reboot is already pending; complete the reboot before running servicing changes.");

        // A feature disable needs the room too: undoing it is an enable.
        if ((isReversible || kind is ServicingOperationKind.RestoreHealth) && pre.FreeSystemDriveBytes < MinFreeSpaceBytesForRepair)
            return new(kind, ServicingOutcomeStatus.BlockedPrecondition, isReversible, disclosure, TargetFeatureName: featureName,
                Detail: $"Insufficient free space on system drive ({pre.FreeSystemDriveBytes} bytes < {MinFreeSpaceBytesForRepair} bytes required).");

        if (kind is ServicingOperationKind.RestoreHealth or ServicingOperationKind.EnableOptionalFeature)
        {
            if (!pre.RepairSourceAvailable)
                return new(kind, ServicingOutcomeStatus.SourceUnavailable, isReversible, disclosure, TargetFeatureName: featureName,
                    Detail: "Windows servicing repair source (Windows Update or configured source media) is unavailable.");
        }

        return null;
    }
}
