namespace Revifox.Core.Apps;

public enum Win32ProviderKind
{
    UnsupportedRawArp = 0,
    WindowsInstallerMsi = 1,
    VerifiedWinGet = 2,
}

public enum Win32ArchitectureView
{
    Bit64 = 0,
    Bit32Wow64 = 1,
}

public enum Win32RemovalOutcomeStatus
{
    Succeeded,
    SucceededRebootRequired,
    UserCancelled,
    BusyAnotherInstallInProgress,
    AlreadyAbsent,
    BlockedUnsupportedOrInvalid,
    Cancelled,
    Failed,
}

public sealed record Win32ProductDescriptor(
    string ProductId,
    string DisplayName,
    string Publisher,
    string Version,
    Win32ProviderKind Provider,
    AppRemovalScope Scope,
    Win32ArchitectureView ArchitectureView,
    string? MsiProductCode,
    string? WinGetPackageId,
    string? OwnerSid,
    bool IsSystemOrSecurityComponent,
    bool PolicyControlled);

public sealed record Win32RemovalResult(
    Win32RemovalOutcomeStatus Status,
    string ProductId,
    Win32ProviderKind Provider,
    bool ReconciledAbsent,
    int ExitCode,
    AppRecoveryClassification Recovery,
    string Detail = "");

/// <summary>
/// verified Win32/MSI removal eligibility evaluator.
/// Strictly rejects raw ARP uninstall strings, arbitrary commands, and unverified providers; allows only
/// exact GUID-validated Windows Installer (MSI) or verified WinGet provider paths, and never promises exact Undo.
/// </summary>
public static class Win32RemovalEvaluator
{
    public static bool IsValidMsiProductCode(string? productCode) =>
        !string.IsNullOrWhiteSpace(productCode)
        && Guid.TryParseExact(productCode.Trim(), "B", out _);

    public static AppRemovalAssessment Evaluate(
        Win32ProductDescriptor product,
        string? callerSid,
        bool disclosureAcknowledged)
    {
        ArgumentNullException.ThrowIfNull(product);

        var coords = !string.IsNullOrWhiteSpace(product.WinGetPackageId) ? $"WinGet:{product.WinGetPackageId}" : null;
        var recovery = coords is not null
            ? AppRecoveryClassification.ReinstallAvailableDataNotGuaranteed
            : AppRecoveryClassification.NotReversibleDataLostOnRemoval;

        var disclosure = $"Uninstalling '{product.DisplayName}' ({product.Version}) via {product.Provider} is executed by the vendor/Windows Installer uninstaller. Revifox cannot guarantee exact Undo or restoration of application data/settings.";

        if (product.IsSystemOrSecurityComponent)
            return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.BlockedProtectedDependency, recovery, false, disclosure, "Protected: system, runtime, driver, or security component cannot be removed.", coords);

        if (product.PolicyControlled)
            return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.BlockedManagedPolicy, recovery, false, disclosure, "Blocked: Win32 software removal is controlled by organizational policy.", coords);

        if (product.Scope == AppRemovalScope.Win32User &&
            (string.IsNullOrWhiteSpace(callerSid) || !string.Equals(product.OwnerSid, callerSid, StringComparison.OrdinalIgnoreCase)))
            return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.BlockedWrongUserSid, recovery, false, disclosure, "Refused: per-user Win32 installation belongs to a different user SID.", coords);

        if (string.IsNullOrWhiteSpace(product.Publisher))
            return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.BlockedUnsupportedProvider, recovery, false, disclosure, "Refused: verified publisher metadata is missing.", coords);

        if (product.Provider == Win32ProviderKind.UnsupportedRawArp)
            return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.BlockedUnsupportedProvider, recovery, false, disclosure, "Unsupported: raw ARP UninstallString execution is permanently refused; only verified MSI ProductCode or WinGet provider paths are allowed.", coords);

        if (product.Provider == Win32ProviderKind.WindowsInstallerMsi && !IsValidMsiProductCode(product.MsiProductCode))
            return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.BlockedUnsupportedProvider, recovery, false, disclosure, "Refused: MSI ProductCode must be a strict braced GUID ({XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}) with no extra arguments.", coords);

        if (product.Provider == Win32ProviderKind.VerifiedWinGet && string.IsNullOrWhiteSpace(product.WinGetPackageId))
            return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.BlockedUnsupportedProvider, recovery, false, disclosure, "Refused: verified WinGet package ID is missing.", coords);

        if (!disclosureAcknowledged)
            return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.RequiresExplicitDisclosureAcknowledgement, recovery, false, disclosure, "Requires explicit user selection and acknowledgement of third-party uninstaller recovery limits.", coords);

        return new(product.ProductId, product.Scope, AppRemovalEligibilityStatus.EligibleManualOnly, recovery, SelectedByDefault: false, disclosure, "Eligible for verified provider removal (never preselected).", coords);
    }
}
