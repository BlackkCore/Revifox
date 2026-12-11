namespace Revifox.Core.Apps;

public enum AppRecoveryClassification
{
    ReinstallAvailableDataNotGuaranteed,
    ReinstallUnavailableOrUnknown,
    NotReversibleDataLostOnRemoval,
}

public enum AppRemovalScope
{
    CurrentUserAppX,
    ProvisionedAllFutureUsers,
    Win32Machine,
    Win32User,
}

public enum AppRemovalEligibilityStatus
{
    EligibleManualOnly,
    BlockedProtectedDependency,
    BlockedWrongUserSid,
    BlockedManagedPolicy,
    BlockedServicingOrRebootPending,
    BlockedUnsupportedProvider,
    RequiresExplicitDisclosureAcknowledgement,
}

public sealed record AppXRemovalDescriptor(
    string PackageFamilyName,
    string PackageFullName,
    string OwnerSid,
    bool IsFrameworkOrResource,
    bool IsSystemOrSecurity,
    bool IsHardwareOrAccessibility,
    bool PolicyControlled,
    string? StoreProductId = null,
    string? WinGetPackageId = null);

public sealed record ProvisionedPackageDescriptor(
    string PackageName,
    string DisplayName,
    string Version,
    bool IsFrameworkOrSystem,
    bool IsHardwareOrAccessibility,
    bool PolicyControlled,
    bool ServicingOrRebootPending,
    bool AlsoInstalledForCurrentUser,
    string? StoreProductId = null,
    string? WinGetPackageId = null);

public sealed record AppRemovalAssessment(
    string TargetIdentity,
    AppRemovalScope Scope,
    AppRemovalEligibilityStatus Status,
    AppRecoveryClassification Recovery,
    bool SelectedByDefault,
    string Disclosure,
    string Reason,
    string? ReinstallCoordinates = null);

/// <summary>
/// (installed AppX/MSIX) and (provisioned AppX) deterministic eligibility and disclosure evaluator.
/// Never preselects any removal, enforces exact owner SID and dependency protections, and never promises
/// application data or settings restoration upon package reinstallation.
/// </summary>
public static class AppPackageRemovalEvaluator
{
    public static AppRemovalAssessment EvaluateInstalledAppX(
        AppXRemovalDescriptor pkg,
        string callerSid,
        bool disclosureAcknowledged)
    {
        ArgumentNullException.ThrowIfNull(pkg);

        var coords = FormatCoordinates(pkg.StoreProductId, pkg.WinGetPackageId);
        var recovery = coords is not null
            ? AppRecoveryClassification.ReinstallAvailableDataNotGuaranteed
            : AppRecoveryClassification.ReinstallUnavailableOrUnknown;

        var disclosure = coords is not null
            ? $"Removing '{pkg.PackageFullName}' for user SID '{pkg.OwnerSid}' deletes per-user app registration and local app data. Reinstall may be available via {coords}, but reinstallation does NOT guarantee restoration of app data, sign-in state, or licenses."
            : $"Removing '{pkg.PackageFullName}' for user SID '{pkg.OwnerSid}' deletes per-user app registration and local app data. No verified Store or WinGet reinstall coordinates are available; removal is effectively irreversible.";

        if (string.IsNullOrWhiteSpace(pkg.PackageFamilyName) || string.IsNullOrWhiteSpace(pkg.PackageFullName))
            return new(pkg.PackageFamilyName ?? "", AppRemovalScope.CurrentUserAppX, AppRemovalEligibilityStatus.BlockedUnsupportedProvider, recovery, false, disclosure, "Missing exact package family/full-name identity.", coords);

        if (string.IsNullOrWhiteSpace(callerSid) || !string.Equals(pkg.OwnerSid, callerSid, StringComparison.OrdinalIgnoreCase))
            return new(pkg.PackageFullName, AppRemovalScope.CurrentUserAppX, AppRemovalEligibilityStatus.BlockedWrongUserSid, recovery, false, disclosure, "Refused: package owner SID does not match the signed-in caller SID (cross-user AppX removal must be authorized separately).", coords);

        if (pkg.IsFrameworkOrResource || pkg.IsSystemOrSecurity || pkg.IsHardwareOrAccessibility)
            return new(pkg.PackageFullName, AppRemovalScope.CurrentUserAppX, AppRemovalEligibilityStatus.BlockedProtectedDependency, recovery, false, disclosure, "Protected: framework, system, security, accessibility, or hardware-companion package cannot be removed.", coords);

        if (pkg.PolicyControlled)
            return new(pkg.PackageFullName, AppRemovalScope.CurrentUserAppX, AppRemovalEligibilityStatus.BlockedManagedPolicy, recovery, false, disclosure, "Blocked: application management is controlled by organizational policy.", coords);

        if (!disclosureAcknowledged)
            return new(pkg.PackageFullName, AppRemovalScope.CurrentUserAppX, AppRemovalEligibilityStatus.RequiresExplicitDisclosureAcknowledgement, recovery, false, disclosure, "Requires explicit user acknowledgement of app data, license, and reinstall limitations.", coords);

        return new(pkg.PackageFullName, AppRemovalScope.CurrentUserAppX, AppRemovalEligibilityStatus.EligibleManualOnly, recovery, SelectedByDefault: false, disclosure, "Eligible for individually authorized manual removal (never preselected).", coords);
    }

    public static AppRemovalAssessment EvaluateProvisionedDeprovision(
        ProvisionedPackageDescriptor pkg,
        bool disclosureAcknowledged)
    {
        ArgumentNullException.ThrowIfNull(pkg);

        var coords = FormatCoordinates(pkg.StoreProductId, pkg.WinGetPackageId);
        var recovery = coords is not null
            ? AppRecoveryClassification.ReinstallAvailableDataNotGuaranteed
            : AppRecoveryClassification.ReinstallUnavailableOrUnknown;

        var existingNote = pkg.AlsoInstalledForCurrentUser
            ? "Existing user registrations (including the current user) remain installed unless you remove them separately."
            : "This package is provisioned for future user accounts only.";

        var disclosure = $"Deprovisioning '{pkg.PackageName}' stops Windows from auto-installing this package for future new user accounts. {existingNote} Deprovisioning cannot be automatically undone without source provisioning media or manual reinstall ({coords ?? "no verified reinstall coordinates"}).";

        if (string.IsNullOrWhiteSpace(pkg.PackageName))
            return new("", AppRemovalScope.ProvisionedAllFutureUsers, AppRemovalEligibilityStatus.BlockedUnsupportedProvider, recovery, false, disclosure, "Missing exact provisioned package name.", coords);

        if (pkg.IsFrameworkOrSystem || pkg.IsHardwareOrAccessibility)
            return new(pkg.PackageName, AppRemovalScope.ProvisionedAllFutureUsers, AppRemovalEligibilityStatus.BlockedProtectedDependency, recovery, false, disclosure, "Protected: framework, system, accessibility, or hardware-companion provisioned package cannot be deprovisioned.", coords);

        if (pkg.PolicyControlled)
            return new(pkg.PackageName, AppRemovalScope.ProvisionedAllFutureUsers, AppRemovalEligibilityStatus.BlockedManagedPolicy, recovery, false, disclosure, "Blocked: provisioned package management is controlled by organizational policy.", coords);

        if (pkg.ServicingOrRebootPending)
            return new(pkg.PackageName, AppRemovalScope.ProvisionedAllFutureUsers, AppRemovalEligibilityStatus.BlockedServicingOrRebootPending, recovery, false, disclosure, "Blocked: Windows servicing or reboot is pending; complete reboot before modifying provisioned packages.", coords);

        if (!disclosureAcknowledged)
            return new(pkg.PackageName, AppRemovalScope.ProvisionedAllFutureUsers, AppRemovalEligibilityStatus.RequiresExplicitDisclosureAcknowledgement, recovery, false, disclosure, "Requires explicit user acknowledgement of future-user provisioning scope and recovery limits.", coords);

        return new(pkg.PackageName, AppRemovalScope.ProvisionedAllFutureUsers, AppRemovalEligibilityStatus.EligibleManualOnly, recovery, SelectedByDefault: false, disclosure, "Eligible for individually authorized deprovisioning (future users only; never preselected).", coords);
    }

    private static string? FormatCoordinates(string? storeProductId, string? winGetPackageId)
    {
        if (!string.IsNullOrWhiteSpace(winGetPackageId) && !string.IsNullOrWhiteSpace(storeProductId))
            return $"WinGet:{winGetPackageId} / Store:{storeProductId}";
        if (!string.IsNullOrWhiteSpace(winGetPackageId)) return $"WinGet:{winGetPackageId}";
        if (!string.IsNullOrWhiteSpace(storeProductId)) return $"Store:{storeProductId}";
        return null;
    }
}
