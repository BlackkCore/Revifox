using Revifox.Core.Apps;

namespace Revifox.Core.Tests.Apps;

public sealed class AppPackageRemovalTests
{
    private const string CallerSid = "S-1-5-21-1000-2000-3000-1001";
    private const string OtherSid = "S-1-5-21-1000-2000-3000-1002";

    // ---- T- ----

    [Fact]
    public void T_APP_02R_wrong_SID_protected_policy_and_missing_disclosure_are_refused()
    {
        var basePkg = new AppXRemovalDescriptor(
            PackageFamilyName: "Vendor.SampleApp_8wekyb3d8bbwe",
            PackageFullName: "Vendor.SampleApp_1.2.3.0_x64__8wekyb3d8bbwe",
            OwnerSid: CallerSid,
            IsFrameworkOrResource: false,
            IsSystemOrSecurity: false,
            IsHardwareOrAccessibility: false,
            PolicyControlled: false,
            StoreProductId: "9NBLGGH12345");

        // Wrong SID refused
        var wrongSid = AppPackageRemovalEvaluator.EvaluateInstalledAppX(basePkg with { OwnerSid = OtherSid }, CallerSid, disclosureAcknowledged: true);
        Assert.Equal(AppRemovalEligibilityStatus.BlockedWrongUserSid, wrongSid.Status);
        Assert.False(wrongSid.SelectedByDefault);

        // Framework / hardware / accessibility refused
        Assert.Equal(AppRemovalEligibilityStatus.BlockedProtectedDependency,
            AppPackageRemovalEvaluator.EvaluateInstalledAppX(basePkg with { IsFrameworkOrResource = true }, CallerSid, true).Status);
        Assert.Equal(AppRemovalEligibilityStatus.BlockedProtectedDependency,
            AppPackageRemovalEvaluator.EvaluateInstalledAppX(basePkg with { IsHardwareOrAccessibility = true }, CallerSid, true).Status);

        // Policy controlled refused
        Assert.Equal(AppRemovalEligibilityStatus.BlockedManagedPolicy,
            AppPackageRemovalEvaluator.EvaluateInstalledAppX(basePkg with { PolicyControlled = true }, CallerSid, true).Status);

        // Missing disclosure acknowledgement blocked
        var unacked = AppPackageRemovalEvaluator.EvaluateInstalledAppX(basePkg, CallerSid, disclosureAcknowledged: false);
        Assert.Equal(AppRemovalEligibilityStatus.RequiresExplicitDisclosureAcknowledgement, unacked.Status);
        Assert.Contains("does NOT guarantee restoration of app data", unacked.Disclosure, StringComparison.OrdinalIgnoreCase);

        // Eligible manual-only when acknowledged, never preselected, honest recovery classification
        var ok = AppPackageRemovalEvaluator.EvaluateInstalledAppX(basePkg, CallerSid, disclosureAcknowledged: true);
        Assert.Equal(AppRemovalEligibilityStatus.EligibleManualOnly, ok.Status);
        Assert.False(ok.SelectedByDefault);
        Assert.Equal(AppRecoveryClassification.ReinstallAvailableDataNotGuaranteed, ok.Recovery);

        // Without Store/WinGet coordinates, recovery is ReinstallUnavailableOrUnknown
        var noCoords = AppPackageRemovalEvaluator.EvaluateInstalledAppX(basePkg with { StoreProductId = null, WinGetPackageId = null }, CallerSid, true);
        Assert.Equal(AppRecoveryClassification.ReinstallUnavailableOrUnknown, noCoords.Recovery);
    }

    // ---- T- ----

    [Fact]
    public void T_APP_02P_distinguishes_provisioned_future_users_and_blocks_protected_policy_or_servicing()
    {
        var pkg = new ProvisionedPackageDescriptor(
            PackageName: "Vendor.PromoApp_1.0.0.0_neutral_~_8wekyb3d8bbwe",
            DisplayName: "Vendor.PromoApp",
            Version: "1.0.0.0",
            IsFrameworkOrSystem: false,
            IsHardwareOrAccessibility: false,
            PolicyControlled: false,
            ServicingOrRebootPending: false,
            AlsoInstalledForCurrentUser: true,
            StoreProductId: "9NBLGGH99999");

        Assert.Equal(AppRemovalEligibilityStatus.BlockedProtectedDependency,
            AppPackageRemovalEvaluator.EvaluateProvisionedDeprovision(pkg with { IsFrameworkOrSystem = true }, true).Status);
        Assert.Equal(AppRemovalEligibilityStatus.BlockedManagedPolicy,
            AppPackageRemovalEvaluator.EvaluateProvisionedDeprovision(pkg with { PolicyControlled = true }, true).Status);
        Assert.Equal(AppRemovalEligibilityStatus.BlockedServicingOrRebootPending,
            AppPackageRemovalEvaluator.EvaluateProvisionedDeprovision(pkg with { ServicingOrRebootPending = true }, true).Status);

        var ok = AppPackageRemovalEvaluator.EvaluateProvisionedDeprovision(pkg, disclosureAcknowledged: true);
        Assert.Equal(AppRemovalEligibilityStatus.EligibleManualOnly, ok.Status);
        Assert.Equal(AppRemovalScope.ProvisionedAllFutureUsers, ok.Scope);
        Assert.False(ok.SelectedByDefault);
        Assert.Contains("future new user accounts", ok.Disclosure, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("remove them separately", ok.Disclosure, StringComparison.Ordinal);
    }
}
