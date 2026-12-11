using Revifox.Core.Optimization;

namespace Revifox.Core.Tests.Optimization;

public sealed class PrivacyAndServicingCoreTests
{
    // ---- Privacy & AI ----

    [Fact]
    public void Cat03B_Recall_requires_24H2_build_and_explicit_irreversible_snapshot_loss_acknowledgement()
    {
        var oldBuild = PrivacyAndAiControlEvaluator.Evaluate(PrivacyAndAiControlEvaluator.RecallSettingKey, osBuild: 22631, isCurrentUserHive: true, policyControlled: false, irreversibleDataLossAcknowledged: true);
        Assert.Equal(PrivacyControlDisposition.UnsupportedOsVersion, oldBuild.Disposition);

        var unacked = PrivacyAndAiControlEvaluator.Evaluate(PrivacyAndAiControlEvaluator.RecallSettingKey, osBuild: 26100, isCurrentUserHive: true, policyControlled: false, irreversibleDataLossAcknowledged: false);
        Assert.Equal(PrivacyControlDisposition.RequiresIrreversibleDataLossAcknowledgement, unacked.Disposition);
        Assert.True(unacked.HasIrreversibleDataLossSideEffect);
        Assert.Contains("permanently deletes", unacked.DisclosureText!, StringComparison.OrdinalIgnoreCase);

        var acked = PrivacyAndAiControlEvaluator.Evaluate(PrivacyAndAiControlEvaluator.RecallSettingKey, osBuild: 26100, isCurrentUserHive: true, policyControlled: false, irreversibleDataLossAcknowledged: true);
        Assert.Equal(PrivacyControlDisposition.EligibleReversible, acked.Disposition);
        Assert.True(acked.HasIrreversibleDataLossSideEffect);
    }

    [Fact]
    public void Cat03B_managed_policy_and_wrong_account_scope_are_blocked()
    {
        var gpo = PrivacyAndAiControlEvaluator.Evaluate(PrivacyAndAiControlEvaluator.CopilotSettingKey, osBuild: 26100, isCurrentUserHive: true, policyControlled: true);
        Assert.Equal(PrivacyControlDisposition.BlockedManagedPolicy, gpo.Disposition);

        var wrongUser = PrivacyAndAiControlEvaluator.Evaluate(PrivacyAndAiControlEvaluator.CopilotSettingKey, osBuild: 26100, isCurrentUserHive: false, policyControlled: false);
        Assert.Equal(PrivacyControlDisposition.WrongAccountScope, wrongUser.Disposition);
    }

    // ---- Servicing Policy ----

    [Theory]
    [InlineData("Windows-Defender-Default-Definitions")]
    [InlineData("BitLocker-Utilities")]
    [InlineData("WindowsUpdate-Core")]
    [InlineData("ArbitraryUnlistedFeature")]
    public void Cat03C_protected_or_unlisted_features_are_blocked(string featureName)
    {
        var pre = new ServicingPreconditions(IsElevated: true, ServicingOrRebootPending: false, FreeSystemDriveBytes: 10L << 30, RepairSourceAvailable: true);
        var res = WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.DisableOptionalFeature, pre, featureName);
        Assert.NotNull(res);
        Assert.Equal(ServicingOutcomeStatus.BlockedProtectedTarget, res.Status);
    }

    [Fact]
    public void Cat03C_preconditions_block_pending_reboot_low_space_missing_source_and_non_admin()
    {
        var ok = new ServicingPreconditions(IsElevated: true, ServicingOrRebootPending: false, FreeSystemDriveBytes: 10L << 30, RepairSourceAvailable: true);
        Assert.Null(WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.RestoreHealth, ok));

        var pending = ok with { ServicingOrRebootPending = true };
        Assert.Equal(ServicingOutcomeStatus.BlockedPrecondition, WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.RestoreHealth, pending)!.Status);
        Assert.Null(WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.CheckHealth, pending)); // CheckHealth is read-only

        var lowSpace = ok with { FreeSystemDriveBytes = 512L << 20 };
        Assert.Equal(ServicingOutcomeStatus.BlockedPrecondition, WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.RestoreHealth, lowSpace)!.Status);

        var noSource = ok with { RepairSourceAvailable = false };
        Assert.Equal(ServicingOutcomeStatus.SourceUnavailable, WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.RestoreHealth, noSource)!.Status);

        var nonAdmin = ok with { IsElevated = false };
        Assert.Equal(ServicingOutcomeStatus.BlockedPrecondition, WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.CheckHealth, nonAdmin)!.Status);
    }

    [Fact]
    public void Cat03C_smb1_is_never_enabled_and_every_feature_change_needs_free_space()
    {
        var ok = new ServicingPreconditions(IsElevated: true, ServicingOrRebootPending: false, FreeSystemDriveBytes: 10L << 30);
        Assert.Equal(ServicingOutcomeStatus.BlockedProtectedTarget,
            WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.EnableOptionalFeature, ok, "smb1protocol")!.Status);
        Assert.Null(WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.DisableOptionalFeature, ok, "SMB1Protocol"));
        // Undoing a disable is an enable, so a disable with no room to undo it is refused too.
        Assert.Equal(ServicingOutcomeStatus.BlockedPrecondition,
            WindowsServicingPolicy.ValidatePreconditions(ServicingOperationKind.DisableOptionalFeature, ok with { FreeSystemDriveBytes = 1 }, "TelnetClient")!.Status);
    }
}
