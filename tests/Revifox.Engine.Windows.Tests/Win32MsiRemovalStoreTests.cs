using Revifox.Core.Apps;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class Win32MsiRemovalStoreTests
{
    private const string ValidGuid = "{11111111-2222-3333-4444-555555555555}";

    [Fact]
    public void Unknown_msi_inventory_prevents_dispatch_and_unknown_product_requires_absent_readback()
    {
        var product = new Win32ProductDescriptor("p", "Tool", "Vendor", "1.0", Win32ProviderKind.WindowsInstallerMsi,
            AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit64, ValidGuid, null, null, false, false);
        var unknown = new WindowsMsiRemovalStore((_, _, _) => null, (_, _) => throw new InvalidOperationException(), (_, _, _) => "Tool");
        Assert.Equal(Win32RemovalOutcomeStatus.Failed, unknown.UninstallMsi(product, false, TestContext.Current.CancellationToken).Status);
        var stillPresent = new WindowsMsiRemovalStore((_, _, _) => true, (_, _) => (1605, "", false), (_, _, _) => "Tool");
        var failed = stillPresent.UninstallMsi(product, false, TestContext.Current.CancellationToken);
        Assert.Equal(Win32RemovalOutcomeStatus.Failed, failed.Status);
        Assert.False(failed.ReconciledAbsent);
    }

    [Fact]
    public void T_APP_02W_rejects_raw_ARP_argument_injection_wrong_SID_and_protected_components()
    {
        var rawArp = new Win32ProductDescriptor("p1", "SampleApp", "Vendor", "1.0", Win32ProviderKind.UnsupportedRawArp, AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit64, null, null, null, false, false);
        Assert.Equal(AppRemovalEligibilityStatus.BlockedUnsupportedProvider, Win32RemovalEvaluator.Evaluate(rawArp, null, disclosureAcknowledged: true).Status);

        var injectedGuid = rawArp with { Provider = Win32ProviderKind.WindowsInstallerMsi, MsiProductCode = $"{ValidGuid} /qn & calc.exe" };
        Assert.Equal(AppRemovalEligibilityStatus.BlockedUnsupportedProvider, Win32RemovalEvaluator.Evaluate(injectedGuid, null, true).Status);

        var userScoped = rawArp with { Provider = Win32ProviderKind.WindowsInstallerMsi, MsiProductCode = ValidGuid, Scope = AppRemovalScope.Win32User, OwnerSid = "S-1-5-21-1-2-3-1001" };
        Assert.Equal(AppRemovalEligibilityStatus.BlockedWrongUserSid, Win32RemovalEvaluator.Evaluate(userScoped, "S-1-5-21-1-2-3-1002", true).Status);

        var ok = Win32RemovalEvaluator.Evaluate(userScoped, "S-1-5-21-1-2-3-1001", disclosureAcknowledged: true);
        Assert.Equal(AppRemovalEligibilityStatus.EligibleManualOnly, ok.Status);
        Assert.False(ok.SelectedByDefault);
        Assert.Equal(AppRecoveryClassification.NotReversibleDataLostOnRemoval, ok.Recovery);
    }

    [Fact]
    public void T_APP_02W_msi_store_reconciles_before_retry_handles_reboot_and_user_cancel_and_blocks_injection()
    {
        var installed = true;
        var calls = 0;
        var nextExit = 3010;

        var store = new WindowsMsiRemovalStore(
            displayNameProbe: (_, _, _) => "Vendor Tool",
            presenceProbe: (guid, scope, view) => installed && guid == ValidGuid && view == Win32ArchitectureView.Bit32Wow64,
            msiRunner: (args, ct) =>
            {
                calls++;
                Assert.Equal(["/x", ValidGuid, "/norestart"], args);
                if (nextExit is 0 or 3010) installed = false;
                return (nextExit, "", false);
            });

        var product = new Win32ProductDescriptor("p-32", "Vendor Tool", "Vendor Inc", "2.0", Win32ProviderKind.WindowsInstallerMsi, AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit32Wow64, ValidGuid, null, null, false, false);

        // User-cancelled interactive uninstall (1602) leaves product installed.
        nextExit = 1602;
        var cancelled = store.UninstallMsi(product, allowInteractiveUi: true, TestContext.Current.CancellationToken);
        Assert.Equal(Win32RemovalOutcomeStatus.UserCancelled, cancelled.Status);
        Assert.False(cancelled.ReconciledAbsent);

        // Retry succeeds with reboot required (3010) and reconciles absent.
        nextExit = 3010;
        var reboot = store.UninstallMsi(product, allowInteractiveUi: true, TestContext.Current.CancellationToken);
        Assert.Equal(Win32RemovalOutcomeStatus.SucceededRebootRequired, reboot.Status);
        Assert.True(reboot.ReconciledAbsent);

        // Subsequent retry reconciles AlreadyAbsent without invoking msiexec again.
        var callsBeforeRetry = calls;
        var retry = store.UninstallMsi(product, allowInteractiveUi: true, TestContext.Current.CancellationToken);
        Assert.Equal(Win32RemovalOutcomeStatus.AlreadyAbsent, retry.Status);
        Assert.Equal(callsBeforeRetry, calls);

        // Injected GUID refused without invoking msiexec.
        var bad = store.UninstallMsi(product with { MsiProductCode = $"{ValidGuid} /qn" }, true, TestContext.Current.CancellationToken);
        Assert.Equal(Win32RemovalOutcomeStatus.BlockedUnsupportedOrInvalid, bad.Status);
        Assert.Equal(callsBeforeRetry, calls);
    }

    [Theory]
    [InlineData("Contoso Antivirus")]
    [InlineData("Contoso Firewall")]
    [InlineData(null)]
    public void Registered_name_of_a_security_product_or_an_unreadable_name_blocks_dispatch(string? registeredName)
    {
        // The engine only knows the product GUID, so the deny list has to see the name Windows registered.
        var store = new WindowsMsiRemovalStore((_, _, _) => true, (_, _) => throw new InvalidOperationException(), (_, _, _) => registeredName);
        var product = new Win32ProductDescriptor("p", ValidGuid, "VerifiedMsi", "msi", Win32ProviderKind.WindowsInstallerMsi,
            AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit64, ValidGuid, null, null, false, false);
        Assert.Equal(Win32RemovalOutcomeStatus.BlockedUnsupportedOrInvalid, store.UninstallMsi(product, false, TestContext.Current.CancellationToken).Status);
    }
}
