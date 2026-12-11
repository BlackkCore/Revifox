using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class ProvisionedPackageStoreTests
{
    [Fact]
    public void T_APP_02P_dism_store_reconciles_removal_handles_reboot_3010_and_blocks_protected_packages()
    {
        var provisioned = new List<string> { "Vendor.PromoApp_1.0.0.0_neutral_~_8wekyb3d8bbwe" };
        var dismCalls = 0;

        var store = new WindowsProvisionedPackageStore((args, ct) =>
        {
            dismCalls++;
            if (args.Contains("/Get-ProvisionedAppxPackages"))
            {
                var text = string.Join("\r\n\r\n", provisioned.Select(p => $"DisplayName : Vendor.PromoApp\r\nVersion : 1.0.0.0\r\nPackageName : {p}"));
                return (0, text + "\r\nThe operation completed successfully.\r\n", "", false);
            }
            if (args.Contains("/Remove-ProvisionedAppxPackage"))
            {
                provisioned.Clear();
                return (3010, "", "", false);
            }
            return (1, "", "unexpected", false);
        });

        // Protected packages (Store, Frameworks, NVIDIA, Realtek, Narrator) refused without invoking DISM.
        foreach (var bad in new[] { "Microsoft.WindowsStore_1.0_x64__8wekyb3d8bbwe", "Microsoft.VCLibs.140.00_14.0_x64__8wekyb3d8bbwe", "NVIDIACorp.NVIDIAControlPanel_8.1_x64__56jybvy8sckqj", "Microsoft.Windows.NarratorQuickStart_1.0_neutral__8wekyb3d8bbwe" })
        {
            var blocked = store.RemoveProvisioned(bad, policyControlled: false, servicingPending: false, TestContext.Current.CancellationToken);
            Assert.False(blocked.Succeeded);
        }
        Assert.Equal(0, dismCalls);

        // Valid provisioned removal reconciles absent and reports RebootRequired (3010).
        var res = store.RemoveProvisioned("Vendor.PromoApp_1.0.0.0_neutral_~_8wekyb3d8bbwe", policyControlled: false, servicingPending: false, TestContext.Current.CancellationToken);
        Assert.True(res.Succeeded);
        Assert.True(res.RebootRequired);
        Assert.True(res.ReconciledAbsent);

        // Policy-controlled or servicing-pending refused before DISM.
        var beforeCalls = dismCalls;
        Assert.False(store.RemoveProvisioned("Vendor.Other_1.0.0.0_neutral_~_8wekyb3d8bbwe", policyControlled: true, servicingPending: false, TestContext.Current.CancellationToken).Succeeded);
        Assert.False(store.RemoveProvisioned("Vendor.Other_1.0.0.0_neutral_~_8wekyb3d8bbwe", policyControlled: false, servicingPending: true, TestContext.Current.CancellationToken).Succeeded);
        Assert.Equal(beforeCalls, dismCalls);
    }

    [Fact]
    public void Failed_inventory_is_neither_prior_absence_nor_verified_removal()
    {
        const string package = "Vendor.PromoApp_1.0.0.0_neutral_~_8wekyb3d8bbwe";
        var failBefore = new WindowsProvisionedPackageStore((args, _) =>
            args.Contains("/Remove-ProvisionedAppxPackage") ? throw new InvalidOperationException() : (1, "", "", false));
        var refused = failBefore.RemoveProvisioned(package, false, false, TestContext.Current.CancellationToken);
        Assert.False(refused.Succeeded);
        Assert.False(refused.ReconciledAbsent);

        var removed = false;
        var failAfter = new WindowsProvisionedPackageStore((args, _) =>
        {
            if (args.Contains("/Remove-ProvisionedAppxPackage"))
            {
                removed = true;
                return (0, "", "", false);
            }
            return removed ? (1, "", "", false)
                : (0, $"DisplayName : Vendor.PromoApp\nVersion : 1.0.0.0\nPackageName : {package}\nThe operation completed successfully.", "", false);
        });
        var unverified = failAfter.RemoveProvisioned(package, false, false, TestContext.Current.CancellationToken);
        Assert.True(removed);
        Assert.False(unverified.ReconciledAbsent);
    }

    [Fact]
    public void Unreadable_inventory_never_reads_as_verified_removal_through_the_adapter()
    {
        const string package = "Vendor.PromoApp_1.0.0.0_neutral_~_8wekyb3d8bbwe";
        var adapter = new WindowsSystemAdapter(provisionedPackages: new WindowsProvisionedPackageStore((_, _) => (1, "", "", false)));
        var op = new RemoveProvisionedPackage { Package = new(package) };

        Assert.Null(adapter.Find(OperationKind.RemoveProvisionedPackage, package));
        Assert.Throws<InvalidOperationException>(() => { _ = adapter.Detect(op); });
        Assert.False(adapter.Verify(op).IsOk);
        // Apply must turn the unreadable inventory into a refused result, not an exception in the elevated host.
        Assert.False(adapter.Apply(op, MutationPrecondition.Expecting(
            new StateSnapshot(OperationKind.RemoveProvisionedPackage, package, Vocabulary.Present("1.0.0.0")))).IsOk);
    }
}
