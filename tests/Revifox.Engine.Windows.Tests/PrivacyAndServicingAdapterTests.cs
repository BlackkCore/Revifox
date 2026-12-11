using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core.Optimization;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class PrivacyAndServicingAdapterTests
{
    [Fact]
    public void Cat03B_privacy_and_AI_keys_respect_HKLM_policy_and_roundtrip_exact_absence()
    {
        // HKLM Recall policy blocks HKCU Recall modification without writing.
        var store = new FakeRegistryHandleStore()
            .SeedKey(RegistryHive.CurrentUser, @"SOFTWARE\Policies\Microsoft\Windows\WindowsAI")
            .SetPolicy(RegistryHive.LocalMachine, @"Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 0);
        var adapter = new WindowsSystemAdapter(store: store);
        var recallOp = new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.AiRecallDisableAnalysisKey), Value = 1 };

        var beforeBlocked = adapter.Detect(recallOp);
        Assert.Equal(AdapterOutcome.PreconditionFailed, adapter.Apply(recallOp, new MutationPrecondition(beforeBlocked)).Outcome);
        Assert.Equal(0, store.WriteCount);

        // When unmanaged, AdvertisingId roundtrips from absent -> 0 -> absent.
        store.ClearPolicies()
            .SeedKey(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo");
        var adOp = new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.PrivacyAdvertisingIdKey), Value = 0 };
        var before = adapter.Detect(adOp);
        Assert.Equal("absent", before.Value);
        Assert.Equal(AdapterOutcome.Ok, adapter.Apply(adOp, new MutationPrecondition(before)).Outcome);
        var afterApply = adapter.Detect(adOp);
        Assert.Equal("dword:0", afterApply.Value);
        Assert.Equal(AdapterOutcome.Ok, adapter.Undo(adOp, before, new MutationPrecondition(afterApply)).Outcome);
        Assert.False(store.HasValue(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled"));
    }

    [Fact]
    public void Cat03C_servicing_store_handles_reboot_3010_cancellation_non_rollback_disclosure_and_protected_features()
    {
        var pre = new ServicingPreconditions(IsElevated: true, ServicingOrRebootPending: false, FreeSystemDriveBytes: 10L << 30, RepairSourceAvailable: true);
        var calls = new List<(string Tool, string Args)>();

        var store = new WindowsServicingStore((tool, args, ct) =>
        {
            calls.Add((tool, string.Join(" ", args)));
            if (args.Contains("/Disable-Feature")) return (3010, "", "", false);
            return (0, "ok", "", false);
        });

        var health = store.RunHealthOperation(ServicingOperationKind.RestoreHealth, pre, TestContext.Current.CancellationToken);
        Assert.Equal(ServicingOutcomeStatus.Succeeded, health.Status);
        Assert.False(health.IsReversible);
        Assert.Contains("cannot be rolled back", health.RecoveryDisclosure, StringComparison.OrdinalIgnoreCase);

        var disableFeat = store.SetOptionalFeature("TelnetClient", enable: false, priorEnabled: true, pre, TestContext.Current.CancellationToken);
        Assert.Equal(ServicingOutcomeStatus.SucceededRebootRequired, disableFeat.Status);
        Assert.True(disableFeat.IsReversible);
        Assert.Equal(true, disableFeat.PriorFeatureEnabled);

        // Protected Defender feature is refused without invoking dism.exe.
        var beforeCount = calls.Count;
        var blocked = store.SetOptionalFeature("Windows-Defender-ApplicationGuard", enable: false, priorEnabled: true, pre, TestContext.Current.CancellationToken);
        Assert.Equal(ServicingOutcomeStatus.BlockedProtectedTarget, blocked.Status);
        Assert.Equal(beforeCount, calls.Count);

        // Cancellation before execution returns Cancelled without invoking dism.exe.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelled = store.RunHealthOperation(ServicingOperationKind.ScanHealth, pre, cts.Token);
        Assert.Equal(ServicingOutcomeStatus.Cancelled, cancelled.Status);
        Assert.Equal(beforeCount, calls.Count);
    }
}
