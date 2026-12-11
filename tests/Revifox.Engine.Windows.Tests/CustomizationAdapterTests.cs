using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class CustomizationAdapterTests
{
    [Fact]
    public void Cat02U_all_customization_keys_are_HKCU_scoped_and_refuse_other_user_hive_and_policy()
    {
        string[] keys =
        [
            RegistrySettingMap.ExplorerShowFileExtensionsKey,
            RegistrySettingMap.ExplorerShowHiddenFilesKey,
            RegistrySettingMap.ThemeAppsLightModeKey,
            RegistrySettingMap.ThemeSystemLightModeKey,
            RegistrySettingMap.TaskbarAlignmentKey,
            RegistrySettingMap.MouseEnhancePointerPrecisionKey,
        ];

        foreach (var k in keys)
        {
            Assert.True(RegistrySettingMap.TryResolve(new EngineTargetId(k), out var desc));
            Assert.NotNull(desc);
            Assert.Equal(RegistryHive.CurrentUser, desc.Hive);
        }

        // MouseSpeed must use NumericString (REG_SZ), not Dword.
        Assert.True(RegistrySettingMap.TryResolve(new EngineTargetId(RegistrySettingMap.MouseEnhancePointerPrecisionKey), out var mouseDesc));
        Assert.Equal(RegistryValueRepresentation.NumericString, mouseDesc!.Representation);

        // Policy-controlled personalization blocks theme change without writing.
        var store = new FakeRegistryHandleStore()
            .SeedDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1)
            .SetPolicy(RegistryHive.LocalMachine, @"Microsoft\Windows\Personalization", "NoChangingPersonalization", 1);
        var adapter = new WindowsSystemAdapter(store: store);
        var op = new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.ThemeAppsLightModeKey), Value = 0 };

        var before = adapter.Detect(op);
        var apply = adapter.Apply(op, new MutationPrecondition(before));
        Assert.Equal(AdapterOutcome.PreconditionFailed, apply.Outcome);
        Assert.Equal(0, store.WriteCount);

        // Wrong-account HKCU refusal when callerIsEngineUser == false.
        var otherAccountAdapter = new WindowsSystemAdapter(store: store, callerIsEngineUser: false);
        Assert.Null(otherAccountAdapter.Find(OperationKind.SetRegistryValue, RegistrySettingMap.ThemeAppsLightModeKey));
    }

    [Fact]
    public void Cat02U_explorer_file_extensions_roundtrips_exact_original_value_on_undo()
    {
        var store = new FakeRegistryHandleStore()
            .SeedDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 1);
        var adapter = new WindowsSystemAdapter(store: store);
        var op = new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.ExplorerShowFileExtensionsKey), Value = 0 };

        var before = adapter.Detect(op);
        Assert.Equal("dword:1", before.Value);

        Assert.Equal(AdapterOutcome.Ok, adapter.Apply(op, new MutationPrecondition(before)).Outcome);
        Assert.Equal(0u, store.CurrentDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt"));

        var afterApply = adapter.Detect(op);
        Assert.Equal(AdapterOutcome.Ok, adapter.Undo(op, before, new MutationPrecondition(afterApply)).Outcome);
        Assert.Equal(1u, store.CurrentDword(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt"));
    }
}
