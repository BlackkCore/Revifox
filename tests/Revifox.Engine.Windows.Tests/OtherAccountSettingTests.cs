using Revifox.Catalog;

namespace Revifox.Engine.Windows.Tests;

public class OtherAccountSettingTests
{
    [Fact]
    public void Only_per_user_registry_settings_of_another_account_are_named_as_such()
    {
        const string perUser = "visual-effects.transparency";
        Assert.True(new WindowsSystemAdapter(callerIsEngineUser: false).IsOtherAccountsSetting(OperationKind.SetRegistryValue, perUser));
        Assert.False(new WindowsSystemAdapter(callerIsEngineUser: true).IsOtherAccountsSetting(OperationKind.SetRegistryValue, perUser));
        Assert.False(new WindowsSystemAdapter(callerIsEngineUser: false).IsOtherAccountsSetting(OperationKind.SetServiceStartType, perUser));
        Assert.False(new WindowsSystemAdapter(callerIsEngineUser: false).IsOtherAccountsSetting(OperationKind.SetRegistryValue, "not-a-setting"));
    }

    [Fact]
    public void Per_user_operations_are_recorded_under_the_callers_account()
    {
        var own = new WindowsSystemAdapter(callerIsEngineUser: true);
        var perUser = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        using var me = System.Security.Principal.WindowsIdentity.GetCurrent();
        Assert.Equal(me.User!.Value, ChangeOwner.Of(own, perUser));
        Assert.Equal(ChangeOwner.Machine, ChangeOwner.Of(own, new SetServiceStartType { Service = new EngineTargetId("foo-svc"), StartType = ServiceStartType.Disabled }));
        Assert.True(own.IsPerUser(new DisableStartupEntry { Entry = new EngineTargetId("hkcu-app-0123456789ab"), State = EnabledState.Disabled }));
        Assert.False(own.IsPerUser(new DisableStartupEntry { Entry = new EngineTargetId("hklm-app-0123456789ab"), State = EnabledState.Disabled }));
        Assert.True(own.IsPerUser(new CleanRegenerableLocation { Location = RegenerableLocation.ThumbnailCache }));
        Assert.False(own.IsPerUser(new CleanRegenerableLocation { Location = RegenerableLocation.TempSystem }));
        // Approved with another account: the engine acts for neither account's hive.
        Assert.Null(new WindowsSystemAdapter(callerIsEngineUser: false).UserAccount);
    }
}
