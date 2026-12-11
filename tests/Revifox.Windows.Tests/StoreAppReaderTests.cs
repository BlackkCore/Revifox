using Microsoft.Win32;
using Revifox.Core;
using Revifox.Windows;
using Xunit;

namespace Revifox.Windows.Tests;

public sealed class StoreAppReaderTests
{
    private const string Mine = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    private const string ForNew = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";

    private static FakeRegistryReader Registry() => new();

    private static void Registered(FakeRegistryReader r, string fullName, string shown, string root)
    {
        r.SetValue(RegistryHive.CurrentUser, RegistryView.Registry64, Mine + "\\" + fullName, "DisplayName", shown);
        r.SetValue(RegistryHive.CurrentUser, RegistryView.Registry64, Mine + "\\" + fullName, "PackageRootFolder", root);
    }

    [Fact]
    public void Registered_and_provisioned_stay_distinct_and_unreadable_names_are_not_invented()
    {
        var registry = Registry();
        Registered(registry, "Example.Weather_3.1.0.0_x64__abc", "ms-resource:AppName", @"C:\Program Files\WindowsApps\Example.Weather_3.1.0.0_x64__abc");
        Registered(registry, "Example.Weather_3.2.0.0_x64__abc", "Example Weather", @"C:\Program Files\WindowsApps\Example.Weather_3.2.0.0_x64__abc");
        Registered(registry, "Example.Weather_3.2.0.0_neutral_split.scale-100_abc", "scale", @"C:\x");
        Registered(registry, "1527c705-839a-4832-9118-54d4bd6a0c89_10.0.1.0_neutral_neutral_cw5", "@{x?ms-resource://y}", @"C:\Windows\SystemApps\Microsoft.Windows.FilePicker_cw5");
        registry.AddKey(RegistryHive.LocalMachine, RegistryView.Registry64, ForNew + @"\Example.Weather_3.0.0.0_neutral_~_abc");
        registry.AddKey(RegistryHive.LocalMachine, RegistryView.Registry64, ForNew + @"\Example.Maps_1.0.0.0_neutral_~_abc");

        var read = StoreAppReader.Read(registry, @"C:\Windows");

        Assert.Equal((SourceStatus.Ok, SourceStatus.Ok), (read.RegisteredStatus, read.ProvisionedStatus));
        Assert.Equal(3, read.Packages.Count);
        var weather = read.Packages.Single(p => p.PackageFamilyName == "Example.Weather_abc");
        Assert.Equal(("Example Weather", "3.2.0.0", true, (bool?)true, false), (weather.DisplayName, weather.Version, weather.IsProvisionedForFutureUsers, weather.IsRegisteredForCurrentUser, weather.IsSystem));
        var maps = read.Packages.Single(p => p.PackageFamilyName == "Example.Maps_abc");
        Assert.Equal((true, (bool?)false), (maps.IsProvisionedForFutureUsers, maps.IsRegisteredForCurrentUser));
        var picker = read.Packages.Single(p => p.IsSystem);
        Assert.Equal("Microsoft.Windows.FilePicker", picker.DisplayName);
    }

    [Fact]
    public void A_refused_list_is_unknown_rather_than_empty_or_absent()
    {
        var registry = Registry().Deny(RegistryHive.CurrentUser, RegistryView.Registry64, Mine);
        registry.AddKey(RegistryHive.LocalMachine, RegistryView.Registry64, ForNew + @"\Example.Maps_1.0.0.0_neutral_~_abc");

        var read = StoreAppReader.Read(registry, @"C:\Windows");

        Assert.Equal(SourceStatus.AccessDenied, read.RegisteredStatus);
        Assert.Null(Assert.Single(read.Packages).IsRegisteredForCurrentUser);
    }
}
