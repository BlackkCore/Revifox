using System.Runtime.InteropServices;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows.Tests;

public class OsInfoReaderTests
{
    private const RegistryHive H = RegistryHive.LocalMachine;
    private const RegistryView V = RegistryView.Registry64;
    private const string Cv = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string SmPower = @"SYSTEM\CurrentControlSet\Control\Session Manager\Power";
    private const string Power = @"SYSTEM\CurrentControlSet\Control\Power";

    private static FakeRegistryReader Full(int hiberboot = 1, int hibernate = 1) => new FakeRegistryReader()
        .SetValue(H, V, Cv, "CurrentBuildNumber", "26300").SetValue(H, V, Cv, "UBR", 9457)
        .SetValue(H, V, Cv, "DisplayVersion", "26H2").SetValue(H, V, Cv, "EditionID", "Professional")
        .SetValue(H, V, SmPower, "HiberbootEnabled", hiberboot).SetValue(H, V, Power, "HibernateEnabled", hibernate);

    [Fact]
    public void Read_FullRegistry_FillsEveryField()
    {
        var r = OsInfoReader.Read(Full(), () => 1234);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(26300, r.Data.Build);
        Assert.Equal(9457, r.Data.Ubr);
        Assert.Equal("26H2", r.Data.DisplayVersion);
        Assert.Equal("Professional", r.Data.Edition);
        Assert.Equal(1234, r.Data.UptimeSeconds);
        Assert.Equal(RuntimeInformation.OSArchitecture.ToString(), r.Data.Architecture);
    }

    [Fact]
    public void FastStartup_NeedsBothSwitchAndHibernation()
    {
        Assert.True(OsInfoReader.Read(Full(1, 1), () => 0).Data.FastStartupEffective);
        Assert.False(OsInfoReader.Read(Full(1, 0), () => 0).Data.FastStartupEffective);
        Assert.False(OsInfoReader.Read(Full(0, 1), () => 0).Data.FastStartupEffective);
    }

    [Fact]
    public void FastStartup_IsStillReportedAsSwitchOnWhenHibernationOff()
    {
        var d = OsInfoReader.Read(Full(1, 0), () => 0).Data;
        Assert.True(d.FastStartupSwitch);
        Assert.False(d.HibernateEnabled);
    }

    [Fact]
    public void MissingBuild_IsNotAvailable()
    {
        var r = OsInfoReader.Read(new FakeRegistryReader(), () => 0);
        Assert.Equal(SourceStatus.NotAvailable, r.Status);
    }

    [Fact]
    public void NonNumericBuild_IsNotAvailable()
    {
        var f = Full().SetValue(H, V, Cv, "CurrentBuildNumber", "abc");
        Assert.Equal(SourceStatus.NotAvailable, OsInfoReader.Read(f, () => 0).Status);
    }

    [Fact]
    public void DeniedKey_IsAccessDenied()
    {
        var f = Full().Deny(H, V, Cv);
        Assert.Equal(SourceStatus.AccessDenied, OsInfoReader.Read(f, () => 0).Status);
    }

    [Fact]
    public void DeniedPowerKey_IsAccessDenied()
    {
        var f = Full().Deny(H, V, Power);
        Assert.Equal(SourceStatus.AccessDenied, OsInfoReader.Read(f, () => 0).Status);
    }

    [Fact]
    public void MissingFastStartupValues_MeanOff_WhenBuildIsKnown()
    {
        var f = new FakeRegistryReader().SetValue(H, V, Cv, "CurrentBuildNumber", "26300");
        var r = OsInfoReader.Read(f, () => 0);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.False(r.Data.FastStartupEffective);
    }

    [Fact]
    public void MissingEdition_IsEmpty_NeverProductName()
    {
        // ProductName is stale on newer builds (26H2 still says "Windows 10 Pro"), so it must not stand in for EditionID.
        var f = new FakeRegistryReader().SetValue(H, V, Cv, "CurrentBuildNumber", "26300").SetValue(H, V, Cv, "ProductName", "Windows 10 Pro");
        Assert.Equal("", OsInfoReader.Read(f, () => 0).Data.Edition);
    }

    [Fact]
    public void MissingDisplayVersion_FallsBackToReleaseId_ThenEmpty()
    {
        var f = new FakeRegistryReader().SetValue(H, V, Cv, "CurrentBuildNumber", "19045").SetValue(H, V, Cv, "ReleaseId", "2009");
        Assert.Equal("2009", OsInfoReader.Read(f, () => 0).Data.DisplayVersion);
        Assert.Equal("", OsInfoReader.Read(new FakeRegistryReader().SetValue(H, V, Cv, "CurrentBuildNumber", "19045"), () => 0).Data.DisplayVersion);
    }

    [Fact]
    public void DefaultUptimeOverload_UsesTickCount()
    {
        var r = OsInfoReader.Read(Full());
        Assert.InRange(r.Data.UptimeSeconds, 0, Environment.TickCount64 / 1000 + 1);
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_BuildMatchesEnvironment_EditionNonEmpty_FlagsReadable()
    {
        var r = OsInfoReader.Read(new WindowsRegistryReader());
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(Environment.OSVersion.Version.Build, r.Data.Build);
        Assert.False(string.IsNullOrWhiteSpace(r.Data.Edition));
        Assert.True(r.Data.Ubr >= 0);
        Assert.True(r.Data.UptimeSeconds > 0);
        // Flags are readable (bool values); their actual state is a property of the PC, not asserted.
        Assert.Equal(r.Data.FastStartupSwitch && r.Data.HibernateEnabled, r.Data.FastStartupEffective);
    }
}
