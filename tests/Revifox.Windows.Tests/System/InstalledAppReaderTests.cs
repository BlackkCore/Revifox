using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows.Tests;

public class InstalledAppReaderTests
{
    private const string Fake = @"C:\Users\someone";
    private const string U = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const RegistryHive LM = RegistryHive.LocalMachine;
    private const RegistryHive CU = RegistryHive.CurrentUser;
    private const RegistryView V64 = RegistryView.Registry64;
    private const RegistryView V32 = RegistryView.Registry32;

    private static FakeRegistryReader App(FakeRegistryReader r, RegistryHive h, RegistryView v, string key, string? name, params (string Name, object Value)[] more)
    {
        r.AddKey(h, v, $@"{U}\{key}");
        if (name is not null) r.SetValue(h, v, $@"{U}\{key}", "DisplayName", name);
        foreach (var (n, val) in more) r.SetValue(h, v, $@"{U}\{key}", n, val);
        return r;
    }

    private static ReaderResult<IReadOnlyList<InstalledApp>> Read(FakeRegistryReader reg) => InstalledAppReader.Read(reg, Fake);

    [Fact]
    public void MapsFields_AndMachineWideFlag()
    {
        var reg = new FakeRegistryReader();
        App(reg, LM, V64, "{AAA}", "Big App", ("Publisher", "Acme"), ("DisplayVersion", "1.2.3"), ("InstallDate", "20240229"));
        App(reg, CU, V64, "Mine", "Small App");
        var r = Read(reg);
        Assert.Equal(SourceStatus.Ok, r.Status);
        var big = r.Data.Single(a => a.Name == "Big App");
        Assert.Equal(("hklm:{aaa}", "Acme", "1.2.3", true), (big.Id, big.Publisher, big.Version, big.IsMachineWide));
        Assert.Equal(new DateTimeOffset(2024, 2, 29, 0, 0, 0, TimeSpan.Zero), big.InstallDateUtc);
        var small = r.Data.Single(a => a.Name == "Small App");
        Assert.Equal(("hkcu:mine", false, null, null, null), (small.Id, small.IsMachineWide, small.Publisher, small.Version, small.InstallDateUtc));
    }

    [Fact]
    public void EntriesWithoutUsableDisplayName_AreSkipped()
    {
        var reg = new FakeRegistryReader();
        App(reg, LM, V64, "a", null);
        App(reg, LM, V64, "b", "");
        App(reg, LM, V64, "c", "   ");
        App(reg, LM, V64, "d", null, ("DisplayName", 42));   // non-string name
        App(reg, LM, V64, "e", "Real");
        Assert.Equal(["Real"], Read(reg).Data.Select(a => a.Name));
    }

    [Theory]
    [InlineData("20240229", 2024, 2, 29)]
    [InlineData("20250101", 2025, 1, 1)]
    public void InstallDate_ParsesYyyyMmDd(string raw, int y, int m, int d)
    {
        var app = Read(App(new FakeRegistryReader(), LM, V64, "k", "A", ("InstallDate", raw))).Data.Single();
        Assert.Equal(new DateTimeOffset(y, m, d, 0, 0, 0, TimeSpan.Zero), app.InstallDateUtc);
    }

    [Theory]
    [InlineData("2024-02-29")]
    [InlineData("2/29/2024")]
    [InlineData("20241340")]   // invalid month/day
    [InlineData("00000000")]
    [InlineData("2024022")]
    [InlineData("")]
    [InlineData("abcdefgh")]
    public void InstallDate_AnythingElseIsNull(string raw)
    {
        var app = Read(App(new FakeRegistryReader(), LM, V64, "k", "A", ("InstallDate", raw))).Data.Single();
        Assert.Null(app.InstallDateUtc);
    }

    [Fact]
    public void InstallDate_NonStringValue_IsNull()
    {
        var app = Read(App(new FakeRegistryReader(), LM, V64, "k", "A", ("InstallDate", 20240229))).Data.Single();
        Assert.Null(app.InstallDateUtc);
    }

    [Fact]
    public void OddOptionalValues_BecomeNull()
    {
        var app = Read(App(new FakeRegistryReader(), LM, V64, "k", "A", ("Publisher", 7), ("DisplayVersion", new byte[] { 1 }))).Data.Single();
        Assert.Null(app.Publisher);
        Assert.Null(app.Version);
    }

    [Fact]
    public void SameKeyIn64And32BitViews_IsListedOnce_PreferringTheNativeView()
    {
        var reg = new FakeRegistryReader();
        App(reg, LM, V64, "{SAME}", "Native Name");
        App(reg, LM, V32, "{same}", "Wow Name");
        App(reg, LM, V32, "{OnlyWow}", "Wow Only");
        var r = Read(reg);
        Assert.Equal(["Native Name", "Wow Only"], r.Data.Select(a => a.Name).OrderBy(n => n, StringComparer.Ordinal));
    }

    [Fact]
    public void SystemComponentsAndUpdates_AreFlaggedNotDropped()
    {
        var reg = new FakeRegistryReader();
        App(reg, LM, V64, "sys", "Component", ("SystemComponent", 1));
        App(reg, LM, V64, "notsys", "Visible", ("SystemComponent", 0));
        App(reg, LM, V64, "upd1", "Update A", ("ParentKeyName", "OperatingSystem"));
        App(reg, LM, V32, "upd2", "Update B", ("ReleaseType", "Security Update"));
        var apps = Read(reg).Data.ToDictionary(a => a.Name);
        Assert.Equal(4, apps.Count);
        Assert.True(apps["Component"].IsSystemComponent);
        Assert.False(apps["Visible"].IsSystemComponent);
        Assert.False(apps["Visible"].IsUpdate);
        Assert.True(apps["Update A"].IsUpdate);
        Assert.True(apps["Update B"].IsUpdate);
    }

    [Fact]
    public void AllViewsDenied_IsAccessDenied()
    {
        var reg = new FakeRegistryReader().Deny(LM, V64, U).Deny(LM, V32, U).Deny(CU, V64, U);
        var r = Read(reg);
        Assert.Equal(SourceStatus.AccessDenied, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact]
    public void ReadErrorOnAUninstallEnumeration_MakesThatViewNotOk_AndTheListIncomplete()
    {
        // An IOException is not an absent key: "nothing installed there" would be a lie and the apps would read as removed.
        var reg = new FakeRegistryReader().Fail(LM, V64, U);
        App(reg, CU, V64, "k", "Mine");
        var r = InstalledAppReader.ReadDetailed(reg, Fake);
        Assert.Equal(SourceStatus.ReadError, r.ViewStatuses[InstalledAppView.Hklm64]);
        Assert.Equal(SourceStatus.Ok, r.ViewStatuses[InstalledAppView.Hklm32]); // absent
        Assert.False(r.IsComplete);
        Assert.Equal(SourceStatus.Ok, r.Status);
        var all = InstalledAppReader.ReadDetailed(new FakeRegistryReader().Fail(LM, V64, U).Fail(LM, V32, U).Fail(CU, V64, U), Fake);
        Assert.Equal(SourceStatus.ReadError, all.Status);
    }

    [Fact]
    public void ReadErrorOnOneEntrysDisplayName_MakesTheViewIncomplete()
    {
        var reg = new FakeRegistryReader();
        App(reg, LM, V64, "good", "Good");
        App(reg, LM, V64, "bad", "Bad");
        reg.Fail(LM, V64, $@"{U}\bad");
        var r = InstalledAppReader.ReadDetailed(reg, Fake);
        Assert.Equal(["Good"], r.Apps.Select(a => a.Name));
        Assert.Equal(SourceStatus.ReadError, r.ViewStatuses[InstalledAppView.Hklm64]);
        Assert.False(r.IsComplete);
    }

    [Fact]
    public void AbsentKeysAndEntriesWithoutDisplayName_StayComplete()
    {
        var reg = new FakeRegistryReader();
        App(reg, LM, V64, "nameless", null);
        Assert.True(InstalledAppReader.ReadDetailed(reg, Fake).IsComplete);
    }

    [Fact]
    public void NameAndOptionalText_AreCappedAt256Characters()
    {
        var long300 = new string('x', 300);
        var app = Read(App(new FakeRegistryReader(), LM, V64, "k", long300, ("Publisher", long300), ("DisplayVersion", long300))).Data.Single();
        Assert.Equal(new string('x', 256) + "…", app.Name);
        Assert.Equal(new string('x', 256) + "…", app.Publisher);
        Assert.Equal(new string('x', 256) + "…", app.Version);
        var exact = new string('x', 256);
        Assert.Equal(exact, Read(App(new FakeRegistryReader(), LM, V64, "k", exact)).Data.Single().Name);
    }

    [Fact]
    public void OneViewDenied_StillReturnsTheOthers()
    {
        var reg = new FakeRegistryReader().Deny(LM, V32, U);
        App(reg, CU, V64, "k", "Mine");
        var r = Read(reg);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(["Mine"], r.Data.Select(a => a.Name));
    }

    [Fact]
    public void NoUninstallKeysAtAll_IsOkAndEmpty_AbsentMeansNothingInstalledThere()
    {
        var r = Read(new FakeRegistryReader());
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact]
    public void ReadDetailed_AbsentView_IsOk_DeniedView_IsAccessDenied_AndTheOthersAreStillListed()
    {
        // HKCU has no Uninstall key (a fresh profile): complete. HKLM 32-bit is denied: that view is unknown.
        var reg = new FakeRegistryReader().Deny(LM, V32, U);
        App(reg, LM, V64, "k", "Machine App");
        var r = InstalledAppReader.ReadDetailed(reg, Fake);
        Assert.Equal(["Machine App"], r.Apps.Select(a => a.Name));
        Assert.Equal(SourceStatus.Ok, r.ViewStatuses[InstalledAppView.Hklm64]);
        Assert.Equal(SourceStatus.AccessDenied, r.ViewStatuses[InstalledAppView.Hklm32]);
        Assert.Equal(SourceStatus.Ok, r.ViewStatuses[InstalledAppView.Hkcu]);
        Assert.False(r.IsComplete);
    }

    [Fact]
    public void ReadDetailed_HkcuAbsent_HklmFine_IsComplete()
    {
        var r = InstalledAppReader.ReadDetailed(App(new FakeRegistryReader(), LM, V64, "k", "Machine App"), Fake);
        Assert.True(r.IsComplete);
        Assert.Equal(3, r.ViewStatuses.Count);
    }

    [Fact]
    public void KeyDeniedWhileListing_IsSkippedNotFatal()
    {
        var reg = new FakeRegistryReader();
        App(reg, LM, V64, "good", "Good");
        App(reg, LM, V64, "bad", "Bad");
        reg.Deny(LM, V64, $@"{U}\bad");
        Assert.Equal(["Good"], Read(reg).Data.Select(a => a.Name));
    }

    [Fact]
    public void Names_NeverCarrySidsOrProfile()
    {
        const string sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        var app = Read(App(new FakeRegistryReader(), CU, V64, $"Key_{sid}", $@"Tool for C:\Users\someone\x {sid}")).Data.Single();
        Assert.Equal("hkcu:key_<sid>", app.Id);
        Assert.Equal(@"Tool for %USERPROFILE%\x <sid>", app.Name);
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_CountsArePlausibleAgainstGateResults()
    {
        var r = InstalledAppReader.Read(new WindowsRegistryReader());
        Assert.Equal(SourceStatus.Ok, r.Status);
        // Gate results: 267 entries with a display name, 240 with an install date. Loose ranges, not equality.
        Assert.InRange(r.Data.Count, 150, 600);
        Assert.InRange(r.Data.Count(a => a.InstallDateUtc is not null), 100, 600);
        Assert.Contains(r.Data, a => a.IsMachineWide);
        Assert.Equal(r.Data.Count, r.Data.Select(a => a.Id).Distinct().Count());
        Assert.All(r.Data, a => Assert.False(string.IsNullOrWhiteSpace(a.Name)));
    }
}
