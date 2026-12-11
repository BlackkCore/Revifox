using System.Globalization;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.Tests.Engine;
using Revifox.Core;

namespace Revifox.App.Tests.Shell;

/// <summary>Apps: advice and search only. Nothing is preselected for removal, and protected software stays protected.</summary>
public sealed class AppsTests
{
    private static AppServices Services()
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
        return new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.OneFinding, (_, _) => Task.CompletedTask), FixtureEngine.Create(false));
    }

    [Fact]
    public void Edge_and_drivers_are_protected_and_never_get_removal_advice()
    {
        var installed = new InstalledAppsViewModel(Services());
        installed.Refresh();

        var edge = installed.Rows.Single(r => r.Id == "sample.edge");
        var driver = installed.Rows.Single(r => r.Id == "sample.audio");
        Assert.All(new[] { edge, driver }, r => { Assert.True(r.IsProtected); Assert.False(r.HasAdvice); Assert.Equal(Strings.Get("AppsRemovalProtected"), r.RemovalText); });
        Assert.Contains("never removes Microsoft Edge", edge.AdviceText);
    }

    [Fact]
    public void A_measured_startup_cost_leads_to_turning_it_off_first_and_an_unmeasured_app_is_kept()
    {
        var installed = new InstalledAppsViewModel(Services());
        installed.Refresh();
        var photo = installed.Rows.Single(r => r.Id == "sample.photo");
        Assert.True(photo.HasAdvice);
        Assert.Contains("2.4 s", photo.AdviceText);
        var notes = installed.Rows.Single(r => r.Id == "sample.notes");
        Assert.False(notes.HasAdvice);
        Assert.Equal(Strings.Get("AppsAdvice_Keep"), notes.AdviceText);
    }

    private static InstalledAppsViewModel Installed(StubAppData data)
    {
        var s = Services();
        var installed = new InstalledAppsViewModel(new AppServices(s.Settings, data, s.Engine));
        installed.LoadAsync().GetAwaiter().GetResult();
        return installed;
    }

    [Fact]
    public void Startup_cost_follows_the_entry_id_and_never_a_shared_name()
    {
        var data = new StubAppData();
        var linkedId = data.Software.Packages.Single(p => p.PackageId == "sample.photo").LinkedStartupEntries.Single().ComponentId;
        // Another entry with the same display name, from another source, with its own cost.
        data.Startup = new([new StartupRow("hklm-run:other", "Example Sync Helper", null, StartupSource.RunKeyMachine, true, 9.9, null, StartupEligibility.EligibleRunEntry)], NoScanYet: false);
        Assert.False(Installed(data).Rows.Single(r => r.Id == "sample.photo").HasAdvice);

        data.Startup = new([new StartupRow(linkedId, "Renamed", null, StartupSource.RunKeyUser, true, 3.5, null, StartupEligibility.EligibleRunEntry)], NoScanYet: false);
        Assert.Contains("3.5 s", Installed(data).Rows.Single(r => r.Id == "sample.photo").AdviceText);
    }

    [Fact]
    public void An_update_is_shown_on_a_row_only_for_that_installation_at_the_same_version()
    {
        var data = new StubAppData { WinGet = new([new WinGetApp(@"ARP\Machine\X64\sample.notes", "Example Notes", "2.0", "2.1")], WinGetStatus.Ok) };
        string Update() => Installed(data).Rows.First(r => r.Id == "sample.notes").UpdateText;
        Assert.Contains("2.1", Update());

        data.WinGet = new([new WinGetApp(@"ARP\Machine\X64\sample.notes", "Example Notes", "1.0", "2.1")], WinGetStatus.Ok); // another version
        Assert.Equal("", Update());
        data.WinGet = new([new WinGetApp("Other.Notes", "Example Notes", "2.0", "9.0")], WinGetStatus.Ok); // same name, someone else's package
        Assert.Equal("", Update());
    }

    [Fact]
    public void Store_apps_say_which_account_has_them_and_a_refused_list_is_said_out_loud()
    {
        var data = new StubAppData();
        var weather = data.Software.Packages.Single(p => p.Kind == Revifox.Core.SoftwarePackageKind.AppXMsix);
        var row = Installed(data).Rows.Single(r => r.Id == weather.PackageId);
        Assert.Equal(Strings.Get("AppsScopeYouAndNew"), row.ScopeText);
        Assert.Equal(Strings.Get("AppsRemovalStore"), row.RemovalText);

        data.Software = data.Software with { Packages = [weather with { IsRegisteredForCurrentUser = false }], StoreAppsStatus = Revifox.Core.SourceStatus.AccessDenied, ProvisionedStatus = Revifox.Core.SourceStatus.ReadError };
        var page = Installed(data);
        Assert.Equal(Strings.Get("AppsScopeNewAccounts"), page.Rows.Single().ScopeText);
        Assert.Contains(Strings.Get("AppsStoreDenied"), page.Status);
        Assert.Contains(Strings.Get("AppsProvisionedUnknown"), page.Status);
    }

    [Fact]
    public async Task Search_runs_only_when_asked_and_reports_what_WinGet_says()
    {
        var find = new FindAppsViewModel(Services());
        find.Refresh();
        Assert.Empty(find.Results);
        Assert.False(find.SearchCommand.CanExecute(null));

        find.Query = "photo";
        await find.SearchAsync();
        Assert.Equal(["Example.PhotoEditor", "Example.PhotoViewer"], find.Results.Select(r => r.Id));

        await find.InspectAsync(find.Results[0]);
        Assert.Contains(Strings.Get("FindSourceVerified"), find.Results[0].Details);
    }
}
