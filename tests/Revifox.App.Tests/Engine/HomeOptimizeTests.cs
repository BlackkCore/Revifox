using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.Timeline;
using Revifox.Engine;

namespace Revifox.App.Tests.Engine;

/// <summary>the one Optimize button on Home against the engine's REAL handler over the FAKE adapter.</summary>
public sealed class HomeOptimizeTests
{
    private sealed class Offering(string entryId, ReversibilityClass reversibility) : IAppData
    {
        private readonly FixtureAppData _inner = new(FixtureScenario.Healthy, (_, _) => Task.CompletedTask);
        public DataSource Source => _inner.Source;
        public HomeModel LoadHome() => _inner.LoadHome();
        public Task<ScanOutcome> ScanAsync(IProgress<string>? p, CancellationToken ct) => _inner.ScanAsync(p, ct);
        public FindingsModel LoadFindings() => _inner.LoadFindings();
        public bool SetKeptAsIs(string id, bool kept) => _inner.SetKeptAsIs(id, kept);
        public ReviewModel LoadReview() => new([new FixOption(entryId, "Turn off Foo Sync at startup", "stops it starting", reversibility, ActionTier.NeedsOk)], true);
        public ResultsModel LoadResults() => _inner.LoadResults();
        public TimelineScreen LoadTimeline() => _inner.LoadTimeline();
        public Task<LiveModel> RunLiveAsync(CancellationToken ct) => _inner.RunLiveAsync(ct);
        public SettingsFacts LoadSettingsFacts() => _inner.LoadSettingsFacts();
    }

    private static HomeViewModel HomeWith(IEngineClient engine, string entryId, bool preTick = true, ReversibilityClass reversibility = ReversibilityClass.Reversible)
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        var services = new AppServices(new AppSettings(), new Offering(entryId, reversibility), engine);
        services.PendingReview = new ReviewHandoff([entryId], [], preTick);
        var home = new HomeViewModel(services);
        home.Refresh();
        return home;
    }

    [Fact]
    public async Task A_reversible_change_with_no_warning_is_applied_by_one_press_and_the_outcome_stays_on_screen()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        var home = HomeWith(client, FakeEngineHost.StartupEntry);
        Assert.Equal(1, home.SelectedCount);

        await home.OptimizeSelectedAsync();

        Assert.Equal(1, host.World.CallCount(AdapterCall.Apply));
        Assert.True(home.Optimizer.HasApplied);
        Assert.True(home.Optimizer.HasPlan);
        Assert.Equal(BannerKind.Positive, home.Optimizer.Banner!.Kind);
        Assert.Equal(0, home.SelectedCount);
        Assert.Equal(4, home.Journey.Single(s => s.IsCurrent).Number);
    }

    [Fact]
    public async Task An_untested_change_stops_on_Home_for_the_user_and_nothing_is_applied()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true, featureVersion: "11-25H2");
        using var client = host.NewClient();
        var home = HomeWith(client, FakeEngineHost.ServiceEntry);

        await home.OptimizeSelectedAsync();

        Assert.DoesNotContain("ApplyBatch", host.Requests);
        Assert.False(Assert.Single(home.Optimizer.ConfirmItems).IsChecked);
        Assert.False(home.Optimizer.WarningAccepted);
        Assert.Equal(1, home.SelectedCount);
    }

    [Fact]
    public async Task A_preview_only_engine_shows_the_plan_and_changing_the_selection_drops_it()
    {
        using var host = new FakeEngineHost(dryRun: true);
        using var client = host.NewClient();
        var home = HomeWith(client, FakeEngineHost.StartupEntry);

        await home.OptimizeSelectedAsync();
        Assert.True(home.Optimizer.HasPlan);
        Assert.False(home.Optimizer.HasConfirm);
        Assert.DoesNotContain("ApplyBatch", host.Requests);
        Assert.Equal(1, home.SelectedCount);

        home.Picked[0].IsChecked = false;
        Assert.False(home.Optimizer.HasPlan);
        Assert.False(home.OptimizeSelectedCommand.CanExecute(null));
    }

    [Fact]
    public void A_change_that_cannot_be_undone_or_came_from_a_file_is_listed_but_never_ticked_for_the_user()
    {
        using var host = new FakeEngineHost(dryRun: true);
        using var client = host.NewClient();
        Assert.Equal(0, HomeWith(client, FakeEngineHost.RemoveEntry, reversibility: ReversibilityClass.NotReversible).SelectedCount);
        var imported = HomeWith(client, FakeEngineHost.StartupEntry, preTick: false);
        Assert.Single(imported.Picked);
        Assert.Equal(0, imported.SelectedCount);
    }
}
