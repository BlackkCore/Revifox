using System.Globalization;
using System.IO;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.CatalogView;

namespace Revifox.App.Tests.Shell;

/// <summary>Home says only what the last scan supports, and highlights Select only when there is something to select.</summary>
[Trait("Category", "UiRender")]
public sealed class HomeScanStateTests
{
    private static HomeViewModel Home(FixtureScenario scenario, Func<TimeSpan, CancellationToken, Task>? delay = null, bool diagnosisOnly = false)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx.En;
        var home = new HomeViewModel(new AppServices(new AppSettings(), new FixtureAppData(scenario, delay ?? ((_, _) => Task.CompletedTask)),
            FixtureEngine.Create(false), diagnosisOnly: diagnosisOnly));
        home.Refresh();
        return home;
    }

    private static int? Current(HomeViewModel home) => home.Journey.SingleOrDefault(s => s.IsCurrent)?.Number;

    [Theory]
    [InlineData(FixtureScenario.NotScanned, ScanState.NotScanned, 1, "ScanReadyTitle")]
    [InlineData(FixtureScenario.Healthy, ScanState.Clear, null, "HomeHeadlineClear")]
    [InlineData(FixtureScenario.Partial, ScanState.Partial, null, "ScanPartialTitle")]
    [InlineData(FixtureScenario.NoCatalog, ScanState.Clear, null, "ScanCompleteTitle")]
    public void The_state_and_the_current_step_follow_the_evidence(FixtureScenario scenario, ScanState state, int? step, string title)
    {
        var home = Home(scenario);
        Assert.Equal(state, home.State);
        Assert.Equal(step, Current(home));
        Assert.Equal(Strings.Get(title), home.ScanTitle);
        Assert.Equal(scenario == FixtureScenario.NoCatalog, home.CatalogProblem.Length > 0);
        Assert.Equal(scenario == FixtureScenario.Partial, home.HasNotMeasured);
        Assert.Equal(scenario != FixtureScenario.NotScanned, home.Journey[0].IsDone);
    }

    [Fact]
    public void A_missing_catalog_and_a_rejected_one_are_told_apart()
    {
        var root = Path.Combine(Path.GetTempPath(), "revifox-catalog-" + Guid.NewGuid().ToString("N"));
        try
        {
            Assert.False(ShippedCatalog.Load(null).WasRejected);
            Directory.CreateDirectory(root);
            Assert.False(ShippedCatalog.Load(root).Available);
            Assert.False(ShippedCatalog.Load(root).WasRejected); // no files: nothing came with this copy
            File.WriteAllText(Path.Combine(root, "startup.json"), "{ not a catalog");
            var rejected = ShippedCatalog.Load(root);
            Assert.False(rejected.Available);
            Assert.True(rejected.WasRejected); // a file is there but unusable
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public void Findings_with_a_recommendation_move_on_to_Select_but_not_in_diagnosis_only_mode()
    {
        var home = Home(FixtureScenario.OneFinding);
        Assert.Equal(ScanState.Findings, home.State);
        Assert.Equal(2, Current(home));
        Assert.Null(Current(Home(FixtureScenario.OneFinding, diagnosisOnly: true)));
    }

    [Fact]
    public async Task A_first_scan_goes_from_ready_through_scanning_to_a_result()
    {
        var gate = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        var home = Home(FixtureScenario.NotScanned, async (_, _) => { gate.TrySetResult(); await release.Task; });
        Assert.False(home.ShowChoices);

        var run = home.ScanAsync();
        await gate.Task;
        Assert.Equal(ScanState.Scanning, home.State);
        Assert.Equal(1, Current(home));
        Assert.Equal(3, home.Stages.Count);
        Assert.True(home.ShowStages);

        release.SetResult();
        await run;
        Assert.Equal(ScanState.Clear, home.State);
        Assert.Null(Current(home));
        Assert.True(home.ShowChoices);
        Assert.False(home.ShowStages);
    }

    [Fact]
    public async Task A_cancelled_scan_says_so_and_what_was_not_done()
    {
        var gate = new TaskCompletionSource();
        var home = Home(FixtureScenario.NotScanned, async (_, ct) => { gate.TrySetResult(); await Task.Delay(Timeout.Infinite, ct); });
        var run = home.ScanAsync();
        await gate.Task;
        home.CancelCommand.Execute(null);
        await run;

        Assert.Equal(ScanState.Cancelled, home.State);
        Assert.Equal(1, Current(home));
        Assert.True(home.ShowStages);
        Assert.All(home.Stages, s => Assert.Equal(Revifox.Diagnostics.ScanStageStatus.Canceled, s.Status));
    }

    [Theory]
    [InlineData("en-US", ThemeVariant.Light)]
    [InlineData("fa-IR", ThemeVariant.Dark)]
    public void Every_scan_state_renders_wide_and_narrow(string cultureName, ThemeVariant theme)
    {
        WpfHost.Invoke(() =>
        {
            foreach (var scenario in new[] { FixtureScenario.NotScanned, FixtureScenario.Healthy, FixtureScenario.OneFinding, FixtureScenario.Partial, FixtureScenario.NoCatalog })
            {
                var (window, _) = ShellFx.Build(scenario, CultureInfo.GetCultureInfo(cultureName), theme);
                foreach (var width in new[] { 1180.0, 480.0 })
                {
                    window.Model.IsCompact = width < ShellWindow.CompactBelow;
                    var root = ShellFx.Layout(window, width, width < 500 ? 1100 : 800);
                    Assert.Contains(ShellFx.Descendants(root).OfType<ScanDial>(), d => ShellFx.Visible(d) && !d.IsSpinning && d.ActualWidth > 0);
                    var scroll = ShellFx.PageScroll(root);
                    Assert.True(scroll.ExtentWidth <= scroll.ViewportWidth + 0.5, $"{scenario} at {width:0}: horizontal overflow");
                    if (scenario == FixtureScenario.Partial) Assert.Contains(ShellFx.Texts(root), t => t.Contains(Strings.Get("ScoreStability")));
                    ShellFx.Save(ShellFx.Render(root, width, width < 500 ? 1100 : 800), $"scan-{scenario}-{width:0}-{cultureName}-{theme}.png");
                }
            }

            // Mid-scan: the stage list and the dial, held at the first stage.
            CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(cultureName);
            DesignTheme.Install(theme);
            var services = new AppServices(new AppSettings { Language = cultureName[..2] },
                new FixtureAppData(FixtureScenario.NotScanned, (_, ct) => Task.Delay(Timeout.Infinite, ct)), FixtureEngine.Create(false));
            var scanning = new ShellWindow(new ShellViewModel(services, "home"));
            var home = scanning.Model.AllScreens.OfType<HomeViewModel>().Single();
            var run = home.ScanAsync();
            var page = ShellFx.Layout(scanning, 1180, 800);
            Assert.Contains(ShellFx.Texts(page), t => t == Strings.Get("ScanRunningTitle"));
            ShellFx.Save(ShellFx.Render(page, 1180, 800), $"scan-Scanning-1180-{cultureName}-{theme}.png");
            home.CancelCommand.Execute(null);
        });
    }
}
