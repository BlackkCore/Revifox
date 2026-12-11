using System.Globalization;
using System.IO;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;

namespace Revifox.App.Tests.Shell;

/// <summary>Gaming: facts and the planner's answers only. Nothing is estimated, captured or written per game.</summary>
public sealed class GamingTests
{
    private static AppServices Services(IAppData? data = null)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
        return new AppServices(new AppSettings(), data ?? new FixtureAppData(FixtureScenario.OneFinding, (_, _) => Task.CompletedTask), FixtureEngine.Create(false));
    }

    [Fact]
    public void An_inconclusive_capture_shows_why_and_no_frame_rate()
    {
        var page = new GamingBenchmarksViewModel(Services());
        page.Refresh();

        var before = page.Captures[0];
        Assert.Equal(Strings.Get("CaptureQuality_Valid"), before.Quality);
        Assert.Contains(before.Lines, l => l.Contains("average FPS"));
        Assert.True(before.HasGraph);

        var tooShort = page.Captures[2];
        Assert.Equal(Strings.Get("CaptureQuality_InconclusiveShortCapture"), tooShort.Quality);
        Assert.DoesNotContain(tooShort.Lines, l => l.Contains("FPS"));
        Assert.False(tooShort.HasGraph);
    }

    [Fact]
    public void Real_data_has_no_games_and_no_captures_and_says_so()
    {
        var missing = Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N") + ".db");
        var services = Services(new LiveAppData(missing));
        var captures = new GamingBenchmarksViewModel(services);
        captures.Refresh();
        Assert.True(captures.NoCaptures);
        Assert.Equal(Strings.Get("Capture_BlockedPendingProductionGate"), captures.CaptureState);
        Assert.Empty(((IAppData)new LiveAppData(missing)).LoadGames());
    }

    [Fact]
    public void Hardware_facts_come_with_a_source_and_two_graphics_chips_make_no_speed_promise()
    {
        var services = Services();
        var session = new GamingSessionViewModel(services);
        session.Refresh();
        Assert.Equal(2, session.Gpus.Count);
        Assert.Equal(Strings.Get("GpuAdviceHybrid"), session.Advice);

        var hardware = new HardwareViewModel(services);
        hardware.Refresh();
        Assert.Equal(6, hardware.Sections.Count);
        Assert.All(hardware.Sections, s => { Assert.NotEmpty(s.Lines); Assert.NotEmpty(s.Source); });
        Assert.Contains(session.Gpus, g => g.Value == "Example Dedicated Graphics (2.0)");
    }

    [Fact]
    public void Global_gaming_changes_are_chosen_in_the_Library()
    {
        var services = Services();
        var went = "";
        services.Navigate = key => went = key;
        var global = new GamingGlobalViewModel(services);
        global.Refresh();
        Assert.Equal(6, global.Never.Count);
        Assert.All(global.Never, n => Assert.DoesNotContain("Never_", n));

        global.OpenLibraryCommand.Execute(null);
        Assert.Equal("library", went);
        var library = new LibraryViewModel(services);
        library.Refresh();
        Assert.Equal(nameof(LibraryCategory.Gaming), library.Category.Key);
        Assert.Null(services.PendingLibraryCategory);
    }

    [Fact]
    public void No_gaming_tab_offers_a_setting_that_cannot_be_applied()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light, UiMode.Advanced);
            foreach (var key in new[] { "gaming-session", "gaming-global", "gaming-profiles", "gaming-benchmarks" })
            {
                window.Model.Go(key);
                var page = ShellFx.Descendants(ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180))).OfType<ScrollViewer>().First(s => s.TemplatedParent is not TextBox);
                Assert.DoesNotContain(ShellFx.Descendants(page), e => e is ComboBox or CheckBox or ToggleButton);
            }
        });
    }
}
