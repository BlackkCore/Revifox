using Revifox.App.Data;
using Revifox.App.Screens;
using Revifox.App.Shell;

namespace Revifox.App.Tests.Shell;

/// <summary>A --fixture run reaches no browser, no update download and no real Windows change, on either composition path.</summary>
public sealed class FixtureIsolationTests
{
    private static ShellHost FixtureHost() => new(new ShellOptions(FixtureScenario.Healthy, "en", ThemeChoice.Light, UiMode.Advanced, "settings"));

    // Compared as delegates so a regression fails the assertion without ever opening a browser.
    private static void AssertBlocked(AppServices services) => Assert.Equal((Action<string>)ShellHost.BlockedLink, services.OpenLink);

    [Fact]
    public void The_runtime_composition_blocks_links_and_uses_the_simulated_backend() => WpfHost.Invoke(() =>
    {
        var services = FixtureHost().CreateRuntimeServices();
        AssertBlocked(services);
        Assert.True(services.V1.IsSimulated);
    });

    [Fact]
    public void The_window_composition_blocks_links_and_never_starts_an_update_check() => WpfHost.Invoke(() =>
    {
        var host = FixtureHost();
        var window = host.Start();
        try
        {
            var settings = window.Model.AllScreens.OfType<SettingsViewModel>().Single();
            Assert.False(settings.OpenLinkCommand.CanExecute(Branding.TelegramUrl));
            Assert.True(settings.Services.V1.IsSimulated);
            host.StartAutomaticUpdateCheckIfEnabled(); // a fixture run must return without a network call
            Assert.False(settings.HasPortableUpdateStatus);
        }
        finally { window.Close(); }
    });
}
