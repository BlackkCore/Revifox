using System.IO;
using Revifox.App.Data;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Updater;

namespace Revifox.App.Tests.Shell;

/// <summary>P8-I01: a --fixture run reaches no update transport, download, installer or browser, on either composition path.</summary>
public sealed class FixtureIsolationTests
{
    private static ShellHost FixtureHost() => new(
        new ShellOptions(FixtureScenario.Healthy, "en", ThemeChoice.Light, UiMode.Advanced, "settings"),
        Path.Combine(Path.GetTempPath(), "revifox-unused.db"), runtimeMode: RuntimeMode.Installed, diagnosisOnly: false);

    // Compared as delegates so a regression fails the assertion without ever opening a browser.
    private static void AssertBlocked(AppServices services)
    {
        Assert.IsType<FixtureAppUpdateService>(services.Updates);
        Assert.Equal((Action<string>)ShellHost.BlockedLink, services.OpenLink);
    }

    [Fact]
    public void The_runtime_composition_blocks_updates_and_links() => WpfHost.Invoke(() => AssertBlocked(FixtureHost().CreateRuntimeServices()));

    [Fact]
    public void The_window_composition_blocks_updates_and_links_and_says_so() => WpfHost.Invoke(() =>
    {
        var window = FixtureHost().Start();
        try
        {
            var settings = window.Model.AllScreens.OfType<SettingsViewModel>().Single();
            AssertBlocked(settings.Composition);
            settings.Refresh();
            Assert.True(settings.SampleData);
            Assert.False(settings.CheckForUpdatesCommand.CanExecute(null));
            Assert.False(settings.OpenLinkCommand.CanExecute(Branding.TelegramUrl));
            // Files and clipboard: the screens bring their own in-memory stand-ins, so the views never open a dialog.
            var results = window.Model.AllScreens.OfType<ResultsViewModel>().Single();
            Assert.NotNull(results.CopyText);
            Assert.NotNull(results.SaveText);
            Assert.NotNull(settings.SaveText);
            Assert.NotNull(settings.OpenText);
            Assert.Equal(Strings.Get("UpdatesSampleData"), settings.UpdateStatus);
            settings.CheckForUpdatesAsync().GetAwaiter().GetResult();
            Assert.False(settings.HasAvailableUpdate);
            Assert.Equal(Strings.Get("UpdatesSampleData"), settings.UpdateStatus);
        }
        finally { window.Close(); }
    });

    [Fact]
    public async Task The_fixture_updater_refuses_every_step_even_when_called_directly()
    {
        IAppUpdateService updates = new FixtureAppUpdateService();
        Assert.False(updates.IsConfigured);
        Assert.Equal(GitHubUpdateCheckStatus.NotConfigured, (await updates.CheckForUpdatesAsync(true, CancellationToken.None)).Status);
        var download = await updates.DownloadAndVerifyAsync(null!, CancellationToken.None);
        Assert.Equal(GitHubDownloadVerifyStatus.RejectedNotConfigured, download.Status);
        Assert.Null(download.VerifiedMsiPath);
        Assert.False(updates.LaunchVerifiedInstaller(@"C:\nothing.msi", new string('0', 64)));
    }
}
