using System.IO;
using System.Windows.Threading;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.V1;
using Revifox.Updater;

namespace Revifox.App.Tests.Shell;

/// <summary>The automatic check at startup and the Settings button both reach GitHub through the real host and screen, and only when they should.</summary>
public sealed class UpdateCheckTests
{
    private const string Latest = """{"tag_name":"v9.9.9","name":"Revifox v9.9.9","assets":[]}""";

    private static (ShellHost Host, SettingsViewModel Settings, List<string> Calls) Start(bool autoCheck)
    {
        var calls = new List<string>();
        RevifoxRuntime.TestPortableUpdater = new PortableReleaseUpdater("1.0.1", PortableReleaseUpdater.DefaultRepository,
            (url, _) => { lock (calls) calls.Add(url); return Task.FromResult(Latest); });
        var settingsPath = Path.Combine(Path.GetTempPath(), $"revifox-upd-{Guid.NewGuid():N}.json");
        new SettingsStore(settingsPath).Save(new AppSettings { AutoCheckUpdates = autoCheck, WelcomeDismissed = true });
        try
        {
            // Not a fixture run: fixture runs never contact the update server. Settings on screen, nothing is applied.
            var host = new ShellHost(new ShellOptions(null, "en", ThemeChoice.Light, UiMode.Simple, "settings"), new FixtureAppData(FixtureScenario.Healthy), settingsPath);
            host.Start();
            return (host, host.Window!.Model.Screens.OfType<SettingsViewModel>().Single(), calls);
        }
        finally { RevifoxRuntime.TestPortableUpdater = null; }
    }

    private static void PumpUntil(Func<bool> done)
    {
        for (var i = 0; i < 200 && !done(); i++)
        {
            Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            Thread.Sleep(10);
        }
    }

    [Fact]
    public void With_automatic_checks_on_startup_asks_GitHub_once_and_shows_the_result() => WpfHost.Invoke(() =>
    {
        var (host, settings, calls) = Start(autoCheck: true);
        try
        {
            host.StartAutomaticUpdateCheckIfEnabled();
            PumpUntil(() => settings.HasPortableUpdate);
            Assert.Equal(["https://api.github.com/repos/BlackkCore/Revifox/releases/latest"], calls);
            Assert.True(settings.HasPortableUpdate);
            Assert.Contains("9.9.9", settings.PortableUpdateStatus);
        }
        finally { host.Window!.Close(); host.Dispose(); }
    });

    [Fact]
    public void Messages_made_while_opening_the_history_follow_the_chosen_language() => WpfHost.Invoke(() =>
    {
        var (ui, cur, def) = (System.Globalization.CultureInfo.CurrentUICulture, System.Globalization.CultureInfo.CurrentCulture, System.Globalization.CultureInfo.DefaultThreadCurrentUICulture);
        try
        {
            System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.CurrentCulture = new("en-US");
            var settingsPath = Path.Combine(Path.GetTempPath(), $"revifox-fa-{Guid.NewGuid():N}.json");
            using var host = new ShellHost(new ShellOptions(null, "fa", ThemeChoice.Light, UiMode.Simple, "settings"), new FixtureAppData(FixtureScenario.Healthy), settingsPath);
            // The runtime (and its startup notices) is created in the constructor, before Build() sets the window culture.
            Assert.Contains("تاریخچه", Revifox.Core.RuntimeText.T("journal.userCopy", "english {0}", "x"));
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = ui;
            System.Globalization.CultureInfo.CurrentCulture = cur;
            System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = def;
        }
    });

    [Fact]
    public void With_automatic_checks_off_nothing_is_asked_until_the_button_is_pressed() => WpfHost.Invoke(() =>
    {
        var (host, settings, calls) = Start(autoCheck: false);
        try
        {
            host.StartAutomaticUpdateCheckIfEnabled();
            PumpUntil(() => false); // give a wrongly started check time to show up
            Assert.Empty(calls);

            settings.CheckPortableUpdateCommand.Execute(null);
            PumpUntil(() => settings.HasPortableUpdate);
            Assert.Single(calls);
            Assert.Contains("9.9.9", settings.PortableUpdateStatus);
        }
        finally { host.Window!.Close(); host.Dispose(); }
    });
}
