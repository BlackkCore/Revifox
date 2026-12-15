using System.Globalization;
using System.IO;
using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;

namespace Revifox.App.Tests.Shell;

/// <summary>Behaviour of the shell and the six screens' view models on fixture data (no window needed): states, labels, commands, and the report privacy allow-list.</summary>
public sealed class ScreenTests
{
    private static AppServices Services(FixtureScenario scenario, CultureInfo? culture = null, UiMode mode = UiMode.Simple)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = culture ?? ShellFx.En;
        return new AppServices(new AppSettings { Mode = mode }, new FixtureAppData(scenario));
    }

    // ---------------------------------------------------------------- shell

    [Fact]
    public void The_shell_lists_the_five_main_tabs_plus_settings_and_every_key_resolves()
    {
        var shell = new ShellViewModel(Services(FixtureScenario.OneFinding));
        Assert.Equal(ShellFx.Destinations, shell.Screens.Select(s => s.Key));
        Assert.Equal(5, shell.NavScreens.Count);
        Assert.Single(shell.FooterScreens);
        Assert.Equal("settings", shell.FooterScreens[0].Key);
        Assert.Equal("scan", shell.CurrentKey);
        foreach (var key in ShellFx.ScreenKeys) { shell.NavigateCommand.Execute(key); Assert.Equal(key, shell.CurrentKey); }
        shell.Go("does-not-exist");
        Assert.Equal(ShellFx.ScreenKeys[^1], shell.CurrentKey);
        Assert.All(shell.AllScreens, s => Assert.False(string.IsNullOrWhiteSpace(s.Title)));
    }

    [Theory]
    [InlineData("home", "scan")]
    [InlineData("review", "scan")]
    [InlineData("library", "tweaks")]
    [InlineData("apps", "apps")]
    [InlineData("updates", "config")]
    [InlineData("history", "undo")]
    [InlineData("changes", "undo")]
    [InlineData("results", "undo")]
    [InlineData("settings", "settings")]
    public void Legacy_screen_keys_route_cleanly_to_the_five_tabs(string old, string destination)
    {
        var shell = new ShellViewModel(Services(FixtureScenario.OneFinding), old);
        Assert.Equal(destination, shell.Current.Key);
        Assert.Equal(destination, shell.CurrentKey);
    }

    [Fact]
    public void Ctrl_1_to_6_are_bound_to_the_five_tabs_plus_settings()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.Healthy, ShellFx.En, ThemeVariant.Light);
            var bindings = window.InputBindings.OfType<KeyBinding>().ToList();
            Assert.Equal(6, bindings.Count);
            for (var i = 0; i < 6; i++)
            {
                Assert.Equal(Key.D1 + i, bindings[i].Key);
                Assert.Equal(ModifierKeys.Control, bindings[i].Modifiers);
                Assert.Equal(ShellFx.Destinations[i], bindings[i].CommandParameter);
            }
        });
    }

    [Fact]
    public void Settings_are_saved_as_plain_preferences_and_a_broken_file_falls_back_to_defaults()
    {
        var path = Path.Combine(Path.GetTempPath(), "revifox-settings-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new SettingsStore(path);
            Assert.Equal(UiMode.Simple, store.Load().Mode); // missing file
            Assert.True(store.Save(new AppSettings { Mode = UiMode.Advanced, Theme = ThemeChoice.Dark, Language = "fa" }));
            var loaded = store.Load();
            Assert.Equal((UiMode.Advanced, ThemeChoice.Dark, "fa"), (loaded.Mode, loaded.Theme, loaded.Language));
            Assert.True(loaded.Culture.TextInfo.IsRightToLeft);
            var text = File.ReadAllText(path);
            Assert.DoesNotContain(Environment.UserName, text, StringComparison.OrdinalIgnoreCase);
            File.WriteAllText(path, "{ not json");
            Assert.Equal(UiMode.Simple, store.Load().Mode);
            Assert.Equal("en", new AppSettings { Language = "de" }.Language); // unknown languages normalise to English
        }
        finally { File.Delete(path); }
    }
}
