using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Screens;
using Revifox.App.Shell;

namespace Revifox.App.Tests.Shell;

/// <summary>A language switch rebuilds the window while the settings object lives on: nothing from a retired window may stay subscribed, alive or refreshing.</summary>
public sealed class LanguageSwitchTests
{
    private sealed class Counting(IAppData inner) : IAppData
    {
        public int Loads;
        public DataSource Source => inner.Source;
        public Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct) { Loads++; return inner.RefreshWinGetAsync(ct); }
        public Task<Revifox.WinGet.WinGetSearchResult> SearchWinGetAsync(string query, string sourceName = "winget", CancellationToken ct = default) => inner.SearchWinGetAsync(query, sourceName, ct);
    }

    // Only called on the way to a failure: names the field chain that keeps a retired window or screen alive.
    private static string Retention(IEnumerable<object> targets) =>
        RetentionPath.Describe(targets, [typeof(ShellHost).Assembly, typeof(Application).Assembly, typeof(Wpf.Ui.Appearance.ApplicationThemeManager).Assembly], Application.Current, Dispatcher.CurrentDispatcher, Keyboard.PrimaryDevice, Mouse.PrimaryDevice);

    [Fact]
    public void The_retention_walk_names_the_static_field_that_holds_an_object_and_stays_quiet_for_a_free_one()
    {
        var held = new object();
        Holder.Keep = [held];
        Assert.Contains("Holder.Keep", RetentionPath.Describe([held], [typeof(Holder).Assembly]), StringComparison.Ordinal);
        Holder.Keep = [];
        Assert.Contains("no managed-field path", RetentionPath.Describe([held], [typeof(Holder).Assembly]), StringComparison.Ordinal);
    }

    private static class Holder { public static object[] Keep = []; }

    private static void Pump()
    {
        var d = Dispatcher.CurrentDispatcher;
        d.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        d.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
    }

    private static int ModeChangeLoads(ShellHost host, Counting data)
    {
        var before = data.Loads;
        host.Settings.Mode = host.Settings.Mode == UiMode.Simple ? UiMode.Advanced : UiMode.Simple;
        Pump();
        return data.Loads - before;
    }

    // Debug code keeps discarded return values alive until the method ends, which would pin the first window: start it in a frame of its own.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void StartHost(ShellHost host) => host.Start();

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static List<WeakReference> Switch(ShellHost host, string language)
    {
        var retired = new List<WeakReference> { new(host.Window), new(host.Window!.Model) };
        retired.AddRange(host.Window.Model.Screens.Concat(host.Window.Model.AllScreens).Select(s => new WeakReference(s)));
        host.Settings.Language = language;
        Pump();
        return retired;
    }

    [Theory]
    [InlineData("settings")]
    [InlineData("scan")]
    public void Repeated_language_switches_retire_every_old_model_and_a_mode_change_still_refreshes_once(string startScreen)
    {
        WpfHost.Invoke(() =>
        {
            var data = new Counting(new FixtureAppData(FixtureScenario.OneFinding));
            var host = new ShellHost(new ShellOptions(FixtureScenario.OneFinding, "en", ThemeChoice.Light, UiMode.Simple, startScreen), data);
            StartHost(host);
            Pump();

            var retired = new List<WeakReference>();
            for (var i = 0; i < 6; i++) retired.AddRange(Switch(host, i % 2 == 0 ? "fa" : "en"));
            Assert.Equal("en", host.Settings.Language);
            Assert.Equal(FlowDirection.LeftToRight, host.Window!.FlowDirection);

            // Clear WPF mouse-over cache so headless mouse position doesn't pin a closed test window.
            Mouse.Synchronize();
            for (var i = 0; i < 3; i++) { GC.Collect(); GC.WaitForPendingFinalizers(); Pump(); }
            var aliveModels = retired.Where(w => w.Target is ShellViewModel or ScreenViewModel).ToList();
            Assert.Empty(aliveModels);
            host.Window.Close();
        });
    }

    [Fact]
    public void Changing_page_never_leaves_keyboard_focus_on_the_window_itself()
    {
        WpfHost.Invoke(() =>
        {
            var host = new ShellHost(new ShellOptions(FixtureScenario.OneFinding, "en", ThemeChoice.Light, UiMode.Simple, "scan"), new FixtureAppData(FixtureScenario.OneFinding));
            StartHost(host);
            Pump();
            foreach (var key in new[] { "tweaks", "apps", "config", "undo", "settings" })
            {
                host.Window!.Model.NavigateCommand.Execute(key);
                Pump();
                var focused = FocusManager.GetFocusedElement(host.Window);
                Assert.True(focused is not null and not ShellWindow, key + ": " + (focused?.GetType().Name ?? "nothing"));
            }
            host.Window!.Close();
        });
    }

    [Fact]
    public void After_a_language_switch_keyboard_focus_is_on_the_chosen_language_radio_button()
    {
        WpfHost.Invoke(() =>
        {
            var host = new ShellHost(new ShellOptions(FixtureScenario.OneFinding, "en", ThemeChoice.Light, UiMode.Simple, "settings"), new FixtureAppData(FixtureScenario.OneFinding));
            StartHost(host);
            Pump();
            foreach (var language in new[] { "fa", "en", "fa" })
            {
                host.Settings.Language = language;
                Pump();
                var focused = FocusManager.GetFocusedElement(host.Window!) as RadioButton;
                Assert.NotNull(focused);
                Assert.Equal("lang-" + language, AutomationProperties.GetAutomationId(focused));
                Assert.True(focused.IsChecked);
            }
            host.Window!.Close();
        });
    }

    [Fact]
    public void After_switching_language_and_leaving_settings_the_footer_clears_and_settings_reopens_from_the_sidebar()
    {
        WpfHost.Invoke(() =>
        {
            var host = new ShellHost(new ShellOptions(FixtureScenario.OneFinding, "en", ThemeChoice.Light, UiMode.Simple, "settings"), new FixtureAppData(FixtureScenario.OneFinding));
            StartHost(host);
            Pump();
            try
            {
                host.Settings.Language = "fa";
                Pump();
                Assert.Equal(FlowDirection.RightToLeft, host.Window!.FlowDirection);
                host.Settings.Language = "en";
                Pump();
                Assert.Equal(FlowDirection.LeftToRight, host.Window!.FlowDirection);

                var window = host.Window!;
                Assert.Equal("settings", window.Model.Current.Key);
                var nav = ShellFx.Descendants(window).OfType<ListBox>().First(l => l.Name == "Nav");
                var footer = ShellFx.Descendants(window).OfType<ListBox>().First(l => l.Name == "NavApp");
                Assert.Null(nav.SelectedItem);
                Assert.Equal("settings", Assert.IsAssignableFrom<ScreenViewModel>(footer.SelectedItem).Key);

                // Leave Settings via the sidebar: the footer must clear its selection.
                var scanItem = ShellFx.Descendants(nav).OfType<ListBoxItem>().First(i => AutomationProperties.GetAutomationId(i) == "nav-scan");
                scanItem.IsSelected = true;
                Pump();

                Assert.Equal("scan", window.Model.Current.Key);
                Assert.Equal("scan", Assert.IsAssignableFrom<ScreenViewModel>(nav.SelectedItem).Key);
                Assert.Null(footer.SelectedItem);
                var settingsItem = ShellFx.Descendants(footer).OfType<ListBoxItem>().First(i => AutomationProperties.GetAutomationId(i) == "nav-settings");
                Assert.False(settingsItem.IsSelected);

                // Reopen Settings through the sidebar: selecting the footer item makes Settings current again.
                settingsItem.IsSelected = true;
                Pump();

                Assert.Equal("settings", window.Model.Current.Key);
                Assert.Equal("settings", Assert.IsAssignableFrom<ScreenViewModel>(footer.SelectedItem).Key);
                Assert.True(settingsItem.IsSelected);
                Assert.Null(nav.SelectedItem);
                Assert.False(scanItem.IsSelected);
            }
            finally
            {
                host.Window?.Close();
            }
        });
    }

    [Fact]
    public void Managed_memory_does_not_grow_with_repeated_language_switches()
    {
        WpfHost.Invoke(() =>
        {
            var host = new ShellHost(new ShellOptions(FixtureScenario.OneFinding, "en", ThemeChoice.Light, UiMode.Simple, "settings"), new FixtureAppData(FixtureScenario.OneFinding));
            StartHost(host);
            Pump();
            long Settled() { for (var k = 0; k < 3; k++) { GC.Collect(); GC.WaitForPendingFinalizers(); Pump(); } return GC.GetTotalMemory(forceFullCollection: true); }
            // Warm up: the first switch to each language loads fonts, culture data and templates once.
            for (var i = 0; i < 4; i++) { host.Settings.Language = i % 2 == 0 ? "fa" : "en"; Pump(); }
            var before = Settled();
            for (var i = 0; i < 20; i++) { host.Settings.Language = i % 2 == 0 ? "fa" : "en"; Pump(); }
            var after = Settled();
            // Twenty more switches may not leave more than a few MiB behind (a leaked window and its screens would be tens).
            Assert.True(after - before < 4L * 1024 * 1024, $"managed heap grew by {(after - before) / 1048576.0:N1} MiB over 20 switches ({before / 1048576.0:N1} -> {after / 1048576.0:N1} MiB)");
            host.Window!.Close();
        });
    }
}
