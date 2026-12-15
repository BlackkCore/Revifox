using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.App.Shell;
using Revifox.Core;

namespace Revifox.App.Tests.Shell;

/// <summary>First-launch welcome, its one-time dismissal, the About card and the single source of the branding links.</summary>
public sealed class WelcomeAndBrandingTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "revifox-welcome-" + Guid.NewGuid().ToString("N"))).FullName;
    private string SettingsPath => Path.Combine(_dir, "settings.json");
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string Repo([CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", ".."));

    private ShellHost LiveHost(List<string> opened, FixtureScenario? fixture = null, string language = "en") => new(
        new ShellOptions(fixture, language, ThemeChoice.Light, UiMode.Simple, "scan"), new FixtureAppData(FixtureScenario.Healthy),
        settingsPath: SettingsPath, openLink: opened.Add);

    private static void Pump() => Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);

    private static T ById<T>(DependencyObject root, string id) where T : DependencyObject =>
        ShellFx.Descendants(root).OfType<T>().Single(e => System.Windows.Automation.AutomationProperties.GetAutomationId(e) == id);

    private static void Click(ButtonBase button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

    /// <summary>Runs <paramref name="act"/> on the welcome dialog the host opens; false when it opens none. A dialog left open by <paramref name="act"/> fails the test.</summary>
    private static bool WithWelcome(ShellHost host, Action<WelcomeWindow> act)
    {
        var seen = false;
        ExceptionDispatchInfo? failure = null;
        host.Window!.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, () =>
        {
            foreach (var welcome in Application.Current.Windows.OfType<WelcomeWindow>().Where(w => w.IsVisible).ToList())
            {
                seen = true;
                try
                {
                    act(welcome);
                    Assert.False(welcome.IsVisible, "the action did not close the dialog");
                }
                catch (Exception e) { failure = ExceptionDispatchInfo.Capture(e); }
                finally { if (welcome.IsVisible) welcome.Close(); }
            }
        });
        host.ShowWelcomeIfNeeded();
        Pump();
        failure?.Throw();
        return seen;
    }

    [Theory]
    [InlineData("join", 1)]
    [InlineData("later", 0)]
    [InlineData("escape", 0)]
    [InlineData("close", 0)]
    public void Every_way_of_leaving_the_welcome_dismisses_it_for_good_and_only_Join_opens_Telegram(string way, int opens)
    {
        WpfHost.Invoke(() =>
        {
            var opened = new List<string>();
            var first = LiveHost(opened);
            first.Start();
            Assert.True(first.ShouldShowWelcome);
            Assert.True(WithWelcome(first, welcome =>
            {
                Assert.Empty(opened); // showing it opens nothing
                switch (way)
                {
                    case "join": Click(ById<ButtonBase>(welcome, "welcome-join")); break;
                    case "later": Click(ById<ButtonBase>(welcome, "welcome-later")); break;
                    case "escape": AccessKeyManager.ProcessKey(PresentationSource.FromVisual(welcome), "\u001B", false); break;
                    default: welcome.Close(); break;
                }
            }));
            Assert.Equal(opens, opened.Count);
            Assert.All(opened, url => Assert.Equal("https://t.me/B1ackCore", url));
            Assert.False(first.ShouldShowWelcome);
            first.Window!.Close();

            var restarted = LiveHost(opened);
            restarted.Start();
            Assert.False(restarted.ShouldShowWelcome);
            Assert.False(WithWelcome(restarted, w => w.Close()));
            restarted.Window!.Close();
        });
    }

    [Fact]
    public void Enter_and_Escape_start_on_Maybe_later_and_Join_is_never_the_default()
    {
        WpfHost.Invoke(() =>
        {
            var host = LiveHost([]);
            host.Start();
            Assert.True(WithWelcome(host, welcome =>
            {
                var join = ById<Button>(welcome, "welcome-join");
                var later = ById<Button>(welcome, "welcome-later");
                Assert.False(join.IsDefault);
                Assert.True(later.IsCancel);
                Assert.Same(later, FocusManager.GetFocusedElement(welcome));
                Assert.True(join.IsTabStop && join.Focusable && later.IsTabStop && later.Focusable);
                welcome.Close();
            }));
            host.Window!.Close();
        });
    }

    [Fact]
    public void Sample_data_runs_never_show_the_welcome_or_touch_the_settings_file()
    {
        WpfHost.Invoke(() =>
        {
            var host = LiveHost([], FixtureScenario.Healthy);
            host.Start();
            Assert.False(host.ShouldShowWelcome);
            Assert.False(WithWelcome(host, w => w.Close()));
            Assert.False(File.Exists(SettingsPath));
            host.Window!.Close();
        });
    }

    [Fact]
    public void A_settings_file_from_before_the_welcome_shows_it_once_and_dismissal_survives_a_reload()
    {
        File.WriteAllText(SettingsPath, """{ "Mode": "Advanced", "Theme": "Dark", "Language": "fa" }""");
        var store = new SettingsStore(SettingsPath);
        var old = store.Load();
        Assert.False(old.WelcomeDismissed);
        old.WelcomeDismissed = true;
        Assert.True(store.Save(old));
        var reloaded = new SettingsStore(SettingsPath).Load();
        Assert.True(reloaded.WelcomeDismissed);
        Assert.Equal((UiMode.Advanced, ThemeChoice.Dark, "fa"), (reloaded.Mode, reloaded.Theme, reloaded.Language));
    }

    [Fact]
    public void Branding_is_exactly_what_the_owner_gave()
    {
        Assert.Equal("© 2026 BlackCore · Founder and owner: Zekky · Community: BlackCore · Optimize with proof.", Branding.Credits);
        Assert.Equal("https://blackcore.cv/", Branding.CommunityWebsiteUrl);
        Assert.Equal("https://t.me/B1ackCore", Branding.TelegramUrl);
        Assert.Equal("https://revifox.cv/", Branding.ProductWebsiteUrl);
    }

    [Fact]
    public void The_README_carries_the_same_credits_and_links_as_the_app()
    {
        var readme = File.ReadAllText(Path.Combine(Repo(), "README.md"));
        Assert.Contains(Branding.Credits, readme);
        Assert.Contains(Branding.CommunityWebsiteUrl, readme);
        Assert.Contains(Branding.TelegramUrl, readme);
        // The product site is linked from the README only; the app keeps "Coming soon" until Branding.ProductWebsiteUrl is set.
        Assert.Contains(Branding.ProductWebsiteUrl.Length == 0 ? "https://revifox.pages.dev/" : Branding.ProductWebsiteUrl, readme);
    }

    [Fact]
    public void Link_addresses_live_in_one_file_and_opening_a_window_loads_nothing_from_the_network()
    {
        var app = Path.Combine(Repo(), "src", "Revifox.App");
        var holders = Directory.EnumerateFiles(app, "*.*", SearchOption.AllDirectories)
            .Where(f => (f.EndsWith(".cs") || f.EndsWith(".xaml") || f.EndsWith(".resx")) && !f.Contains(@"\obj\") && !f.Contains(@"\bin\"))
            .Where(f => { var t = File.ReadAllText(f); return t.Contains("t.me/") || t.Contains("pages.dev"); })
            .Select(Path.GetFileName).ToList();
        Assert.Equal(["Branding.cs"], holders);
        foreach (var xaml in new[] { Path.Combine(app, "Shell", "WelcomeWindow.xaml"), Path.Combine(app, "Screens", "SettingsView.xaml") })
        {
            var text = File.ReadAllText(xaml);
            Assert.DoesNotContain("https://", text);
            Assert.DoesNotContain("NavigateUri", text);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("http://t.me/B1ackCore")]
    [InlineData("file:///C:/Windows/System32/cmd.exe")]
    [InlineData(@"C:\Windows\System32\cmd.exe")]
    public void Only_https_addresses_are_ever_handed_to_Windows(string address) => Assert.False(WebLinks.Open(address));

    [Fact]
    public void The_app_asks_for_the_welcome_after_the_window_is_up_and_not_while_measuring_startup()
    {
        var code = File.ReadAllText(Path.Combine(Repo(), "src", "Revifox.App", "App.xaml.cs"));
        Assert.Contains("ShowWelcomeIfNeeded", code);
        Assert.Contains("DispatcherPriority.ContextIdle", code);
    }

    [Theory]
    [InlineData("en", "Revifox website: https://revifox.cv/")]
    [InlineData("fa", "وب‌سایت Revifox: https://revifox.cv/")]
    public void Settings_has_an_About_card_with_the_credits_the_links_and_no_Revifox_website_yet(string language, string websiteLine)
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.Healthy, language == "fa" ? ShellFx.Fa : ShellFx.En, ThemeVariant.Light, screen: "settings");
            var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
            var texts = ShellFx.Texts(root);
            Assert.Contains(Strings.Get("AboutHeading"), texts);
            Assert.Contains(Branding.Credits, texts);
            // The licence identifier is its own line: inside Persian prose it was drawn as "only-3.0-GPL".
            Assert.DoesNotContain(texts, t => t != "GPL-3.0-only" && t.Contains("GPL-3.0-only"));
            // Raw URLs stay hidden from About; only the three link buttons are shown.
            Assert.DoesNotContain(Branding.TelegramUrl, texts);
            Assert.DoesNotContain(Branding.CommunityWebsiteUrl, texts);
            Assert.DoesNotContain(Branding.ProductWebsiteUrl, texts);
            Assert.DoesNotContain(websiteLine, texts);
            var expectedButtons = new (string Id, string Url)[]
            {
                ("about-telegram", Branding.TelegramUrl),
                ("about-website", Branding.CommunityWebsiteUrl),
                ("about-product-website", Branding.ProductWebsiteUrl),
            };
            foreach (var (id, url) in expectedButtons)
            {
                var btn = ShellFx.Descendants(root).OfType<ButtonBase>().Single(b => System.Windows.Automation.AutomationProperties.GetAutomationId(b) == id);
                Assert.True(ShellFx.Visible(btn));
                Assert.Equal(url, btn.CommandParameter);
            }
            // Latin names and license keep their order and their digits inside the Persian layout.
            foreach (var latin in new[] { Branding.Credits, "GPL-3.0-only" })
            {
                var block = ShellFx.Descendants(root).OfType<TextBlock>().Single(t => t.Text == latin);
                Assert.Equal(FlowDirection.LeftToRight, block.FlowDirection);
                Assert.Equal(NumberSubstitutionMethod.European, NumberSubstitution.GetSubstitution(block));
            }
        });
    }

    [Fact]
    public void The_welcome_says_the_agreed_words()
    {
        WpfHost.Invoke(() =>
        {
            System.Globalization.CultureInfo.CurrentUICulture = ShellFx.En;
            Assert.Equal("Revifox is free and open source. Support our development by joining the BlackCore community.", Strings.Get("WelcomeMessage"));
            Assert.Equal("Join BlackCore on Telegram", Strings.Get("WelcomeJoin"));
            Assert.Equal("Maybe later", Strings.Get("WelcomeLater"));
        });
    }

    [Fact]
    public void The_welcome_renders_in_both_languages_and_themes()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var language in new[] { "en", "fa" })
                foreach (var theme in new[] { ThemeVariant.Light, ThemeVariant.Dark })
                {
                    var culture = language == "fa" ? ShellFx.Fa : ShellFx.En;
                    System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.CurrentCulture = culture;
                    DesignTheme.Install(theme);
                    // Really shown (off screen), so the title bar, the focus and the size-to-content height are the ones a user gets.
                    var window = new WelcomeWindow(_ => { }) { WindowStartupLocation = WindowStartupLocation.Manual, Left = -20000, Top = 0 };
                    window.Show();
                    Pump();
                    var root = (FrameworkElement)window.Content;
                    Assert.Equal(language == "fa" ? FlowDirection.RightToLeft : FlowDirection.LeftToRight, window.FlowDirection);
                    Assert.Contains(Strings.Get("WelcomeMessage"), ShellFx.Texts(root));
                    var logo = ShellFx.Descendants(root).OfType<Image>().Single(i => i.Width == 72);
                    Assert.True(logo.Source is System.Windows.Media.Imaging.BitmapSource { PixelWidth: > 1 }, "the bundled logo did not load");
                    BitmapSource picture = ShellFx.Render(root, root.ActualWidth, root.ActualHeight);
                    // A shown right-to-left window mirrors at the window, above the element drawn here, so the picture is mirrored back.
                    if (window.FlowDirection == FlowDirection.RightToLeft) picture = new TransformedBitmap(picture, new ScaleTransform(-1, 1));
                    ShellFx.Save(picture, $"welcome-{language}-{theme.ToString().ToLowerInvariant()}.png");
                    window.Close();
                }
        });
    }
}
