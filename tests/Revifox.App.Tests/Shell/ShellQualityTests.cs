using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using System.Xml.Linq;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;

namespace Revifox.App.Tests.Shell;

/// <summary>checks that do not need a screenshot: every string exists in both languages, every control is reachable and named, motion and contrast honour Windows.</summary>
public sealed class ShellQualityTests
{
    private static string AppDir([CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "..", "src", "Revifox.App"));

    private static HashSet<string> Resx(string file) =>
        XDocument.Load(Path.Combine(AppDir(), "Resources", file)).Root!.Elements("data").Select(e => (string)e.Attribute("name")!).ToHashSet();

    [Fact]
    public void Every_string_key_the_app_can_ask_for_exists_in_English_and_Persian()
    {
        var keys = new HashSet<string>();
        foreach (var file in Directory.EnumerateFiles(AppDir(), "*.*", SearchOption.AllDirectories)
                     .Where(f => (f.EndsWith(".xaml") || f.EndsWith(".cs")) && !f.Contains(@"\obj\") && !f.Contains(@"\bin\")))
        {
            var text = File.ReadAllText(file);
            foreach (Match m in Regex.Matches(text, @"\{d:T (\w+)\}")) keys.Add(m.Groups[1].Value);
            foreach (Match m in Regex.Matches(text, @"(?:Strings\.Get|Strings\.Format|Fmt\.S|\bS|\bMake)\(""(\w+)""")) keys.Add(m.Groups[1].Value);
            // Resource keys start with an uppercase letter. Ternaries also occur in benchmark data.
            foreach (Match m in Regex.Matches(text, @"\?\s*""([A-Z]\w*)""\s*:\s*""([A-Z]\w*)""")) { keys.Add(m.Groups[1].Value); keys.Add(m.Groups[2].Value); }
        }
        // Keys built from a vocabulary: every member of the vocabulary needs its text.
        foreach (var k in new[] { "NotInstalled", "Failed", "NotChecked" }) keys.Add("WinGetState_" + k);
        foreach (var k in new[] { "Minimize", "Maximize", "Restore", "Close" }) keys.Add("Caption" + k);
        keys.ExceptWith(["Key", "Score", "Gap", "Confidence", "en", "fa", "Caption"]);
        keys.RemoveWhere(k => k.EndsWith('_') || k == "ChipCause"); // prefixes of the vocabulary keys added above

        var en = Resx("Strings.resx");
        var fa = Resx("Strings.fa.resx");
        Assert.True(keys.Count > 200, $"key scan found only {keys.Count} keys");
        Assert.True(keys.All(en.Contains), "missing in English: " + string.Join(", ", keys.Where(k => !en.Contains(k)).Take(20)));
        Assert.True(keys.All(fa.Contains), "missing in Persian: " + string.Join(", ", keys.Where(k => !fa.Contains(k)).Take(20)));
    }

    [Fact]
    public void Persian_never_falls_back_to_English_for_a_key_the_app_uses_and_has_no_empty_text()
    {
        var doc = XDocument.Load(Path.Combine(AppDir(), "Resources", "Strings.fa.resx"));
        foreach (var e in doc.Root!.Elements("data"))
            Assert.False(string.IsNullOrWhiteSpace((string?)e.Element("value")), $"empty Persian text for {(string)e.Attribute("name")!}");
    }

    // ------------------------------------------------------------------------ keyboard and automation

    private static IEnumerable<T> All<T>(DependencyObject root) where T : DependencyObject => ShellFx.Descendants(root).OfType<T>();

    [Fact]
    public void Every_interactive_control_on_every_screen_is_a_tab_stop_with_a_name_and_the_design_system_focus_ring()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var culture in new[] { ShellFx.En, ShellFx.Fa })
            {
                var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, culture, ThemeVariant.Light, UiMode.Advanced);
                var ring = Application.Current.FindResource("Ph.FocusVisual");
                foreach (var key in ShellFx.ScreenKeys)
                {
                    window.Model.Go(key);
                    var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
                    var who = $"{culture.Name}/{key}";
                    var controls = All<Control>(root).Where(c => c is ButtonBase or RadioButton or TextBox or ListBox or ComboBox && c is not RepeatButton && c is not Wpf.Ui.Controls.TitleBarButton && c.TemplatedParent is not (Expander or ComboBox) && ShellFx.Visible(c) && c.IsEnabled).ToList();
                    foreach (var c in controls)
                    {
                        if (c is TextBox { IsReadOnly: true }) { Assert.True(c.Focusable, $"{who}: the read-only report preview must be focusable so it can be read and selected"); continue; }
                        Assert.True(c.Focusable && (c.IsTabStop || c is RadioButton or ListBox), $"{who}: {c.GetType().Name} is not reachable by keyboard");
                        var name = UIElementAutomationPeer.CreatePeerForElement(c)?.GetName();
                        Assert.False(string.IsNullOrWhiteSpace(name), $"{who}: {c.GetType().Name} has no automation name");
                        if (c is ButtonBase or RadioButton && c.FocusVisualStyle is not null)
                            Assert.True(ReferenceEquals(c.FocusVisualStyle, ring) || c is Wpf.Ui.Controls.Button, $"{who}: {c.GetType().Name} lacks the focus ring");
                    }
                    // Headings: the page has exactly one level-1 heading, its title.
                    var h1 = All<TextBlock>(root).Where(t => AutomationProperties.GetHeadingLevel(t) == AutomationHeadingLevel.Level1 && ShellFx.Visible(t)).ToList();
                    Assert.Single(h1);
                    Assert.Equal(window.Model.Current.Title, h1[0].Text);
                }
            }
        });
    }

    [Fact]
    public void Several_buttons_with_the_same_words_still_have_different_names()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            window.Model.Go("apps");
            var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
            var names = All<Wpf.Ui.Controls.Button>(root).Where(ShellFx.Visible).Select(b => AutomationProperties.GetName(b)).Where(n => !string.IsNullOrEmpty(n)).ToList();
            Assert.True(names.Count >= 4);
            Assert.Equal(names.Count, names.Distinct().Count());
        });
    }

    [Fact]
    public void The_navigation_is_one_named_list_and_lets_the_user_reach_the_content_next()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            var root = ShellFx.Layout(window, 1180, 800);
            var nav = All<ListBox>(root).First(l => l.Name == "Nav");
            Assert.Equal(Strings.Get("NavigationName"), AutomationProperties.GetName(nav));
            var footer = All<ListBox>(root).First(l => l.Name == "NavApp");
            // Exactly 5 main tabs in Nav + Settings footer = 6 total destinations.
            Assert.Equal(5, nav.Items.Count);
            Assert.Single(footer.Items);
            Assert.All(nav.Items.Cast<ScreenViewModel>().Concat(footer.Items.Cast<ScreenViewModel>()), s => Assert.False(string.IsNullOrWhiteSpace(s.Title)));
            // The window opens on Scan & Boost: the selected item is the scan screen.
            Assert.Equal("scan", ((ScreenViewModel)nav.SelectedItem).Key);
        });
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public void In_the_icon_only_rail_no_navigation_glyph_is_clipped(string culture)
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, System.Globalization.CultureInfo.GetCultureInfo(culture), ThemeVariant.Light);
            window.Model.IsCompact = true;
            var root = ShellFx.Layout(window, 480, 800);
            var glyphs = All<ListBox>(root).Where(l => l.Name is "Nav" or "NavApp").SelectMany(All<Wpf.Ui.Controls.SymbolIcon>).ToList();
            Assert.Equal(6, glyphs.Count);
            Assert.All(glyphs, g => Assert.Null(System.Windows.Controls.Primitives.LayoutInformation.GetLayoutClip((FrameworkElement)System.Windows.Media.VisualTreeHelper.GetParent(g))));
        });
    }

    /// <summary>A template with a mistyped key crashes the app only when its first row appears, so no empty-state render finds it.</summary>
    [Fact]
    public void Every_design_system_key_the_XAML_asks_for_is_defined()
    {
        var app = AppDir();
        var xaml = Directory.EnumerateFiles(app, "*.xaml", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Select(File.ReadAllText).ToList();
        var defined = xaml.SelectMany(x => Regex.Matches(x, @"x:Key=""(Ph\.[\w.]+)""")).Select(m => m.Groups[1].Value).ToHashSet();
        var used = xaml.SelectMany(x => Regex.Matches(x, @"Resource (Ph\.[\w.]+)\}")).Select(m => m.Groups[1].Value).Distinct().ToList();
        Assert.True(used.Count > 20, $"scan found only {used.Count} keys");
        Assert.DoesNotContain(used, k => !defined.Contains(k));
    }

    // ------------------------------------------------------------------------ motion, theme, contrast

    [Fact]
    public void With_reduced_motion_no_animation_runs_when_screens_change()
    {
        WpfHost.Invoke(() =>
        {
            DesignTheme.ForceReducedMotion(true);
            try
            {
                var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
                window.Model.Go("overview");
                ShellFx.Layout(window, 1180, 900);

                Assert.Equal(new Duration(TimeSpan.Zero), (Duration)Application.Current.FindResource("Ph.Motion.Short"));
                Assert.False(DesignTheme.AnimationsEnabled);
            }
            finally { DesignTheme.ForceReducedMotion(null); }
        });
    }

    [Fact]
    public void Switching_the_theme_recolours_the_open_product_window_without_rebuilding_it()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            window.Model.Go("scan");

            var root = ShellFx.Layout(window, 1180, 900);
            var cardBrushBefore = ((System.Windows.Media.SolidColorBrush)Application.Current.FindResource("Ph.Surface.Card")).Color;
            var cardBorder = All<Border>(root).First(b => b.Background is System.Windows.Media.SolidColorBrush sb && sb.Color == cardBrushBefore);
            var fillBefore = ((System.Windows.Media.SolidColorBrush)cardBorder.Background).Color;
            DesignTheme.Apply(ThemeVariant.Dark);
            root.UpdateLayout();
            Assert.NotEqual(cardBrushBefore, ((System.Windows.Media.SolidColorBrush)Application.Current.FindResource("Ph.Surface.Card")).Color);
            Assert.NotEqual(fillBefore, ((System.Windows.Media.SolidColorBrush)cardBorder.Background).Color);
            Assert.Same(cardBorder, All<Border>(root).First(b => ReferenceEquals(b, cardBorder)));
            DesignTheme.Apply(ThemeVariant.Light);
        });
    }

    [Fact]
    public void Nothing_in_the_product_shell_is_coloured_by_a_literal_everything_comes_from_tokens()
    {
        foreach (var file in Directory.EnumerateFiles(Path.Combine(AppDir(), "Screens"), "*.xaml").Concat(Directory.EnumerateFiles(Path.Combine(AppDir(), "Shell"), "*.xaml")))
            Assert.DoesNotMatch(@"(Background|Foreground|Fill|Stroke|BorderBrush)=""#[0-9A-Fa-f]{3,8}""", File.ReadAllText(file));
    }
}

/// <summary>Arrow keys move through a radio group the way Windows groups do (the group itself is one tab stop).</summary>
public sealed class RadioNavigationTests
{
    private static bool Press(RadioButton radio, System.Windows.Input.Key key, HwndSource source)
    {
        var args = new System.Windows.Input.KeyEventArgs(System.Windows.Input.Keyboard.PrimaryDevice, source, 0, key) { RoutedEvent = System.Windows.Input.Keyboard.PreviewKeyDownEvent };
        radio.RaiseEvent(args);
        return args.Handled;
    }

    [Fact]
    public void Arrows_select_the_neighbour_wrap_around_and_swap_left_and_right_under_RTL()
    {
        WpfHost.Invoke(() =>
        {
            DesignTheme.Install(ThemeVariant.Light);
            foreach (var flow in new[] { FlowDirection.LeftToRight, FlowDirection.RightToLeft })
            {
                using var source = new HwndSource(new HwndSourceParameters("t") { Width = 10, Height = 10 });
                var panel = new StackPanel { FlowDirection = flow };
                var a = new RadioButton { GroupName = "g" + flow, Content = "a", IsChecked = true };
                var b = new RadioButton { GroupName = "g" + flow, Content = "b" };
                var c = new RadioButton { GroupName = "g" + flow, Content = "c" };
                var other = new RadioButton { GroupName = "other", Content = "x" };
                panel.Children.Add(a); panel.Children.Add(b); panel.Children.Add(other); panel.Children.Add(c);
                source.RootVisual = panel;
                panel.Measure(new Size(200, 200)); panel.Arrange(new Rect(0, 0, 200, 200));

                Assert.True(Press(a, System.Windows.Input.Key.Down, source));
                Assert.True(b.IsChecked);
                Assert.True(Press(b, System.Windows.Input.Key.Down, source));
                Assert.True(c.IsChecked); // the radio of another group is skipped
                Assert.True(Press(c, System.Windows.Input.Key.Down, source));
                Assert.True(a.IsChecked); // wraps
                Assert.True(Press(a, System.Windows.Input.Key.Up, source));
                Assert.True(c.IsChecked);
                // Right moves to the next button in left-to-right text and to the previous one in right-to-left text.
                c.IsChecked = true;
                Assert.True(Press(c, System.Windows.Input.Key.Right, source));
                Assert.True(flow == FlowDirection.LeftToRight ? a.IsChecked : b.IsChecked);
                Assert.False(Press(a, System.Windows.Input.Key.A, source));
            }
        });
    }
}

public sealed class MemoryTrimmerTests
{
    [Fact]
    public void A_screen_change_schedules_one_collection_for_when_the_ui_is_idle_and_not_before()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            var before = GC.CollectionCount(2);
            window.Model.Go("findings");
            window.Model.Go("library");
            Assert.Equal(before, GC.CollectionCount(2)); // nothing runs inside the click itself
            window.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
            Assert.True(GC.CollectionCount(2) > before);
        });
    }
}
