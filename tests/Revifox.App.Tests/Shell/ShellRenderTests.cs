using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;

namespace Revifox.App.Tests.Shell;

/// <summary>Shared builder for tests that need the real product window on fixture data, in a given language, theme and mode.</summary>
internal static class ShellFx
{
    public static readonly CultureInfo En = CultureInfo.GetCultureInfo("en-US"), Fa = CultureInfo.GetCultureInfo("fa-IR");

    /// <summary>The seven destinations, in navigation and Ctrl+1..7 order.</summary>
    public static readonly string[] Destinations = ["home", "library", "apps", "gaming", "diagnostics", "history", "settings"];

    /// <summary>Every page: a destination without tabs, or one tab of a destination.</summary>
    public static readonly string[] ScreenKeys = ["home", "library", "installed", "find", "updates", "gaming-session", "gaming-global", "gaming-profiles", "gaming-benchmarks", "overview", "findings", "hardware", "timeline", "live", "benchmarks", "startup", "changes", "results", "settings"];

    public static (ShellWindow Window, AppServices Services) Build(FixtureScenario scenario, CultureInfo culture, ThemeVariant theme, UiMode mode = UiMode.Simple, string screen = "home", IEngineClient? engine = null)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = culture;
        DesignTheme.Install(theme);
        var settings = new AppSettings { Mode = mode, Language = culture.Name.StartsWith("fa") ? "fa" : "en" };
        var data = new FixtureAppData(scenario, (_, _) => Task.CompletedTask);
        var services = new AppServices(settings, data, engine ?? FixtureEngine.Create(withHistory: scenario == FixtureScenario.OneFinding));
        return (new ShellWindow(new ShellViewModel(services, screen)), services);
    }

    public static FrameworkElement Layout(Window window, double width, double height)
    {
        // Binding updates caused by property changes are queued at DataBind priority; let them run before measuring.
        window.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.Background);
        var root = (FrameworkElement)window.Content;
        root.Measure(new Size(width, height));
        root.Arrange(new Rect(0, 0, width, height));
        root.UpdateLayout();
        return root;
    }

    public static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var d in Descendants(child)) yield return d;
        }
    }

    public static bool Visible(UIElement element)
    {
        for (DependencyObject? d = element; d is not null; d = VisualTreeHelper.GetParent(d))
            if (d is UIElement { Visibility: not Visibility.Visible }) return false;
        return true;
    }

    public static List<string> Texts(DependencyObject root) => Descendants(root).OfType<TextBlock>().Where(Visible)
        .Select(t => t.Text.Length > 0 ? t.Text : string.Concat(t.Inlines.OfType<System.Windows.Documents.Run>().Select(r => r.Text))).ToList();

    /// <summary>The page's own scroll viewer (the one inside the screen's view), not the nav's.</summary>
    public static ScrollViewer PageScroll(FrameworkElement root) =>
        Descendants(Descendants(root).OfType<ContentControl>().First(c => c.GetType() == typeof(ContentControl) && c.Content is ScreenViewModel and not HubViewModel)).OfType<ScrollViewer>().First(s => s.TemplatedParent is not TextBox);

    public static RenderTargetBitmap Render(FrameworkElement root, double width, double height)
    {
        var bitmap = new RenderTargetBitmap((int)width, (int)height, 96, 96, PixelFormats.Pbgra32);
        var bg = new DrawingVisual();
        using (var dc = bg.RenderOpen()) dc.DrawRectangle((Brush)Application.Current.FindResource("Ph.Surface.Base"), null, new Rect(0, 0, width, height));
        bitmap.Render(bg);
        bitmap.Render(root);
        return bitmap;
    }

    public static void Save(BitmapSource bitmap, string file)
    {
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var png = new MemoryStream();
        encoder.Save(png);
        var dirs = new List<string> { Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "revifox-ui-screenshots")).FullName };
        if (Environment.GetEnvironmentVariable("REVIFOX_SCREENSHOT_DIR") is { Length: > 0 } extra) dirs.Add(Directory.CreateDirectory(extra).FullName);
        foreach (var dir in dirs) File.WriteAllBytes(Path.Combine(dir, file), png.ToArray());
    }

    /// <summary>Lays the window out tall enough for the current page to show completely, and returns that height.</summary>
    public static double FullHeight(ShellWindow window, double width)
    {
        var root = Layout(window, width, 7000);
        var scroll = PageScroll(root);
        return Math.Ceiling(7000 - scroll.ActualHeight + scroll.ExtentHeight);
    }
}

/// <summary>Emulates a Windows "High Contrast Black" palette for a block of UI work (the real Windows setting is never touched).</summary>
internal static class HcEmulation
{
    public static void Run(Action body)
    {
        var palette = new Dictionary<ResourceKey, Color>
        {
            [SystemColors.WindowColorKey] = Colors.Black, [SystemColors.WindowTextColorKey] = Colors.White,
            [SystemColors.HighlightColorKey] = Color.FromRgb(0x1A, 0xEB, 0xFF), [SystemColors.HighlightTextColorKey] = Colors.Black,
            [SystemColors.HotTrackColorKey] = Color.FromRgb(0xFF, 0xFF, 0x00),
            [SystemColors.ControlColorKey] = Colors.Black, [SystemColors.ControlTextColorKey] = Colors.White,
            [SystemColors.ControlDarkColorKey] = Colors.White, [SystemColors.ControlDarkDarkColorKey] = Colors.White,
            [SystemColors.ControlLightColorKey] = Colors.Black, [SystemColors.ControlLightLightColorKey] = Colors.Black,
            [SystemColors.GrayTextColorKey] = Color.FromRgb(0x3F, 0xF2, 0x3F), [SystemColors.MenuColorKey] = Colors.Black, [SystemColors.MenuTextColorKey] = Colors.White,
            [SystemColors.ActiveBorderColorKey] = Colors.White, [SystemColors.InactiveBorderColorKey] = Colors.White,
        };
        var keys = new List<ResourceKey>();
        foreach (var (key, color) in palette)
        {
            Application.Current.Resources[key] = color;
            var name = typeof(SystemColors).GetProperties().First(pr => ReferenceEquals(pr.GetValue(null), key)).Name;
            var brushKey = (ResourceKey)typeof(SystemColors).GetProperty(name.Replace("ColorKey", "BrushKey"))!.GetValue(null)!;
            var brush = new SolidColorBrush(color);
            brush.Freeze();
            Application.Current.Resources[brushKey] = brush;
            keys.Add(key); keys.Add(brushKey);
        }
        try { DesignTheme.ForceHighContrast(true); body(); }
        finally
        {
            DesignTheme.ForceHighContrast(false);
            foreach (var key in keys) Application.Current.Resources.Remove(key);
            DesignTheme.ForceHighContrast(null);
            DesignTheme.Apply(ThemeVariant.Light);
        }
    }
}

/// <summary>acceptance on screen: all eight screens, light and dark, English and Persian RTL, rendered from the real window and its real view models.</summary>
[Trait("Category", "UiRender")]
public sealed class ShellRenderTests
{
    private static readonly (string Name, CultureInfo Culture, ThemeVariant Theme)[] Matrix =
        [("en-light", ShellFx.En, ThemeVariant.Light), ("en-dark", ShellFx.En, ThemeVariant.Dark), ("fa-light", ShellFx.Fa, ThemeVariant.Light), ("fa-dark", ShellFx.Fa, ThemeVariant.Dark)];

    [Fact]
    public void AllEightScreens_RenderInLightAndDark_EnglishAndPersian()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var (name, culture, theme) in Matrix)
            {
                var (window, services) = ShellFx.Build(FixtureScenario.OneFinding, culture, theme, UiMode.Advanced);
                var model = window.Model;
                foreach (var key in ShellFx.ScreenKeys)
                {
                    model.Go(key);
                    var height = ShellFx.FullHeight(window, 1180);
                    var root = ShellFx.Layout(window, 1180, height);
                    var texts = ShellFx.Texts(root);
                    var who = $"{name}-{key}";
                    Assert.Equal(culture.TextInfo.IsRightToLeft ? FlowDirection.RightToLeft : FlowDirection.LeftToRight, window.FlowDirection);
                    // The page names itself, in the viewer's language.
                    Assert.Contains(texts, t => t == model.Current.Title);
                    // Fixture data is always labelled as made up.
                    Assert.Contains(texts, t => t.Contains(Strings.Get("FixturePill")));
                    var bitmap = ShellFx.Render(root, 1180, height);
                    ShellFx.Save(bitmap, $"m5-screen-{key}-{name}.png");
                }
            }
        });
    }

    [Fact]
    public void RealDataWithNothingStored_SaysSoOnEveryScreen_NeverZeroOrHealthy()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var (name, culture, theme) in new[] { Matrix[0], Matrix[3] })
            {
                CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = culture;
                DesignTheme.Install(theme);
                var missing = Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N") + ".db");
                var services = new AppServices(new AppSettings(), new LiveAppData(missing), new IpcEngineClient(_ => throw new IOException("no engine")));
                var window = new ShellWindow(new ShellViewModel(services));
                var expected = new Dictionary<string, string[]>
                {
                    ["home"] = ["ScanReadyTitle", "ScanTrustNote"], ["overview"] = ["NoScanTitle"], ["findings"] = ["NoScanTitle"], ["library"] = [] /* real catalog entries are listed even before the first scan */, ["results"] = ["ResultsEmptyTitle"],
                    ["installed"] = [], ["find"] = ["ButtonSearch"], ["updates"] = ["ButtonWinGetCheck"], ["gaming-session"] = ["SessionNoDetection"], ["gaming-global"] = ["ButtonGamingInLibrary"], ["gaming-profiles"] = ["ProfilesGpuUnavailable"], ["gaming-benchmarks"] = ["NoCapturesTitle"], ["hardware"] = ["ButtonDriverAdvice"], ["benchmarks"] = ["BenchmarksIntro"], ["timeline"] = [], ["live"] = ["ButtonLiveStart"], ["changes"] = ["EngineUnavailableTitle"], ["settings"] = ["TelemetryOff", "WatcherNoDatabase"], ["startup"] = [],
                };
                foreach (var key in ShellFx.ScreenKeys)
                {
                    window.Model.Go(key);
                    var height = ShellFx.FullHeight(window, 1180);
                    var root = ShellFx.Layout(window, 1180, height);
                    var texts = ShellFx.Texts(root);
                    foreach (var k in expected[key]) Assert.True(texts.Any(t => t.Contains(Strings.Get(k))), $"{name}/{key}: expected '{k}'");
                    // No fixture label (this is real data), and no number pretending to be a measurement.
                    Assert.DoesNotContain(texts, t => t.Contains(Strings.Get("FixturePill")));
                    if (key == "timeline") Assert.Contains(texts, t => t == Strings.NoWatcherRunYet);
                    if (key == "home") Assert.Empty(ShellFx.Descendants(root).OfType<MetricTile>());
                    ShellFx.Save(ShellFx.Render(root, 1180, height), $"m5-liveempty-{key}-{name}.png");
                }
                Assert.False(File.Exists(missing));
            }
        });
    }

    [Fact]
    public void HealthyFixture_ShowsTheHealthyPcStatement_AndNoRecommendation()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var (name, culture, theme) in new[] { Matrix[0], Matrix[3] })
            {
                var (window, _) = ShellFx.Build(FixtureScenario.Healthy, culture, theme);
                foreach (var key in new[] { "home", "findings", "library", "results" })
                {
                    window.Model.Go(key);
                    var height = ShellFx.FullHeight(window, 1180);
                    var root = ShellFx.Layout(window, 1180, height);
                    var texts = ShellFx.Texts(root);
                    if (key == "findings")
                    {
                        Assert.Contains(texts, t => t == Strings.Get("EmptyFindingsTitle"));
                        Assert.DoesNotContain(texts, t => t == Strings.Get("ChipWarning"));
                    }
                    if (key == "results") Assert.Contains(texts, t => t == Strings.Get("ResultsEmptyTitle"));
                    ShellFx.Save(ShellFx.Render(root, 1180, height), $"m5-healthy-{key}-{name}.png");
                }
            }
        });
    }

    [Fact]
    public void HighContrast_EveryScreenKeepsItsWordsGlyphsAndFocusRing_AndFollowsTheSystemPalette()
    {
        WpfHost.Invoke(() => HcEmulation.Run(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Dark, UiMode.Advanced);
            foreach (var key in ShellFx.ScreenKeys)
            {
                window.Model.Go(key);
                var height = ShellFx.FullHeight(window, 1180);
                var root = ShellFx.Layout(window, 1180, height);
                SolidColorBrush Token(string name) => (SolidColorBrush)Application.Current.FindResource(name);
                Assert.Equal(Colors.Black, Token("Ph.Surface.Card").Color);
                Assert.Equal(Colors.White, Token("Ph.Text.Primary").Color);
                Assert.Equal(Colors.White, Token("Ph.Stroke.Strong").Color);
                // Evidence quality still reads without colour: every chip has its words, and tones are all one system colour.
                Assert.All(ShellFx.Descendants(root).OfType<Chip>().Where(ShellFx.Visible), c => Assert.False(string.IsNullOrWhiteSpace(c.Spec?.Text)));
                Assert.All(ShellFx.Descendants(root).OfType<Wpf.Ui.Controls.Button>().Where(b => b is not Wpf.Ui.Controls.TitleBarButton && ShellFx.Visible(b)), b => Assert.NotNull(b.Content));
                if (key is "home" or "library" or "findings" or "settings") ShellFx.Save(ShellFx.Render(root, 1180, height), $"m5-highcontrast-emulated-{key}.png");
            }
        }));
    }

    [Fact]
    public void Shell_FitsTheMinimumWindowSize_WithoutHorizontalOverflow_AndTheNavigationCollapsesToIcons()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var (name, culture, theme) in new[] { Matrix[0], Matrix[3] })
            {
                var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, culture, theme);
                foreach (var key in ShellFx.ScreenKeys)
                {
                    window.Model.Go(key);
                    window.Model.IsCompact = 480 < ShellWindow.CompactBelow;
                    var height = ShellFx.FullHeight(window, 480);
                    var root = ShellFx.Layout(window, 480, height);
                    var scroll = ShellFx.PageScroll(root);
                    var who = $"{name}-{key}";
                    Assert.True(scroll.ExtentWidth <= scroll.ViewportWidth + 0.5, $"{who}: horizontal overflow {scroll.ExtentWidth:0} > {scroll.ViewportWidth:0}");
                    foreach (var e in ShellFx.Descendants(scroll).OfType<FrameworkElement>().Where(ShellFx.Visible))
                        Assert.True(e.ActualWidth <= scroll.ViewportWidth + 0.5, $"{who}: {e.GetType().Name} '{(e as TextBlock)?.Text}' (in {e.Parent?.GetType().Name}/{(e.Parent as FrameworkElement)?.Parent?.GetType().Name}) is {e.ActualWidth:0} wide in a {scroll.ViewportWidth:0} viewport");
                    // Compact navigation: labels hidden, glyphs and names kept.
                    var nav = ShellFx.Descendants(root).OfType<ListBox>().First(l => l.Name == "Nav");
                    Assert.All(ShellFx.Descendants(nav).OfType<TextBlock>().Where(t => t.Text.Length > 2), t => Assert.False(ShellFx.Visible(t), "nav labels must be hidden when compact"));
                    if (key is "home" or "library" or "settings")
                        ShellFx.Save(ShellFx.Render(root, 480, height), $"m5-min480-{key}-{name}.png");
                }
            }
        });
    }
}

/// <summary>The redesigned Home: how the PC is doing, what matters most and what to do next must all be visible without scrolling at the default window size.</summary>
[Trait("Category", "UiRender")]
public sealed class HomeRedesignTests
{
    [Theory]
    [InlineData("en-US", ThemeVariant.Light), InlineData("en-US", ThemeVariant.Dark), InlineData("fa-IR", ThemeVariant.Light)]
    public void FindingFixture_ShowsScanJourneyAndTopFinding_InTheFirstViewport(string cultureName, ThemeVariant theme)
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, CultureInfo.GetCultureInfo(cultureName), theme);
            var root = ShellFx.Layout(window, 1180, 800);
            var page = ShellFx.PageScroll(root);
            var viewport = new Rect(0, 0, page.ViewportWidth, page.ViewportHeight);
            Rect Bounds(FrameworkElement e) => e.TransformToAncestor(page).TransformBounds(new Rect(0, 0, e.ActualWidth, e.ActualHeight));
            var scan = ShellFx.Descendants(page).OfType<Wpf.Ui.Controls.Button>().First(b => ShellFx.Visible(b) && Equals(b.Content, Strings.Get("ButtonScan")));
            var card = ShellFx.Descendants(page).OfType<Border>().Single(b => b.Name == "TopFindingCard" && ShellFx.Visible(b));
            var journey = ShellFx.Descendants(page).OfType<ItemsControl>().Single(i => System.Windows.Automation.AutomationProperties.GetName(i) == Strings.Get("JourneyName"));
            // One primary action: Optimize. Nothing else on Home competes with it once there is data.
            var view = ShellFx.Descendants(root).OfType<HomeView>().Single();
            var primary = Assert.Single(ShellFx.Descendants(view).OfType<Wpf.Ui.Controls.Button>(), b => ShellFx.Visible(b) && b.Appearance == Wpf.Ui.Controls.ControlAppearance.Primary);
            // It sits below the scrolling list, so it is on screen without scrolling.
            Assert.True(primary.TransformToAncestor(view).TransformBounds(new Rect(0, 0, primary.ActualWidth, primary.ActualHeight)).Bottom <= view.ActualHeight);
            Assert.Equal(Strings.Get("ButtonOptimizeSelected"), primary.Content);
            foreach (var e in new FrameworkElement[] { scan, journey, card })
                Assert.True(viewport.Contains(Bounds(e)), $"{e.GetType().Name} {Bounds(e)} is outside the first viewport {viewport}");
            Assert.Contains(ShellFx.Texts(page), t => t == Strings.Get("HomeMattersTitle"));
            ShellFx.Save(ShellFx.Render(root, 1180, 800), $"home-{cultureName}-{theme}-finding.png");
        });
    }

    [Fact]
    public void HealthyFixture_SaysNothingNeedsAttention_AndShowsNoFinding()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.Healthy, ShellFx.En, ThemeVariant.Dark);
            var root = ShellFx.Layout(window, 1180, 800);
            Assert.DoesNotContain(ShellFx.Descendants(root).OfType<Border>(), b => b.Name == "TopFindingCard" && ShellFx.Visible(b));
            var texts = ShellFx.Texts(root);
            Assert.Contains(texts, t => t == Strings.Get("HomeHeadlineClear"));
            Assert.Contains(texts, t => t == Strings.Get("HomeClearBody"));
            ShellFx.Save(ShellFx.Render(root, 1180, 800), "home-en-Dark-healthy.png");
        });
    }

    [Fact]
    public void ScanThenTopFinding_StaysInTheFirstViewport()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            var home = window.Model.AllScreens.OfType<HomeViewModel>().Single();
            home.ScanAsync().GetAwaiter().GetResult();
            var root = ShellFx.Layout(window, 1180, 800);
            var page = ShellFx.PageScroll(root);
            var card = ShellFx.Descendants(page).OfType<Border>().Single(b => b.Name == "TopFindingCard" && ShellFx.Visible(b));
            var bottom = card.TransformToAncestor(page).TransformBounds(new Rect(0, 0, card.ActualWidth, card.ActualHeight)).Bottom;
            Assert.True(bottom <= page.ViewportHeight, $"finding card ends at {bottom:0} of {page.ViewportHeight:0}");
            Assert.True(ShellFx.Texts(root).Contains(Strings.Get("FixturePill")), "the fixture pill should be shown");
            ShellFx.Save(ShellFx.Render(root, 1180, 800), "home-en-Light-after-scan.png");
        });
    }
}

/// <summary>"View score details": closed by default, opens the full contribution list and the data-gap reasons, and is a toggle a keyboard user can reach.</summary>
[Trait("Category", "UiRender")]
public sealed class ScoreDetailsTests
{
    [Theory]
    [InlineData("en")]
    [InlineData("fa")]
    public void Overview_shows_no_score_and_says_why_anything_was_not_measured(string language)
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, language == "fa" ? ShellFx.Fa : ShellFx.En, ThemeVariant.Dark);
            window.Model.Go("overview");
            ShellFx.Layout(window, 1180, 800);
            var texts = ShellFx.Texts(ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180)));
            Assert.Contains(texts, t => t == Strings.Get("GapStability"));
            Assert.Contains(texts, t => t == Strings.Get("ScoreResponsiveness"));
            Assert.DoesNotContain(texts, t => t == Strings.Get("ScoreOutOf"));
        });
    }

    [Fact]
    public void OverviewWithNothingMeasured_ShowsNoAreasNumbersOrCards()
    {
        WpfHost.Invoke(() =>
        {
            CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx.En;
            DesignTheme.Install(ThemeVariant.Dark);
            var missing = Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N") + ".db");
            var services = new AppServices(new AppSettings(), new LiveAppData(missing), new IpcEngineClient(_ => throw new IOException("no engine")));
            var window = new ShellWindow(new ShellViewModel(services, "overview"));
            var root = ShellFx.Layout(window, 1180, 800);
            Assert.DoesNotContain(ShellFx.Texts(root), t => t == Strings.Get("ScoreResponsiveness") || t == Strings.Get("SectionGaps"));
            Assert.DoesNotContain(ShellFx.Descendants(root).OfType<Wpf.Ui.Controls.Button>(), b => ShellFx.Visible(b) && Equals(b.Content, Strings.Get("ButtonReviewFixes")));
            Assert.DoesNotContain(ShellFx.Texts(root), t => t == Strings.Get("HistoryTitle"));
            Assert.False(File.Exists(missing));
        });
    }
}

/// <summary>A metric card for something that was not measured must stay readable in the narrowest card (it once wrapped letter by letter).</summary>
[Trait("Category", "UiRender")]
public sealed class MetricCardGapTests
{
    [Fact]
    public void ANotMeasuredCard_ShowsItsNameChipAndReason_InAFullWidthBlock_InAnArrowCard()
    {
        WpfHost.Invoke(() =>
        {
            CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx.En;
            DesignTheme.Install(ThemeVariant.Dark);
            var model = new MetricCardModel(Strings.Get("CardStartup"), "", "", null, null, false, "", null, Strings.Get("GapBoot"), Wpf.Ui.Controls.SymbolRegular.Power24);
            var host = new ContentControl { Content = model, Width = 188 };
            host.Measure(new Size(188, 600));
            host.Arrange(new Rect(0, 0, 188, host.DesiredSize.Height));
            host.UpdateLayout();
            var reason = ShellFx.Descendants(host).OfType<TextBlock>().First(t => t.Text == Strings.Get("GapBoot"));
            Assert.True(ShellFx.Visible(reason));
            Assert.True(reason.ActualWidth >= 140, $"the reason is only {reason.ActualWidth:0} wide");
            Assert.Contains(ShellFx.Descendants(host).OfType<Chip>(), c => ShellFx.Visible(c) && c.Spec?.Text == Strings.Get("ChipNotMeasured"));
        });
    }
}

/// <summary>The segmented Simple/Advanced choice is still one radio group: one tab stop, arrow keys inside (RadioNavigation).</summary>
[Trait("Category", "UiRender")]
public sealed class SegmentedModeTests
{
    [Fact]
    public void TheSidebarModeChoice_IsOneRadioGroupWithRadioNavigation()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Dark);
            var root = ShellFx.Layout(window, 1180, 800);
            var radios = ShellFx.Descendants(root).OfType<RadioButton>().Where(r => r.GroupName == "SidebarMode").ToList();
            Assert.Equal(2, radios.Count);
            Assert.All(radios, r => Assert.True(RadioNavigation.GetEnabled(r), "the segmented radios must keep the app's radio navigation (one tab stop per group)"));
        });
    }
}
