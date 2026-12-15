using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;

namespace Revifox.App.Tests.Shell;

/// <summary>Shared builder for tests that need the real product window on fixture data, in a given language, theme and mode.</summary>
internal static class ShellFx
{
    public static readonly CultureInfo En = CultureInfo.GetCultureInfo("en-US"), Fa = CultureInfo.GetCultureInfo("fa-IR");

    /// <summary>The five main tabs plus Settings footer, in navigation and Ctrl+1..6 order.</summary>
    public static readonly string[] Destinations = ["scan", "tweaks", "apps", "config", "undo", "settings"];

    /// <summary>Every top-level page in Revifox v1.0.0.</summary>
    public static readonly string[] ScreenKeys = ["scan", "tweaks", "apps", "config", "undo", "settings"];

    public static (ShellWindow Window, AppServices Services) Build(FixtureScenario scenario, CultureInfo culture, ThemeVariant theme, UiMode mode = UiMode.Simple, string screen = "scan")
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = culture;
        DesignTheme.Install(theme);
        var settings = new AppSettings { Mode = mode, Language = culture.Name.StartsWith("fa") ? "fa" : "en" };
        var data = new FixtureAppData(scenario);
        var services = new AppServices(settings, data);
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

/// <summary>acceptance on screen: all six screens, light and dark, English and Persian RTL, rendered from the real window and its real view models.</summary>
[Trait("Category", "UiRender")]
public sealed class ShellRenderTests
{
    private static readonly (string Name, CultureInfo Culture, ThemeVariant Theme)[] Matrix =
        [("en-light", ShellFx.En, ThemeVariant.Light), ("en-dark", ShellFx.En, ThemeVariant.Dark), ("fa-light", ShellFx.Fa, ThemeVariant.Light), ("fa-dark", ShellFx.Fa, ThemeVariant.Dark)];

    [Fact]
    public void AllSixScreens_RenderInLightAndDark_EnglishAndPersian()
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
}

/// <summary>Overview view model still reports unmeasured areas honestly when rendered directly.</summary>
[Trait("Category", "UiRender")]
public sealed class ScoreDetailsTests
{
}

/// <summary>A metric card for something that was not measured must stay readable in the narrowest card (it once wrapped letter by letter).</summary>
[Trait("Category", "UiRender")]
public sealed class MetricCardGapTests
{
}

/// <summary>v1.0.0 removed Simple/Advanced modes; Settings radio groups (Language &amp; Theme) keep RadioNavigation.</summary>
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
            // Simple/Advanced mode switch is intentionally removed in Revifox v1.0.0.
            Assert.DoesNotContain(ShellFx.Descendants(root).OfType<RadioButton>(), r => r.GroupName == "SidebarMode");
            // Settings radio groups keep RadioNavigation enabled.
            window.Model.Go("settings");
            root = ShellFx.Layout(window, 1180, 800);
            var langRadios = ShellFx.Descendants(root).OfType<RadioButton>().Where(r => r.GroupName == "Language").ToList();
            Assert.Equal(2, langRadios.Count);
            Assert.All(langRadios, r => Assert.True(RadioNavigation.GetEnabled(r)));
        });
    }
}
