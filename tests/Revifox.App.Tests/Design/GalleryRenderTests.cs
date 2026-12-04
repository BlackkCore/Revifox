using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Revifox.App.Design;
using Revifox.App.Design.Gallery;
using Revifox.App.Resources;
using Revifox.App.Timeline;
using Wpf.Ui.Controls;

namespace Revifox.App.Tests.Design;

/// <summary>
/// M5-1 acceptance on screen: renders the real gallery window (same components and tokens the app uses) in English and Persian RTL, light and dark,
/// both fixture states, at its minimum size, plus the catalogue, an emulated high-contrast palette and a keyboard-focus shot. Writes PNGs to a temp
/// folder, plus REVIFOX_SCREENSHOT_DIR when set, and checks structure (text, overflow, automation names, tab stops) rather than just pixels.
/// </summary>
[Trait("Category", "UiRender")]
public sealed class GalleryRenderTests
{
    private static readonly CultureInfo En = CultureInfo.GetCultureInfo("en-US"), Fa = CultureInfo.GetCultureInfo("fa-IR");

    private static List<string> OutputDirs()
    {
        var dirs = new List<string> { Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "revifox-ui-screenshots")).FullName };
        if (Environment.GetEnvironmentVariable("REVIFOX_SCREENSHOT_DIR") is { Length: > 0 } extra) dirs.Add(Directory.CreateDirectory(extra).FullName);
        return dirs;
    }

    private static void Save(BitmapSource bitmap, string file)
    {
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var png = new MemoryStream();
        encoder.Save(png);
        foreach (var dir in OutputDirs()) File.WriteAllBytes(Path.Combine(dir, file), png.ToArray());
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var d in Descendants(child)) yield return d;
        }
    }

    private static bool EffectivelyVisible(UIElement element)
    {
        for (DependencyObject? d = element; d is not null; d = VisualTreeHelper.GetParent(d))
            if (d is UIElement { Visibility: not Visibility.Visible }) return false;
        return true;
    }

    private static List<string> VisibleTexts(DependencyObject root) => Descendants(root).OfType<System.Windows.Controls.TextBlock>().Where(EffectivelyVisible)
        .Select(t => t.Text.Length > 0 ? t.Text : string.Concat(t.Inlines.OfType<System.Windows.Documents.Run>().Select(r => r.Text))).ToList();

    private static T Named<T>(FrameworkElement root, string name) where T : class => (T)(object)LogicalTreeHelper.FindLogicalNode(root, name)!;

    /// <summary>Lays the (never shown) window's content out at a viewport size and returns the content root.</summary>
    private static FrameworkElement Layout(GalleryWindow window, double width, double height)
    {
        var root = (FrameworkElement)window.Content;
        root.Measure(new Size(width, height));
        root.Arrange(new Rect(0, 0, width, height));
        root.UpdateLayout();
        return root;
    }

    /// <summary>Height at which the whole scrolling page fits: chrome rows plus the scroll extent of the visible page.</summary>
    private static double FullHeight(GalleryWindow window, double width)
    {
        var root = Layout(window, width, 6000);
        var scroll = Named<ScrollViewer>(root, "PreviewScroll").Visibility == Visibility.Visible ? Named<ScrollViewer>(root, "PreviewScroll") : Named<ScrollViewer>(root, "CatalogueScroll");
        var chrome = 6000 - scroll.ActualHeight;
        return Math.Ceiling(chrome + scroll.ExtentHeight);
    }

    private static RenderTargetBitmap Render(FrameworkElement root, double width, double height)
    {
        var bitmap = new RenderTargetBitmap((int)width, (int)height, 96, 96, PixelFormats.Pbgra32);
        var background = new DrawingVisual();
        using (var dc = background.RenderOpen())
            dc.DrawRectangle((Brush)Application.Current.FindResource("Ph.Surface.Base"), null, new Rect(0, 0, width, height));
        bitmap.Render(background);
        bitmap.Render(root);
        return bitmap;
    }

    private static GalleryWindow Open(CultureInfo culture, ThemeVariant theme, FixtureKind state, bool catalogue = false) =>
        GalleryWindow.Open(new GalleryOptions(state, theme, culture, catalogue));

    private static (string Name, ThemeVariant Theme, CultureInfo Culture)[] Matrix =>
        [("en-light", ThemeVariant.Light, En), ("en-dark", ThemeVariant.Dark, En), ("fa-light", ThemeVariant.Light, Fa), ("fa-dark", ThemeVariant.Dark, Fa)];

    private static double DifferingFraction(BitmapSource bitmap)
    {
        var stride = bitmap.PixelWidth * 4;
        var pixels = new byte[stride * bitmap.PixelHeight];
        bitmap.CopyPixels(pixels, stride, 0);
        var corner = pixels.AsSpan(pixels.Length - 4 - 5 * stride, 4).ToArray();
        var differing = 0;
        for (var i = 0; i < pixels.Length; i += 4)
            if (pixels[i] != corner[0] || pixels[i + 1] != corner[1] || pixels[i + 2] != corner[2]) differing++;
        return (double)differing / (pixels.Length / 4);
    }

    [Fact]
    public void ComposedPreview_RendersBothFixtureStates_InEnglishAndPersian_LightAndDark()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var (name, theme, culture) in Matrix)
                foreach (var state in new[] { FixtureKind.Healthy, FixtureKind.OneFinding })
                {
                    var window = Open(culture, theme, state);
                    var height = FullHeight(window, 1100);
                    var root = Layout(window, 1100, height);
                    var texts = VisibleTexts(root);
                    var who = $"{name}-{state}";

                    var rtl = culture.TextInfo.IsRightToLeft;
                    Assert.Equal(rtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight, window.FlowDirection);
                    Assert.Contains(texts, t => t == Strings.Get(state == FixtureKind.Healthy ? "FixtureHealthy" : "FixtureFinding"));
                    // The fixture is labelled as made up, in the viewer's language.
                    Assert.Contains(texts, t => t.Contains(Strings.Get("BannerFixture")));
                    // Evidence words are always on screen, in the viewer's language (never colour alone).
                    Assert.Contains(texts, t => t == Strings.Get("ChipMeasured"));
                    Assert.Contains(texts, t => t == Strings.Get("ChipEstimated"));
                    if (rtl) Assert.DoesNotContain(texts, t => t == "Measured" || t == "Estimated");
                    if (state == FixtureKind.Healthy)
                    {
                        Assert.Contains(texts, t => t == Strings.Get("EmptyFindingsTitle"));
                        Assert.Contains(texts, t => t == Strings.Get("EmptyChecklistTitle"));
                        Assert.DoesNotContain(texts, t => t == Strings.Get("ChipWarning"));
                    }
                    else
                    {
                        Assert.Contains(texts, t => t == Strings.Get("ChipWarning"));
                        Assert.Contains(texts, t => t == Strings.Get("ChipCauseSuspected"));
                        Assert.Contains(texts, t => t == Strings.Get("ChipNotMeasured"));
                        Assert.Contains(texts, t => t == Strings.Get("ChipPartlyReversible"));
                        Assert.DoesNotContain(texts, t => t == Strings.Get("EmptyFindingsTitle"));
                        // Exactly one finding card is shown.
                        Assert.Single(Descendants(root).OfType<FindingCard>(), EffectivelyVisible);
                    }

                    var bitmap = Render(root, 1100, height);
                    Assert.True(DifferingFraction(bitmap) > 0.02, $"{who}: rendered image looks blank");
                    Save(bitmap, $"m5-1-preview-{name}-{(state == FixtureKind.Healthy ? "healthy" : "finding")}.png");
                }
        });
    }

    [Fact]
    public void ComposedPreview_FitsTheMinimumWindowSize_WithoutHorizontalOverflow()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var (name, theme, culture) in new[] { Matrix[0], Matrix[3] })
                foreach (var state in new[] { FixtureKind.Healthy, FixtureKind.OneFinding })
                {
                    var window = Open(culture, theme, state);
                    Assert.Equal(480, window.MinWidth);
                    Assert.Equal(480, window.MinHeight);
                    var height = FullHeight(window, window.MinWidth);
                    var root = Layout(window, window.MinWidth, height);
                    var scroll = Named<ScrollViewer>(root, "PreviewScroll");
                    var who = $"{name}-{state}";
                    // Nothing needs horizontal scrolling and no element is wider than the viewport: tiles reflow instead of clipping.
                    Assert.True(scroll.ExtentWidth <= scroll.ViewportWidth + 0.5, $"{who}: horizontal overflow {scroll.ExtentWidth} > {scroll.ViewportWidth}");
                    foreach (var e in Descendants(scroll).OfType<FrameworkElement>().Where(EffectivelyVisible))
                        Assert.True(e.ActualWidth <= scroll.ViewportWidth + 0.5, $"{who}: {e.GetType().Name} is {e.ActualWidth:0} wide in a {scroll.ViewportWidth:0} viewport");
                    // Tiles reflow to two columns at 480 (never four squeezed ones).
                    var tiles = Descendants(scroll).OfType<MetricTile>().ToList();
                    Assert.Equal(4, tiles.Count);
                    Assert.Equal(2, tiles.Select(t => Math.Round(t.TranslatePoint(new Point(), scroll).X)).Distinct().Count());

                    var slug = state == FixtureKind.Healthy ? "healthy" : "finding";
                    Save(Render(root, window.MinWidth, height), $"m5-1-min480-full-{name}-{slug}.png");
                    var viewport = Layout(window, window.MinWidth, window.MinHeight);
                    Save(Render(viewport, window.MinWidth, window.MinHeight), $"m5-1-min480-viewport-{name}-{slug}.png");
                }
        });
    }

    [Fact]
    public void Catalogue_ShowsEveryVariant_InAllFourThemeLanguageCombinations()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var (name, theme, culture) in Matrix)
            {
                var window = Open(culture, theme, FixtureKind.Healthy, catalogue: true);
                var height = FullHeight(window, 1100);
                var root = Layout(window, 1100, height);
                var texts = VisibleTexts(root);
                foreach (var key in new[] { "ChipMeasured", "ChipEstimated", "ChipCounted", "ChipNotMeasured", "ChipPreliminary", "ChipConfirmed", "ChipLimitedBaseline",
                             "ChipCauseConfirmed", "ChipCauseSuspected", "ChipCauseUnknown", "ChipReversible", "ChipPartlyReversible", "ChipNotReversible",
                             "ChipImproved", "ChipRegressed", "ChipNoChange", "ChipNotEnoughData", "ChipSafe", "ChipNeedsOk", "ChipHardwareAdvice", "ChipInfoOnly",
                             "ChipInfo", "ChipNotice", "ChipWarning", "ErrorTitle", "ConflictTitle", "BannerPrefixProblem" })
                    Assert.True(texts.Any(t => t == Strings.Get(key) || (key == "BannerPrefixProblem" && t.StartsWith(Strings.Get(key), StringComparison.Ordinal))), $"{name}: '{key}' not visible");
                Assert.Equal(4, Descendants(root).OfType<StatusBanner>().Count(EffectivelyVisible));
                Save(Render(root, 1100, height), $"m5-1-catalogue-{name}.png");
            }
        });
    }

    [Fact]
    public void ThemeSwitch_RecoloursTheSameWindow_WithoutRebuildingIt()
    {
        WpfHost.Invoke(() =>
        {
            var window = Open(En, ThemeVariant.Light, FixtureKind.OneFinding);
            var root = Layout(window, 1100, 1800);
            var light = ((SolidColorBrush)Application.Current.FindResource("Ph.Surface.Card")).Color;
            var chip = Descendants(root).OfType<Chip>().First(c => c.Spec?.Look == ChipLook.Solid);
            var lightFill = ((SolidColorBrush)chip.Background).Color;
            DesignTheme.Apply(ThemeVariant.Dark);
            root.UpdateLayout();
            Assert.NotEqual(light, ((SolidColorBrush)Application.Current.FindResource("Ph.Surface.Card")).Color);
            Assert.NotEqual(lightFill, ((SolidColorBrush)chip.Background).Color);
            DesignTheme.Apply(ThemeVariant.Light);
        });
    }

    [Fact]
    public void HighContrast_TokensFollowTheSystemPalette_AndTheLayoutStillRenders()
    {
        WpfHost.Invoke(() =>
        {
            var brushKeys = new List<ResourceKey>();
            // Emulation only: the real Windows setting is never touched. System colours are overridden for this test, as a high-contrast theme would.
            var palette = new Dictionary<ResourceKey, Color>
            {
                [SystemColors.WindowColorKey] = Colors.Black, [SystemColors.WindowTextColorKey] = Colors.White,
                [SystemColors.HighlightColorKey] = Color.FromRgb(0x1A, 0xEB, 0xFF), [SystemColors.HighlightTextColorKey] = Colors.Black,
                [SystemColors.HotTrackColorKey] = Color.FromRgb(0xFF, 0xFF, 0x00),
                // The rest of the "High Contrast Black" palette, which WPF-UI's own controls read.
                [SystemColors.ControlColorKey] = Colors.Black, [SystemColors.ControlTextColorKey] = Colors.White,
                [SystemColors.ControlDarkColorKey] = Colors.White, [SystemColors.ControlDarkDarkColorKey] = Colors.White,
                [SystemColors.ControlLightColorKey] = Colors.Black, [SystemColors.ControlLightLightColorKey] = Colors.Black,
                [SystemColors.GrayTextColorKey] = Color.FromRgb(0x3F, 0xF2, 0x3F), [SystemColors.MenuColorKey] = Colors.Black, [SystemColors.MenuTextColorKey] = Colors.White,
                [SystemColors.ActiveBorderColorKey] = Colors.White, [SystemColors.InactiveBorderColorKey] = Colors.White,
            };
            // WPF-UI reads both the colour keys and the brush keys of SystemColors, so override both (Window -> WindowColorKey + WindowBrushKey).
            foreach (var (key, color) in palette)
            {
                Application.Current.Resources[key] = color;
                var name = typeof(SystemColors).GetProperties().First(pr => ReferenceEquals(pr.GetValue(null), key)).Name;
                var brushKey = (ResourceKey)typeof(SystemColors).GetProperty(name.Replace("ColorKey", "BrushKey"))!.GetValue(null)!;
                var brush = new SolidColorBrush(color);
                brush.Freeze();
                Application.Current.Resources[brushKey] = brush;
                brushKeys.Add(brushKey);
            }
            try
            {
                DesignTheme.ForceHighContrast(true);
                var window = Open(En, ThemeVariant.Dark, FixtureKind.OneFinding);
                var height = FullHeight(window, 1100);
                var root = Layout(window, 1100, height);
                SolidColorBrush Token(string key) => (SolidColorBrush)Application.Current.FindResource(key);
                Assert.Equal(Colors.Black, Token("Ph.Surface.Card").Color);
                Assert.Equal(Colors.White, Token("Ph.Text.Primary").Color);
                Assert.Equal(Colors.White, Token("Ph.Stroke.Strong").Color);
                Assert.Equal(Colors.White, Token("Ph.Critical").Color); // meaning rides on glyph + word under high contrast
                Assert.Equal(palette[SystemColors.HotTrackColorKey], Token("Ph.Accent").Color);
                // Every chip still has its own words and glyph.
                Assert.All(Descendants(root).OfType<Chip>().Where(EffectivelyVisible), c => Assert.False(string.IsNullOrWhiteSpace(c.Spec?.Text)));
                Save(Render(root, 1100, height), "m5-1-highcontrast-emulated-en-finding.png");
            }
            finally
            {
                DesignTheme.ForceHighContrast(false);
                foreach (var key in palette.Keys.Concat(brushKeys)) Application.Current.Resources.Remove(key);
                DesignTheme.ForceHighContrast(null);
                DesignTheme.Apply(ThemeVariant.Light);
            }
        });
    }

    [Fact]
    public void ReducedMotion_ScoreRingJumpsToItsValue_AndTheMotionTokenIsZero()
    {
        WpfHost.Invoke(() =>
        {
            DesignTheme.ForceReducedMotion(true);
            try
            {
                var window = Open(En, ThemeVariant.Light, FixtureKind.Healthy);
                var root = Layout(window, 1100, 1800);
                Assert.Equal(new Duration(TimeSpan.Zero), (Duration)Application.Current.FindResource("Ph.Motion.Short"));
                var ring = Descendants(root).OfType<ScoreRing>().Single();
                Assert.Equal(94, ring.Progress);
                window.Show(FixtureKind.OneFinding);
                root.UpdateLayout();
                Assert.Equal(78, ring.Progress); // no animation: the value is final immediately
                Assert.False(DesignTheme.AnimationsEnabled);
            }
            finally { DesignTheme.ForceReducedMotion(null); }
        });
    }

    [Fact]
    public void EveryInteractiveControl_IsATabStopWithTheDesignSystemFocusRing_AndEveryComponentHasAnAutomationName()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var culture in new[] { En, Fa })
            {
                var window = Open(culture, ThemeVariant.Light, FixtureKind.OneFinding);
                var height = FullHeight(window, 1100);
                var root = Layout(window, 1100, height);
                var focusStyle = Application.Current.FindResource("Ph.FocusVisual");

                var interactive = Descendants(root).OfType<Control>()
                    .Where(c => c is System.Windows.Controls.Primitives.ButtonBase or RadioButton or Expander && c is not TitleBarButton && c.TemplatedParent is not Expander && EffectivelyVisible(c)).ToList();
                Assert.True(interactive.Count >= 8, $"expected the preview's buttons, radios, checkboxes and expander; found {interactive.Count}");
                foreach (var c in interactive)
                {
                    // An Expander is not itself focusable; its header toggle is the tab stop (and carries WPF-UI's own focus visual).
                    var stop = c is Expander ? Descendants(c).OfType<System.Windows.Controls.Primitives.ToggleButton>().First() : c;
                    Assert.True(stop.Focusable && (stop.IsTabStop || c is RadioButton), $"{c.GetType().Name} is not a tab stop");
                    if (c is not Expander) Assert.True(ReferenceEquals(focusStyle, c.FocusVisualStyle), $"{c.GetType().Name} '{c.Name}' lacks the design-system focus ring");
                    var name = UIElementAutomationPeer.CreatePeerForElement(c)?.GetName();
                    Assert.False(string.IsNullOrWhiteSpace(name), $"{c.GetType().Name} has no automation name");
                }

                // The chart is keyboard-focusable and named; the six components that wrap content report a spoken group name built from the on-screen strings.
                var chart = Descendants(root).OfType<BootChart>().Single();
                Assert.True(chart.Focusable);
                Assert.Same(focusStyle, chart.FocusVisualStyle);
                Assert.Equal(Strings.Get("ChartName"), UIElementAutomationPeer.CreatePeerForElement(chart).GetName());

                var components = Descendants(root).OfType<PhControl>().Where(EffectivelyVisible).ToList();
                Assert.NotEmpty(components);
                foreach (var component in components)
                {
                    var peer = UIElementAutomationPeer.CreatePeerForElement(component);
                    Assert.False(string.IsNullOrWhiteSpace(peer.GetName()), $"{component.GetType().Name} has an empty automation name");
                    Assert.Equal(AutomationControlType.Group, peer.GetAutomationControlType());
                }

                // The score ring speaks its whole meaning: value, uncertainty and how many measurements it rests on.
                var ringName = UIElementAutomationPeer.CreatePeerForElement(Descendants(root).OfType<ScoreRing>().Single()).GetName();
                Assert.Equal(GalleryFixtures.Create(FixtureKind.OneFinding, culture).ScoreSummary, ringName);
                // Banners are live regions (polite), so a status change is announced.
                Assert.All(Descendants(root).OfType<StatusBanner>(), b =>
                    Assert.Equal(System.Windows.Automation.AutomationLiveSetting.Polite, System.Windows.Automation.AutomationProperties.GetLiveSetting(b)));
            }
        });
    }

    [Fact]
    public void KeyboardFocus_IsVisibleOnAShownWindow()
    {
        WpfHost.Invoke(() =>
        {
            var window = Open(En, ThemeVariant.Light, FixtureKind.OneFinding);
            window.Width = 900;
            window.Height = 760;
            window.ShowActivated = false;
            window.ShowInTaskbar = false;
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Left = -4000; // off-screen: this is a render check, not something to watch
            window.Top = 0;
            window.Show();
            try
            {
                var root = (FrameworkElement)window.Content;
                root.UpdateLayout();
                // Focus the "Review what could help" primary button the way Tab would, then render the window including its adorner layer.
                var button = Descendants(root).OfType<Wpf.Ui.Controls.Button>().First(b => Equals(b.Content, Strings.Get("ButtonReview")));
                button.BringIntoView();
                root.UpdateLayout();
                // Programmatic focus does not show a ring (WPF only draws it after keyboard navigation), so draw each control's own FocusVisualStyle
                // through an adorner, which is exactly what WPF does on Tab. This shows what a keyboard user sees on a button, a checkbox, a radio and the chart.
                var targets = new List<FrameworkElement>
                {
                    button,
                    Descendants(root).OfType<CheckBox>().First(EffectivelyVisible),
                    Descendants(root).OfType<RadioButton>().First(r => r.IsChecked == true && EffectivelyVisible(r)),
                    Descendants(root).OfType<BootChart>().Single(),
                };
                foreach (var t in targets)
                {
                    Assert.NotNull(t.FocusVisualStyle);
                    var layer = AdornerLayer.GetAdornerLayer(t);
                    Assert.NotNull(layer);
                    layer.Add(new FocusRingAdorner(t));
                }
                window.UpdateLayout();
                var bitmap = Render(window, window.ActualWidth, window.ActualHeight);
                Save(bitmap, "m5-1-keyboard-focus-en-light.png");
                Assert.Equal(button.FocusVisualStyle, Application.Current.FindResource("Ph.FocusVisual"));
            }
            finally { window.Close(); }
        });
    }


    [Fact]
    public void ApprovalSummary_UpdatesWhenSelectionsChange()
    {
        WpfHost.Invoke(() =>
        {
            var window = Open(En, ThemeVariant.Light, FixtureKind.OneFinding);
            var root = Layout(window, 1100, 2400);
            var list = Descendants(root).OfType<ApprovalChecklist>().Single();
            var items = list.Items!.OfType<ApprovalItem>().ToList();
            Assert.Equal("2 of 2 selected · 1 only partly undoable", list.Summary);
            var partly = items.Single(i => i.Class == ReversibilityClass.PartlyReversible);
            partly.IsChecked = false;
            Assert.Equal("1 of 2 selected", list.Summary);
            Assert.Equal(1, list.SelectedCount);
            items.Single(i => i.Class == ReversibilityClass.Reversible).IsChecked = false;
            Assert.Equal("0 of 2 selected", list.Summary);
            partly.IsChecked = true;
            Assert.Equal("1 of 2 selected · 1 only partly undoable", list.Summary);
            // The spoken name of the whole list carries the same count.
            Assert.Contains("1 of 2 selected", UIElementAutomationPeer.CreatePeerForElement(list).GetName());
        });
    }

    [Fact]
    public void FirstViewport_ShowsThePrimaryFindingAndItsNextAction_AtTheDefaultWindowSize()
    {
        WpfHost.Invoke(() =>
        {
            var window = Open(En, ThemeVariant.Light, FixtureKind.OneFinding);
            var root = Layout(window, window.Width, window.Height);
            var scroll = Named<ScrollViewer>(root, "PreviewScroll");
            var card = Descendants(root).OfType<FindingCard>().Single(EffectivelyVisible);
            var next = Descendants(card).OfType<Wpf.Ui.Controls.Button>().First(b => Equals(b.Content, Strings.Get("ButtonReview")));
            var bottom = next.TranslatePoint(new Point(0, next.ActualHeight), scroll).Y;
            Assert.True(bottom <= scroll.ViewportHeight, $"next action ends at {bottom:0} but the viewport is {scroll.ViewportHeight:0} tall");
            // The score breakdown is still on the page, one scroll away.
            Assert.NotEmpty(Descendants(root).OfType<ScoreRing>());
        });
    }

    [Fact]
    public void EnabledDemoButtons_AnswerWithAVisibleFixtureOnlyMessage()
    {
        WpfHost.Invoke(() =>
        {
            var window = Open(En, ThemeVariant.Light, FixtureKind.OneFinding);
            var root = Layout(window, 1100, 2400);
            var banner = Named<StatusBanner>(root, "FixtureResponse");
            Assert.NotEqual(Visibility.Visible, banner.Visibility);
            var button = Descendants(root).OfType<Wpf.Ui.Controls.Button>().First(b => Equals(b.Content, Strings.Get("ButtonKeep")));
            button.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
            Assert.Equal(Visibility.Visible, banner.Visibility);
            Assert.Contains(Strings.Get("ButtonKeep"), banner.Message);
            Assert.Equal(Strings.Get("BannerPrefixFixtureOnly"), banner.Prefix);
        });
    }

    /// <summary>What WPF itself draws for keyboard focus: a Control styled with the element's FocusVisualStyle, laid over the element.</summary>
    private sealed class FocusRingAdorner : Adorner
    {
        private readonly Control _ring;

        public FocusRingAdorner(FrameworkElement target) : base(target)
        {
            IsHitTestVisible = false;
            _ring = new Control { Style = target.FocusVisualStyle };
            AddVisualChild(_ring);
        }

        protected override int VisualChildrenCount => 1;
        protected override Visual GetVisualChild(int index) => _ring;
        protected override Size MeasureOverride(Size constraint) { _ring.Measure(AdornedElement.RenderSize); return AdornedElement.RenderSize; }
        protected override Size ArrangeOverride(Size finalSize) { _ring.Arrange(new Rect(finalSize)); return finalSize; }
    }

    [Fact]
    public void Chart_KeepsItsAxisDirection_UnderRtl()
    {
        WpfHost.Invoke(() =>
        {
            var window = Open(Fa, ThemeVariant.Light, FixtureKind.OneFinding);
            var root = Layout(window, 1100, 2400);
            var chart = Descendants(root).OfType<BootChart>().Single();
            Assert.Equal(FlowDirection.LeftToRight, chart.FlowDirection);
            var ring = Descendants(root).OfType<RingArc>().Single();
            Assert.Equal(FlowDirection.LeftToRight, ((FrameworkElement)VisualTreeHelper.GetParent(ring)).FlowDirection);
        });
    }
}
