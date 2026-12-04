using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Markup;
using System.Windows.Media;
using Revifox.App.Resources;
using Wpf.Ui.Controls;

namespace Revifox.App.Design.Gallery;

/// <summary>Command-line options of the gallery: <c>--gallery [--state=healthy|finding] [--theme=light|dark|system] [--lang=en|fa] [--page=preview|catalogue]</c>.</summary>
public sealed record GalleryOptions(FixtureKind State, ThemeVariant? Theme, CultureInfo Culture, bool CataloguePage)
{
    public static bool IsGalleryRequest(IEnumerable<string> args) => args.Contains("--gallery", StringComparer.OrdinalIgnoreCase);

    public static GalleryOptions Parse(IEnumerable<string> args)
    {
        var map = args.Where(a => a.StartsWith("--", StringComparison.Ordinal) && a.Contains('='))
            .Select(a => a.Split('=', 2)).ToDictionary(p => p[0].ToLowerInvariant(), p => p[1].ToLowerInvariant());
        return new GalleryOptions(
            map.GetValueOrDefault("--state") is "finding" ? FixtureKind.OneFinding : FixtureKind.Healthy,
            map.GetValueOrDefault("--theme") switch { "light" => ThemeVariant.Light, "dark" => ThemeVariant.Dark, _ => null },
            CultureInfo.GetCultureInfo(map.GetValueOrDefault("--lang") is "fa" ? "fa-IR" : "en-US"),
            map.GetValueOrDefault("--page") is "catalogue");
    }
}

public sealed class InverseBool : IValueConverter
{
    public static readonly InverseBool Instance = new();
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is true ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

public static class GapChip
{
    public static ChipSpec Spec => Present.NotMeasured();
}

public partial class GalleryWindow : FluentWindow
{
    private readonly CultureInfo _culture;

    /// <summary>Measurement hook (tools/chart-bench): lets a harness change the opened window, for example to swap the chart control, before it is shown.</summary>
    public static Action<GalleryWindow>? Customize { get; set; }

    /// <summary>The UI culture must already be set (strings are resolved while the window loads); <see cref="Open"/> does that.</summary>
    public GalleryWindow(GalleryOptions options)
    {
        _culture = options.Culture;
        var rtl = _culture.TextInfo.IsRightToLeft;
        FlowDirection = rtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        Language = XmlLanguage.GetLanguage(_culture.IetfLanguageTag);
        // Persian digits for Persian UI: numbers are formatted once as plain digits and WPF substitutes the glyphs at render time.
        if (rtl)
        {
            NumberSubstitution.SetCultureSource(this, NumberCultureSource.Override);
            NumberSubstitution.SetCultureOverride(this, _culture);
            NumberSubstitution.SetSubstitution(this, NumberSubstitutionMethod.NativeNational);
        }

        InitializeComponent();
        // Every enabled demo button answers visibly: this is a gallery, so none of them does real work.
        AddHandler(System.Windows.Controls.Primitives.ButtonBase.ClickEvent, new RoutedEventHandler(OnDemoButton));
        CaptionButtons.Name(this);
        Title = Strings.Get("GalleryTitle"); // not in XAML: a Window root cannot take the one-time binding {d:T} creates
        CatalogueRoot.DataContext = GalleryCatalogue.Create(_culture);
        if (options.CataloguePage) CataloguePage.IsChecked = true;
        if (options.State == FixtureKind.OneFinding) FindingState.IsChecked = true;
        Show(options.State);
    }

    public static GalleryWindow Open(GalleryOptions options)
    {
        // The UI thread is the only thread that formats or looks up strings; no process-wide culture is changed.
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = options.Culture;
        DesignTheme.Install(options.Theme ?? (Wpf.Ui.Appearance.ApplicationThemeManager.GetSystemTheme() is Wpf.Ui.Appearance.SystemTheme.Light ? ThemeVariant.Light : ThemeVariant.Dark));
        var window = new GalleryWindow(options);
        Customize?.Invoke(window);
        return window;
    }

    /// <summary>Test and screenshot hook: switch the fixture state and the page without a click.</summary>
    public void Show(FixtureKind state)
    {
        ((FrameworkElement)PreviewScroll.Content).DataContext = GalleryFixtures.Create(state, _culture);
        PreviewScroll.ScrollToTop();
    }

    private void OnDemoButton(object sender, RoutedEventArgs e)
    {
        if (e.OriginalSource is not Wpf.Ui.Controls.Button { Content: string label } || ReferenceEquals(e.OriginalSource, ThemeButton)) return;
        ShowFixtureResponse(label);
    }

    private void ShowFixtureResponse(string label)
    {
        FixtureResponse.Message = string.Format(_culture, Strings.Get("FixtureResponseFormat"), label);
        FixtureResponse.Visibility = Visibility.Visible;
        // Announce it to screen readers: the live region only speaks when its automation peer reports a change.
        if (System.Windows.Automation.Peers.UIElementAutomationPeer.FromElement(FixtureResponse) is { } peer)
            peer.RaiseAutomationEvent(System.Windows.Automation.Peers.AutomationEvents.LiveRegionChanged);
    }

    private void OnStateChanged(object sender, RoutedEventArgs e)
    {
        if (!IsInitialized || HealthyState is null || FindingState is null) return;
        Show(FindingState.IsChecked == true ? FixtureKind.OneFinding : FixtureKind.Healthy);
    }

    private void OnPageChanged(object sender, RoutedEventArgs e)
    {
        if (!IsInitialized || CataloguePage is null) return;
        var catalogue = CataloguePage.IsChecked == true;
        CatalogueScroll.Visibility = catalogue ? Visibility.Visible : Visibility.Collapsed;
        PreviewScroll.Visibility = catalogue ? Visibility.Collapsed : Visibility.Visible;
        StatePicker.Visibility = StateSeparator.Visibility = catalogue ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnThemeClicked(object sender, RoutedEventArgs e) =>
        DesignTheme.Apply(DesignTheme.Variant == ThemeVariant.Dark ? ThemeVariant.Light : ThemeVariant.Dark);

    private void OnOpenDialog(object sender, RoutedEventArgs e)
    {
        var panel = new ConflictPanel
        {
            Title = Strings.Get("ConflictTitle"), Body = Strings.Get("ConflictBody"), WeChanged = Strings.Get("ConflictWeChanged"), Now = Strings.Get("ConflictNow"),
        };
        var dialog = new FluentWindow
        {
            Owner = this, Title = Strings.Get("ConflictTitle"), SizeToContent = SizeToContent.WidthAndHeight, MaxWidth = 640, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ShowInTaskbar = false, WindowBackdropType = WindowBackdropType.None,
            ExtendsContentIntoTitleBar = false, FlowDirection = FlowDirection, Language = Language,
        };
        dialog.SetResourceReference(BackgroundProperty, "Ph.Surface.Base");
        var buttons = new System.Windows.Controls.WrapPanel();
        Wpf.Ui.Controls.Button? safe = null;
        void Add(string key, bool primary, bool cancel = false)
        {
            var b = new Wpf.Ui.Controls.Button { Content = Strings.Get(key), Margin = new Thickness(0, 0, 8, 8), IsCancel = cancel, IsDefault = false };
            if (primary) b.Appearance = ControlAppearance.Primary;
            b.Click += (_, _) => { dialog.Close(); ShowFixtureResponse(Strings.Get(key)); };
            buttons.Children.Add(b);
            if (key == "ConflictKeep") safe = b;
        }
        Add("ConflictRestore", primary: true);
        Add("ConflictKeep", primary: false);
        Add("ButtonCancel", primary: false, cancel: true);
        panel.Content = buttons;
        panel.Margin = new Thickness(16);
        dialog.Content = panel;
        // The safe choice (keep the current setting) takes the first focus; closing returns focus to the button that opened the dialog.
        dialog.Loaded += (_, _) => safe?.Focus();
        dialog.ShowDialog();
    }
}
