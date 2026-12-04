using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using Wpf.Ui.Appearance;
using Wpf.Ui.Controls;

namespace Revifox.App.Design;

public enum ThemeVariant { Light, Dark }

public sealed class HasTextConverter : IValueConverter
{
    public static readonly HasTextConverter Instance = new();
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is string { Length: > 0 } ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class NotNullConverter : IValueConverter
{
    public static readonly NotNullConverter Instance = new();
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is not null;
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>
/// Loads the design-system dictionaries on demand (the M1-M3 shell is untouched until a screen opts in) and switches theme, high contrast
/// and reduced motion without polling: it only reacts to the Windows setting-changed notification.
/// </summary>
public static class DesignTheme
{
    private const string Base = "pack://application:,,,/Revifox.App;component/Design/";

    // The accent differs per theme so text and graphics clear WCAG on both (the Windows default accent measured ~2.9:1 on dark).
    private static readonly Color LightAccent = Color.FromRgb(0x00, 0x60, 0x7A), DarkAccent = Color.FromRgb(0x5F, 0xD0, 0xF0);

    private static ResourceDictionary? _tokens;
    private static ThemeVariant _variant = ThemeVariant.Dark;
    private static bool? _forceReducedMotion, _forceHighContrast;
    private static bool _watching;

    public static ThemeVariant Variant => _variant;

    public static bool HighContrast => _forceHighContrast ?? SystemParameters.HighContrast;

    /// <summary>Test hook: true makes the design system behave as if Windows high contrast were on (the real setting is never changed).</summary>
    public static void ForceHighContrast(bool? on)
    {
        _forceHighContrast = on;
        Apply(_variant);
    }

    /// <summary>False when Windows "Animation effects" is off (or a test forces reduced motion); nothing in the design system animates then.</summary>
    public static bool AnimationsEnabled => _forceReducedMotion is { } forced ? !forced : SystemParameters.ClientAreaAnimation;

    /// <summary>Test hook: true forces reduced motion, false forces animations on, null follows Windows.</summary>
    public static void ForceReducedMotion(bool? reduced)
    {
        _forceReducedMotion = reduced;
        ApplyMotion();
    }

    public static void Install(ThemeVariant variant)
    {
        var resources = Application.Current.Resources.MergedDictionaries;
        if (_tokens is null)
        {
            resources.Add(new ResourceDictionary { Source = new Uri(Base + "Tokens.Shared.xaml") });
            _tokens = new ResourceDictionary { Source = TokenSource(variant) };
            resources.Add(_tokens);
            resources.Add(new ResourceDictionary { Source = new Uri(Base + "Controls.xaml") });
        }

        Apply(variant);

        if (!_watching)
        {
            _watching = true;
            // Raised by Windows when the user changes contrast or animation settings; no timer.
            SystemParameters.StaticPropertyChanged += OnSystemParameterChanged;
        }
    }

    public static void Apply(ThemeVariant variant)
    {
        _variant = variant;
        if (_tokens is null) { Install(variant); return; }
        var resources = Application.Current.Resources.MergedDictionaries;
        var index = resources.IndexOf(_tokens!);
        var next = new ResourceDictionary { Source = TokenSource(variant) };
        resources[index] = next;
        _tokens = next;

        var wpfUiTheme = HighContrast ? ApplicationTheme.HighContrast : variant == ThemeVariant.Dark ? ApplicationTheme.Dark : ApplicationTheme.Light;
        ApplicationThemeManager.Apply(wpfUiTheme, WindowBackdropType.None);
        ApplyAccent(variant);
        ApplyMotion();
    }

    // WPF-UI derives its accent states by darkening the one colour it is given, which turned the primary button near-black. These keys are set at
    // the application root (they beat the merged WPF-UI dictionaries) so primary buttons, checked boxes and toggles use the design-system accent
    // with exact, contrast-checked hover and pressed fills. Under high contrast they are removed so WPF-UI's own high-contrast theme applies.
    private static readonly string[] AccentKeys =
    [
        "AccentButtonBackground", "AccentButtonBackgroundPointerOver", "AccentButtonBackgroundPressed",
        "AccentButtonForeground", "AccentButtonForegroundPointerOver", "AccentButtonForegroundPressed",
        "AccentFillColorDefaultBrush", "AccentFillColorSecondaryBrush", "AccentFillColorTertiaryBrush",
        "TextOnAccentFillColorPrimaryBrush", "TextOnAccentFillColorSecondaryBrush", "AccentTextFillColorPrimaryBrush",
    ];

    private static readonly string[] HighContrastTextKeys = ["TextFillColorPrimaryBrush", "TextFillColorSecondaryBrush", "TextFillColorTertiaryBrush", "TextFillColorDisabledBrush"];

    private static void ApplyAccent(ThemeVariant variant)
    {
        var resources = Application.Current.Resources;
        foreach (var key in HighContrastTextKeys) resources.Remove(key);
        if (HighContrast)
        {
            // WPF-UI's own high-contrast dictionary uses fixed colours (a brown primary button, dim labels). Map the keys our screens rely on to the
            // user's system colours instead, looked up live so they follow the user's contrast theme.
            Brush Sys(ResourceKey key) => (Brush)resources[key] ?? (Brush)Application.Current.FindResource(key);
            var (highlight, highlightText, hotTrack, windowText, gray) =
                (Sys(SystemColors.HighlightBrushKey), Sys(SystemColors.HighlightTextBrushKey), Sys(SystemColors.HotTrackBrushKey), Sys(SystemColors.WindowTextBrushKey), Sys(SystemColors.GrayTextBrushKey));
            resources["AccentButtonBackground"] = resources["AccentFillColorDefaultBrush"] = highlight;
            resources["AccentButtonBackgroundPointerOver"] = resources["AccentButtonBackgroundPressed"] = resources["AccentFillColorSecondaryBrush"] = resources["AccentFillColorTertiaryBrush"] = hotTrack;
            resources["AccentButtonForeground"] = resources["AccentButtonForegroundPointerOver"] = resources["AccentButtonForegroundPressed"] = highlightText;
            resources["TextOnAccentFillColorPrimaryBrush"] = resources["TextOnAccentFillColorSecondaryBrush"] = highlightText;
            resources["AccentTextFillColorPrimaryBrush"] = windowText;
            resources["TextFillColorPrimaryBrush"] = resources["TextFillColorSecondaryBrush"] = resources["TextFillColorTertiaryBrush"] = windowText;
            resources["TextFillColorDisabledBrush"] = gray;
            return;
        }

        var dark = variant == ThemeVariant.Dark;
        ApplicationAccentColorManager.Apply(dark ? DarkAccent : LightAccent, dark ? ApplicationTheme.Dark : ApplicationTheme.Light);
        SolidColorBrush Brush(string hex) { var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)); b.Freeze(); return b; }
        var (rest, hover, pressed, on) = dark ? (Brush("#5FD0F0"), Brush("#7ADBF5"), Brush("#4ABBDB"), Brush("#04202B")) : (Brush("#00607A"), Brush("#004F66"), Brush("#003F52"), Brush("#FFFFFF"));
        resources["AccentButtonBackground"] = rest;
        resources["AccentButtonBackgroundPointerOver"] = hover;
        resources["AccentButtonBackgroundPressed"] = pressed;
        resources["AccentButtonForeground"] = resources["AccentButtonForegroundPointerOver"] = resources["AccentButtonForegroundPressed"] = on;
        resources["AccentFillColorDefaultBrush"] = rest;
        resources["AccentFillColorSecondaryBrush"] = hover;
        resources["AccentFillColorTertiaryBrush"] = pressed;
        resources["TextOnAccentFillColorPrimaryBrush"] = resources["TextOnAccentFillColorSecondaryBrush"] = on;
        resources["AccentTextFillColorPrimaryBrush"] = rest;
    }

    private static Uri TokenSource(ThemeVariant variant) =>
        new(Base + (HighContrast ? "Tokens.HighContrast.xaml" : variant == ThemeVariant.Dark ? "Tokens.Dark.xaml" : "Tokens.Light.xaml"));

    private static void ApplyMotion() =>
        Application.Current.Resources["Ph.Motion.Short"] = AnimationsEnabled ? new Duration(TimeSpan.FromMilliseconds(200)) : new Duration(TimeSpan.Zero);

    private static void OnSystemParameterChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(SystemParameters.HighContrast) or nameof(SystemParameters.ClientAreaAnimation))
            Application.Current?.Dispatcher.BeginInvoke(() => Apply(_variant));
    }
}
