using System.Globalization;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Media;

namespace Revifox.App.Design;

/// <summary>Per-window language setup shared by the shell and the gallery: reading direction, language tag and native digits for right-to-left languages.</summary>
public static class WindowCulture
{
    public static void Apply(FrameworkElement window, CultureInfo culture)
    {
        var rtl = culture.TextInfo.IsRightToLeft;
        window.FlowDirection = rtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        window.Language = XmlLanguage.GetLanguage(culture.IetfLanguageTag);
        // Persian digits: numbers are formatted once as plain digits and WPF substitutes the glyphs at render time.
        if (rtl)
        {
            NumberSubstitution.SetCultureSource(window, NumberCultureSource.Override);
            NumberSubstitution.SetCultureOverride(window, culture);
            NumberSubstitution.SetSubstitution(window, NumberSubstitutionMethod.NativeNational);
        }
    }
}
