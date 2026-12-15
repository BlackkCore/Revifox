using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.Core;

namespace Revifox.App.Tests.Design;

/// <summary>Design-system checks that need no window: token contrast in both themes, evidence distinguishable without colour, string coverage in both languages.</summary>
public sealed class DesignSystemTests
{
    private static string SrcDir([CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "..", "src", "Revifox.App"));

    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation", X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static Dictionary<string, (double R, double G, double B)> Tokens(string theme) =>
        XDocument.Load(Path.Combine(SrcDir(), "Design", $"Tokens.{theme}.xaml")).Root!.Elements(Wpf + "SolidColorBrush")
            .ToDictionary(e => ((string)e.Attribute(X + "Key")!)[3..], e =>
            {
                var hex = (string)e.Attribute("Color")!;
                return (Convert.ToInt32(hex[1..3], 16) / 255.0, Convert.ToInt32(hex[3..5], 16) / 255.0, Convert.ToInt32(hex[5..7], 16) / 255.0);
            });

    private static double Channel(double c) => c <= 0.03928 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);

    private static double Luminance((double R, double G, double B) c) => 0.2126 * Channel(c.R) + 0.7152 * Channel(c.G) + 0.0722 * Channel(c.B);

    public static double Contrast((double R, double G, double B) a, (double R, double G, double B) b)
    {
        double hi = Math.Max(Luminance(a), Luminance(b)), lo = Math.Min(Luminance(a), Luminance(b));
        return (hi + 0.05) / (lo + 0.05);
    }

    public static TheoryData<string> Themes => ["Light", "Dark"];

    [Theory, MemberData(nameof(Themes))]
    public void Text_pairs_reach_4_5_to_1_on_every_surface(string theme)
    {
        var t = Tokens(theme);
        var failures = new List<string>();
        foreach (var text in new[] { "Text.Primary", "Text.Secondary", "Text.Tertiary" })
            foreach (var surface in new[] { "Surface.Base", "Surface.Card", "Surface.Raised", "Surface.Sunken", "Surface.Nav", "Accent.Soft" })
                if (Contrast(t[text], t[surface]) < 4.5) failures.Add($"{text} on {surface}: {Contrast(t[text], t[surface]):0.00}");
        foreach (var tone in new[] { "Accent", "Positive", "Caution", "Critical" })
        {
            foreach (var surface in new[] { "Surface.Base", "Surface.Card", "Surface.Raised", "Surface.Nav" })
                if (Contrast(t[tone], t[surface]) < 4.5) failures.Add($"{tone} (text/icon) on {surface}: {Contrast(t[tone], t[surface]):0.00}");
            // Solid chips: card colour text on the tone fill.
            if (Contrast(t["Surface.Card"], t[tone]) < 4.5) failures.Add($"Surface.Card text on solid {tone}: {Contrast(t["Surface.Card"], t[tone]):0.00}");
        }
        foreach (var tone in new[] { "Positive", "Caution", "Critical" })
            if (Contrast(t[tone], t[tone + ".Soft"]) < 4.5) failures.Add($"{tone} on {tone}.Soft: {Contrast(t[tone], t[tone + ".Soft"]):0.00}");
        if (Contrast(t["Text.OnAccent"], t["Accent"]) < 4.5) failures.Add($"Text.OnAccent on Accent: {Contrast(t["Text.OnAccent"], t["Accent"]):0.00}");
        if (Contrast(t["Surface.Card"], t["Text.Primary"]) < 4.5) failures.Add("Surface.Card on solid neutral chip");
        Assert.True(failures.Count == 0, $"{theme}: " + string.Join("; ", failures));
    }

    [Theory, MemberData(nameof(Themes))]
    public void Graphics_reach_3_to_1(string theme)
    {
        var t = Tokens(theme);
        var failures = new List<string>();
        foreach (var graphic in new[] { "Stroke.Strong", "Accent", "Focus.Outer", "Text.Secondary" })
            foreach (var surface in new[] { "Surface.Base", "Surface.Card", "Surface.Raised", "Surface.Sunken", "Surface.Nav" })
                if (Contrast(t[graphic], t[surface]) < 3.0) failures.Add($"{graphic} on {surface}: {Contrast(t[graphic], t[surface]):0.00}");
        // Focus ring inner stroke separates the outer stroke from the control on any surface it is drawn over.
        if (Contrast(t["Focus.Inner"], t["Focus.Outer"]) < 3.0) failures.Add("Focus.Inner vs Focus.Outer");
        Assert.True(failures.Count == 0, $"{theme}: " + string.Join("; ", failures));
    }

    [Theory]
    [InlineData("#00607A", "#FFFFFF"), InlineData("#004F66", "#FFFFFF"), InlineData("#003F52", "#FFFFFF")] // light: rest, hover, pressed fill with white text
    [InlineData("#5FD0F0", "#04202B"), InlineData("#7ADBF5", "#04202B"), InlineData("#4ABBDB", "#04202B")] // dark: rest, hover, pressed fill with dark text
    public void Primary_button_states_keep_text_at_4_5_to_1(string fill, string text)
    {
        (double, double, double) Rgb(string h) => (Convert.ToInt32(h[1..3], 16) / 255.0, Convert.ToInt32(h[3..5], 16) / 255.0, Convert.ToInt32(h[5..7], 16) / 255.0);
        Assert.True(Contrast(Rgb(fill), Rgb(text)) >= 4.5, $"{text} on {fill}: {Contrast(Rgb(fill), Rgb(text)):0.00}");
    }

    [Theory, MemberData(nameof(Themes))]
    public void The_dial_and_bar_graphics_reach_3_to_1_on_their_tracks_and_cards(string theme)
    {
        // The parts dial draws a filled arc (accent, or caution for a low part) on the sunken track, and a dashed outline in tertiary ink for a part that was not measured.
        var t = Tokens(theme);
        var failures = new List<string>();
        foreach (var graphic in new[] { "Accent", "Caution", "Text.Tertiary" })
            foreach (var surface in new[] { "Surface.Sunken", "Surface.Card", "Surface.Nav" })
                if (Contrast(t[graphic], t[surface]) < 3.0) failures.Add($"{graphic} on {surface}: {Contrast(t[graphic], t[surface]):0.00}");
        // Selected navigation item: primary and secondary text on the soft accent fill.
        foreach (var text in new[] { "Text.Primary", "Text.Secondary", "Text.Tertiary", "Accent" })
            if (Contrast(t[text], t["Accent.Soft"]) < 4.5) failures.Add($"{text} on Accent.Soft: {Contrast(t[text], t["Accent.Soft"]):0.00}");
        Assert.True(failures.Count == 0, $"{theme}: " + string.Join("; ", failures));
    }

    [Fact]
    public void The_dark_theme_is_graphite_with_an_ice_cyan_accent_and_lightened_tertiary_text()
    {
        var hex = XDocument.Load(Path.Combine(SrcDir(), "Design", "Tokens.Dark.xaml")).Root!.Elements(Wpf + "SolidColorBrush")
            .ToDictionary(e => ((string)e.Attribute(X + "Key")!)[3..], e => (string)e.Attribute("Color")!);
        Assert.Equal("#5FD0F0", hex["Accent"]);
        Assert.Equal("#9AA3AA", hex["Text.Tertiary"]);
        Assert.Equal("#0E1012", hex["Surface.Base"]);
    }

    [Fact]
    public void Both_themes_define_exactly_the_same_token_keys_as_high_contrast()
    {
        var light = Tokens("Light").Keys.OrderBy(k => k).ToArray();
        Assert.Equal(light, Tokens("Dark").Keys.OrderBy(k => k).ToArray());
        var hc = XDocument.Load(Path.Combine(SrcDir(), "Design", "Tokens.HighContrast.xaml")).Root!.Elements(Wpf + "SolidColorBrush")
            .Select(e => ((string)e.Attribute(X + "Key")!)[3..]).OrderBy(k => k).ToArray();
        Assert.Equal(light, hc);
    }

    [Fact]
    public void High_contrast_tokens_use_only_system_colours()
    {
        var doc = XDocument.Load(Path.Combine(SrcDir(), "Design", "Tokens.HighContrast.xaml"));
        foreach (var brush in doc.Root!.Elements(Wpf + "SolidColorBrush"))
            Assert.Matches(@"^\{DynamicResource \{x:Static SystemColors\.\w+ColorKey\}\}$", (string)brush.Attribute("Color")!);
    }

    private static HashSet<string> ResxKeys(string file) =>
        XDocument.Load(Path.Combine(SrcDir(), "Resources", file)).Root!.Elements("data").Select(e => (string)e.Attribute("name")!).ToHashSet();

    [Fact]
    public void Persian_strings_keep_every_format_placeholder_of_the_English_ones()
    {
        string Placeholders(string v) => string.Join(",", Regex.Matches(v, @"\{\d+\}").Select(m => m.Value).OrderBy(x => x));
        string[] Values(string file, string key) => XDocument.Load(Path.Combine(SrcDir(), "Resources", file)).Root!.Elements("data")
            .Where(e => (string)e.Attribute("name")! == key).Select(e => (string)e.Element("value")!).ToArray();
        foreach (var key in ResxKeys("Strings.fa.resx"))
        {
            var en = Values("Strings.resx", key);
            if (en.Length == 0) continue;
            Assert.True(Placeholders(en[0]) == Placeholders(Values("Strings.fa.resx", key)[0]), $"placeholder mismatch in '{key}'");
        }
    }

    [Fact]
    public void The_app_references_only_what_the_approved_dependency_rules_allow()
    {
        // The app references its in-process Windows engine, the WinGet helpers and the portable updater: nothing from the removed legacy stack.
        var names = typeof(Revifox.App.Design.DesignTheme).Assembly.GetReferencedAssemblies().Select(a => a.Name!).Where(n => n.StartsWith("Revifox.", StringComparison.Ordinal)).ToHashSet();
        Assert.Subset(new HashSet<string> { "Revifox.Core", "Revifox.Windows", "Revifox.Windows.Wmi", "Revifox.WinGet", "Revifox.Updater", "Revifox.Engine.Windows" }, names);
        var project = File.ReadAllText(Path.Combine(SrcDir(), "Revifox.App.csproj"));
        foreach (var removed in new[] { "Catalog", "CatalogView", "Engine.csproj", "Engine.Host", "Ipc", "Quarantine", "Storage", "Diagnostics", "Watcher", "Probes" })
            Assert.DoesNotContain("Revifox." + removed, project.Replace("Revifox.Engine.Windows.csproj", ""));
    }

}
