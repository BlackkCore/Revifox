using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Revifox.App.Data;
using Revifox.App.Resources;
using Revifox.CatalogView;

namespace Revifox.App.Tests.Shell;

/// <summary>Persian text the live app shows: shipped catalog content by stable id, and the writing rules that a machine can check.</summary>
public sealed class PersianTextTests
{
    private static readonly Regex PersianLetter = new("[ؠ-ۿ]");

    private static string Here([System.Runtime.CompilerServices.CallerFilePath] string here = "") => here;

    private static T InPersian<T>(Func<T> read)
    {
        var before = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = ShellFx.Fa;
        try { return read(); }
        finally { CultureInfo.CurrentUICulture = before; }
    }

    [Fact]
    public void Every_shipped_entry_and_profile_has_Persian_text_for_its_current_English()
    {
        var catalog = ShippedCatalog.Current;
        var shipped = catalog.Entries.Select(e => (Key: e.Id, e.Title, Body: e.Explanation))
            .Concat(catalog.Profiles.Select(p => (Key: "profile:" + p.Id, p.Title, Body: p.Explanation))).ToList();
        Assert.NotEmpty(shipped);

        var untranslated = InPersian(() => shipped.Where(s => CatalogText.For(s.Key, s.Title, s.Body) is var t
            && (!PersianLetter.IsMatch(t.Title) || !PersianLetter.IsMatch(t.Body))).Select(s => s.Key).ToList());

        Assert.True(untranslated.Count == 0, "No Persian text matching the current English: " + string.Join(", ", untranslated));
        Assert.Empty(CatalogText.Keys.Except(shipped.Select(s => s.Key))); // no stale ids
    }

    [Fact]
    public void A_reworded_catalog_entry_is_shown_in_English_not_with_the_old_translation()
    {
        var entry = ShippedCatalog.Current.Entries[0];
        var shown = InPersian(() => CatalogText.For(entry.Id, entry.Title, entry.Explanation + " Cannot be undone."));
        Assert.Equal((entry.Title, entry.Explanation + " Cannot be undone."), shown);
    }

    [Fact]
    public void The_live_library_and_profiles_follow_the_language_each_time_they_are_read()
    {
        var data = new LiveAppData(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".db"));
        var persian = InPersian(() => (data.LoadReview().Options, data.LoadProfiles().Profiles));
        Assert.All(persian.Options, o => Assert.Matches(PersianLetter, o.Title));
        Assert.All(persian.Profiles, p => Assert.Matches(PersianLetter, p.Body));

        var before = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = ShellFx.En;
        try { Assert.All(data.LoadReview().Options, o => Assert.DoesNotMatch(PersianLetter, o.Title)); }
        finally { CultureInfo.CurrentUICulture = before; }
    }

    [Theory]
    [InlineData("[يك]", "Arabic yeh or kaf instead of Persian")]
    [InlineData("(?<![ؠ-ۿ])ن?می [ؠ-ۿ]", "می needs a half-space")]
    [InlineData("[ؠ-ۿ] ها(?:ی)?(?![ؠ-ۿ])", "ها needs a half-space")]
    [InlineData("ه‌ی(?![ؠ-ۿ])|تایید|رایانه|پویش|واگرد|پرونده", "a spelling or term the guide replaced")]
    [InlineData("می‌باشد|می‌گردد|مورد استفاده قرار", "administrative wording")]
    [InlineData(@"±|\+\{|\u2066|\u2069","a sign or isolate mark that WPF misplaces beside Persian digits")]
    public void Persian_strings_follow_the_writing_rules(string pattern, string why)
    {
        var resx = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Here())!, "..", "..", "..", "src", "Revifox.App", "Resources", "Strings.fa.resx"));
        var bad = XDocument.Load(resx).Root!.Elements("data")
            .Where(d => Regex.IsMatch((string)d.Element("value")!, pattern)).Select(d => (string)d.Attribute("name")!)
            .Concat(InPersian(() => ShippedCatalog.Current.Entries.Where(e => CatalogText.For(e.Id, e.Title, e.Explanation) is var t
                && Regex.IsMatch(t.Title + " " + t.Body, pattern)).Select(e => e.Id).ToList()))
            .ToList();
        Assert.True(bad.Count == 0, why + ": " + string.Join(", ", bad));
    }
}
