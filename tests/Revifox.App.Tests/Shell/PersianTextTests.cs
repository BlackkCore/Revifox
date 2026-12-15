using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Revifox.App.Resources;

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
            .ToList();
        Assert.True(bad.Count == 0, why + ": " + string.Join(", ", bad));
    }
}

/// <summary>Engine wording: every RuntimeText key used in code has an English and a Persian resource, with the same placeholders and the same English default.</summary>
public sealed class RuntimeTextResourceTests
{
    private static string Src([System.Runtime.CompilerServices.CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "..", "src"));

    private static Dictionary<string, string> Resx(string file) =>
        XDocument.Load(Path.Combine(Src(), "Revifox.App", "Resources", file)).Root!.Elements("data")
            .Where(d => ((string)d.Attribute("name")!).StartsWith("Rt.", StringComparison.Ordinal))
            .ToDictionary(d => ((string)d.Attribute("name")!)[3..], d => (string)d.Element("value")!);

    [Fact]
    public void Every_runtime_key_is_translated_with_matching_placeholders_and_a_matching_English_default()
    {
        var used = new Dictionary<string, string>();
        foreach (var file in Directory.EnumerateFiles(Src(), "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")))
            foreach (Match m in Regex.Matches(File.ReadAllText(file), @"RuntimeText\.T\(\s*""([\w.]+)""\s*,\s*((?:""(?:[^""\\]|\\.)*""\s*\+?\s*)+)"))
                used.TryAdd(m.Groups[1].Value, Regex.Replace(string.Concat(Regex.Matches(m.Groups[2].Value, @"""((?:[^""\\]|\\.)*)""").Select(x => x.Groups[1].Value)), @"\\(.)", "$1"));
        Assert.True(used.Count > 60);
        var en = Resx("Strings.resx");
        var fa = Resx("Strings.fa.resx");
        string Ph(string s) => string.Join(",", Regex.Matches(s, @"\{\d+\}").Select(x => x.Value).OrderBy(x => x));
        void None(IEnumerable<string> bad, string why) => Assert.True(!bad.Any(), why + ": " + string.Join(", ", bad));
        None(used.Keys.Where(k => !en.ContainsKey(k) || !fa.ContainsKey(k)), "missing resource");
        None(used.Where(kv => en.TryGetValue(kv.Key, out var e) && e != kv.Value).Select(kv => kv.Key), "English default differs from the resource");
        None(used.Where(kv => fa.TryGetValue(kv.Key, out var f) && Ph(f) != Ph(kv.Value)).Select(kv => kv.Key), "placeholders differ");
        None(en.Keys.Except(used.Keys), "orphan engine string"); // no unused engine strings
    }

    [Fact]
    public void The_resolver_serves_Persian_and_falls_back_to_the_English_default()
    {
        var old = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = ShellFx.Fa;
            Assert.StartsWith("به‌روزرسانی", Revifox.App.Resources.Strings.TryGetRuntime("upd.failed")!);
            Assert.Null(Revifox.App.Resources.Strings.TryGetRuntime("no.such.key"));
        }
        finally { CultureInfo.CurrentUICulture = old; }
    }
}
