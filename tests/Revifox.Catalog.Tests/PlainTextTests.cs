using System.Globalization;
using static Revifox.Catalog.Tests.Fx;

namespace Revifox.Catalog.Tests;

/// <summary>T17: plain text is an allow-list of Unicode categories (letters, marks, numbers, punctuation, symbols, plain space), BMP only.</summary>
public class PlainTextTests
{
    private static string Cp(int codePoint) => char.ConvertFromUtf32(codePoint);

    private static bool Rejected(string text) =>
        Has(LintOne(Entry() with { Explanation = text }), "CAT-TEXT-MARKUP", LintSeverity.Error)
        && Has(LintOne(Entry() with { Title = text }), "CAT-TEXT-MARKUP", LintSeverity.Error);

    public static TheoryData<int> NotPlain => new()
    {
        0x2028, 0x2029,          // Zl, Zp: line and paragraph separators
        0xE000, 0xF8FF,          // Co: private use
        0x0378, 0xFFFF, 0xFDD0,  // Cn: unassigned and noncharacters
        0x00A0, 0x3000, 0x2003,  // Zs other than the plain space
        0x202E, 0x202A, 0x2066, 0x200B, 0x200D, 0xFEFF, 0x00AD, // Cf: bidi overrides/isolates, zero-width, BOM, soft hyphen
        0x0000, 0x0007, 0x0009, 0x000A, 0x000D, 0x0085, 0x007F, // Cc
        0xD800, 0xDFFF,          // lone surrogates (Cs)
        0x1F600,                 // astral (emoji): out of the BMP-only allow-list
        0x3164, 0x115F, 0x1160, 0xFFA0, 0x2800, 0x034F, 0xFE00, 0xFE0F, 0x180B, 0x17B4, // invisible fillers, braille blank, grapheme joiner, variation selectors
    };

    [Theory]
    [MemberData(nameof(NotPlain))]
    public void Non_plain_characters_are_rejected_in_title_and_explanation(int codePoint)
    {
        var c = codePoint is >= 0xD800 and <= 0xDFFF ? ((char)codePoint).ToString() : Cp(codePoint);
        Assert.True(Rejected("before " + c + " after"), $"U+{codePoint:X4}");
    }

    [Fact]
    public void Letters_marks_numbers_punctuation_symbols_and_plain_space_are_accepted()
    {
        var text = "Caf" + Cp(0xE9) + " " + Cp(0x2013) + " " + Cp(0x65E5) + Cp(0x672C) + " " + Cp(0x0301) + "x 42 " + Cp(0xB2) + " (ok), 100% " + Cp(0x20AC) + " " + Cp(0xA9);
        Assert.Empty(LintOne(Entry() with { Explanation = text, Title = text[..20] }));
    }

    [Fact]
    public void Markup_characters_stay_rejected_even_though_they_are_punctuation_or_symbols()
    {
        foreach (var c in "<>&`")
            Assert.True(Rejected("a " + c + " b"), c.ToString());
    }

    [Fact]
    public void Echoed_text_in_findings_is_stripped_of_control_and_format_characters()
    {
        var id = "bad" + Cp(0x202E) + Cp(0x0007) + Cp(0x200B) + Cp(0x2028) + "id";
        var findings = CatalogLinter.Lint(Cat(Entry(id), Entry(id)))
            .Concat(LintOne(WithOps(Entry(), new DisableStartupEntry { Entry = Id(id), State = EnabledState.Disabled }))).ToList();
        Assert.Contains(findings, f => f.Code == "CAT-ID-DUPLICATE" && f.Message.Contains("bad", StringComparison.Ordinal)); // the echo really happens
        Assert.Contains(findings, f => f.Code == "CAT-TARGET-ID-FORMAT" && f.Message.Contains("bad", StringComparison.Ordinal));
        foreach (var f in findings)
            foreach (var c in f.Message)
                Assert.DoesNotContain(CharUnicodeInfo.GetUnicodeCategory(c), new[] { UnicodeCategory.Control, UnicodeCategory.Format, UnicodeCategory.LineSeparator, UnicodeCategory.ParagraphSeparator });
    }
}
