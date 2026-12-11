using System.Text;

namespace Revifox.Core.Tests.Config;

public sealed class ConfigDocumentCodecTests
{
    private static bool Parse(string json, out ConfigDocument? doc, out string? error) =>
        ConfigDocumentCodec.TryParse(Encoding.UTF8.GetBytes(json), out doc, out error);

    [Fact]
    public void Round_trips_a_document()
    {
        var doc = new ConfigDocument(1, "gaming", ["a-b", "c1"], 7, ["Git.Git", "Notepad++.Notepad++"]);
        Assert.True(Parse(ConfigDocumentCodec.Serialize(doc), out var back, out var error), error);
        Assert.Equal("gaming", back!.ProfileId);
        Assert.Equal(7, back.CatalogVersion);
        Assert.Equal(doc.EntryIds, back.EntryIds);
        Assert.Equal(doc.WinGetPackageIds, back.WinGetPackageIds);
    }

    [Fact]
    public void Optional_members_may_be_missing_or_null()
    {
        Assert.True(Parse("""{"formatVersion":1,"entryIds":[],"profileId":null,"catalogVersion":null}""", out var doc, out _));
        Assert.Null(doc!.ProfileId);
        Assert.Empty(doc.WinGetPackageIds);
    }

    [Theory]
    [InlineData("""{"formatVersion":2,"entryIds":[]}""")]                               // wrong version
    [InlineData("""{"formatVersion":1}""")]                                              // entryIds missing
    [InlineData("""{"entryIds":[]}""")]                                                  // version missing
    [InlineData("""{"formatVersion":1,"entryIds":[],"extra":1}""")]                      // unknown member
    [InlineData("""{"formatVersion":1,"formatVersion":1,"entryIds":[]}""")]              // duplicate member
    [InlineData("""{"formatVersion":1,"entryIds":[null]}""")]                            // null element
    [InlineData("""{"formatVersion":1,"entryIds":null}""")]                              // null array
    [InlineData("""{"formatVersion":1,"entryIds":[1]}""")]                               // wrong element type
    [InlineData("""{"formatVersion":1,"entryIds":["a","a"]}""")]                         // duplicate id
    [InlineData("""{"formatVersion":1,"entryIds":["A"]}""")]                             // bad charset
    [InlineData("""{"formatVersion":1,"entryIds":["a--b"]}""")]
    [InlineData("""{"formatVersion":1,"entryIds":["-a"]}""")]
    [InlineData("""{"formatVersion":1,"entryIds":["a b"]}""")]
    [InlineData("""{"formatVersion":1,"entryIds":["a\u0000"]}""")]
    [InlineData("""{"formatVersion":1,"entryIds":["C:\\Windows\\x"]}""")]               // a path is not an id
    [InlineData("""{"formatVersion":1,"entryIds":[],"winGetPackageIds":["a b"]}""")]
    [InlineData("""{"formatVersion":1,"entryIds":[],"winGetPackageIds":["Git.Git","git.git"]}""")] // duplicate, case-insensitive
    [InlineData("""{"formatVersion":1,"entryIds":[],"profileId":"Bad Id"}""")]
    [InlineData("""{"formatVersion":1,"entryIds":[],"catalogVersion":0}""")]
    [InlineData("""{"formatVersion":1,"entryIds":[],"catalogVersion":"7"}""")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("")]
    [InlineData("""{"formatVersion":1,"entryIds":[]} trailing""")]
    [InlineData("""{"formatVersion":1,"entryIds":[],}""")]
    [InlineData("""{"formatVersion":1,"entryIds":[[[[[[]]]]]]}""")]                     // too deep
    public void Hostile_or_malformed_input_is_rejected(string json)
    {
        Assert.False(Parse(json, out var doc, out var error));
        Assert.Null(doc);
        Assert.False(string.IsNullOrEmpty(error));
    }

    [Fact]
    public void Oversize_and_huge_arrays_are_rejected()
    {
        Assert.False(ConfigDocumentCodec.TryParse(new byte[ConfigDocumentCodec.MaxBytes + 1], out _, out var big));
        Assert.Equal("document is too large", big);

        var many = string.Join(",", Enumerable.Range(0, ConfigDocumentCodec.MaxEntryIds + 1).Select(i => $"\"e{i}\""));
        Assert.False(Parse($$"""{"formatVersion":1,"entryIds":[{{many}}]}""", out _, out _));
        var packages = string.Join(",", Enumerable.Range(0, ConfigDocumentCodec.MaxWinGetIds + 1).Select(i => $"\"p.{i}\""));
        Assert.False(Parse($$"""{"formatVersion":1,"entryIds":[],"winGetPackageIds":[{{packages}}]}""", out _, out _));
        Assert.False(Parse($$"""{"formatVersion":1,"entryIds":["{{new string('a', 65)}}"]}""", out _, out _));
    }

    [Fact]
    public void Invalid_utf8_is_rejected_and_errors_never_echo_input()
    {
        Assert.False(ConfigDocumentCodec.TryParse([(byte)'{', 0xFF, 0xFE, (byte)'}'], out _, out _));
        Assert.False(Parse("""{"formatVersion":1,"entryIds":["EVIL\u001b[2J"]}""", out _, out var error));
        Assert.DoesNotContain("EVIL", error);
    }

    [Fact]
    public void Serialize_refuses_an_invalid_document()
    {
        Assert.Throws<ArgumentException>(() => ConfigDocumentCodec.Serialize(new ConfigDocument(1, null, ["Bad Id"], null, [])));
        Assert.Throws<ArgumentException>(() => ConfigDocumentCodec.Serialize(new ConfigDocument(2, null, [], null, [])));
        Assert.Throws<ArgumentException>(() => ConfigDocumentCodec.Serialize(new ConfigDocument(1, null, ["a", "a"], null, [])));
    }
}
