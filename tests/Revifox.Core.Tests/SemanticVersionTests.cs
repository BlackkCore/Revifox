namespace Revifox.Core.Tests;

public class SemanticVersionTests
{
    [Fact]
    public void Precedence_follows_the_semver_2_example_chain()
    {
        string[] ascending = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1-RC.1", "1.0.1-rc.1", "1.0.1-rc.99999999999", "1.0.1", "1.1.0"];
        var parsed = ascending.Select(s => { Assert.True(SemanticVersion.TryParse(s, out var v), s); return v!; }).ToList();
        for (var i = 0; i < parsed.Count; i++)
            for (var j = 0; j < parsed.Count; j++)
                Assert.True(Math.Sign(parsed[i].CompareTo(parsed[j])) == Math.Sign(i.CompareTo(j)), $"{ascending[i]} vs {ascending[j]}");
    }

    [Theory]
    [InlineData("v1.2.3", "1.2.3")]
    [InlineData("1.2.3+build.7", "1.2.3")]
    [InlineData("1.2.3-rc.1+abc", "1.2.3-rc.1")]
    public void Prefix_and_build_metadata_do_not_change_the_version(string raw, string expected)
    {
        Assert.True(SemanticVersion.TryParse(raw, out var v));
        Assert.Equal(expected, v!.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("1.2")]
    [InlineData("1.2.3.4")]
    [InlineData("01.2.3")]
    [InlineData("1.2.3-rc.01")]
    [InlineData("1.2.3-")]
    [InlineData("1.2.3+")]
    [InlineData("1.2.3-rc..1")]
    public void Malformed_versions_are_rejected(string raw) => Assert.False(SemanticVersion.TryParse(raw, out _));
}
