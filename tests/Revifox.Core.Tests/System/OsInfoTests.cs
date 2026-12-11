namespace Revifox.Core.Tests;

public class OsInfoTests
{
    private static OsInfo Os(bool fast, bool hib) => new(26300, 1, "26H2", "Pro", "x64", 100, fast, hib);

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, false)]
    public void FastStartupEffective_RequiresBothFlags(bool fast, bool hib, bool expected) =>
        Assert.Equal(expected, Os(fast, hib).FastStartupEffective);
}
