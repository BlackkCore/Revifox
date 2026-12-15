namespace Revifox.Engine.Windows.Tests;

public sealed class ServicingStoreTests
{
    [Theory]
    [InlineData("Enabled", true)]
    [InlineData("Enable Pending", true)]
    [InlineData("Disabled", false)]
    [InlineData("Disable Pending", false)]
    [InlineData("Disabled with Payload Removed", false)] // the feature is off, its payload is just gone from the image
    [InlineData("Something New", null)]
    public void Feature_state_comes_from_dism_and_an_unknown_state_fails_closed(string dismState, bool? expected)
    {
        var store = new WindowsServicingStore((_, args, _) =>
            args.Contains("/Get-FeatureInfo") ? (0, $"Feature Name : TelnetClient\r\nState : {dismState}\r\n", "", false) : (1, "", "", false));
        Assert.Equal(expected, store.ReadOptionalFeature("TelnetClient", TestContext.Current.CancellationToken));
    }

    [Fact]
    public void A_failed_dism_query_is_unknown_not_disabled()
    {
        var store = new WindowsServicingStore((_, _, _) => (1, "State : Enabled", "", false));
        Assert.Null(store.ReadOptionalFeature("TelnetClient", TestContext.Current.CancellationToken));
    }
}
