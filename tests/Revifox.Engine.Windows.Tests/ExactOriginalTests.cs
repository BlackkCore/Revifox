using Revifox.Catalog;
using Xunit;

namespace Revifox.Engine.Windows.Tests;

/// <summary>An original that Undo could not put back exactly must read as unreadable, so nothing gets changed. Pure parsing, no real registry or service.</summary>
public class ExactOriginalTests
{
    [Theory]
    [InlineData("0", 0u)]
    [InlineData("400", 400u)]
    [InlineData("4294967295", uint.MaxValue)]
    public void A_number_stored_as_text_is_read_when_undo_would_write_the_same_text(string text, uint expected)
    {
        Assert.True(WindowsRegistryHandleStore.TryParseExactNumeric(text, out var value));
        Assert.Equal(expected, value);
    }

    [Theory]
    [InlineData(" 400")]
    [InlineData("400 ")]
    [InlineData("0400")]
    [InlineData("00")]
    [InlineData("400\0")]
    [InlineData("+400")]
    [InlineData("")]
    public void Any_other_spelling_is_refused(string text) =>
        Assert.False(WindowsRegistryHandleStore.TryParseExactNumeric(text, out _));

    [Theory]
    [InlineData(2u, true, ServiceStartType.AutomaticDelayed)]
    [InlineData(2u, false, ServiceStartType.Automatic)]
    [InlineData(3u, null, ServiceStartType.Manual)]
    [InlineData(4u, null, ServiceStartType.Disabled)]
    public void Service_start_types_map_exactly(uint start, bool? delayed, ServiceStartType expected) =>
        Assert.Equal(expected, WindowsServiceControlStore.StartTypeOf(start, delayed));

    [Fact]
    public void An_automatic_service_with_an_unreadable_delayed_flag_is_unreadable() =>
        Assert.Null(WindowsServiceControlStore.StartTypeOf(2, null));
}
