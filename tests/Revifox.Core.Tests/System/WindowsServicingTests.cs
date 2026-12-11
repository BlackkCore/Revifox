namespace Revifox.Core.Tests;

public class WindowsServicingTests
{
    private static DateTimeOffset Utc(int y, int m, int d, int h = 12) => new(y, m, d, h, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("11-24H2", ServicingChannel.HomePro, 2026, 10, 13)]
    [InlineData("11-24H2", ServicingChannel.EnterpriseEducation, 2027, 10, 12)]
    [InlineData("11-25H2", ServicingChannel.HomePro, 2027, 10, 12)]
    [InlineData("11-25H2", ServicingChannel.EnterpriseEducation, 2028, 10, 10)]
    public void End_date_is_inclusive_and_the_next_day_is_unserviced(string fv, ServicingChannel channel, int y, int m, int d)
    {
        var end = new DateTime(y, m, d);
        Assert.True(WindowsServicing.IsServiced(fv, channel, Utc(y, m, d, 0)));
        Assert.True(WindowsServicing.IsServiced(fv, channel, new DateTimeOffset(end.AddDays(1).AddTicks(-1), TimeSpan.Zero)));
        Assert.False(WindowsServicing.IsServiced(fv, channel, new DateTimeOffset(end.AddDays(1), TimeSpan.Zero)));
        Assert.True(WindowsServicing.IsServiced(fv, channel, Utc(2025, 10, 1)));
    }

    [Fact]
    public void The_date_is_read_in_UTC_whatever_the_offset()
    {
        // 2026-10-14 01:00 at UTC+3 is still 2026-10-13 in UTC: serviced; 2026-10-13 22:00 at UTC-3 is 2026-10-14 UTC: not.
        Assert.True(WindowsServicing.IsServiced("11-24H2", ServicingChannel.HomePro, new DateTimeOffset(2026, 10, 14, 1, 0, 0, TimeSpan.FromHours(3))));
        Assert.False(WindowsServicing.IsServiced("11-24H2", ServicingChannel.HomePro, new DateTimeOffset(2026, 10, 13, 22, 0, 0, TimeSpan.FromHours(-3))));
    }

    [Theory]
    [InlineData("11-21H2", 2024)]
    [InlineData("11-22H2", 2025)]
    [InlineData("11-23H2", 2026)]
    public void Older_Windows_11_versions_are_known_and_ended_on_both_tracks(string fv, int lastYear)
    {
        Assert.True(WindowsServicing.IsKnown(fv));
        Assert.False(WindowsServicing.IsServiced(fv, ServicingChannel.HomePro, Utc(2026, 12, 2)));
        Assert.False(WindowsServicing.IsServiced(fv, ServicingChannel.EnterpriseEducation, Utc(2026, 12, 2)));
        Assert.True(WindowsServicing.IsServiced(fv, ServicingChannel.EnterpriseEducation, Utc(lastYear, 1, 1)));
    }

    [Fact]
    public void Current_26H2_has_no_end_date()
    {
        Assert.True(WindowsServicing.IsServiced("11-26H2", ServicingChannel.HomePro, Utc(2099, 1, 1)));
        Assert.True(WindowsServicing.IsServiced("11-26H2", ServicingChannel.EnterpriseEducation, Utc(2099, 1, 1)));
    }

    [Theory]
    [InlineData("11-26H1")] // Arm-only release; an unofficial x64 install must not count as serviced
    [InlineData("11-27H2")]
    [InlineData("10-22H2")]
    [InlineData("")]
    [InlineData("unknown")]
    public void A_version_missing_from_the_table_fails_closed(string fv)
    {
        Assert.False(WindowsServicing.IsKnown(fv));
        Assert.False(WindowsServicing.IsServiced(fv, ServicingChannel.HomePro, Utc(2026, 1, 1)));
        Assert.False(WindowsServicing.IsServiced(fv, ServicingChannel.EnterpriseEducation, Utc(2026, 1, 1)));
    }

    [Fact]
    public void Null_version_or_undefined_channel_fails_closed()
    {
        Assert.False(WindowsServicing.IsServiced(null!, ServicingChannel.HomePro, Utc(2026, 1, 1)));
        Assert.False(WindowsServicing.IsKnown(null!));
        Assert.False(WindowsServicing.IsServiced("11-26H2", (ServicingChannel)7, Utc(2026, 1, 1)));
    }
}
