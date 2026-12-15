namespace Revifox.Core.Tests;

public class TimelineEventTests
{
    [Fact]
    public void Kinds_AreTheSpecifiedTwelve()
    {
        string[] expected =
        [
            "WindowsUpdateInstalled", "WindowsUpdateFailed", "SoftwareInstalled", "SoftwareRemoved", "DriverInstalled",
            "AppCrash", "BlueScreen", "UnexpectedShutdown", "StartupItemAdded", "StartupItemRemoved", "OsBuildChanged", "OptimizationChange",
        ];
        Assert.Equal(expected, Enum.GetNames<TimelineEventKind>());
    }

    [Fact]
    public void Kinds_NumericValuesArePinned_BecauseTheyAreStoredAsInt()
    {
        var expected = new Dictionary<string, int>
        {
            ["WindowsUpdateInstalled"] = 0, ["WindowsUpdateFailed"] = 1, ["SoftwareInstalled"] = 2, ["SoftwareRemoved"] = 3, ["DriverInstalled"] = 4,
            ["AppCrash"] = 5, ["BlueScreen"] = 6, ["UnexpectedShutdown"] = 7, ["StartupItemAdded"] = 8, ["StartupItemRemoved"] = 9,
            ["OsBuildChanged"] = 10, ["OptimizationChange"] = 11,
        };
        Assert.Equal(expected, Enum.GetValues<TimelineEventKind>().ToDictionary(k => k.ToString(), k => (int)k));
    }

    [Fact]
    public void Constructor_KeepsUtcTimeAndNullDetail()
    {
        var t = new DateTimeOffset(2026, 11, 29, 8, 0, 0, TimeSpan.Zero);
        var e = new TimelineEvent(t, TimelineEventKind.AppCrash, "App", null);
        Assert.Equal(t, e.TimeUtc);
        Assert.Null(e.Detail);
    }

    [Fact]
    public void Constructor_RejectsNonUtcTimes()
    {
        var local = new DateTimeOffset(2026, 11, 29, 8, 0, 0, TimeSpan.FromHours(2));
        Assert.Throws<ArgumentException>(() => new TimelineEvent(local, TimelineEventKind.AppCrash, "App", null));
    }

    [Fact]
    public void With_RejectsNonUtcTimes()
    {
        var e = new TimelineEvent(DateTimeOffset.UnixEpoch, TimelineEventKind.AppCrash, "App", null);
        Assert.Throws<ArgumentException>(() => e with { TimeUtc = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.FromHours(1)) });
    }
}
