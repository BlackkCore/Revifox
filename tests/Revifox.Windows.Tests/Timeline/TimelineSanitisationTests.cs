using Revifox.Core;
using static Revifox.Windows.Tests.ScriptedEventSource;

namespace Revifox.Windows.Tests;

/// <summary>Every Title/Detail that reaches a timeline event goes through PathPrivacy.Sanitize (single choke point: EventTimeline.Run).</summary>
public class TimelineSanitisationTests
{
    private const string Profile = @"C:\Users\someone";
    private const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    private static void AssertClean(IReadOnlyList<TimelineEvent> events)
    {
        Assert.NotEmpty(events);
        foreach (var e in events)
        {
            foreach (var s in new[] { e.Title, e.Detail ?? "" })
            {
                Assert.DoesNotContain("someone", s, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("otherperson", s, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("S-1-5-21", s, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public void Msi_FreeText_IsSanitised()
    {
        var r = MsiInstallEventReader.Read(Ok(
            Ev(11707, "MsiInstaller", "2026-11-11T00:00:00Z", $@"Product: Tool at {Profile}\AppData -- Installation completed successfully."),
            Ev(11724, "MsiInstaller", "2026-11-11T01:00:00Z", $@"Product: Tool C:\Users\otherperson\x {Sid} -- Removal completed successfully.")), profileDir: Profile);
        AssertClean(r.Data);
        Assert.Contains(PathPrivacy.ProfilePlaceholder, r.Data[0].Title);
    }

    [Fact]
    public void Driver_DescriptionVersionProviderAndServiceName_AreSanitised()
    {
        var r = DriverInstallEventReader.Read(Ok(
            Ev(20001, "Microsoft-Windows-UserPnp", "2026-11-11T00:00:00Z", "oem7.inf", "1.0", $@"{Profile}\prov", "0", $@"Driver {Profile}\drv {Sid}", null),
            Ev(20003, "Microsoft-Windows-UserPnp", "2026-11-11T01:00:00Z", @"C:\Users\otherperson\svc", null, null, null, null, "0")), profileDir: Profile);
        AssertClean(r.Data);
    }

    [Fact]
    public void Crash_AppNameVersionAndModule_AreSanitised()
    {
        var r = CrashEventReader.Read(
            new ScriptedEventSource(c => c == "Application"
                ? new EventQueryResult(SourceStatus.Ok, [Ev(1000, "Application Error", "2026-11-16T12:00:00Z", $@"{Profile}\a.exe", "1.0", "c0000005", $@"C:\Users\otherperson\m.dll {Sid}")])
                : new EventQueryResult(SourceStatus.Ok, [])),
            profileDir: Profile);
        AssertClean(r.Data);
    }

    [Fact]
    public void LongEventText_IsCappedAfterSanitising_WithEllipsis()
    {
        var r = MsiInstallEventReader.Read(Ok(
            Ev(11707, "MsiInstaller", "2026-11-11T00:00:00Z", $"Product: {new string('A', 1000)} -- Installation completed successfully."),
            Ev(11707, "MsiInstaller", "2026-11-11T01:00:00Z", "Product: Short -- Installation completed successfully.")), profileDir: Profile);
        Assert.Equal(new string('A', 256) + "…", r.Data[0].Title);
        Assert.Equal("Short", r.Data[1].Title);
    }

    [Fact]
    public void LongEventDetail_IsCapped()
    {
        var r = WindowsUpdateEventReader.Read(Ok(
            Ev(20, "Microsoft-Windows-WindowsUpdateClient", "2026-11-11T01:00:00Z", "U", new string('9', 1000))), profileDir: Profile);
        Assert.All(r.Data, e => Assert.True(e.Detail is null || e.Detail.Length <= 257));
        Assert.Contains(r.Data, e => e.Detail is { } d && d.EndsWith('…'));
    }

    [Fact]
    public void Cap_NeverSplitsASurrogatePair()
    {
        var r = MsiInstallEventReader.Read(Ok(
            Ev(11707, "MsiInstaller", "2026-11-11T00:00:00Z", $"Product: {new string('A', 255)}\U0001F600tail -- Installation completed successfully.")), profileDir: Profile);
        Assert.Equal(new string('A', 255) + "…", r.Data[0].Title);
    }

    [Fact]
    public void WindowsUpdate_TitleAndErrorCode_AreSanitised()
    {
        var r = WindowsUpdateEventReader.Read(Ok(
            Ev(19, "Microsoft-Windows-WindowsUpdateClient", "2026-11-11T00:00:00Z", $@"Update {Profile}\x", null),
            Ev(20, "Microsoft-Windows-WindowsUpdateClient", "2026-11-11T01:00:00Z", "U", $@"C:\Users\otherperson\{Sid}")), profileDir: Profile);
        AssertClean(r.Data);
    }
}
