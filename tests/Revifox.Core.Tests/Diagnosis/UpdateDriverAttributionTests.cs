namespace Revifox.Core;

public class UpdateDriverAttributionTests
{
    private static readonly DateTimeOffset Day0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);
    private const string Cumulative = "2026-11 Cumulative Update for Windows 11 (KB5000000)";

    // Five boots at 60 s, then five at the given level; the step lands on day 5 (08:00).
    private static IReadOnlyList<BootRecord> Boots(int afterSeconds) =>
        [.. Enumerable.Range(0, 10).Select(i => new BootRecord(Day0.AddDays(i), BootType.Cold, (i < 5 ? 60 : afterSeconds) * 1000, null, null, null))];

    private static TimelineEvent Ev(TimelineEventKind k, string title, double days, double hours) => new(Day0.AddDays(days).AddHours(hours), k, title, null);

    private static IReadOnlyList<AttributionFact> Run(IReadOnlyList<TimelineEvent> events, int afterSeconds = 80, IReadOnlyList<DegradationInfo>? degradations = null) =>
        UpdateDriverAttribution.Build(Boots(afterSeconds), events, degradations ?? []);

    [Fact]
    public void Update_and_driver_before_a_slowdown_are_suspected_never_confirmed()
    {
        var facts = Run([Ev(TimelineEventKind.WindowsUpdateInstalled, Cumulative, 4, 12), Ev(TimelineEventKind.DriverInstalled, "Contoso Display Driver", 5, -3)]);
        Assert.Equal(2, facts.Count);
        Assert.All(facts, f => Assert.Equal(CauseLabel.Suspected, f.Label));
        Assert.Contains(facts, f => f.Kind == TimelineEventKind.WindowsUpdateInstalled && f.Title == Cumulative);
        Assert.Contains(facts, f => f.Kind == TimelineEventKind.DriverInstalled && f.Title == "Contoso Display Driver");
    }

    [Fact]
    public void Defender_definition_updates_and_software_installs_are_not_listed()
    {
        var facts = Run([
            Ev(TimelineEventKind.WindowsUpdateInstalled, "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", 4, 14),
            Ev(TimelineEventKind.SoftwareInstalled, "Example App", 5, -2),
            Ev(TimelineEventKind.WindowsUpdateFailed, Cumulative, 5, -1)]);
        Assert.Empty(facts);
    }

    [Fact]
    public void Windows_degradation_event_naming_an_item_is_the_only_confirmed_line()
    {
        var step = Day0.AddDays(5);
        var facts = Run([Ev(TimelineEventKind.DriverInstalled, "Contoso Display Driver", 5, -3)], degradations: [new DegradationInfo(step, "Contoso Sync Service", 12000, true)]);
        var f = Assert.Single(facts);
        Assert.Equal(CauseLabel.Confirmed, f.Label);
        Assert.Null(f.Kind);
        Assert.Equal("Contoso Sync Service", f.Title);
    }

    [Fact]
    public void A_small_degradation_event_does_not_confirm_and_the_suspected_list_stays()
    {
        var facts = Run([Ev(TimelineEventKind.DriverInstalled, "Contoso Display Driver", 5, -3)], degradations: [new DegradationInfo(Day0.AddDays(5), "Contoso Sync Service", 600, true)]);
        Assert.Equal(CauseLabel.Suspected, Assert.Single(facts).Label);
    }

    [Fact]
    public void An_improvement_has_no_since_line()
    {
        Assert.Empty(Run([Ev(TimelineEventKind.WindowsUpdateInstalled, Cumulative, 4, 12)], afterSeconds: 40));
    }

    [Fact]
    public void No_step_change_or_no_recorded_event_gives_nothing()
    {
        Assert.Empty(Run([Ev(TimelineEventKind.WindowsUpdateInstalled, Cumulative, 4, 12)], afterSeconds: 60));
        Assert.Empty(Run([]));
    }
}
