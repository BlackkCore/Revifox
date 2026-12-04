namespace Revifox.Core;

public class AttributionTests
{
    private static readonly DateTimeOffset LastBefore = new(2026, 11, 10, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset FirstAfter = LastBefore.AddDays(1);
    private static readonly DateTimeOffset NextAfter = FirstAfter.AddDays(1);
    private static readonly AttributionOptions Opt = new();

    private const string CumulativeUpdate = "2026-11 Cumulative Update for Windows 11 (KB5000000)";
    private const string DefenderUpdate = "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.1.1.1)";

    private static StepChange Change(StepDirection d = StepDirection.Degradation) =>
        new(FirstAfter, LastBefore, NextAfter, 60, d == StepDirection.Degradation ? 75 : 45, d == StepDirection.Degradation ? 15 : -15, d, 2);

    private static TimelineEvent Ev(DateTimeOffset t, TimelineEventKind k, string title = "Example App") => new(t, k, title, null);

    private static TimelineEvent Inside(TimelineEventKind k, double hoursBeforeAfter = 1, string title = "Example App") =>
        Ev(FirstAfter.AddHours(-hoursBeforeAfter), k, title);

    private static DegradationInfo Deg(string? item = "Example Service", double? cost = 12000, DateTimeOffset? t = null) =>
        new(t ?? FirstAfter, item, cost, true);

    private static AttributionResult Run(IReadOnlyList<TimelineEvent>? e = null, IReadOnlyList<DegradationInfo>? d = null, StepChange? c = null, AttributionOptions? o = null) =>
        Attribution.Attribute(c ?? Change(), e ?? [], d ?? [], o ?? Opt);

    [Fact]
    public void Degradation_event_naming_item_and_cost_is_confirmed()
    {
        var r = Run(d: [Deg()]);
        Assert.Equal(CauseLabel.Confirmed, r.Label);
        Assert.Equal(AttributionReason.DegradationEventNamesItem, r.Reason);
        Assert.Equal("Example Service", r.DegradationItem);
        Assert.Equal(12000, r.DegradationTimeCostMs);
    }

    [Fact]
    public void Confirmed_cost_need_not_equal_the_step_delta_but_must_be_a_meaningful_share_of_it()
    {
        // The step is 15 s; half of it is 7.5 s.
        var big = Run(d: [Deg(cost: 20000)]);
        Assert.Equal(CauseLabel.Confirmed, big.Label);
        Assert.Equal(20000, big.DegradationTimeCostMs);
        Assert.Equal(CauseLabel.Confirmed, Run(d: [Deg(cost: 7500)]).Label);   // exactly 50% counts
        Assert.NotEqual(CauseLabel.Confirmed, Run(d: [Deg(cost: 7499)]).Label);
        Assert.Equal(0.5, AttributionOptions.DefaultMinCostShareOfStep);
    }

    // ---- I-6: an event that cannot explain the step must not confirm it ----

    [Fact]
    public void A_tiny_event_on_the_first_slow_boot_does_not_confirm_a_large_step_and_is_listed_as_related()
    {
        // "OneDrive started 0.6 s slower" is logged on ordinary boots; the next boot is 15 s slower.
        var r = Run(d: [Deg("Example Sync Client", 600)]);
        Assert.NotEqual(CauseLabel.Confirmed, r.Label);
        Assert.Equal(CauseLabel.Unknown, r.Label);
        Assert.Null(r.DegradationItem);
        Assert.Equal("Example Sync Client", r.RelatedItem);
        Assert.Equal(600, r.RelatedTimeCostMs);
        Assert.True(r.IsConsistent);
    }

    [Fact]
    public void A_tiny_event_next_to_a_recorded_candidate_keeps_the_cause_suspected_and_still_lists_the_related_event()
    {
        var r = Run(e: [Inside(TimelineEventKind.SoftwareInstalled, title: "Example App")], d: [Deg("Example Sync Client", 600)]);
        Assert.Equal(CauseLabel.Suspected, r.Label);
        Assert.Equal("Example App", Assert.Single(r.Candidates).Title);
        Assert.Equal("Example Sync Client", r.RelatedItem);
        Assert.True(r.IsConsistent);
    }

    [Fact]
    public void The_largest_event_is_the_related_one_when_none_is_large_enough()
    {
        var r = Run(d: [Deg("Small", 100), Deg("Bigger", 3000)]);
        Assert.Equal(CauseLabel.Unknown, r.Label);
        Assert.Equal("Bigger", r.RelatedItem);
    }

    [Fact]
    public void An_event_on_the_last_fast_boot_before_the_change_never_confirms_and_is_not_even_related()
    {
        // A big cost, but on the boot BEFORE the slowdown: it cannot have caused it.
        var r = Run(d: [Deg(cost: 20000, t: LastBefore)]);
        Assert.Equal(CauseLabel.Unknown, r.Label);
        Assert.Null(r.RelatedItem);
        Assert.Null(r.RelatedTimeCostMs);
    }

    [Fact]
    public void A_confirmed_result_has_no_related_event_and_an_improvement_has_none_either()
    {
        Assert.Null(Run(d: [Deg(cost: 20000), Deg("Small", 100)]).RelatedItem);
        Assert.Null(Run(c: Change(StepDirection.Improvement), d: [Deg("Small", 100)]).RelatedItem);
    }

    [Fact]
    public void The_share_is_configurable()
    {
        Assert.Equal(CauseLabel.Confirmed, Run(d: [Deg(cost: 1500)], o: new AttributionOptions { MinCostShareOfStep = 0.1 }).Label);
        Assert.NotEqual(CauseLabel.Confirmed, Run(d: [Deg(cost: 12000)], o: new AttributionOptions { MinCostShareOfStep = 0.9 }).Label);
    }

    [Fact]
    public void An_inconsistent_related_payload_is_detected()
    {
        Assert.False(new AttributionResult(CauseLabel.Unknown, AttributionReason.NoRecordedEvent, null, null, [], 0, RelatedItem: "X", RelatedTimeCostMs: null).IsConsistent);
        Assert.False(new AttributionResult(CauseLabel.Unknown, AttributionReason.NoRecordedEvent, null, null, [], 0, RelatedItem: null, RelatedTimeCostMs: 5).IsConsistent);
        Assert.False(new AttributionResult(CauseLabel.Confirmed, AttributionReason.DegradationEventNamesItem, "X", 5000, [], 0, RelatedItem: "Y", RelatedTimeCostMs: 1).IsConsistent);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Degradation_event_without_item_name_is_not_confirmed(string? name)
    {
        Assert.Equal(CauseLabel.Unknown, Run(d: [Deg(name)]).Label);
        var r = Run(e: [Inside(TimelineEventKind.SoftwareInstalled)], d: [Deg(name)]);
        Assert.Equal(CauseLabel.Suspected, r.Label);
        Assert.Null(r.DegradationItem);
        Assert.Null(r.DegradationTimeCostMs);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(0.0)]
    [InlineData(-5.0)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NaN)]
    public void Degradation_event_without_a_positive_cost_is_not_confirmed(double? cost) =>
        Assert.NotEqual(CauseLabel.Confirmed, Run(d: [Deg(cost: cost)]).Label);

    [Fact]
    public void Degradation_event_flag_not_identified_but_named_still_confirms()
    {
        Assert.Equal(CauseLabel.Confirmed, Run(d: [new DegradationInfo(FirstAfter, "Example Service", 10000, false)]).Label);
    }

    [Fact]
    public void Only_exact_comparable_post_split_boots_confirm_permissive_in_between_timestamps_are_rejected()
    {
        // Positive: exact comparable slow boot timestamps (FirstAfter and NextAfter) confirm.
        Assert.Equal(CauseLabel.Confirmed, Run(d: [Deg(t: FirstAfter)]).Label);
        Assert.Equal(CauseLabel.Confirmed, Run(d: [Deg(t: NextAfter)]).Label);

        // Negative: LastBefore and ANY off-boot / in-between timestamp (servicing boot, Fast Startup, unsnapped event)
        // must NOT confirm and must NOT even attach as RelatedItem.
        DateTimeOffset[] nonMatching =
        [
            LastBefore.AddSeconds(-1),
            LastBefore,
            LastBefore.AddSeconds(1),
            LastBefore.AddHours(6),
            FirstAfter.AddSeconds(-1),
            FirstAfter.AddSeconds(1),
            FirstAfter.AddHours(1),
            NextAfter.AddSeconds(-1),
            NextAfter.AddSeconds(1),
        ];
        foreach (var t in nonMatching)
        {
            var unknown = Run(d: [Deg(cost: 20000, t: t)]);
            Assert.Equal(CauseLabel.Unknown, unknown.Label);
            Assert.Null(unknown.DegradationItem);
            Assert.Null(unknown.RelatedItem);

            // With a candidate event present, unassociated degradation event downgrades to Suspected.
            var suspected = Run(e: [Inside(TimelineEventKind.SoftwareInstalled, title: "Example App")], d: [Deg(cost: 20000, t: t)]);
            Assert.Equal(CauseLabel.Suspected, suspected.Label);
            Assert.Equal("Example App", Assert.Single(suspected.Candidates).Title);
            Assert.Null(suspected.DegradationItem);
            Assert.Null(suspected.RelatedItem);
        }
    }

    [Fact]
    public void Comparable_slow_boot_filter_excludes_a_fast_boot_when_split_lands_early()
    {
        // If the detector split one boot early, FirstAfter was still fast (not in comparableSlowBootTimes) and NextAfter is slow.
        var slowOnly = new HashSet<DateTimeOffset> { NextAfter };
        var fastBootEvent = Attribution.Attribute(Change(), [Inside(TimelineEventKind.SoftwareInstalled, title: "Example App")], [Deg(cost: 15000, t: FirstAfter)], Opt, slowOnly);
        Assert.Equal(CauseLabel.Suspected, fastBootEvent.Label);
        Assert.Null(fastBootEvent.DegradationItem);
        Assert.Null(fastBootEvent.RelatedItem);

        var slowBootEvent = Attribution.Attribute(Change(), [], [Deg(cost: 15000, t: NextAfter)], Opt, slowOnly);
        Assert.Equal(CauseLabel.Confirmed, slowBootEvent.Label);
        Assert.Equal("Example Service", slowBootEvent.DegradationItem);
    }

    [Fact]
    public void Timeline_excludes_servicing_and_fast_startup_boots_from_confirmed_degradation_attribution()
    {
        var t0 = new DateTimeOffset(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);
        BootRecord Cold(int day, int ms) => new(t0.AddDays(day), BootType.Cold, ms, null, null, null);

        // 5 fast comparable boots (days 0..4, 20s) + 5 slow comparable boots (days 6..10, 40s).
        // Day 5 has a Windows Update at 06:00 and a servicing boot at 08:00 (excluded by BootSelector),
        // plus a Fast Startup resume at day 6 12:00 (excluded by BootSelector).
        var boots = new List<BootRecord>();
        for (var d = 0; d < 5; d++) boots.Add(Cold(d, 20_000));
        var servicingBootTime = t0.AddDays(5);
        boots.Add(new BootRecord(servicingBootTime, BootType.Cold, 65_000, null, null, null)); // within servicing window after update
        for (var d = 6; d <= 10; d++) boots.Add(Cold(d, 40_000));
        var fastStartupTime = t0.AddDays(6).AddHours(4);
        boots.Add(new BootRecord(fastStartupTime, BootType.FastStartup, 55_000, null, null, null));

        var update = new TimelineEvent(servicingBootTime.AddHours(-2), TimelineEventKind.WindowsUpdateInstalled, CumulativeUpdate, null);

        // Degradation event on the excluded servicing boot -> MUST NOT confirm; downgrades to Suspected (because of the update).
        var withServicingDeg = TimelineModel.Build(new TimelineInput(
            boots,
            [update],
            [new DegradationInfo(servicingBootTime, "Servicing Installer", 25_000, true)]));
        var step1 = Assert.Single(withServicingDeg, e => e.Kind == TimelineEntryKind.StepChange);
        Assert.Equal(CauseLabel.Suspected, step1.Cause);
        Assert.Null(step1.Attribution?.DegradationItem);
        Assert.Null(step1.Attribution?.RelatedItem);

        // Degradation event on the excluded Fast Startup boot (no candidate events) -> MUST NOT confirm; downgrades to Unknown.
        var bootsNoUpdate = boots.Where(b => b.BootTimeUtc != servicingBootTime).ToList();
        var withFastStartupDeg = TimelineModel.Build(new TimelineInput(
            bootsNoUpdate,
            [],
            [new DegradationInfo(fastStartupTime, "FastStartup Driver", 25_000, true)]));
        var step2 = Assert.Single(withFastStartupDeg, e => e.Kind == TimelineEntryKind.StepChange);
        Assert.Equal(CauseLabel.Unknown, step2.Cause);
        Assert.Null(step2.Attribution?.DegradationItem);
        Assert.Null(step2.Attribution?.RelatedItem);

        // Degradation event on the actual comparable slow boot (day 6) -> Confirmed!
        var withComparableDeg = TimelineModel.Build(new TimelineInput(
            bootsNoUpdate,
            [],
            [new DegradationInfo(t0.AddDays(6), "Slow Startup Service", 15_000, true)]));
        var step3 = Assert.Single(withComparableDeg, e => e.Kind == TimelineEntryKind.StepChange);
        Assert.Equal(CauseLabel.Confirmed, step3.Cause);
        Assert.Equal("Slow Startup Service", step3.Attribution?.DegradationItem);
    }

    [Fact]
    public void Zero_values_are_the_safe_ones()
    {
        Assert.Equal(CauseLabel.Unknown, default(CauseLabel));
        Assert.Equal(AttributionReason.NoRecordedEvent, default(AttributionReason));
    }

    [Fact]
    public void Inconsistent_combinations_are_detected()
    {
        Assert.False(new AttributionResult(CauseLabel.Confirmed, AttributionReason.DegradationEventNamesItem, null, null, [], 0).IsConsistent);
        Assert.False(new AttributionResult(CauseLabel.Suspected, AttributionReason.RecordedEventsBeforeChange, null, null, [], 0).IsConsistent);
        Assert.False(new AttributionResult(CauseLabel.Unknown, AttributionReason.DegradationEventNamesItem, null, null, [], 0).IsConsistent);
    }

    [Fact]
    public void Largest_cost_wins_among_several_degradation_events()
    {
        var r = Run(d: [Deg("Small", 100), Deg("Large", 9000), Deg("Medium", 8000)]);
        Assert.Equal("Large", r.DegradationItem);
    }

    [Fact]
    public void Degradation_cost_tie_is_broken_deterministically()
    {
        Assert.Equal("A", Run(d: [Deg("B", 9000), Deg("A", 9000)]).DegradationItem);
        Assert.Equal("A", Run(d: [Deg("A", 9000), Deg("B", 9000)]).DegradationItem);
    }

    [Fact]
    public void Degradation_event_cannot_confirm_an_improvement()
    {
        var r = Run(c: Change(StepDirection.Improvement), d: [Deg()]);
        Assert.Equal(CauseLabel.Unknown, r.Label);
        Assert.Null(r.DegradationItem);
    }

    [Fact]
    public void Events_without_degradation_event_are_suspected_never_confirmed()
    {
        var r = Run(e: [Inside(TimelineEventKind.SoftwareInstalled, title: "Example App")]);
        Assert.Equal(CauseLabel.Suspected, r.Label);
        Assert.Equal(AttributionReason.RecordedEventsBeforeChange, r.Reason);
        Assert.Equal("Example App", Assert.Single(r.Candidates).Title);
        Assert.Equal(1, r.CandidateCount);
    }

    [Fact]
    public void Confirmed_wins_over_candidate_events()
    {
        var r = Run(e: [Inside(TimelineEventKind.SoftwareInstalled)], d: [Deg()]);
        Assert.Equal(CauseLabel.Confirmed, r.Label);
        Assert.Empty(r.Candidates);
    }

    [Fact]
    public void Candidates_are_ordered_by_proximity_to_the_change()
    {
        var r = Run(e:
        [
            Inside(TimelineEventKind.SoftwareInstalled, 10, "Far"),
            Inside(TimelineEventKind.DriverInstalled, 1, "Near"),
            Inside(TimelineEventKind.StartupItemAdded, 5, "Mid"),
        ]);
        Assert.Equal(["Near", "Mid", "Far"], r.Candidates.Select(c => c.Title));
    }

    [Fact]
    public void Candidates_are_capped_and_total_is_reported()
    {
        var events = Enumerable.Range(1, 8).Select(h => Inside(TimelineEventKind.SoftwareInstalled, h, $"App {h}")).ToList();
        var r = Run(e: events);
        Assert.Equal(5, r.Candidates.Count);
        Assert.Equal(8, r.CandidateCount);
        Assert.Equal(["App 1", "App 2", "App 3", "App 4", "App 5"], r.Candidates.Select(c => c.Title));
        Assert.Equal(2, Run(e: events, o: new AttributionOptions { MaxCandidates = 2 }).Candidates.Count);
    }

    [Fact]
    public void Proximity_ties_are_ordered_deterministically_regardless_of_input_order()
    {
        var a = Inside(TimelineEventKind.SoftwareInstalled, 2, "A");
        var b = Inside(TimelineEventKind.SoftwareInstalled, 2, "B");
        var c = Inside(TimelineEventKind.DriverInstalled, 2, "A");
        Assert.Equal(Run(e: [a, b, c]).Candidates, Run(e: [c, b, a]).Candidates);
    }

    [Fact]
    public void No_events_means_unknown()
    {
        var r = Run();
        Assert.Equal(CauseLabel.Unknown, r.Label);
        Assert.Equal(AttributionReason.NoRecordedEvent, r.Reason);
        Assert.Empty(r.Candidates);
        Assert.Equal(0, r.CandidateCount);
    }

    [Fact]
    public void Improvement_after_removed_startup_item_is_suspected()
    {
        var r = Run(c: Change(StepDirection.Improvement), e: [Inside(TimelineEventKind.StartupItemRemoved)]);
        Assert.Equal(CauseLabel.Suspected, r.Label);
        Assert.Equal(TimelineEventKind.StartupItemRemoved, Assert.Single(r.Candidates).Kind);
    }

    [Theory]
    [InlineData(TimelineEventKind.WindowsUpdateInstalled)]
    [InlineData(TimelineEventKind.WindowsUpdateFailed)]
    public void Defender_definition_updates_are_never_suspected(TimelineEventKind kind) =>
        Assert.Equal(CauseLabel.Unknown, Run(e: [Inside(kind, title: DefenderUpdate)]).Label);

    [Theory]
    [InlineData(TimelineEventKind.WindowsUpdateInstalled)]
    [InlineData(TimelineEventKind.WindowsUpdateFailed)]
    public void Servicing_relevant_updates_are_suspected(TimelineEventKind kind) =>
        Assert.Equal(CauseLabel.Suspected, Run(e: [Inside(kind, title: CumulativeUpdate)]).Label);

    [Fact]
    public void Defender_update_is_dropped_from_candidates_but_others_stay()
    {
        var r = Run(e: [Inside(TimelineEventKind.WindowsUpdateInstalled, 1, DefenderUpdate), Inside(TimelineEventKind.WindowsUpdateInstalled, 2, CumulativeUpdate)]);
        Assert.Equal(CumulativeUpdate, Assert.Single(r.Candidates).Title);
        Assert.Equal(1, r.CandidateCount);
    }

    [Theory]
    [InlineData(TimelineEventKind.AppCrash)]
    [InlineData(TimelineEventKind.BlueScreen)]
    [InlineData(TimelineEventKind.UnexpectedShutdown)]
    [InlineData(TimelineEventKind.OptimizationChange)]
    public void Non_cause_kinds_are_never_candidates(TimelineEventKind kind) =>
        Assert.Equal(CauseLabel.Unknown, Run(e: [Inside(kind)]).Label);

    [Theory]
    [InlineData(TimelineEventKind.SoftwareInstalled)]
    [InlineData(TimelineEventKind.SoftwareRemoved)]
    [InlineData(TimelineEventKind.DriverInstalled)]
    [InlineData(TimelineEventKind.StartupItemAdded)]
    [InlineData(TimelineEventKind.StartupItemRemoved)]
    [InlineData(TimelineEventKind.OsBuildChanged)]
    public void Cause_kinds_are_candidates(TimelineEventKind kind) =>
        Assert.Equal(CauseLabel.Suspected, Run(e: [Inside(kind)]).Label);

    [Fact]
    public void Events_after_the_first_boot_after_are_ignored() =>
        Assert.Equal(CauseLabel.Unknown, Run(e: [Ev(FirstAfter.AddMinutes(1), TimelineEventKind.SoftwareInstalled)]).Label);

    [Fact]
    public void Window_end_is_inclusive() =>
        Assert.Equal(CauseLabel.Suspected, Run(e: [Ev(FirstAfter, TimelineEventKind.SoftwareInstalled)]).Label);

    [Fact]
    public void Slack_before_the_last_before_boot_is_twelve_hours_inclusive()
    {
        Assert.Equal(CauseLabel.Suspected, Run(e: [Ev(LastBefore.AddHours(-12), TimelineEventKind.SoftwareInstalled)]).Label);
        Assert.Equal(CauseLabel.Unknown, Run(e: [Ev(LastBefore.AddHours(-12).AddSeconds(-1), TimelineEventKind.SoftwareInstalled)]).Label);
    }

    [Fact]
    public void Slack_is_configurable() =>
        Assert.Equal(CauseLabel.Unknown, Run(e: [Ev(LastBefore.AddMinutes(-1), TimelineEventKind.SoftwareInstalled)], o: new AttributionOptions { SlackBefore = TimeSpan.Zero }).Label);

    [Fact]
    public void Titles_pass_through_untouched()
    {
        const string title = "  Example App 1.0 (x64)  ";
        Assert.Same(title, Run(e: [Inside(TimelineEventKind.SoftwareInstalled, title: title)]).Candidates[0].Title);
    }

    [Fact]
    public void Inputs_are_not_mutated_and_result_is_deterministic()
    {
        var events = new List<TimelineEvent>
        {
            Inside(TimelineEventKind.SoftwareInstalled, 3, "C"), Inside(TimelineEventKind.DriverInstalled, 1, "A"), Inside(TimelineEventKind.SoftwareRemoved, 2, "B"),
        };
        var copy = events.ToList();
        var r1 = Run(e: events);
        var r2 = Run(e: events);
        Assert.Equal(copy, events);
        Assert.Equal(r1.Candidates, r2.Candidates);
        Assert.Equal(r1.Label, r2.Label);
    }

    // Property-style: Suspected never without a candidate; Confirmed never without a degradation event naming an item.
    [Fact]
    public void Invariants_hold_over_generated_inputs()
    {
        var rnd = new Random(20261129);
        var kinds = Enum.GetValues<TimelineEventKind>();
        string?[] names = [null, "", " ", "Example Service", "Other Service"];
        double?[] costs = [null, 0, -1, 250, 12000];
        string[] titles = ["Example App", CumulativeUpdate, DefenderUpdate];
        var confirmed = 0;
        var suspected = 0;
        var unknown = 0;
        for (var n = 0; n < 2000; n++)
        {
            var dir = rnd.Next(2) == 0 ? StepDirection.Degradation : StepDirection.Improvement;
            var events = Enumerable.Range(0, rnd.Next(0, 9))
                .Select(_ => Ev(LastBefore.AddHours(rnd.Next(-40, 40)), kinds[rnd.Next(kinds.Length)], titles[rnd.Next(titles.Length)])).ToList();
            DateTimeOffset[] candidateTimes = [LastBefore.AddHours(-1), LastBefore, LastBefore.AddSeconds(1), FirstAfter, FirstAfter.AddHours(1), NextAfter, NextAfter.AddSeconds(1)];
            var degs = Enumerable.Range(0, rnd.Next(0, 4))
                .Select(_ => new DegradationInfo(candidateTimes[rnd.Next(candidateTimes.Length)], names[rnd.Next(names.Length)], costs[rnd.Next(costs.Length)], rnd.Next(2) == 0)).ToList();
            var opts = new AttributionOptions { MaxCandidates = rnd.Next(1, 7) };
            var r = Attribution.Attribute(Change(dir), events, degs, opts);
            Assert.True(r.IsConsistent);
            switch (r.Label)
            {
                case CauseLabel.Suspected:
                    suspected++;
                    Assert.NotEmpty(r.Candidates);
                    Assert.InRange(r.Candidates.Count, 1, opts.MaxCandidates);
                    Assert.True(r.CandidateCount >= r.Candidates.Count);
                    Assert.Null(r.DegradationItem);
                    if (r.RelatedItem is not null) Assert.Equal(StepDirection.Degradation, dir);
                    break;
                case CauseLabel.Confirmed:
                    confirmed++;
                    Assert.Equal(StepDirection.Degradation, dir);
                    Assert.False(string.IsNullOrWhiteSpace(r.DegradationItem));
                    Assert.True(r.DegradationTimeCostMs > 0);
                    Assert.Contains(degs, d => d.ItemName == r.DegradationItem && d.TimeCostMs == r.DegradationTimeCostMs
                        && (d.BootTime == FirstAfter || d.BootTime == NextAfter));
                    Assert.True(r.DegradationTimeCostMs >= AttributionOptions.DefaultMinCostShareOfStep * Math.Abs(Change(dir).Delta) * 1000);
                    Assert.Null(r.RelatedItem);
                    Assert.Empty(r.Candidates);
                    break;
                default:
                    unknown++;
                    Assert.Empty(r.Candidates);
                    Assert.Equal(0, r.CandidateCount);
                    Assert.Null(r.DegradationItem);
                    break;
            }
        }
        Assert.True(confirmed > 0 && suspected > 0 && unknown > 0, $"generator coverage {confirmed}/{suspected}/{unknown}");
    }
}
