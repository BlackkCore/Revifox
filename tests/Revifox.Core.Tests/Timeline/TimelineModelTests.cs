using Revifox.Core;

namespace Revifox.Core.Tests;

public class TimelineModelTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);

    private static BootRecord Cold(int day, int totalMs) => new(T0.AddDays(day), BootType.Cold, totalMs, null, null, null);

    // Ten comparable boots: five at 20 s, then five at 40 s. The step is at day 5 (last fast boot: day 4).
    private static BootRecord[] StepBoots(int fast = 20_000, int slow = 40_000) =>
        [.. Enumerable.Range(0, 10).Select(i => Cold(i, i < 5 ? fast : slow))];

    private static TimelineEvent Ev(TimelineEventKind k, string title, DateTimeOffset t) => new(t, k, title, null);

    private static Finding F(string id, FindingKind kind = FindingKind.FreeSpace, bool suppressed = false) =>
        new(id, kind, FindingSeverity.Notice, EvidenceBasis.Measured, [], [], null, FindingActionability.DiagnosisOnly, null, suppressed);

    private static TimelineEntry StepEntry(TimelineInput i) => Assert.Single(TimelineModel.Build(i), e => e.Kind == TimelineEntryKind.StepChange);

    [Fact]
    public void Build_MergesEverything_OldestFirst_AndIsIndependentOfInputOrder()
    {
        var events = new[]
        {
            Ev(TimelineEventKind.AppCrash, "B crashed", T0.AddDays(3)),
            Ev(TimelineEventKind.SoftwareInstalled, "A installed", T0.AddDays(1)),
        };
        var boots = new[] { Cold(2, 25_000), Cold(0, 26_000) };
        var asOf = T0.AddDays(10);
        var a = TimelineModel.Build(new(boots, events, null, [F("storage.freespace.low")], asOf));
        var b = TimelineModel.Build(new([.. boots.Reverse()], [.. events.Reverse()], null, [F("storage.freespace.low")], asOf));

        Assert.Equal(a, b);
        Assert.Equal([TimelineEntryKind.Boot, TimelineEntryKind.Event, TimelineEntryKind.Boot, TimelineEntryKind.Event, TimelineEntryKind.Finding], a.Select(e => e.Kind));
        Assert.Equal(a.OrderBy(e => e.TimeUtc).Select(e => e.TimeUtc), a.Select(e => e.TimeUtc));
    }

    [Fact]
    public void Build_Boots_AreFlaggedComparableOnlyWhenTheyCountInTheMedian()
    {
        var boots = new[]
        {
            Cold(0, 20_000),
            new BootRecord(T0.AddDays(1), BootType.Unknown, 20_000, null, null, null),
            Cold(2, 20_000),                                   // right after a relevant update -> not comparable
        };
        var update = Ev(TimelineEventKind.WindowsUpdateInstalled, "2026-11 Cumulative Update for Windows 11 (KB5000000)", T0.AddDays(2).AddMinutes(-30));
        var entries = TimelineModel.Build(new(boots, [update]));
        Assert.Equal([true, false, false], entries.Where(e => e.Kind == TimelineEntryKind.Boot).Select(e => e.Comparable));
    }

    [Fact]
    public void Step_WithAnEventJustBefore_IsSuspected_NeverConfirmed_AndListsTheEvent()
    {
        var install = Ev(TimelineEventKind.SoftwareInstalled, "Example Tool 1.0", T0.AddDays(4).AddHours(4));
        var step = StepEntry(new(StepBoots(), [install]));

        Assert.Equal(T0.AddDays(5), step.TimeUtc);
        Assert.Equal(CauseLabel.Suspected, step.Cause);
        Assert.Equal(StepDirection.Degradation, step.Step!.Direction);
        Assert.Equal([install], step.Attribution!.Candidates);
        Assert.Null(step.Attribution.DegradationItem);
    }

    [Fact]
    public void Step_WithADegradationEventNamingAnItem_IsConfirmed_WithWindowsOwnItemAndCost()
    {
        var degradation = new DegradationInfo(T0.AddDays(5), "Example Service", 12_000, false);
        var step = StepEntry(new(StepBoots(), [], [degradation]));

        Assert.Equal(CauseLabel.Confirmed, step.Cause);
        Assert.Equal("Example Service", step.Attribution!.DegradationItem);
        Assert.Equal(12_000, step.Attribution.DegradationTimeCostMs);
    }

    [Fact]
    public void Step_WithNoRecordedEvent_IsUnknown()
    {
        var step = StepEntry(new(StepBoots(), []));
        Assert.Equal(CauseLabel.Unknown, step.Cause);
        Assert.True(step.Attribution!.IsConsistent);
    }

    [Fact]
    public void Step_ADegradationEventAloneCannotExplainAnImprovement()
    {
        var boots = StepBoots(fast: 40_000, slow: 20_000); // boot time dropped
        var step = StepEntry(new(boots, [], [new DegradationInfo(T0.AddDays(5), "Example Service", 12_000, false)]));
        Assert.Equal(StepDirection.Improvement, step.Step!.Direction);
        Assert.NotEqual(CauseLabel.Confirmed, step.Cause);
    }

    [Fact]
    public void Step_DegradationEventOfAnotherBoot_DoesNotConfirm()
    {
        var step = StepEntry(new(StepBoots(), [], [new DegradationInfo(T0.AddDays(8), "Example Service", 12_000, false)]));
        Assert.NotEqual(CauseLabel.Confirmed, step.Cause);
    }

    [Fact]
    public void Step_EntryIsPlacedRightAfterTheBootThatStartedIt()
    {
        var entries = TimelineModel.Build(new(StepBoots(), []));
        var i = entries.ToList().FindIndex(e => e.Kind == TimelineEntryKind.StepChange);
        Assert.Equal(TimelineEntryKind.Boot, entries[i - 1].Kind);
        Assert.Equal(entries[i].TimeUtc, entries[i - 1].TimeUtc);
    }

    [Fact]
    public void NoLabelCanBeConfirmed_WithoutADegradationEvent()
    {
        var rnd = new Random(7);
        for (var run = 0; run < 50; run++)
        {
            var boots = Enumerable.Range(0, 14).Select(i => Cold(i, 18_000 + rnd.Next(0, 3000) + (i >= 7 ? rnd.Next(0, 25_000) : 0))).ToArray();
            var events = Enumerable.Range(0, rnd.Next(0, 6)).Select(_ => Ev((TimelineEventKind)rnd.Next(0, 5), "Example " + rnd.Next(100), T0.AddHours(rnd.Next(0, 14 * 24)))).ToArray();
            Assert.DoesNotContain(TimelineModel.Build(new(boots, events)), e => e.Cause == CauseLabel.Confirmed);
        }
    }

    [Fact]
    public void Cause_IsNullForEverythingExceptStepChanges()
    {
        var entries = TimelineModel.Build(new(StepBoots(), [Ev(TimelineEventKind.AppCrash, "X crashed", T0.AddDays(1))], null, [F("a")], T0.AddDays(11)));
        Assert.All(entries.Where(e => e.Kind != TimelineEntryKind.StepChange), e => Assert.Null(e.Cause));
        Assert.NotNull(entries.Single(e => e.Kind == TimelineEntryKind.StepChange).Cause);
    }

    [Fact]
    public void Findings_ArePlacedAtTheAsOfTime_NotRepeatedAsStepFindings_AndSuppressedOnesAreLeftOut()
    {
        var asOf = T0.AddDays(11);
        var findings = new[] { F("storage.freespace.low"), F("timeline.step.change", FindingKind.StepChange), F("memory.pressure.high", FindingKind.MemoryPressure, suppressed: true) };
        var entries = TimelineModel.Build(new(StepBoots(), [], null, findings, asOf));
        var f = Assert.Single(entries, e => e.Kind == TimelineEntryKind.Finding);
        Assert.Equal("storage.freespace.low", f.Finding!.Id);
        Assert.Equal(asOf, f.TimeUtc);
        Assert.Equal(TimelineEntryKind.Finding, entries[^1].Kind);
    }

    [Fact]
    public void Findings_WithoutAnAsOfTime_AreNotInvented()
    {
        Assert.DoesNotContain(TimelineModel.Build(new([], [], null, [F("a")], null)), e => e.Kind == TimelineEntryKind.Finding);
    }

    [Fact]
    public void Empty_GivesAnEmptyTimeline()
    {
        Assert.Empty(TimelineModel.Build(new([], [])));
    }
}
