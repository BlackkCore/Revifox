using System.Globalization;
using Revifox.App.Resources;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Tests.Timeline;

/// <summary>The merged timeline in the App: ordering, text labels for every kind and cause, and "a suspect is never worded as a fact".</summary>
public class TimelineRowsTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);

    private static BootRecord Cold(int day, int totalMs) => new(T0.AddDays(day), BootType.Cold, totalMs, null, null, null);

    // Day 0-4 at 20 s, day 5-9 at 40 s: one degradation step at day 5.
    private static FakeReader Stepped(params TimelineEvent[] events) => new()
    {
        LastRun = new RunRecord(T0, SourceStatus.Ok, 10, 10),
        Boots = [.. Enumerable.Range(0, 10).Select(i => Cold(i, i < 5 ? 20_000 : 40_000))],
        Events = events,
    };

    private static TimelineScreen Screen(FakeReader reader, IReadOnlyList<Finding>? findings = null, DateTimeOffset? asOf = null, IReadOnlyList<DegradationInfo>? degradations = null)
    {
        var vm = new TimelineViewModel(reader, findings, asOf, degradations);
        vm.Load();
        return new TimelineScreen(vm, DatabaseError: false);
    }

    private static TimelineRow StepRow(TimelineScreen s) => Assert.Single(s.Rows, r => r.HasCause);

    [Fact]
    public void Rows_AreOneListNewestFirst_StepMarkerAboveItsBoot()
    {
        var s = Screen(Stepped(new TimelineEvent(T0.AddDays(2), TimelineEventKind.AppCrash, "Example crashed", null)));

        Assert.Equal(10 + 1 + 1, s.Rows.Count);                                 // boots + event + one step marker
        Assert.Equal(Strings.KindBoot, s.Rows[0].Kind);                         // newest first
        var i = s.Rows.ToList().FindIndex(r => r.HasCause);
        Assert.Equal(Strings.KindBoot, s.Rows[i + 1].Kind);                     // the boot that started the step
        Assert.Contains(s.Rows, r => r.Kind == Strings.KindLabel(TimelineEventKind.AppCrash) && r.Title == "Example crashed");
    }

    [Fact]
    public void Step_Suspected_IsWordedAsSuspectedNotProven_NeverAsAFact()
    {
        var s = Screen(Stepped(new TimelineEvent(T0.AddDays(4).AddHours(4), TimelineEventKind.SoftwareInstalled, "Example Tool 1.0", null)));
        var row = StepRow(s);

        Assert.Equal(Strings.StepSlower, row.Kind);
        Assert.Equal(string.Format(CultureInfo.CurrentCulture, Strings.CauseSuspected, "Example Tool 1.0"), row.Cause);
        Assert.StartsWith("Suspected", row.Cause);
        Assert.DoesNotContain("Confirmed", row.Cause);
        Assert.True(s.HasCauseFootnote);
    }

    [Fact]
    public void Step_SeveralSuspects_SaysHowManyMore()
    {
        var s = Screen(Stepped(
            new TimelineEvent(T0.AddDays(4).AddHours(2), TimelineEventKind.SoftwareInstalled, "Example A", null),
            new TimelineEvent(T0.AddDays(4).AddHours(4), TimelineEventKind.DriverInstalled, "Example B", null)));
        Assert.Equal(string.Format(CultureInfo.CurrentCulture, Strings.CauseSuspectedMore, "Example B", 1), StepRow(s).Cause);
    }

    [Fact]
    public void Step_WithNoEvent_SaysCauseUnknown()
    {
        var row = StepRow(Screen(Stepped()));
        Assert.Equal(Strings.CauseUnknown, row.Cause);
        Assert.StartsWith("Cause unknown", row.Cause);
    }

    [Fact]
    public void Step_WithAWindowsDegradationEvent_IsConfirmedWithItemAndCost()
    {
        var s = Screen(Stepped(), degradations: [new DegradationInfo(T0.AddDays(5), "Example Service", 12_500, false)]);
        var row = StepRow(s);
        Assert.Equal(string.Format(CultureInfo.CurrentCulture, Strings.CauseConfirmed, "Example Service", TimelineScreen.Seconds(12.5)), row.Cause);
        Assert.StartsWith("Confirmed by Windows", row.Cause);
    }

    [Fact]
    public void Step_WithATinyWindowsDegradationEvent_IsNotConfirmed_AndTheEventIsOnlyMentionedAsRelated()
    {
        // 20 s -> 40 s step; Windows logged a 0.6 s slowdown of one item on the first slow boot.
        var s = Screen(Stepped(), degradations: [new DegradationInfo(T0.AddDays(5), "Example Sync Client", 600, false)]);
        var row = StepRow(s);
        Assert.StartsWith("Cause unknown", row.Cause);
        Assert.DoesNotContain("Confirmed", row.Cause);
        Assert.EndsWith(string.Format(CultureInfo.CurrentCulture, Strings.CauseRelated, "Example Sync Client", TimelineScreen.Seconds(0.6)), row.Cause);
        Assert.Contains("does not explain the full slowdown", row.Cause);
    }

    [Fact]
    public void WithoutAnyDegradationEvent_NoRowIsEverWordedAsConfirmed()
    {
        var s = Screen(Stepped(new TimelineEvent(T0.AddDays(4).AddHours(4), TimelineEventKind.SoftwareInstalled, "Example Tool 1.0", null)));
        Assert.DoesNotContain(s.Rows, r => (r.Cause ?? "").Contains("Confirmed", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ImprovementStep_IsLabelledFaster()
    {
        var reader = Stepped();
        reader.Boots = [.. Enumerable.Range(0, 10).Select(i => Cold(i, i < 5 ? 40_000 : 20_000))];
        Assert.Equal(Strings.StepFaster, StepRow(Screen(reader)).Kind);
    }

    [Fact]
    public void BootRows_ShowSecondsOrWhyTheyDoNotCount()
    {
        var reader = new FakeReader
        {
            LastRun = new RunRecord(T0, SourceStatus.Ok, 2, 2),
            Boots = [Cold(0, 27_400), new BootRecord(T0.AddDays(1), BootType.Unknown, null, null, null, null)],
        };
        var rows = Screen(reader).Rows;
        Assert.Equal(string.Format(CultureInfo.CurrentCulture, Strings.BootNotComparable, Strings.BootDurationUnknown), rows[0].Title);
        Assert.Equal(TimelineScreen.Seconds(27.4), rows[1].Title);
    }

    [Fact]
    public void Findings_AreRows_WithKindSeverityAndBasisAsText()
    {
        var finding = new Finding("storage.freespace.low", FindingKind.FreeSpace, FindingSeverity.Warning, EvidenceBasis.Measured, [], [], "Storage",
            FindingActionability.DiagnosisOnly, null, false);
        var s = Screen(new FakeReader { LastRun = new RunRecord(T0, SourceStatus.Ok, 0, 0) }, [finding], T0.AddDays(3));
        var row = Assert.Single(s.Rows);
        Assert.Equal(Strings.FindingKindLabel(FindingKind.FreeSpace), row.Kind);
        Assert.Equal("Warning (measured)", row.Title);
        Assert.False(s.HasCauseFootnote);
    }

    [Fact]
    public void Text_EveryEnumValueRowsCanShow_HasADistinctNonEmptyLabel()
    {
        void Distinct(IEnumerable<string> labels)
        {
            var l = labels.ToList();
            Assert.All(l, x => Assert.False(string.IsNullOrWhiteSpace(x)));
            Assert.Equal(l.Count, l.Distinct().Count());
        }
        Distinct(Enum.GetValues<FindingKind>().Select(Strings.FindingKindLabel));
        Distinct(Enum.GetValues<FindingSeverity>().Select(Strings.SeverityLabel));
        Distinct(Enum.GetValues<EvidenceBasis>().Select(Strings.BasisLabel));
        Distinct([Strings.CauseConfirmed, Strings.CauseSuspected, Strings.CauseSuspectedMore, Strings.CauseUnknown]);
    }

    [Fact]
    public void Row_ToString_IncludesTheCauseForAutomation()
    {
        Assert.Equal("a, b, c, Suspected, not proven: x", new TimelineRow("a", "b", "c", "Suspected, not proven: x").ToString());
        Assert.Equal("a, b, c", new TimelineRow("a", "b", "c").ToString());
    }

    [Fact]
    public void Entries_AreCappedAtTheNewest()
    {
        var reader = new FakeReader
        {
            LastRun = new RunRecord(T0, SourceStatus.Ok, 0, 0),
            Events = [.. Enumerable.Range(0, TimelineViewModel.MaxListedEntries + 5).Select(i => new TimelineEvent(T0.AddHours(i), TimelineEventKind.AppCrash, "App " + i, null))],
        };
        var vm = new TimelineViewModel(reader);
        vm.Load();
        Assert.Equal(TimelineViewModel.MaxListedEntries, vm.Entries.Count);
        Assert.Equal("App " + (TimelineViewModel.MaxListedEntries + 4), vm.Entries[0].Event!.Title);
    }
}
