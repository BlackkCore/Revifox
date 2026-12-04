using System.Globalization;
using Revifox.App.Resources;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Timeline;

/// <summary>
/// One line of the timeline list: local time, text label of the kind (never colour alone), title, and for a step change the cause statement
/// ("Confirmed ...", "Suspected, not proven ...", "Cause unknown ..."), which always names its own label in words.
/// </summary>
public sealed record TimelineRow(string When, string Kind, string Title, string? Cause = null)
{
    public bool HasCause => Cause is not null;

    /// <summary>Plain text for the list item's automation name (the default record text would be read out).</summary>
    public override string ToString() => $"{When}, {Kind}, {Title}" + (Cause is null ? "" : $", {Cause}");
}

/// <summary>What the window shows, selected from the loaded state; the XAML only binds to this.</summary>
public sealed record TimelineScreen(TimelineViewModel ViewModel, bool DatabaseError)
{
    private bool Ready => !DatabaseError && ViewModel.State == TimelineState.Ready;

    /// <summary>The message for a state that has no chart; null only for <see cref="TimelineState.Ready"/>. Exhaustive on purpose: a new state fails the build.</summary>
    public static string? MessageFor(TimelineState state) => state switch
    {
        TimelineState.NoWatcherRunYet => Strings.NoWatcherRunYet,
        TimelineState.NeedsAdminRun => Strings.NeedsAdminRun,
        TimelineState.LogUnavailable => Strings.LogUnavailable,
        TimelineState.NotEnoughData => Strings.NotEnoughData,
        TimelineState.Ready => null,
        _ => throw new ArgumentOutOfRangeException(nameof(state), state, "Unhandled timeline state."),
    };

    public string? Message => DatabaseError ? Strings.DatabaseError : MessageFor(ViewModel.State);

    public bool HasMessage => Message is not null;

    /// <summary>
    /// Note about how the last watcher run went, shown next to a chart or message that may be stale. The boot-log notes are not shown when
    /// the message already says the same thing (NeedsAdminRun / LogUnavailable); the interrupted note always is (it is a different fact),
    /// and it wins over the boot-log notes. Nothing for no run yet / Ok / a database error.
    /// </summary>
    public string? LastRunBanner => DatabaseError ? null
        : BannerFor(ViewModel.LastRunHealth, messageSaysSo: ViewModel.State is TimelineState.NeedsAdminRun or TimelineState.LogUnavailable);

    /// <summary>The banner for a run health, null for none. Exhaustive on purpose: an unknown value throws.</summary>
    public static string? BannerFor(LastRunHealth health, bool messageSaysSo) => health switch
    {
        LastRunHealth.Interrupted => Strings.BannerInterrupted,
        LastRunHealth.BootLogDenied => messageSaysSo ? null : Strings.BannerBootLogDenied,
        LastRunHealth.BootLogUnavailable => messageSaysSo ? null : Strings.BannerBootLogUnavailable,
        LastRunHealth.NoRun or LastRunHealth.Ok => null,
        _ => throw new ArgumentOutOfRangeException(nameof(health), health, "Unhandled last-run health."),
    };

    public bool HasBanner => LastRunBanner is not null;

    public bool ShowChart => Ready;

    public string MedianLabel => ViewModel.MedianIsPreliminary ? Strings.MedianPreliminaryLabel : Strings.MedianLabel;

    public string? MedianText => Ready ? $"{MedianLabel}: {Seconds(ViewModel.MedianSeconds!.Value)}" : null;

    /// <summary>Text alternative for the chart (screen readers); the line labels carry the same facts.</summary>
    public string? ChartSummary
    {
        get
        {
            if (!Ready) return null;
            var seconds = ViewModel.Points.Select(p => p.Seconds).ToList();
            var median = Seconds(ViewModel.MedianSeconds!.Value);
            return seconds.Count == 1
                ? string.Format(CultureInfo.CurrentCulture, Strings.ChartSummaryOne, Seconds(seconds[0]), MedianLabel, median)
                : string.Format(CultureInfo.CurrentCulture, Strings.ChartSummaryMany, seconds.Count, Seconds(seconds.Min()), Seconds(seconds.Max()), MedianLabel, median);
        }
    }

    public IReadOnlyList<TimelineRow> Rows { get; } = DatabaseError ? [] : [.. ViewModel.Entries.Select(RowFor)];

    public bool HasRows => Rows.Count > 0;

    public string EventsFootnote => Strings.EventsFootnote;

    /// <summary>Whether the cause footnote applies (only when a step-change row is listed).</summary>
    public bool HasCauseFootnote => Rows.Any(r => r.HasCause);

    public string CauseFootnote => Strings.CauseFootnote;

    /// <summary>The row of a timeline entry. Exhaustive on purpose: a new entry kind throws.</summary>
    public static TimelineRow RowFor(TimelineEntry e)
    {
        var when = e.TimeUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
        switch (e.Kind)
        {
            case TimelineEntryKind.Event:
                return new(when, Strings.KindLabel(e.Event!.Kind), e.Event.Title);
            case TimelineEntryKind.Boot:
                var title = e.Boot!.TotalMs is { } ms ? Seconds(ms / 1000.0) : Strings.BootDurationUnknown;
                return new(when, Strings.KindBoot, e.Comparable ? title : string.Format(CultureInfo.CurrentCulture, Strings.BootNotComparable, title));
            case TimelineEntryKind.StepChange:
                var step = e.Step!;
                return new(when, step.Direction == StepDirection.Degradation ? Strings.StepSlower : Strings.StepFaster,
                    string.Format(CultureInfo.CurrentCulture, Strings.StepTitle, Seconds(step.BeforeMedian), Seconds(step.AfterMedian)), CauseText(e));
            case TimelineEntryKind.Finding:
                var f = e.Finding!;
                return new(when, Strings.FindingKindLabel(f.Kind),
                    string.Format(CultureInfo.CurrentCulture, Strings.FindingTitle, Strings.SeverityLabel(f.Severity), Strings.BasisLabel(f.Basis)));
            default:
                throw new ArgumentOutOfRangeException(nameof(e), e.Kind, "Unhandled timeline entry kind.");
        }
    }

    // The label is a word in the text; a suspect is never worded as a fact, and a missing/inconsistent attribution reads as unknown (TimelineEntry.Cause).
    private static string CauseText(TimelineEntry e)
    {
        var a = e.Attribution;
        var text = e.Cause switch
        {
            CauseLabel.Confirmed when a is { DegradationItem: { } item, DegradationTimeCostMs: { } cost } =>
                string.Format(CultureInfo.CurrentCulture, Strings.CauseConfirmed, item, Seconds(cost / 1000.0)),
            CauseLabel.Suspected when a is { Candidates.Count: > 0 } =>
                a.CandidateCount > 1
                    ? string.Format(CultureInfo.CurrentCulture, Strings.CauseSuspectedMore, a.Candidates[0].Title, a.CandidateCount - 1)
                    : string.Format(CultureInfo.CurrentCulture, Strings.CauseSuspected, a.Candidates[0].Title),
            _ => Strings.CauseUnknown,
        };
        // A Windows event too small to explain the step is mentioned, never worded as the cause.
        return e.Cause != CauseLabel.Confirmed && a is { RelatedItem: { } related, RelatedTimeCostMs: { } relatedCost }
            ? text + " " + string.Format(CultureInfo.CurrentCulture, Strings.CauseRelated, related, Seconds(relatedCost / 1000.0))
            : text;
    }

    public static string Seconds(double value) =>
        string.Format(CultureInfo.CurrentCulture, Strings.SecondsFormat, value.ToString("0.#", CultureInfo.CurrentCulture));
}
