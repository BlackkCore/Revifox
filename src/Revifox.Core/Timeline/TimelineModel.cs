namespace Revifox.Core;

/// <summary>Zero value first; also the tie-break order of entries that share a time (event, boot, then the step marker that boot caused, then findings).</summary>
public enum TimelineEntryKind { Event, Boot, StepChange, Finding }

/// <summary>
/// One line of the merged timeline. Only the fields of its <see cref="Kind"/> are set.
/// <see cref="Attribution"/> belongs to a step change and is always consistent (see <see cref="TimelineModel.Build"/>); read the label through <see cref="Cause"/>.
/// </summary>
/// <param name="Comparable">Boot only: whether the boot counts in the median series (full restart, measured, not right after an update).</param>
public sealed record TimelineEntry(
    DateTimeOffset TimeUtc,
    TimelineEntryKind Kind,
    TimelineEvent? Event = null,
    BootRecord? Boot = null,
    bool Comparable = false,
    StepChange? Step = null,
    AttributionResult? Attribution = null,
    Finding? Finding = null)
{
    /// <summary>The cause label of a step change; null for every other kind. A missing attribution reads as Unknown, never as anything stronger.</summary>
    public CauseLabel? Cause => Kind == TimelineEntryKind.StepChange ? Attribution?.Label ?? CauseLabel.Unknown : null;
}

/// <param name="Degradations">Windows degradation events (the only source of a Confirmed label); empty means none were available.</param>
/// <param name="Findings">Current findings; they have no time of their own and are placed at <paramref name="FindingsAsOfUtc"/> (omitted when that is null).</param>
public sealed record TimelineInput(
    IReadOnlyList<BootRecord> Boots,
    IReadOnlyList<TimelineEvent> Events,
    IReadOnlyList<DegradationInfo>? Degradations = null,
    IReadOnlyList<Finding>? Findings = null,
    DateTimeOffset? FindingsAsOfUtc = null);

/// <summary>
/// Timeline model v1 (spec section 4): boots, events, step-change markers and findings in one list, oldest first (deterministic: time, then kind, then a stable
/// key). Step changes are detected on the median series of comparable boots and attributed by <see cref="Attribution"/>: Confirmed only from a Windows
/// degradation event that names an item, Suspected from recorded events before the change (never a fact), otherwise Unknown. Nothing here upgrades a label.
/// </summary>
public static class TimelineModel
{
    public static IReadOnlyList<TimelineEntry> Build(TimelineInput input, StepChangeOptions? stepOptions = null, AttributionOptions? attributionOptions = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        var updateTimes = input.Events.Where(e => e.Kind == TimelineEventKind.WindowsUpdateInstalled && ServicingRelevance.IsRelevant(e)).Select(e => e.TimeUtc).ToArray();
        var comparable = BootSelector.SelectComparable(input.Boots, updateTimes);
        var comparableTimes = comparable.Select(b => b.BootTimeUtc).ToHashSet();

        var list = new List<TimelineEntry>();
        foreach (var e in input.Events) list.Add(new(e.TimeUtc, TimelineEntryKind.Event, Event: e));
        foreach (var b in input.Boots) list.Add(new(b.BootTimeUtc, TimelineEntryKind.Boot, Boot: b, Comparable: comparableTimes.Contains(b.BootTimeUtc)));

        var series = comparable.Select(b => (b.BootTimeUtc, b.TotalMs!.Value / 1000.0)).ToArray();
        var comparableSecondsByTime = new Dictionary<DateTimeOffset, double>();
        foreach (var b in comparable) comparableSecondsByTime[b.BootTimeUtc] = b.TotalMs!.Value / 1000.0;
        foreach (var step in StepChangeDetector.Detect(series, stepOptions ?? new StepChangeOptions()))
        {
            // Only comparable boots from the post-split comparison whose measured duration actually reflects the slowdown
            // (excluding servicing boots, Fast Startup/unknown boots, and any fast boot if the split landed one boot early).
            var slowComparable = new HashSet<DateTimeOffset>();
            if (comparableSecondsByTime.TryGetValue(step.Time, out var firstSec) && firstSec > step.BeforeMedian)
                slowComparable.Add(step.Time);
            if (comparableSecondsByTime.TryGetValue(step.NextAfterTime, out var nextSec) && nextSec > step.BeforeMedian)
                slowComparable.Add(step.NextAfterTime);
            var a = Attribution.Attribute(step, input.Events, input.Degradations ?? [], attributionOptions ?? new AttributionOptions(), slowComparable);
            list.Add(new(step.Time, TimelineEntryKind.StepChange, Step: step, Attribution: a.IsConsistent ? a : null));
        }

        // The step finding is the same fact as the marker above, so it is not repeated; suppressed ("Keep as is") findings are the user's choice to hide.
        if (input.FindingsAsOfUtc is { } asOf)
            foreach (var f in input.Findings ?? [])
                if (f.Kind != FindingKind.StepChange && !f.Suppressed) list.Add(new(asOf, TimelineEntryKind.Finding, Finding: f));

        return list.OrderBy(e => e.TimeUtc).ThenBy(e => e.Kind).ThenBy(Key, StringComparer.Ordinal).ToArray();
    }

    private static string Key(TimelineEntry e) => e.Kind switch
    {
        TimelineEntryKind.Event => ((int)e.Event!.Kind).ToString("D3", System.Globalization.CultureInfo.InvariantCulture) + e.Event.Title,
        TimelineEntryKind.Finding => e.Finding!.Id,
        _ => "",
    };
}
