namespace Revifox.Core;

/// <summary>
/// Honest cause attribution (spec §4). Confirmed = Windows' own degradation event names an item and its time cost on a comparable SLOW boot
/// actually included in the comparison (<see cref="StepChange.Time"/> or <see cref="StepChange.NextAfterTime"/>, excluding servicing boots and all
/// other non-comparable boots; exact boot-start timestamp match, never a permissive interval between boots), of a <em>degradation</em> step
/// (it cannot explain an improvement), and the cost is at least <see cref="AttributionOptions.MinCostShareOfStep"/> of the step
/// (a routine 0.6 s event cannot explain a 15 s step); no A/B confirmation exists in v1. A smaller event on an associated comparable slow boot is
/// reported as related only (<see cref="AttributionResult.RelatedItem"/>), never as the cause. When reliable association cannot be established,
/// attribution downgrades to Suspected (recorded events in [LastBeforeTime - slack, Time], listed with evidence, never a fact) or Unknown.
/// <c>IsRootCauseIdentified</c> is not required: the rule is "names an item with a cost".
/// </summary>
public static class Attribution
{
    public static AttributionResult Attribute(
        StepChange change,
        IReadOnlyList<TimelineEvent> events,
        IReadOnlyList<DegradationInfo> degradationEvents,
        AttributionOptions options,
        IReadOnlySet<DateTimeOffset>? comparableSlowBootTimes = null)
    {
        DegradationInfo? related = null; // set only when an event on an associated comparable slow boot was too small to confirm
        if (change.Direction == StepDirection.Degradation)
        {
            // BootTime and the change times share the exact Event-100 boot-start basis (see DegradationEventReader.SnapToBoot);
            // require exact association with a comparable slow boot from the comparison, never a permissive interval that could match
            // servicing boots, Fast Startup resumes, or unsnapped events. The step Delta is in seconds, costs are in ms.
            related = degradationEvents
                .Where(d => !string.IsNullOrWhiteSpace(d.ItemName) && d.TimeCostMs is { } c && double.IsFinite(c) && c > 0
                            && IsAssociatedComparableSlowBoot(d.BootTime, change, comparableSlowBootTimes))
                .OrderByDescending(d => d.TimeCostMs).ThenBy(d => d.BootTime).ThenBy(d => d.ItemName, StringComparer.Ordinal)
                .FirstOrDefault();
            if (related is not null && related.TimeCostMs >= options.MinCostShareOfStep * Math.Abs(change.Delta) * 1000)
                return new(CauseLabel.Confirmed, AttributionReason.DegradationEventNamesItem, related.ItemName, related.TimeCostMs, [], 0);
        }

        // Deliberately one-sided: events after the first slow boot cannot have caused it; a date-only software install timestamp
        // may sit outside the window by a time-zone offset, which the slack absorbs on the early side only.
        var start = change.LastBeforeTime - options.SlackBefore;
        var candidates = events
            .Where(e => IsCandidateKind(e) && e.TimeUtc >= start && e.TimeUtc <= change.Time)
            .OrderBy(e => change.Time - e.TimeUtc).ThenBy(e => e.Kind).ThenBy(e => e.Title, StringComparer.Ordinal)
            .ToArray();
        return candidates.Length == 0
            ? new(CauseLabel.Unknown, AttributionReason.NoRecordedEvent, null, null, [], 0, related?.ItemName, related?.TimeCostMs)
            : new(CauseLabel.Suspected, AttributionReason.RecordedEventsBeforeChange, null, null,
                candidates.Take(Math.Max(1, options.MaxCandidates) /* <= 0 is coerced to 1 */).ToArray(), candidates.Length, related?.ItemName, related?.TimeCostMs);
    }

    private static bool IsAssociatedComparableSlowBoot(DateTimeOffset bootTime, StepChange change, IReadOnlySet<DateTimeOffset>? comparableSlowBootTimes)
    {
        if (bootTime != change.Time && bootTime != change.NextAfterTime) return false;
        return comparableSlowBootTimes is null || comparableSlowBootTimes.Contains(bootTime);
    }

    private static bool IsCandidateKind(TimelineEvent e) => e.Kind switch
    {
        TimelineEventKind.WindowsUpdateInstalled or TimelineEventKind.WindowsUpdateFailed => ServicingRelevance.IsRelevant(e),
        TimelineEventKind.SoftwareInstalled or TimelineEventKind.SoftwareRemoved or TimelineEventKind.DriverInstalled
            or TimelineEventKind.StartupItemAdded or TimelineEventKind.StartupItemRemoved or TimelineEventKind.OsBuildChanged => true,
        _ => false,
    };
}
