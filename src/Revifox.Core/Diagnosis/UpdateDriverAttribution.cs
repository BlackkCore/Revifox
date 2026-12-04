namespace Revifox.Core;

/// <summary>
/// "Slower since X". <see cref="Kind"/> is the recorded event's kind (Windows update or driver install) for a Suspected line, and null for a Confirmed one,
/// where <see cref="Title"/> is the item Windows' own degradation event named. <see cref="AtUtc"/> is the event time, or the step time when Confirmed.
/// </summary>
public sealed record AttributionFact(DateTimeOffset AtUtc, TimelineEventKind? Kind, string Title, CauseLabel Label);

/// <summary>Update and driver causes of boot slow-downs, from the existing timeline model: no new rules, no label stronger than <see cref="Attribution"/> gives.</summary>
public static class UpdateDriverAttribution
{
    /// <summary>Candidates listed per slow-down.</summary>
    public const int MaxPerStep = 5;

    /// <summary>
    /// Degradation steps only (an improvement has no "since X"). Confirmed lines come only from a Windows degradation event; Suspected lines list installed
    /// servicing-relevant Windows updates and driver installs in the attribution window, nearest the step first. Unknown steps yield nothing. Newest first.
    /// </summary>
    public static IReadOnlyList<AttributionFact> Build(
        IReadOnlyList<BootRecord> boots, IReadOnlyList<TimelineEvent> events, IReadOnlyList<DegradationInfo> degradations)
    {
        // Uncapped candidates, so software installs near the step cannot crowd the updates and drivers out before they are filtered.
        var entries = TimelineModel.Build(new TimelineInput(boots, events, degradations), attributionOptions: new AttributionOptions { MaxCandidates = int.MaxValue });
        var facts = new List<AttributionFact>();
        foreach (var e in entries)
        {
            if (e is not { Kind: TimelineEntryKind.StepChange, Step.Direction: StepDirection.Degradation, Attribution: { } a }) continue;
            if (a.Label == CauseLabel.Confirmed)
                facts.Add(new AttributionFact(e.Step.Time, null, a.DegradationItem!, CauseLabel.Confirmed));
            else if (a.Label == CauseLabel.Suspected)
                facts.AddRange(a.Candidates
                    .Where(c => c.Kind is TimelineEventKind.WindowsUpdateInstalled or TimelineEventKind.DriverInstalled)
                    .Take(MaxPerStep).Select(c => new AttributionFact(c.TimeUtc, c.Kind, c.Title, CauseLabel.Suspected)));
        }
        return facts.OrderByDescending(f => f.AtUtc).ThenBy(f => f.Title, StringComparer.Ordinal).ToList();
    }
}
