namespace Revifox.Core;

// Zero value is the safe one: default(CauseLabel) must never read as Confirmed.
public enum CauseLabel { Unknown, Suspected, Confirmed }

/// <summary>Why a label was given (evidence key, no UI prose).</summary>
// Zero value is the "no explanation" one, for the same reason as CauseLabel.
public enum AttributionReason { NoRecordedEvent, RecordedEventsBeforeChange, DegradationEventNamesItem }

/// <summary>Plain-data form of a Windows boot-degradation event (Diagnostics-Performance 101-110). <see cref="BootTime"/> is the boot it describes.</summary>
/// <remarks>
/// <see cref="BootTime"/> must be on the same basis as <c>BootRecord.BootTimeUtc</c>, which is the TimeCreated of the boot's Diagnostics-Performance event 100
/// (not the boot start). A degradation event's own TimeCreated can be a little later than that, which would fall outside the confirmation window
/// (no tolerance is applied), so <c>DegradationEventReader</c> snaps it to the event 100 of the same boot.
/// </remarks>
public sealed record DegradationInfo(DateTimeOffset BootTime, string? ItemName, double? TimeCostMs, bool IsRootCauseIdentified);

public sealed record AttributionOptions
{
    // v0 assumption: an event up to 12 h before the last "before" boot (e.g. an update staged then, applied by that reboot) may still explain the change.
    public static readonly TimeSpan DefaultSlackBefore = TimeSpan.FromHours(12);
    // v0 assumption: five candidates is as many as a reader can weigh; the total is still reported.
    public const int DefaultMaxCandidates = 5;

    public TimeSpan SlackBefore { get; init; } = DefaultSlackBefore;
    public int MaxCandidates { get; init; } = DefaultMaxCandidates;

    // v0 assumption: a Windows degradation event may confirm a step change only when its time cost is at least half of the step (Windows logs small, routine
    // slow-downs on ordinary boots; those cannot explain a step many times their size). Below this the event is only listed as related.
    public const double DefaultMinCostShareOfStep = 0.5;

    public double MinCostShareOfStep { get; init; } = DefaultMinCostShareOfStep;
}

/// <summary>
/// <see cref="CauseLabel.Confirmed"/> only with <see cref="DegradationItem"/>/<see cref="DegradationTimeCostMs"/> set (the cost is Windows' own figure and need not equal the step delta);
/// <see cref="CauseLabel.Suspected"/> only with at least one entry in <see cref="Candidates"/> (nearest first, capped; <see cref="CandidateCount"/> is the uncapped total).
/// <see cref="RelatedItem"/>/<see cref="RelatedTimeCostMs"/>: a Windows degradation event after the change that was too small to explain it; it never changes the label and is
/// shown as "related, does not explain the full slowdown" (only on Suspected/Unknown).
/// <c>Confirmed</c> with a null item or <c>Suspected</c> with empty candidates are invalid combinations; only <see cref="Attribution.Attribute"/> produces results,
/// and <see cref="IsConsistent"/> makes that invariant checkable.
/// </summary>
public sealed record AttributionResult(
    CauseLabel Label, AttributionReason Reason, string? DegradationItem, double? DegradationTimeCostMs,
    IReadOnlyList<TimelineEvent> Candidates, int CandidateCount, string? RelatedItem = null, double? RelatedTimeCostMs = null)
{
    private bool RelatedOk => (RelatedItem is null && RelatedTimeCostMs is null)
        || (!string.IsNullOrWhiteSpace(RelatedItem) && RelatedTimeCostMs is { } c && double.IsFinite(c) && c > 0);

    /// <summary>True when the label, reason and payload agree (see the type summary).</summary>
    public bool IsConsistent => Label switch
    {
        CauseLabel.Confirmed => Reason == AttributionReason.DegradationEventNamesItem && !string.IsNullOrWhiteSpace(DegradationItem)
            && DegradationTimeCostMs is { } c && double.IsFinite(c) && c > 0 && Candidates is not { Count: > 0 } && RelatedItem is null && RelatedTimeCostMs is null,
        CauseLabel.Suspected => Reason == AttributionReason.RecordedEventsBeforeChange && Candidates is { Count: > 0 }
            && CandidateCount >= Candidates.Count && DegradationItem is null && RelatedOk,
        _ => Reason == AttributionReason.NoRecordedEvent && DegradationItem is null && Candidates is not { Count: > 0 } && CandidateCount == 0 && RelatedOk,
    };
}
