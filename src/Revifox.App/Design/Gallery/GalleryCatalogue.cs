using System.Globalization;
using Revifox.App.Resources;
using Revifox.Core;

namespace Revifox.App.Design.Gallery;

public sealed record ChipGroup(string Title, IReadOnlyList<ChipSpec> Chips);

public sealed record CatalogueState(IReadOnlyList<ChipGroup> Chips, IReadOnlyList<ComparisonView> Comparisons, IReadOnlyList<FindingView> Findings);

/// <summary>Every chip, comparison and finding variant the design system has, built from the enums themselves so a new enum value cannot be forgotten.</summary>
public static class GalleryCatalogue
{
    private static string S(string key, CultureInfo c, params object[] args) => string.Format(c, Strings.Get(key), args);

    public static CatalogueState Create(CultureInfo? culture = null)
    {
        var c = culture ?? CultureInfo.CurrentUICulture;
        string N(double v) => v.ToString("0", c);
        var chips = new List<ChipGroup>
        {
            new(Strings.Get("GroupEvidence"), [.. Enum.GetValues<EvidenceBasis>().Select(Present.Evidence), Present.NotMeasured()]),
            new(Strings.Get("GroupSeverity"), [.. Enum.GetValues<FindingSeverity>().Select(Present.Severity)]),
            new(Strings.Get("GroupActionability"),
                [Present.Actionability(FindingActionability.DiagnosisOnly), Present.Actionability(FindingActionability.HardwareAdvice),
                 Present.Actionability(FindingActionability.Actionable, ActionTier.Safe), Present.Actionability(FindingActionability.Actionable, ActionTier.NeedsOk)]),
            new(Strings.Get("GroupConfidence"), [.. Enum.GetValues<ComparisonConfidence>().Select(Present.Confidence), Present.LimitedBaseline()]),
            new(Strings.Get("GroupCause"), [.. Enum.GetValues<CauseLabel>().Select(Present.Cause)]),
            new(Strings.Get("GroupReversibility"), [.. Enum.GetValues<ReversibilityClass>().Select(r => Present.Reversibility(r))]),
            new(Strings.Get("GroupOutcome"), [.. Enum.GetValues<ComparisonOutcome>().Select(o => Present.Outcome(o))]),
        };
        var comparisons = new List<ComparisonView>
        {
            new(Strings.Get("TileBoot"), Strings.Get("LabelBefore"), S("SecondsFormat2", c, N(41)), Strings.Get("LabelAfter"), S("SecondsFormat2", c, N(28)),
                S("DeltaFaster", c, N(13)), Present.Outcome(ComparisonOutcome.Improved), Present.Confidence(ComparisonConfidence.Confirmed), Present.Evidence(EvidenceBasis.Measured), null),
            new(Strings.Get("TileBoot"), Strings.Get("LabelBefore"), S("SecondsFormat2", c, N(41)), Strings.Get("LabelAfter"), S("SecondsFormat2", c, N(30)),
                S("DeltaFaster", c, N(11)), Present.Outcome(ComparisonOutcome.Improved), Present.Confidence(ComparisonConfidence.Preliminary), Present.Evidence(EvidenceBasis.Measured),
                Strings.Get("NotePreliminary")),
            new(Strings.Get("TileStartup"), Strings.Get("LabelBefore"), S("ItemsFormat", c, 23), Strings.Get("LabelAfter"), S("ItemsFormat", c, 14),
                S("DeltaFewer", c, 9), Present.Outcome(ComparisonOutcome.Improved), Present.LimitedBaseline(), Present.Evidence(EvidenceBasis.ObservedCount), Strings.Get("NoteLimitedBaseline")),
            new(Strings.Get("TileLatency"), Strings.Get("LabelBefore"), S("MsFormat", c, N(5)), Strings.Get("LabelAfter"), Strings.Get("ValueNotMeasured"),
                Strings.Get("DeltaUnknown"), Present.Outcome(ComparisonOutcome.NotEnoughData), Present.Confidence(ComparisonConfidence.Preliminary), Present.Evidence(EvidenceBasis.Measured),
                Strings.Get("NoteNotEnoughData")),
        };
        var findings = new List<FindingView>
        {
            new(Present.Severity(FindingSeverity.Notice), Strings.Get("FindingHddTitle"), Strings.Get("FindingHddBody"), Present.Evidence(EvidenceBasis.Estimated),
                Present.Actionability(FindingActionability.HardwareAdvice), null, null, null),
            new(Present.Severity(FindingSeverity.Info), Strings.Get("FindingStartupTitle"), Strings.Get("FindingStartupBody"), Present.Evidence(EvidenceBasis.ObservedCount),
                Present.Actionability(FindingActionability.DiagnosisOnly), Present.Cause(CauseLabel.Unknown), Strings.Get("CauseUnknownText"), null),
        };
        return new CatalogueState(chips, comparisons, findings);
    }
}
