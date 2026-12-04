using Revifox.App.Resources;
using Revifox.Core;
using Wpf.Ui.Controls;

namespace Revifox.App.Design;

/// <summary>
/// Domain value to words + glyph + look. Every state that matters (evidence quality, severity, confidence, cause, reversibility) gets a text
/// label, a distinct glyph and a distinct fill style, so it is readable in greyscale and under high contrast. Text comes from resources only.
/// </summary>
public static class Present
{
    private static ChipSpec Make(string key, SymbolRegular symbol, ChipLook look, Tone tone) =>
        new(Strings.Get(key), symbol, look, tone, Strings.Get(key + "Hint"));

    public static ChipSpec Evidence(EvidenceBasis basis) => basis switch
    {
        EvidenceBasis.Measured => Make("ChipMeasured", SymbolRegular.CheckmarkCircle24, ChipLook.Solid, Tone.Neutral),
        EvidenceBasis.Estimated => Make("ChipEstimated", SymbolRegular.CircleHalfFill24, ChipLook.Dashed, Tone.Neutral),
        EvidenceBasis.ObservedCount => Make("ChipCounted", SymbolRegular.DataBarVertical24, ChipLook.Outline, Tone.Neutral),
        _ => throw new ArgumentOutOfRangeException(nameof(basis)),
    };

    public static ChipSpec NotMeasured() => Make("ChipNotMeasured", SymbolRegular.EyeOff24, ChipLook.Dashed, Tone.Neutral);

    public static ChipSpec Severity(FindingSeverity severity) => severity switch
    {
        FindingSeverity.Info => Make("ChipInfo", SymbolRegular.Info24, ChipLook.Outline, Tone.Neutral),
        FindingSeverity.Notice => Make("ChipNotice", SymbolRegular.Diamond24, ChipLook.Outline, Tone.Accent),
        FindingSeverity.Warning => Make("ChipWarning", SymbolRegular.Warning24, ChipLook.Solid, Tone.Caution),
        _ => throw new ArgumentOutOfRangeException(nameof(severity)),
    };

    public static ChipSpec Actionability(FindingActionability actionability, ActionTier tier = ActionTier.NeedsOk) => actionability switch
    {
        FindingActionability.DiagnosisOnly => Make("ChipInfoOnly", SymbolRegular.Info24, ChipLook.Outline, Tone.Neutral),
        FindingActionability.HardwareAdvice => Make("ChipHardwareAdvice", SymbolRegular.WrenchScrewdriver24, ChipLook.Outline, Tone.Neutral),
        FindingActionability.Actionable => tier == ActionTier.Safe
            ? Make("ChipSafe", SymbolRegular.ShieldCheckmark24, ChipLook.Solid, Tone.Positive)
            : Make("ChipNeedsOk", SymbolRegular.Person24, ChipLook.Outline, Tone.Accent),
        _ => throw new ArgumentOutOfRangeException(nameof(actionability)),
    };

    public static ChipSpec Confidence(ComparisonConfidence confidence) => confidence switch
    {
        ComparisonConfidence.Preliminary => Make("ChipPreliminary", SymbolRegular.Clock24, ChipLook.Dashed, Tone.Neutral),
        ComparisonConfidence.Confirmed => Make("ChipConfirmed", SymbolRegular.ShieldCheckmark24, ChipLook.Solid, Tone.Neutral),
        _ => throw new ArgumentOutOfRangeException(nameof(confidence)),
    };

    public static ChipSpec PolicyControlled() => Make("ChipPolicyControlled", SymbolRegular.LockClosed24, ChipLook.Outline, Tone.Neutral);

    public static ChipSpec LimitedBaseline() => Make("ChipLimitedBaseline", SymbolRegular.Info24, ChipLook.Dashed, Tone.Caution);

    public static ChipSpec Cause(CauseLabel label) => label switch
    {
        CauseLabel.Confirmed => Make("ChipCauseConfirmed", SymbolRegular.ShieldCheckmark24, ChipLook.Solid, Tone.Neutral),
        CauseLabel.Suspected => Make("ChipCauseSuspected", SymbolRegular.QuestionCircle24, ChipLook.Dashed, Tone.Accent),
        CauseLabel.Unknown => Make("ChipCauseUnknown", SymbolRegular.EyeOff24, ChipLook.Outline, Tone.Neutral),
        _ => throw new ArgumentOutOfRangeException(nameof(label)),
    };

    public static ChipSpec Reversibility(ReversibilityClass reversibility) => reversibility switch
    {
        ReversibilityClass.Reversible => Make("ChipReversible", SymbolRegular.ArrowUndo24, ChipLook.Outline, Tone.Positive),
        ReversibilityClass.PartlyReversible => Make("ChipPartlyReversible", SymbolRegular.ArrowUndo24, ChipLook.Dashed, Tone.Caution),
        ReversibilityClass.NotReversible => Make("ChipNotReversible", SymbolRegular.LockClosed24, ChipLook.Solid, Tone.Critical),
        _ => throw new ArgumentOutOfRangeException(nameof(reversibility)),
    };

    /// <summary>Why a startup item is or is not offered. A changeable one uses the ordinary "Needs your OK" chip (<see cref="Actionability"/>).</summary>
    public static ChipSpec StartupEligibility(StartupEligibility eligibility) => eligibility switch
    {
        Revifox.Core.StartupEligibility.AlreadyDisabled => Make("ChipStartupOff", SymbolRegular.CheckmarkCircle24, ChipLook.Outline, Tone.Neutral),
        Revifox.Core.StartupEligibility.MicrosoftPublisher => Make("ChipStartupMicrosoft", SymbolRegular.LockClosed24, ChipLook.Outline, Tone.Neutral),
        Revifox.Core.StartupEligibility.ExplainedOnly => Make("ChipStartupExplained", SymbolRegular.Info24, ChipLook.Dashed, Tone.Neutral),
        _ => Actionability(FindingActionability.Actionable, ActionTier.NeedsOk),
    };

    public static ChipSpec Outcome(ComparisonOutcome outcome) => outcome switch
    {
        ComparisonOutcome.Improved => Make("ChipImproved", SymbolRegular.ArrowTrendingDown24, ChipLook.Solid, Tone.Positive),
        ComparisonOutcome.Regressed => Make("ChipRegressed", SymbolRegular.ArrowTrending24, ChipLook.Solid, Tone.Caution),
        ComparisonOutcome.NoMeasurableChange => Make("ChipNoChange", SymbolRegular.Subtract24, ChipLook.Outline, Tone.Neutral),
        ComparisonOutcome.NotEnoughData => Make("ChipNotEnoughData", SymbolRegular.QuestionCircle24, ChipLook.Dashed, Tone.Neutral),
        _ => throw new ArgumentOutOfRangeException(nameof(outcome)),
    };
}

/// <summary>Chip specs for XAML (<c>{x:Static d:Specs.NotMeasured}</c>); they read the current UI culture when first used.</summary>
public static class Specs
{
    public static ChipSpec NotMeasured => Present.NotMeasured();
    public static ChipSpec Measured => Present.Evidence(EvidenceBasis.Measured);
}
