using Wpf.Ui.Controls;

namespace Revifox.App.Design;

// Plain view records shared by the gallery and the product screens: already localised text and chip specs, nothing else.

/// <summary>A metric tile: label, value, unit, optional ± spread, evidence chip.</summary>
public sealed record TileView(string Label, string Value, string Unit, string? Spread, ChipSpec Evidence);

public sealed record FindingView(
    ChipSpec Severity, string Title, string Explanation, ChipSpec Evidence, ChipSpec Actionability, ChipSpec? Cause, string? CauseText, IReadOnlyList<string>? Facts);

public sealed record ComparisonView(
    string Metric, string BeforeLabel, string BeforeValue, string AfterLabel, string AfterValue, string Delta,
    ChipSpec Outcome, ChipSpec Confidence, ChipSpec Evidence, string? Note)
{
    public override string ToString() => $"{Metric}: {BeforeLabel} {BeforeValue}, {AfterLabel} {AfterValue}";
}

public sealed record GapView(string Label, string Reason)
{
    public override string ToString() => Label;
}

/// <summary>One line of the Home summary list: a score part, its words and its status (the glyph follows the status; the words always say it too).</summary>
public sealed record PartStatusRow(string Name, string Status, PartStatus Kind)
{
    public override string ToString() => AutomationName;
    public string AutomationName => $"{Name}: {Status}";
}

/// <summary>A key measurement on Home. <see cref="GapReason"/> set = it was not measured and says why instead of showing a number.</summary>
public sealed record MetricCardModel(string Title, string Value, string Unit, string? Spread, double? Percent, bool Caution, string Caption, ChipSpec? Evidence, string? GapReason, SymbolRegular Symbol)
{
    public bool IsMeasured => GapReason is null;
    public bool HasBar => IsMeasured && Percent is not null;
    public bool HasCaption => Caption.Length > 0;
}

public sealed record CountRowModel(string Label, string Value, string Unit, ChipSpec Evidence, SymbolRegular Symbol)
{
    public override string ToString() => $"{Label}: {Value} {Unit}";
}

