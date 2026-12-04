using System.Collections;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Media;
using Revifox.App.Resources;
using Revifox.App.Timeline;
using Revifox.Core;
using Wpf.Ui.Controls;

namespace Revifox.App.Design;

// View-model rows the components bind to. Plain records: the screens (later milestones) fill them from Core/Diagnostics results.
public sealed record ContributionRow(string Name, string WeightText, double? Value, string ValueText, ChipSpec Evidence, string? GapReason)
{
    public bool IsMeasured => Value is not null;
    public string AutomationName => IsMeasured ? $"{Name}, {ValueText}, {Evidence.Text}, {WeightText}" : $"{Name}, {Evidence.Text}. {GapReason}";
}

public sealed class ApprovalItem : INotifyPropertyChanged
{
    private bool _isChecked;

    public ApprovalItem(string title, string description, ReversibilityClass reversibilityClass, ActionTier tier = ActionTier.NeedsOk, bool isChecked = true, string? id = null, string group = "")
    {
        Id = id;
        Group = group;
        Title = title;
        Description = description;
        Class = reversibilityClass;
        Reversibility = Present.Reversibility(reversibilityClass);
        Tier = Present.Actionability(FindingActionability.Actionable, tier);
        _isChecked = isChecked;
    }

    /// <summary>The engine-side entry id this row stands for (null for pure fixtures).</summary>
    public string? Id { get; }
    /// <summary>Heading this row is listed under (a fix category); empty for an ungrouped list. Grouping is done by the list the checklist is bound to.</summary>
    public string Group { get; }
    public string Title { get; }
    public string Description { get; }
    public ReversibilityClass Class { get; }
    public ChipSpec Reversibility { get; }
    public ChipSpec Tier { get; }
    public string AutomationName => $"{Title}. {Reversibility.Text}. {Tier.Text}";

    public bool IsChecked
    {
        get => _isChecked;
        set
        {
            if (_isChecked == value) return;
            _isChecked = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsChecked)));
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed record TimelineRowView(string When, string Kind, string Title, ChipSpec? Cause, string? CauseDetail, bool TitleIsName = false);

public enum BannerKind { Info, Positive, Caution, Critical }

public enum StateKind { Empty, Error }

public sealed class StatusBanner : PhControl
{
    public static readonly DependencyProperty KindProperty = Prop<StatusBanner, BannerKind>(nameof(Kind), BannerKind.Info, (d, _) => ((StatusBanner)d).Apply());
    public static readonly DependencyProperty PrefixProperty = Prop<StatusBanner, string>(nameof(Prefix), "");
    public static readonly DependencyProperty MessageProperty = Prop<StatusBanner, string>(nameof(Message), "");
    public static readonly DependencyProperty SymbolProperty = Prop<StatusBanner, SymbolRegular>(nameof(Symbol), SymbolRegular.Info24);

    public BannerKind Kind { get => (BannerKind)GetValue(KindProperty); set => SetValue(KindProperty, value); }
    /// <summary>Word that names the banner ("Note:", "Heads-up:"): the banner is never identified by its colour or glyph alone.</summary>
    public string Prefix { get => (string)GetValue(PrefixProperty); set => SetValue(PrefixProperty, value); }
    public string Message { get => (string)GetValue(MessageProperty); set => SetValue(MessageProperty, value); }
    public SymbolRegular Symbol { get => (SymbolRegular)GetValue(SymbolProperty); private set => SetValue(SymbolProperty, value); }

    public override string AutomationText => $"{Prefix} {Message}";

    public StatusBanner() => Apply();

    private void Apply()
    {
        var (tone, symbol) = Kind switch
        {
            BannerKind.Positive => ("Ph.Positive", SymbolRegular.CheckmarkCircle24),
            BannerKind.Caution => ("Ph.Caution", SymbolRegular.Warning24),
            BannerKind.Critical => ("Ph.Critical", SymbolRegular.ErrorCircle24),
            _ => ("Ph.Accent", SymbolRegular.Info24),
        };
        Symbol = symbol;
        SetResourceReference(BorderBrushProperty, tone);
        SetResourceReference(ForegroundProperty, tone);
        SetResourceReference(BackgroundProperty, tone + ".Soft");
        if (Kind == BannerKind.Info) SetResourceReference(BackgroundProperty, "Ph.Accent.Soft");
        AutomationProperties.SetLiveSetting(this, Kind == BannerKind.Critical ? AutomationLiveSetting.Assertive : AutomationLiveSetting.Polite);
    }
}

public sealed class StateMessage : PhControl
{
    public static readonly DependencyProperty KindProperty = Prop<StateMessage, StateKind>(nameof(Kind), StateKind.Empty);
    public static readonly DependencyProperty SymbolProperty = Prop<StateMessage, SymbolRegular>(nameof(Symbol), SymbolRegular.CheckmarkCircle24);
    public static readonly DependencyProperty TitleProperty = Prop<StateMessage, string>(nameof(Title), "");
    public static readonly DependencyProperty BodyProperty = Prop<StateMessage, string>(nameof(Body), "");
    public static readonly DependencyProperty ActionProperty = Prop<StateMessage, object?>(nameof(Action), null, null);

    public StateKind Kind { get => (StateKind)GetValue(KindProperty); set => SetValue(KindProperty, value); }
    public SymbolRegular Symbol { get => (SymbolRegular)GetValue(SymbolProperty); set => SetValue(SymbolProperty, value); }
    public string Title { get => (string)GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public string Body { get => (string)GetValue(BodyProperty); set => SetValue(BodyProperty, value); }
    /// <summary>Optional single follow-up control (for example a Retry button).</summary>
    public object? Action { get => GetValue(ActionProperty); set => SetValue(ActionProperty, value); }

    public override string AutomationText => $"{Title}. {Body}";
}

public sealed class DataGapRow : PhControl
{
    public static readonly DependencyProperty LabelProperty = Prop<DataGapRow, string>(nameof(Label), "");
    public static readonly DependencyProperty ReasonProperty = Prop<DataGapRow, string>(nameof(Reason), "");
    public static readonly DependencyProperty ChipProperty = Prop<DataGapRow, ChipSpec?>(nameof(Chip), null);

    public string Label { get => (string)GetValue(LabelProperty); set => SetValue(LabelProperty, value); }
    public string Reason { get => (string)GetValue(ReasonProperty); set => SetValue(ReasonProperty, value); }
    public ChipSpec? Chip { get => (ChipSpec?)GetValue(ChipProperty); set => SetValue(ChipProperty, value); }

    public override string AutomationText => $"{Label}. {Chip?.Text}. {Reason}";
}

public sealed class MetricTile : PhControl
{
    public static readonly DependencyProperty LabelProperty = Prop<MetricTile, string>(nameof(Label), "");
    public static readonly DependencyProperty ValueProperty = Prop<MetricTile, string>(nameof(Value), "");
    public static readonly DependencyProperty UnitProperty = Prop<MetricTile, string>(nameof(Unit), "");
    public static readonly DependencyProperty SpreadProperty = Prop<MetricTile, string?>(nameof(Spread), null);
    public static readonly DependencyProperty EvidenceProperty = Prop<MetricTile, ChipSpec?>(nameof(Evidence), null);

    public string Label { get => (string)GetValue(LabelProperty); set => SetValue(LabelProperty, value); }
    public string Value { get => (string)GetValue(ValueProperty); set => SetValue(ValueProperty, value); }
    public string Unit { get => (string)GetValue(UnitProperty); set => SetValue(UnitProperty, value); }
    /// <summary>Run-to-run spread, already formatted ("±2 s"); null when there is none (a count has no spread).</summary>
    public string? Spread { get => (string?)GetValue(SpreadProperty); set => SetValue(SpreadProperty, value); }
    public ChipSpec? Evidence { get => (ChipSpec?)GetValue(EvidenceProperty); set => SetValue(EvidenceProperty, value); }

    public override string AutomationText => $"{Label}: {Value} {Unit}{(Spread is null ? "" : ", " + Spread)}. {Evidence?.Text}";
}

public sealed class FindingCard : PhControl
{
    public static readonly DependencyProperty SeverityProperty = Prop<FindingCard, ChipSpec?>(nameof(Severity), null, (d, v) => ((FindingCard)d).ApplyRail(v));
    public static readonly DependencyProperty TitleProperty = Prop<FindingCard, string>(nameof(Title), "");
    public static readonly DependencyProperty ExplanationProperty = Prop<FindingCard, string>(nameof(Explanation), "");
    public static readonly DependencyProperty EvidenceProperty = Prop<FindingCard, ChipSpec?>(nameof(Evidence), null);
    public static readonly DependencyProperty ActionabilityProperty = Prop<FindingCard, ChipSpec?>(nameof(Actionability), null);
    public static readonly DependencyProperty CauseProperty = Prop<FindingCard, ChipSpec?>(nameof(Cause), null);
    public static readonly DependencyProperty CauseTextProperty = Prop<FindingCard, string?>(nameof(CauseText), null);
    public static readonly DependencyProperty FactsProperty = Prop<FindingCard, IEnumerable?>(nameof(Facts), null, null);
    public static readonly DependencyProperty ContentProperty = Prop<FindingCard, object?>(nameof(Content), null, null);

    public ChipSpec? Severity { get => (ChipSpec?)GetValue(SeverityProperty); set => SetValue(SeverityProperty, value); }
    public string Title { get => (string)GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public string Explanation { get => (string)GetValue(ExplanationProperty); set => SetValue(ExplanationProperty, value); }
    public ChipSpec? Evidence { get => (ChipSpec?)GetValue(EvidenceProperty); set => SetValue(EvidenceProperty, value); }
    public ChipSpec? Actionability { get => (ChipSpec?)GetValue(ActionabilityProperty); set => SetValue(ActionabilityProperty, value); }
    public ChipSpec? Cause { get => (ChipSpec?)GetValue(CauseProperty); set => SetValue(CauseProperty, value); }
    public string? CauseText { get => (string?)GetValue(CauseTextProperty); set => SetValue(CauseTextProperty, value); }
    /// <summary>"What we measured" lines for Advanced mode; null hides the details expander.</summary>
    public IEnumerable? Facts { get => (IEnumerable?)GetValue(FactsProperty); set => SetValue(FactsProperty, value); }
    /// <summary>Action buttons.</summary>
    public object? Content { get => GetValue(ContentProperty); set => SetValue(ContentProperty, value); }

    public override string AutomationText =>
        $"{Severity?.Text}: {Title}. {Explanation}{(CauseText is null ? "" : " " + CauseText)} {Evidence?.Text}. {Actionability?.Text}";

    // The rail takes the severity tone; the glyph and the word carry the meaning, the colour only reinforces it.
    private void ApplyRail(ChipSpec? severity)
    {
        var key = severity?.Tone switch { Tone.Caution => "Ph.Caution", Tone.Critical => "Ph.Critical", Tone.Accent => "Ph.Accent", _ => "Ph.Stroke.Strong" };
        SetResourceReference(BorderBrushProperty, key);
    }
}

public sealed class ComparisonCard : PhControl
{
    public static readonly DependencyProperty MetricProperty = Prop<ComparisonCard, string>(nameof(Metric), "");
    public static readonly DependencyProperty BeforeLabelProperty = Prop<ComparisonCard, string>(nameof(BeforeLabel), "");
    public static readonly DependencyProperty BeforeValueProperty = Prop<ComparisonCard, string>(nameof(BeforeValue), "");
    public static readonly DependencyProperty AfterLabelProperty = Prop<ComparisonCard, string>(nameof(AfterLabel), "");
    public static readonly DependencyProperty AfterValueProperty = Prop<ComparisonCard, string>(nameof(AfterValue), "");
    public static readonly DependencyProperty DeltaTextProperty = Prop<ComparisonCard, string>(nameof(DeltaText), "");
    public static readonly DependencyProperty OutcomeProperty = Prop<ComparisonCard, ChipSpec?>(nameof(Outcome), null);
    public static readonly DependencyProperty ConfidenceProperty = Prop<ComparisonCard, ChipSpec?>(nameof(Confidence), null);
    public static readonly DependencyProperty EvidenceProperty = Prop<ComparisonCard, ChipSpec?>(nameof(Evidence), null);
    public static readonly DependencyProperty NoteProperty = Prop<ComparisonCard, string?>(nameof(Note), null);

    public string Metric { get => (string)GetValue(MetricProperty); set => SetValue(MetricProperty, value); }
    public string BeforeLabel { get => (string)GetValue(BeforeLabelProperty); set => SetValue(BeforeLabelProperty, value); }
    public string BeforeValue { get => (string)GetValue(BeforeValueProperty); set => SetValue(BeforeValueProperty, value); }
    public string AfterLabel { get => (string)GetValue(AfterLabelProperty); set => SetValue(AfterLabelProperty, value); }
    public string AfterValue { get => (string)GetValue(AfterValueProperty); set => SetValue(AfterValueProperty, value); }
    public string DeltaText { get => (string)GetValue(DeltaTextProperty); set => SetValue(DeltaTextProperty, value); }
    public ChipSpec? Outcome { get => (ChipSpec?)GetValue(OutcomeProperty); set => SetValue(OutcomeProperty, value); }
    public ChipSpec? Confidence { get => (ChipSpec?)GetValue(ConfidenceProperty); set => SetValue(ConfidenceProperty, value); }
    public ChipSpec? Evidence { get => (ChipSpec?)GetValue(EvidenceProperty); set => SetValue(EvidenceProperty, value); }
    public string? Note { get => (string?)GetValue(NoteProperty); set => SetValue(NoteProperty, value); }

    public override string AutomationText =>
        $"{Metric}. {BeforeLabel} {BeforeValue}, {AfterLabel} {AfterValue}. {DeltaText}. {Outcome?.Text}, {Confidence?.Text}, {Evidence?.Text}.{(Note is null ? "" : " " + Note)}";
}

public sealed class ScoreRing : PhControl
{
    public static readonly DependencyProperty ScoreProperty = Prop<ScoreRing, double?>(nameof(Score), null, (d, v) => ((ScoreRing)d).Animate(v));
    public static readonly DependencyProperty ProgressProperty = DependencyProperty.Register(nameof(Progress), typeof(double), typeof(ScoreRing), new PropertyMetadata(0.0));
    public static readonly DependencyProperty UncertaintyProperty = Prop<ScoreRing, double>(nameof(Uncertainty), 0.0);
    public static readonly DependencyProperty ScoreTextProperty = Prop<ScoreRing, string>(nameof(ScoreText), "");
    public static readonly DependencyProperty SubTextProperty = Prop<ScoreRing, string>(nameof(SubText), "");
    public static readonly DependencyProperty SummaryProperty = Prop<ScoreRing, string>(nameof(Summary), "");

    /// <summary>0..100, or null when fewer than four of the six sub-scores exist (no overall score is shown, never a guess).</summary>
    public double? Score { get => (double?)GetValue(ScoreProperty); set => SetValue(ScoreProperty, value); }
    /// <summary>The drawn fill 0..100; it follows <see cref="Score"/> with one short animation (instantly when Windows animations are off).</summary>
    public double Progress { get => (double)GetValue(ProgressProperty); private set => SetValue(ProgressProperty, value); }
    /// <summary>The ± points of the overall score, drawn as a band around the end of the arc.</summary>
    public double Uncertainty { get => (double)GetValue(UncertaintyProperty); set => SetValue(UncertaintyProperty, value); }
    public string ScoreText { get => (string)GetValue(ScoreTextProperty); set => SetValue(ScoreTextProperty, value); }
    public string SubText { get => (string)GetValue(SubTextProperty); set => SetValue(SubTextProperty, value); }
    /// <summary>One spoken sentence ("94 out of 100, plus or minus 3, based on 6 of 6 measurements").</summary>
    public string Summary { get => (string)GetValue(SummaryProperty); set => SetValue(SummaryProperty, value); }

    public override string AutomationText => Summary;

    private void Animate(double? score)
    {
        var target = score ?? 0;
        if (DesignTheme.AnimationsEnabled && IsLoaded)
            BeginAnimation(ProgressProperty, new System.Windows.Media.Animation.DoubleAnimation(target, (Duration)FindResource("Ph.Motion.Short"))
            { EasingFunction = new System.Windows.Media.Animation.CubicEase { EasingMode = System.Windows.Media.Animation.EasingMode.EaseOut } });
        else
        {
            BeginAnimation(ProgressProperty, null);
            Progress = target;
        }
    }
}

/// <summary>The gauge itself: a 270-degree track, the value arc, quarter ticks and the ± band. Drawn once per change; no children, no idle work.</summary>
public sealed class RingArc : FrameworkElement
{
    private const double StartAngle = 135, Sweep = 270, Thickness = 12;

    public static readonly DependencyProperty ProgressProperty = Register(nameof(Progress), 0.0);
    public static readonly DependencyProperty HasValueProperty = Register(nameof(HasValue), false);
    public static readonly DependencyProperty UncertaintyProperty = Register(nameof(Uncertainty), 0.0);
    public static readonly DependencyProperty TrackProperty = Register(nameof(Track), (Brush)Brushes.LightGray);
    public static readonly DependencyProperty ValueBrushProperty = Register(nameof(ValueBrush), (Brush)Brushes.Teal);
    public static readonly DependencyProperty InkProperty = Register(nameof(Ink), (Brush)Brushes.Black);

    private static DependencyProperty Register<T>(string name, T def) =>
        DependencyProperty.Register(name, typeof(T), typeof(RingArc), new FrameworkPropertyMetadata(def, FrameworkPropertyMetadataOptions.AffectsRender));

    public double Progress { get => (double)GetValue(ProgressProperty); set => SetValue(ProgressProperty, value); }
    public bool HasValue { get => (bool)GetValue(HasValueProperty); set => SetValue(HasValueProperty, value); }
    public double Uncertainty { get => (double)GetValue(UncertaintyProperty); set => SetValue(UncertaintyProperty, value); }
    public Brush Track { get => (Brush)GetValue(TrackProperty); set => SetValue(TrackProperty, value); }
    public Brush ValueBrush { get => (Brush)GetValue(ValueBrushProperty); set => SetValue(ValueBrushProperty, value); }
    public Brush Ink { get => (Brush)GetValue(InkProperty); set => SetValue(InkProperty, value); }

    protected override void OnRender(DrawingContext dc)
    {
        var size = Math.Min(ActualWidth, ActualHeight);
        if (size <= 40) return;
        var center = new Point(ActualWidth / 2, ActualHeight / 2);
        var radius = size / 2 - Thickness / 2 - 8;

        var trackPen = new Pen(Track, Thickness) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
        // A ring with nothing to show is dashed: "no value" looks different from "low value".
        if (!HasValue) trackPen.DashStyle = new DashStyle([0.6, 1.4], 0);
        dc.DrawGeometry(null, trackPen, Arc(center, radius, 0, 100));

        foreach (var tick in new[] { 0.0, 25, 50, 75, 100 })
        {
            var a = Math.PI * (StartAngle + Sweep * tick / 100) / 180;
            var inner = radius - Thickness / 2 - 5;
            dc.DrawLine(new Pen(Ink, 1), new Point(center.X + inner * Math.Cos(a), center.Y + inner * Math.Sin(a)),
                new Point(center.X + (inner - 5) * Math.Cos(a), center.Y + (inner - 5) * Math.Sin(a)));
        }

        if (!HasValue) return;
        var value = Math.Clamp(Progress, 0, 100);
        if (value > 0)
            dc.DrawGeometry(null, new Pen(ValueBrush, Thickness) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round }, Arc(center, radius, 0, value));
        if (Uncertainty > 0)
        {
            var from = Math.Clamp(value - Uncertainty, 0, 100);
            var to = Math.Clamp(value + Uncertainty, 0, 100);
            dc.DrawGeometry(null, new Pen(Ink, 3) { StartLineCap = PenLineCap.Flat, EndLineCap = PenLineCap.Flat },
                Arc(center, radius + Thickness / 2 + 5, from, to));
        }
    }

    private static Geometry Arc(Point c, double r, double fromPercent, double toPercent)
    {
        Point At(double percent)
        {
            var a = Math.PI * (StartAngle + Sweep * percent / 100) / 180;
            return new Point(c.X + r * Math.Cos(a), c.Y + r * Math.Sin(a));
        }

        var g = new StreamGeometry();
        using (var ctx = g.Open())
        {
            ctx.BeginFigure(At(fromPercent), false, false);
            var sweepDegrees = Sweep * (toPercent - fromPercent) / 100;
            // Segments of at most 120 degrees keep every ArcTo unambiguous.
            var steps = Math.Max(1, (int)Math.Ceiling(sweepDegrees / 120));
            for (var i = 1; i <= steps; i++)
                ctx.ArcTo(At(fromPercent + (toPercent - fromPercent) * i / steps), new Size(r, r), 0, false, SweepDirection.Clockwise, true, false);
        }
        g.Freeze();
        return g;
    }
}

/// <summary>One of the six weighted parts of the health score as the dial draws it: its weight, its score (null = not measured) and whether it is low enough to call out.</summary>
public sealed record DialPart(int Weight, int? Score, bool NeedsLook);

/// <summary>
/// The overall score with its six weighted parts around it: each arc is as long as the part's weight and filled to the part's own score; a part that was
/// not measured is an empty dashed slot (never a guess). The ± of the overall score is written beside the number, not drawn on the arc.
/// </summary>
public sealed class PartsDial : PhControl
{
    public static readonly DependencyProperty PartsProperty = Prop<PartsDial, IReadOnlyList<DialPart>>(nameof(Parts), [], null);
    public static readonly DependencyProperty ScoreTextProperty = Prop<PartsDial, string>(nameof(ScoreText), "");
    public static readonly DependencyProperty SubTextProperty = Prop<PartsDial, string>(nameof(SubText), "");
    public static readonly DependencyProperty SpreadTextProperty = Prop<PartsDial, string>(nameof(SpreadText), "");
    public static readonly DependencyProperty SummaryProperty = Prop<PartsDial, string>(nameof(Summary), "");

    public IReadOnlyList<DialPart> Parts { get => (IReadOnlyList<DialPart>)GetValue(PartsProperty); set => SetValue(PartsProperty, value); }
    public string ScoreText { get => (string)GetValue(ScoreTextProperty); set => SetValue(ScoreTextProperty, value); }
    public string SubText { get => (string)GetValue(SubTextProperty); set => SetValue(SubTextProperty, value); }
    /// <summary>"±4": the uncertainty of the overall score; empty when the score has none.</summary>
    public string SpreadText { get => (string)GetValue(SpreadTextProperty); set => SetValue(SpreadTextProperty, value); }
    public string Summary { get => (string)GetValue(SummaryProperty); set => SetValue(SummaryProperty, value); }

    public override string AutomationText => Summary;
}

/// <summary>The arcs of <see cref="PartsDial"/>, drawn once per change (no children, no animation, no idle work).</summary>
public sealed class PartsArc : FrameworkElement
{
    private const double StartAngle = 135, Sweep = 270, GapDegrees = 5, Thickness = 12;

    public static readonly DependencyProperty PartsProperty = Register(nameof(Parts), (IReadOnlyList<DialPart>)[]);
    public static readonly DependencyProperty TrackProperty = Register(nameof(Track), (Brush)Brushes.LightGray);
    public static readonly DependencyProperty ValueBrushProperty = Register(nameof(ValueBrush), (Brush)Brushes.Teal);
    public static readonly DependencyProperty CautionBrushProperty = Register(nameof(CautionBrush), (Brush)Brushes.Orange);
    public static readonly DependencyProperty InkProperty = Register(nameof(Ink), (Brush)Brushes.Black);

    private static DependencyProperty Register<T>(string name, T def) =>
        DependencyProperty.Register(name, typeof(T), typeof(PartsArc), new FrameworkPropertyMetadata(def, FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<DialPart> Parts { get => (IReadOnlyList<DialPart>)GetValue(PartsProperty); set => SetValue(PartsProperty, value); }
    public Brush Track { get => (Brush)GetValue(TrackProperty); set => SetValue(TrackProperty, value); }
    public Brush ValueBrush { get => (Brush)GetValue(ValueBrushProperty); set => SetValue(ValueBrushProperty, value); }
    public Brush CautionBrush { get => (Brush)GetValue(CautionBrushProperty); set => SetValue(CautionBrushProperty, value); }
    public Brush Ink { get => (Brush)GetValue(InkProperty); set => SetValue(InkProperty, value); }

    protected override void OnRender(DrawingContext dc)
    {
        var size = Math.Min(ActualWidth, ActualHeight);
        var parts = Parts;
        var totalWeight = parts.Sum(p => p.Weight);
        if (size <= 40 || parts.Count == 0 || totalWeight <= 0) return;
        var center = new Point(ActualWidth / 2, ActualHeight / 2);
        var radius = size / 2 - Thickness / 2 - 4;
        var usable = Sweep - GapDegrees * (parts.Count - 1);
        var at = StartAngle;
        foreach (var part in parts)
        {
            var length = usable * part.Weight / totalWeight;
            if (part.Score is not { } score)
                dc.DrawGeometry(null, new Pen(Ink, 1.5) { DashStyle = new DashStyle([2.0, 3.0], 0) }, Arc(center, radius, at, at + length));
            else
            {
                dc.DrawGeometry(null, new Pen(Track, Thickness), Arc(center, radius, at, at + length));
                var filled = length * Math.Clamp(score, 0, 100) / 100;
                if (filled > 0.2) dc.DrawGeometry(null, new Pen(part.NeedsLook ? CautionBrush : ValueBrush, Thickness), Arc(center, radius, at, at + filled));
            }
            at += length + GapDegrees;
        }
    }

    private static Geometry Arc(Point c, double r, double fromDegrees, double toDegrees)
    {
        Point At(double degrees) { var a = Math.PI * degrees / 180; return new Point(c.X + r * Math.Cos(a), c.Y + r * Math.Sin(a)); }
        var g = new StreamGeometry();
        using (var ctx = g.Open())
        {
            ctx.BeginFigure(At(fromDegrees), false, false);
            var steps = Math.Max(1, (int)Math.Ceiling((toDegrees - fromDegrees) / 120));
            for (var i = 1; i <= steps; i++)
                ctx.ArcTo(At(fromDegrees + (toDegrees - fromDegrees) * i / steps), new Size(r, r), 0, false, SweepDirection.Clockwise, true, false);
        }
        g.Freeze();
        return g;
    }
}

public sealed class TimelineCard : PhControl
{
    public static readonly DependencyProperty TitleProperty = Prop<TimelineCard, string>(nameof(Title), "");
    public static readonly DependencyProperty SummaryProperty = Prop<TimelineCard, string>(nameof(Summary), "");
    public static readonly DependencyProperty PointsProperty = Prop<TimelineCard, IReadOnlyList<BootPoint>>(nameof(Points), [], null);
    public static readonly DependencyProperty MedianSecondsProperty = Prop<TimelineCard, double?>(nameof(MedianSeconds), null, null);
    public static readonly DependencyProperty MedianIsPreliminaryProperty = Prop<TimelineCard, bool>(nameof(MedianIsPreliminary), false, null);
    public static readonly DependencyProperty ChartNameProperty = Prop<TimelineCard, string>(nameof(ChartName), "");
    public static readonly DependencyProperty RowsProperty = Prop<TimelineCard, IEnumerable?>(nameof(Rows), null, null);
    public static readonly DependencyProperty FootnoteProperty = Prop<TimelineCard, string?>(nameof(Footnote), null);

    public string Title { get => (string)GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public string Summary { get => (string)GetValue(SummaryProperty); set => SetValue(SummaryProperty, value); }
    public IReadOnlyList<BootPoint> Points { get => (IReadOnlyList<BootPoint>)GetValue(PointsProperty); set => SetValue(PointsProperty, value); }
    public double? MedianSeconds { get => (double?)GetValue(MedianSecondsProperty); set => SetValue(MedianSecondsProperty, value); }
    public bool MedianIsPreliminary { get => (bool)GetValue(MedianIsPreliminaryProperty); set => SetValue(MedianIsPreliminaryProperty, value); }
    public string ChartName { get => (string)GetValue(ChartNameProperty); set => SetValue(ChartNameProperty, value); }
    public IEnumerable? Rows { get => (IEnumerable?)GetValue(RowsProperty); set => SetValue(RowsProperty, value); }
    public string? Footnote { get => (string?)GetValue(FootnoteProperty); set => SetValue(FootnoteProperty, value); }

    public override string AutomationText => $"{Title}. {Summary}";
}

public sealed class ApprovalChecklist : PhControl
{
    public static readonly DependencyProperty HeadingProperty = Prop<ApprovalChecklist, string>(nameof(Heading), "");
    public static readonly DependencyProperty IntroProperty = Prop<ApprovalChecklist, string>(nameof(Intro), "");
    public static readonly DependencyProperty ItemsProperty = Prop<ApprovalChecklist, IEnumerable?>(nameof(Items), null, (d, v) => ((ApprovalChecklist)d).Rewire(v));
    public static readonly DependencyProperty SummaryProperty = DependencyProperty.Register(nameof(Summary), typeof(string), typeof(ApprovalChecklist), new PropertyMetadata(""));
    public static readonly DependencyProperty SelectedCountProperty = DependencyProperty.Register(nameof(SelectedCount), typeof(int), typeof(ApprovalChecklist), new PropertyMetadata(0));
    public static readonly DependencyProperty ContentProperty = Prop<ApprovalChecklist, object?>(nameof(Content), null, null);

    private INotifyCollectionChanged? _watched;
    private readonly List<ApprovalItem> _hooked = [];

    public string Heading { get => (string)GetValue(HeadingProperty); set => SetValue(HeadingProperty, value); }
    /// <summary>Dry-run disclosure: states that nothing on this PC changes yet.</summary>
    public string Intro { get => (string)GetValue(IntroProperty); set => SetValue(IntroProperty, value); }
    public IEnumerable? Items { get => (IEnumerable?)GetValue(ItemsProperty); set => SetValue(ItemsProperty, value); }
    /// <summary>"2 of 3 selected, 1 only partly undoable": recomputed whenever a box is ticked or the list changes (also what a screen reader hears).</summary>
    public string Summary { get => (string)GetValue(SummaryProperty); private set => SetValue(SummaryProperty, value); }
    public int SelectedCount { get => (int)GetValue(SelectedCountProperty); private set => SetValue(SelectedCountProperty, value); }
    public object? Content { get => GetValue(ContentProperty); set => SetValue(ContentProperty, value); }

    public event EventHandler? SelectionChanged;

    public override string AutomationText => $"{Heading}. {Intro} {Summary}";

    public static string Describe(IReadOnlyCollection<ApprovalItem> items)
    {
        var selected = items.Where(i => i.IsChecked).ToList();
        var text = string.Format(CultureInfo.CurrentCulture, Strings.Get("ChecklistSummary"), selected.Count, items.Count);
        var partly = selected.Count(i => i.Class == ReversibilityClass.PartlyReversible);
        var never = selected.Count(i => i.Class == ReversibilityClass.NotReversible);
        if (partly > 0) text += string.Format(CultureInfo.CurrentCulture, Strings.Get("ChecklistPartly"), partly);
        if (never > 0) text += string.Format(CultureInfo.CurrentCulture, Strings.Get("ChecklistNever"), never);
        return text;
    }

    private void Rewire(IEnumerable? items)
    {
        if (_watched is not null) _watched.CollectionChanged -= OnCollectionChanged;
        _watched = items as INotifyCollectionChanged;
        if (_watched is not null) _watched.CollectionChanged += OnCollectionChanged;
        Hook(items);
        Recompute(items);
    }

    private void OnCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e) { Hook(Items); Recompute(Items); }

    private void Hook(IEnumerable? items)
    {
        foreach (var old in _hooked) old.PropertyChanged -= OnItemChanged;
        _hooked.Clear();
        foreach (var item in items?.OfType<ApprovalItem>() ?? []) { item.PropertyChanged += OnItemChanged; _hooked.Add(item); }
    }

    private void OnItemChanged(object? sender, PropertyChangedEventArgs e) { Recompute(Items); SelectionChanged?.Invoke(this, EventArgs.Empty); }

    private void Recompute(IEnumerable? source)
    {
        var items = source?.OfType<ApprovalItem>().ToList() ?? [];
        SelectedCount = items.Count(i => i.IsChecked);
        Summary = items.Count == 0 ? "" : Describe(items);
    }
}

public sealed class ConflictPanel : PhControl
{
    public static readonly DependencyProperty TitleProperty = Prop<ConflictPanel, string>(nameof(Title), "");
    public static readonly DependencyProperty BodyProperty = Prop<ConflictPanel, string>(nameof(Body), "");
    public static readonly DependencyProperty WeChangedProperty = Prop<ConflictPanel, string>(nameof(WeChanged), "");
    public static readonly DependencyProperty NowProperty = Prop<ConflictPanel, string>(nameof(Now), "");
    public static readonly DependencyProperty ContentProperty = Prop<ConflictPanel, object?>(nameof(Content), null, null);

    public string Title { get => (string)GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public string Body { get => (string)GetValue(BodyProperty); set => SetValue(BodyProperty, value); }
    public string WeChanged { get => (string)GetValue(WeChangedProperty); set => SetValue(WeChangedProperty, value); }
    public string Now { get => (string)GetValue(NowProperty); set => SetValue(NowProperty, value); }
    /// <summary>The choices (buttons).</summary>
    public object? Content { get => GetValue(ContentProperty); set => SetValue(ContentProperty, value); }

    public override string AutomationText => $"{Title}. {Body} {WeChanged} {Now}";
}

/// <summary>Lays children out in equal-width columns: as many as fit at <see cref="MinChildWidth"/>, so tiles reflow instead of clipping at small window sizes.</summary>
public sealed class ResponsivePanel : System.Windows.Controls.Panel
{
    public static readonly DependencyProperty MinChildWidthProperty = DependencyProperty.Register(nameof(MinChildWidth), typeof(double), typeof(ResponsivePanel),
        new FrameworkPropertyMetadata(240.0, FrameworkPropertyMetadataOptions.AffectsMeasure));
    public static readonly DependencyProperty GapProperty = DependencyProperty.Register(nameof(Gap), typeof(double), typeof(ResponsivePanel),
        new FrameworkPropertyMetadata(16.0, FrameworkPropertyMetadataOptions.AffectsMeasure));

    public double MinChildWidth { get => (double)GetValue(MinChildWidthProperty); set => SetValue(MinChildWidthProperty, value); }
    public double Gap { get => (double)GetValue(GapProperty); set => SetValue(GapProperty, value); }

    private (int Columns, double Width) Layout(double available)
    {
        var count = InternalChildren.Count;
        if (double.IsInfinity(available)) available = MinChildWidth * Math.Max(1, count);
        var columns = Math.Clamp((int)((available + Gap) / (MinChildWidth + Gap)), 1, Math.Max(1, count));
        return (columns, (available - Gap * (columns - 1)) / columns);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        var (columns, width) = Layout(availableSize.Width);
        double total = 0, rowHeight = 0;
        for (var i = 0; i < InternalChildren.Count; i++)
        {
            var child = InternalChildren[i];
            child.Measure(new Size(width, double.PositiveInfinity));
            rowHeight = Math.Max(rowHeight, child.DesiredSize.Height);
            if (i % columns == columns - 1 || i == InternalChildren.Count - 1) { total += rowHeight + (i == InternalChildren.Count - 1 ? 0 : Gap); rowHeight = 0; }
        }
        return new Size(double.IsInfinity(availableSize.Width) ? width * columns + Gap * (columns - 1) : availableSize.Width, total);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        var (columns, width) = Layout(finalSize.Width);
        double y = 0, rowHeight = 0;
        var rowStart = 0;
        for (var i = 0; i < InternalChildren.Count; i++)
        {
            rowHeight = Math.Max(rowHeight, InternalChildren[i].DesiredSize.Height);
            if (i % columns == columns - 1 || i == InternalChildren.Count - 1)
            {
                for (var j = rowStart; j <= i; j++)
                    InternalChildren[j].Arrange(new Rect((j - rowStart) * (width + Gap), y, width, rowHeight));
                y += rowHeight + Gap;
                rowStart = i + 1;
                rowHeight = 0;
            }
        }
        return finalSize;
    }
}
