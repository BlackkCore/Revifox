using System.Globalization;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Documents;
using System.Windows.Media;
using Revifox.App.Resources;

namespace Revifox.App.Timeline;

/// <summary>
/// Minimal boot-time chart drawn in OnRender (no child elements, no animation, no chart library):
/// points joined by a line, a dashed and labelled median line, a few second ticks and the first/last date.
/// Brushes come from the theme through the Foreground and Accent properties (bind them with DynamicResource).
/// </summary>
public sealed class BootChart : FrameworkElement
{
    private const double PlotLeft = 52, PlotRight = 16, PlotTop = 12, PlotBottom = 30, PointRadius = 3.5;

    public static readonly DependencyProperty PointsProperty = Register(nameof(Points), (IReadOnlyList<BootPoint>)[]);
    public static readonly DependencyProperty MedianSecondsProperty = Register(nameof(MedianSeconds), (double?)null);
    public static readonly DependencyProperty MedianIsPreliminaryProperty = Register(nameof(MedianIsPreliminary), false);
    public static readonly DependencyProperty ForegroundProperty = Register(nameof(Foreground), (Brush)SystemColors.ControlTextBrush);
    public static readonly DependencyProperty AccentProperty = Register(nameof(Accent), (Brush)SystemColors.HighlightBrush);

    private static DependencyProperty Register<T>(string name, T defaultValue) =>
        DependencyProperty.Register(name, typeof(T), typeof(BootChart),
            new FrameworkPropertyMetadata(defaultValue, FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<BootPoint> Points { get => (IReadOnlyList<BootPoint>)GetValue(PointsProperty); set => SetValue(PointsProperty, value); }
    public double? MedianSeconds { get => (double?)GetValue(MedianSecondsProperty); set => SetValue(MedianSecondsProperty, value); }
    public bool MedianIsPreliminary { get => (bool)GetValue(MedianIsPreliminaryProperty); set => SetValue(MedianIsPreliminaryProperty, value); }
    public Brush Foreground { get => (Brush)GetValue(ForegroundProperty); set => SetValue(ForegroundProperty, value); }
    public Brush Accent { get => (Brush)GetValue(AccentProperty); set => SetValue(AccentProperty, value); }

    // A bare FrameworkElement has no automation peer, so Name/HelpText would never reach a screen reader.
    protected override AutomationPeer OnCreateAutomationPeer() => new FrameworkElementAutomationPeer(this);

    protected override void OnRender(DrawingContext dc)
    {
        var points = Points;
        var width = ActualWidth - PlotLeft - PlotRight;
        var height = ActualHeight - PlotTop - PlotBottom;
        if (points.Count == 0 || width <= 0 || height <= 0) return;

        var median = MedianSeconds;
        var yMax = Math.Max(1.0, Math.Max(points.Max(p => p.Seconds), median ?? 0));
        var firstTicks = points[0].LocalTime.Ticks;
        var lastTicks = points[^1].LocalTime.Ticks;
        var left = PlotLeft;
        var right = PlotLeft + width;
        var bottom = PlotTop + height;

        double X(BootPoint p) => ChartScale.Map(p.LocalTime.Ticks, firstTicks, lastTicks, left, right);
        double Y(double seconds) => ChartScale.Map(seconds, 0, yMax, bottom, PlotTop);

        var ink = Foreground;
        var accent = Accent;
        var axisPen = new Pen(ink, 1);

        dc.DrawLine(axisPen, new Point(left, PlotTop), new Point(left, bottom));
        dc.DrawLine(axisPen, new Point(left, bottom), new Point(right, bottom));
        foreach (var (value, text) in ChartScale.TickLabels(yMax))
            Label(dc, text, left - 6, Y(value), rightAligned: true);
        Label(dc, points[0].LocalTime.ToString("d", CultureInfo.CurrentCulture), left, bottom + 6, verticalAnchor: 0);
        if (points.Count > 1)
            Label(dc, points[^1].LocalTime.ToString("d", CultureInfo.CurrentCulture), right, bottom + 6, rightAligned: true, verticalAnchor: 0);

        if (median is { } m)
        {
            var y = Y(m);
            // Dashed AND labelled: the median is never identified by colour alone.
            dc.DrawLine(new Pen(ink, 1.5) { DashStyle = DashStyles.Dash }, new Point(left, y), new Point(right, y));
            var text = Format(MedianIsPreliminary ? Strings.MedianPreliminaryLabel : Strings.MedianLabel);
            dc.DrawText(text, new Point(right - text.Width, MedianLabelTop(y, Y(points[^1].Seconds), text.Height, bottom)));
        }

        if (points.Count > 1)
        {
            var geometry = new StreamGeometry();
            using (var ctx = geometry.Open())
            {
                ctx.BeginFigure(new Point(X(points[0]), Y(points[0].Seconds)), false, false);
                ctx.PolyLineTo(points.Skip(1).Select(p => new Point(X(p), Y(p.Seconds))).ToList(), true, true);
            }
            geometry.Freeze();
            dc.DrawGeometry(null, new Pen(accent, 2) { LineJoin = PenLineJoin.Round }, geometry);
        }

        foreach (var p in points)
            dc.DrawEllipse(accent, null, new Point(X(p), Y(p.Seconds)), PointRadius, PointRadius);
    }

    /// <summary>
    /// Top edge of the right-aligned median label. The last data point sits at the right edge, so the label goes on the opposite
    /// side of the line from it (last point below the line: label above; at or above it: label below). If that side does not fit
    /// (above would leave the control, below would run past the x-axis) the other side is used; if neither fits the label is clamped
    /// into [0, plotBottom - labelHeight], so it never extends above the control.
    /// </summary>
    public static double MedianLabelTop(double lineY, double lastPointY, double labelHeight, double plotBottom)
    {
        const double gap = 4;
        var above = lineY - gap - labelHeight;
        var below = lineY + gap;
        bool Fits(double top) => top >= 0 && top + labelHeight <= plotBottom;
        var (preferred, other) = lastPointY > lineY ? (above, below) : (below, above);
        var top = Fits(preferred) ? preferred : Fits(other) ? other : preferred;
        return Math.Clamp(top, 0, Math.Max(0, plotBottom - labelHeight));
    }

    private FormattedText Format(string text)
    {
        var formatted = new FormattedText(text, CultureInfo.CurrentUICulture, FlowDirection,
            new Typeface(TextElement.GetFontFamily(this), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal),
            12, Foreground, VisualTreeHelper.GetDpi(this).PixelsPerDip);
        // Drawn text does not inherit the element's digit settings: copy them so Persian numerals show in Persian (the attached properties are inherited from the window).
        formatted.SetNumberSubstitution(new NumberSubstitution(
            NumberSubstitution.GetCultureSource(this), NumberSubstitution.GetCultureOverride(this), NumberSubstitution.GetSubstitution(this)));
        return formatted;
    }

    private void Label(DrawingContext dc, string text, double x, double y, bool rightAligned = false, double verticalAnchor = 0.5)
    {
        var formatted = Format(text);
        var originX = rightAligned ? x - formatted.Width : x;
        var originY = y - formatted.Height * verticalAnchor; // 0 = y is the top edge, 1 = the bottom edge
        dc.DrawText(formatted, new Point(originX, originY));
    }
}
