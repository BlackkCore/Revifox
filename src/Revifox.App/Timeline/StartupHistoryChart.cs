using System.Globalization;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Media;
using Revifox.App.Resources;

namespace Revifox.App.Timeline;

/// <summary>
/// The Home startup history: stored restart times as a flat line, three labelled gridlines, and (when the Timeline found a step change) a dashed marker
/// where it happened with the line after it drawn in the caution colour. Drawn once per change in OnRender; no children, no animation. The words
/// ("Slower from here") always accompany the colour.
/// </summary>
public sealed class StartupHistoryChart : FrameworkElement
{
    private const double PlotLeft = 40, PlotRight = 6, PlotTop = 20, PlotBottom = 20;

    public static readonly DependencyProperty PointsProperty = Register(nameof(Points), (IReadOnlyList<BootPoint>)[]);
    public static readonly DependencyProperty StepTimeProperty = Register(nameof(StepTime), (DateTime?)null);
    public static readonly DependencyProperty StepTagProperty = Register(nameof(StepTag), "");
    public static readonly DependencyProperty LineProperty = Register(nameof(Line), (Brush)Brushes.SteelBlue);
    public static readonly DependencyProperty StepBrushProperty = Register(nameof(StepBrush), (Brush)Brushes.Orange);
    public static readonly DependencyProperty InkProperty = Register(nameof(Ink), (Brush)Brushes.Gray);
    public static readonly DependencyProperty GridBrushProperty = Register(nameof(GridBrush), (Brush)Brushes.DimGray);

    private static DependencyProperty Register<T>(string name, T def) =>
        DependencyProperty.Register(name, typeof(T), typeof(StartupHistoryChart), new FrameworkPropertyMetadata(def, FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<BootPoint> Points { get => (IReadOnlyList<BootPoint>)GetValue(PointsProperty); set => SetValue(PointsProperty, value); }
    /// <summary>Local time of the latest step change, or null for none.</summary>
    public DateTime? StepTime { get => (DateTime?)GetValue(StepTimeProperty); set => SetValue(StepTimeProperty, value); }
    public string StepTag { get => (string)GetValue(StepTagProperty); set => SetValue(StepTagProperty, value); }
    public Brush Line { get => (Brush)GetValue(LineProperty); set => SetValue(LineProperty, value); }
    public Brush StepBrush { get => (Brush)GetValue(StepBrushProperty); set => SetValue(StepBrushProperty, value); }
    public Brush Ink { get => (Brush)GetValue(InkProperty); set => SetValue(InkProperty, value); }
    public Brush GridBrush { get => (Brush)GetValue(GridBrushProperty); set => SetValue(GridBrushProperty, value); }

    protected override AutomationPeer OnCreateAutomationPeer() => new FrameworkElementAutomationPeer(this);

    protected override void OnRender(DrawingContext dc)
    {
        var points = Points;
        var width = ActualWidth - PlotLeft - PlotRight;
        var height = ActualHeight - PlotTop - PlotBottom;
        if (points.Count < 2 || width <= 0 || height <= 0) return;

        var lo = Math.Floor(points.Min(p => p.Seconds) * 0.9);
        var hi = Math.Max(lo + 1, Math.Ceiling(points.Max(p => p.Seconds) * 1.05));
        var first = points[0].LocalTime.Ticks;
        var last = points[^1].LocalTime.Ticks;
        double X(DateTime t) => ChartScale.Map(t.Ticks, first, last, PlotLeft, PlotLeft + width);
        double Y(double s) => ChartScale.Map(s, lo, hi, PlotTop + height, PlotTop);

        var gridPen = new Pen(GridBrush, 1) { DashStyle = new DashStyle([2.0, 4.0], 0) };
        foreach (var tick in new[] { lo, (lo + hi) / 2, hi })
        {
            dc.DrawLine(gridPen, new Point(PlotLeft, Y(tick)), new Point(PlotLeft + width, Y(tick)));
            Text(dc, string.Format(CultureInfo.CurrentCulture, "{0:0} {1}", tick, Strings.Get("UnitSeconds")), PlotLeft - 6, Y(tick), Ink, rightAligned: true, centred: true);
        }
        Text(dc, Strings.Get("HistoryOlder"), PlotLeft, PlotTop + height + 4, Ink);
        Text(dc, Strings.Get("HistoryLatest"), PlotLeft + width, PlotTop + height + 4, Ink, rightAligned: true);

        var step = StepTime;
        var split = step is { } s ? points.ToList().FindIndex(p => p.LocalTime >= s) : -1;
        Geometry Path(int from, int to, bool closeToBottom)
        {
            var g = new StreamGeometry();
            using (var ctx = g.Open())
            {
                ctx.BeginFigure(new Point(X(points[from].LocalTime), closeToBottom ? PlotTop + height : Y(points[from].Seconds)), closeToBottom, closeToBottom);
                if (closeToBottom) ctx.LineTo(new Point(X(points[from].LocalTime), Y(points[from].Seconds)), true, false);
                for (var i = from + 1; i <= to; i++) ctx.LineTo(new Point(X(points[i].LocalTime), Y(points[i].Seconds)), true, false);
                if (closeToBottom) ctx.LineTo(new Point(X(points[to].LocalTime), PlotTop + height), true, false);
            }
            g.Freeze();
            return g;
        }

        var fill = Line.CloneCurrentValue(); fill.Opacity = 0.12;
        dc.DrawGeometry(fill, null, Path(0, points.Count - 1, closeToBottom: true));
        // The line before the step in the normal colour, the line from the step on in the step colour.
        var pen = new Pen(Line, 2) { LineJoin = PenLineJoin.Round };
        var stepPen = new Pen(StepBrush, 2) { LineJoin = PenLineJoin.Round };
        if (split > 0)
        {
            dc.DrawGeometry(null, pen, Path(0, split, false));
            dc.DrawGeometry(null, stepPen, Path(split, points.Count - 1, false));
            var x = X(points[split].LocalTime);
            dc.DrawLine(new Pen(StepBrush, 1) { DashStyle = new DashStyle([3.0, 3.0], 0) }, new Point(x, PlotTop - 2), new Point(x, PlotTop + height));
            if (StepTag.Length > 0) Text(dc, StepTag, x + 6, 0, StepBrush);
        }
        else dc.DrawGeometry(null, pen, Path(0, points.Count - 1, false));
    }

    private void Text(DrawingContext dc, string text, double x, double y, Brush brush, bool rightAligned = false, bool centred = false)
    {
        var t = new FormattedText(text, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(new FontFamily("Segoe UI Variable Text, Segoe UI"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal),
            11, brush, VisualTreeHelper.GetDpi(this).PixelsPerDip);
        dc.DrawText(t, new Point(rightAligned ? x - t.Width : x, centred ? y - t.Height / 2 : y));
    }
}
