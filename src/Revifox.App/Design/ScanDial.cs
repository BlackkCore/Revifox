using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;

namespace Revifox.App.Design;

/// <summary>
/// The Revifox mark inside scanning rings. Decorative: the state is always in the text beside it. The sweep turns only while a scan runs, the dial is
/// on screen, the window is not minimized and Windows animations are on; with animations off the sweep stands still.
/// </summary>
public sealed class ScanDial : Viewbox
{
    public static readonly DependencyProperty IsActiveProperty =
        DependencyProperty.Register(nameof(IsActive), typeof(bool), typeof(ScanDial), new PropertyMetadata(false, (d, _) => ((ScanDial)d).Follow()));

    private const double Size = 200;
    private readonly RotateTransform _turn = new(0, Size / 2, Size / 2);
    private readonly Canvas _sweep = new() { Width = Size, Height = Size };
    private Window? _window;

    public bool IsActive { get => (bool)GetValue(IsActiveProperty); set => SetValue(IsActiveProperty, value); }
    internal bool IsSpinning { get; private set; }

    public ScanDial()
    {
        FlowDirection = FlowDirection.LeftToRight; // the mark and the sweep read the same in both languages
        var face = new Grid { Width = Size, Height = Size };
        face.Children.Add(Ring(196, "Ph.Stroke.Subtle", 1));
        face.Children.Add(Ring(160, "Ph.Stroke.Strong", 1, dashes: [1, 6]));
        face.Children.Add(Ring(124, "Ph.Stroke.Subtle", 1));
        var disc = new Ellipse { Width = 92, Height = 92 };
        disc.SetResourceReference(Shape.FillProperty, "Ph.Accent.Soft");
        face.Children.Add(disc);
        Arc(98, 90, 3, 1);
        Arc(80, 40, 2, 0.5);
        _sweep.RenderTransform = _turn;
        face.Children.Add(_sweep);
        var mark = new Image { Width = 52, Height = 52, Source = new BitmapImage(new Uri("pack://application:,,,/Revifox.App;component/Assets/revifox-mark.png")) };
        RenderOptions.SetBitmapScalingMode(mark, BitmapScalingMode.HighQuality);
        face.Children.Add(mark);
        Child = face;
        IsVisibleChanged += (_, _) => Follow();
        Loaded += (_, _) =>
        {
            _window = Window.GetWindow(this);
            if (_window is not null) _window.StateChanged += OnWindowStateChanged;
            Follow();
        };
        Unloaded += (_, _) =>
        {
            if (_window is not null) _window.StateChanged -= OnWindowStateChanged;
            _window = null;
            Stop();
        };
        Follow();
    }

    private static Ellipse Ring(double diameter, string brush, double thickness, DoubleCollection? dashes = null)
    {
        var ring = new Ellipse { Width = diameter, Height = diameter, StrokeThickness = thickness, StrokeDashArray = dashes ?? [] };
        ring.SetResourceReference(Shape.StrokeProperty, brush);
        return ring;
    }

    // An accent arc on the sweep layer, from twelve o'clock clockwise.
    private void Arc(double radius, double degrees, double thickness, double opacity)
    {
        const double c = Size / 2;
        var end = (degrees - 90) * Math.PI / 180;
        var figure = new PathFigure { StartPoint = new Point(c, c - radius) };
        figure.Segments.Add(new ArcSegment(new Point(c + radius * Math.Cos(end), c + radius * Math.Sin(end)), new System.Windows.Size(radius, radius), 0, degrees > 180, SweepDirection.Clockwise, true));
        var path = new System.Windows.Shapes.Path { Data = new PathGeometry([figure]), StrokeThickness = thickness, Opacity = opacity, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round };
        path.SetResourceReference(Shape.StrokeProperty, "Ph.Accent");
        _sweep.Children.Add(path);
    }

    private void OnWindowStateChanged(object? sender, EventArgs e) => Follow();

    private void Follow()
    {
        _sweep.Visibility = IsActive ? Visibility.Visible : Visibility.Hidden;
        if (IsActive && IsVisible && DesignTheme.AnimationsEnabled && _window?.WindowState != WindowState.Minimized)
        {
            if (IsSpinning) return;
            IsSpinning = true;
            _turn.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(2)) { RepeatBehavior = RepeatBehavior.Forever });
        }
        else Stop();
    }

    private void Stop()
    {
        if (!IsSpinning) return;
        IsSpinning = false;
        _turn.BeginAnimation(RotateTransform.AngleProperty, null);
    }
}
