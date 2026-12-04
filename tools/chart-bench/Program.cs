using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Revifox.App.Design.Gallery;
using Revifox.App.Timeline;
using ScottPlot.WPF;

internal static class Program
{
    // Same gallery, same fixture, same windows; only the BootChart inside the timeline card is replaced by a ScottPlot scatter with a median line.
    [STAThread]
    public static void Main()
    {
        GalleryWindow.Customize = window => window.Loaded += (_, _) =>
        {
            var chart = Find<BootChart>(window);
            // Fail loudly: a silent no-op would measure the custom chart and call it ScottPlot.
            if (chart is null || chart.Parent is not Panel panel) throw new InvalidOperationException("BootChart not found in the gallery window.");
            var plot = new WpfPlot { Height = chart.Height, FlowDirection = FlowDirection.LeftToRight };
            var scatter = plot.Plot.Add.Scatter(chart.Points.Select(p => p.LocalTime.ToOADate()).ToArray(), chart.Points.Select(p => p.Seconds).ToArray());
            scatter.Color = ScottPlot.Color.FromHex("#49CDC2");
            if (chart.MedianSeconds is { } m) plot.Plot.Add.HorizontalLine(m).LinePattern = ScottPlot.LinePattern.Dashed;
            plot.Plot.Axes.DateTimeTicksBottom();
            plot.Refresh();
            var at = panel.Children.IndexOf(chart);
            panel.Children.RemoveAt(at);
            panel.Children.Insert(at, plot);
        };
        Revifox.App.App.Main();
    }

    private static T? Find<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T hit) return hit;
            if (Find<T>(child) is { } nested) return nested;
        }
        return null;
    }
}
