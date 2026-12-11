using System.Threading;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Revifox.App.Timeline;

namespace Revifox.App.Tests.Timeline;

public class BootChartTests
{
    [Fact]
    public void Map_ScalesLinearly_AndMapsDegenerateRangeToMiddle()
    {
        Assert.Equal(175, ChartScale.Map(25, 0, 100, 200, 100));
        Assert.Equal(50, ChartScale.Map(7, 7, 7, 0, 100));
    }

    [Theory]
    [InlineData(1.0)]
    [InlineData(2.0)]
    [InlineData(3.0)]
    [InlineData(31.5)]
    [InlineData(100.0)]
    public void TickLabels_NeverRepeatAndAlwaysHaveZeroAndTop(double yMax)
    {
        var labels = ChartScale.TickLabels(yMax, System.Globalization.CultureInfo.InvariantCulture).Select(t => t.Label).ToList();
        Assert.Equal(labels.Count, labels.Distinct().Count());
        Assert.Equal("0", labels[0]);
        Assert.Equal(yMax.ToString("0", System.Globalization.CultureInfo.InvariantCulture), labels[^1]);
    }

    [Fact]
    public void TickLabels_SmallMax_DropsTheMiddleTick_NormalMaxKeepsIt()
    {
        Assert.Equal(2, ChartScale.TickLabels(1, System.Globalization.CultureInfo.InvariantCulture).Count);
        Assert.Equal(3, ChartScale.TickLabels(60, System.Globalization.CultureInfo.InvariantCulture).Count);
    }

    // Plot spans 12..230 in a 260 px control; label is 16 px high.
    private static double LabelTop(double lineY, double lastPointY) => BootChart.MedianLabelTop(lineY, lastPointY, 16, 230);

    [Fact]
    public void MedianLabel_LastPointBelowTheLine_GoesAboveTheLine() => Assert.True(LabelTop(100, 150) + 16 <= 100);

    [Fact]
    public void MedianLabel_LastPointAboveTheLine_GoesBelowTheLine() => Assert.True(LabelTop(100, 40) >= 100);

    [Fact]
    public void MedianLabel_LineAtTheTop_NeverExtendsAboveTheControl_AndSitsBelowTheLine()
    {
        var top = LabelTop(12, 150); // wants "above", which would start at -8
        Assert.True(top >= 0);
        Assert.True(top >= 12);
    }

    [Fact]
    public void MedianLabel_LineAtTheBottom_StaysInsideThePlot()
    {
        var top = LabelTop(230, 40); // wants "below", which would run past the axis
        Assert.True(top + 16 <= 230);
        Assert.True(top >= 0);
    }

    [Theory]
    [InlineData(12, 12)]
    [InlineData(12, 230)]
    [InlineData(230, 230)]
    [InlineData(100, 100)]
    [InlineData(20, 20)]
    public void MedianLabel_AlwaysInsideTheControl(double lineY, double lastY)
    {
        var top = LabelTop(lineY, lastY);
        Assert.InRange(top, 0, 230 - 16);
    }

    private static readonly DateTime T0 = new(2026, 11, 1, 8, 0, 0, DateTimeKind.Local);

    public static TheoryData<int[], double?> Shapes => new()
    {
        { [], null },
        { [30], 30.0 },
        { [30, 30, 30], 30.0 },
        { [20, 45, 31, 80], 38.0 },
    };

    [Theory]
    [MemberData(nameof(Shapes))]
    public void Render_DoesNotThrow_ForEmptySingleIdenticalAndNormalData(int[] seconds, double? median)
    {
        // Rendering needs an STA thread; this only guards OnRender against divide-by-zero and empty-data crashes.
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                var chart = new BootChart
                {
                    Points = seconds.Select((s, i) => new BootPoint(T0.AddDays(i), s)).ToList(),
                    MedianSeconds = median,
                    MedianIsPreliminary = true,
                    Foreground = Brushes.Black,
                    Accent = Brushes.Blue,
                };
                chart.Measure(new Size(600, 260));
                chart.Arrange(new Rect(0, 0, 600, 260));
                var bitmap = new RenderTargetBitmap(600, 260, 96, 96, PixelFormats.Pbgra32);
                bitmap.Render(chart);
            }
            catch (Exception ex) { failure = ex; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        Assert.Null(failure);
    }
}
