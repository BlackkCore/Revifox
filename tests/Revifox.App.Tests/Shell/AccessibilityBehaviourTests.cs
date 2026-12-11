using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Revifox.App.Design;

namespace Revifox.App.Tests.Shell;

/// <summary>P8-I08: status changes are announced, progress respects the animation setting, and the app declares per-monitor DPI.</summary>
public sealed class AccessibilityBehaviourTests
{
    [Fact]
    public void A_changed_status_line_and_banner_are_announced_once_and_hidden_ones_are_not()
    {
        var said = new List<string>();
        WpfHost.Invoke(() =>
        {
            DesignTheme.Install(ThemeVariant.Light);
            var line = new LiveText();
            var banner = new StatusBanner { Prefix = "Note:" };
            var hidden = new LiveText { Visibility = Visibility.Collapsed };
            var panel = new StackPanel();
            foreach (var child in new UIElement[] { line, banner, hidden }) panel.Children.Add(child);
            var window = new Window { Content = panel, Width = 200, Height = 200, Left = -10000, Top = -10000, ShowActivated = false, ShowInTaskbar = false };
            window.Show();
            Action<string> hear = said.Add;
            Announcer.Announced += hear;
            try
            {
                window.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
                said.Clear();
                line.Text = "Checking";
                banner.Message = "Scan finished";
                hidden.Text = "not shown";
                window.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
            }
            finally
            {
                Announcer.Announced -= hear;
                window.Close();
            }
        });
        Assert.Equal(["Checking", "Note: Scan finished"], said);
    }

    [Fact]
    public void With_animations_off_the_working_bar_is_still_and_still_indeterminate()
    {
        WpfHost.Invoke(() =>
        {
            DesignTheme.Install(ThemeVariant.Light);
            try
            {
                DesignTheme.ForceReducedMotion(true);
                var still = new BusyBar();
                Assert.True(still.IsIndeterminate);
                Assert.Equal(typeof(Border), still.Template.VisualTree.Type);
                DesignTheme.ForceReducedMotion(false);
                Assert.Equal(DependencyProperty.UnsetValue, new BusyBar().ReadLocalValue(Control.TemplateProperty));
            }
            finally { DesignTheme.ForceReducedMotion(null); }
        });
    }

    [Fact]
    public void The_desktop_executable_declares_per_monitor_v2_and_runs_unelevated()
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "Revifox.App.exe");
        var text = Encoding.UTF8.GetString(File.ReadAllBytes(exe));
        Assert.Contains(">PerMonitorV2</dpiAwareness>", text);
        Assert.Contains("level=\"asInvoker\"", text);
        Assert.DoesNotContain("requireAdministrator", text);
    }
}
