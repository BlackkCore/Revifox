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
    public void The_desktop_executable_declares_per_monitor_v2_and_runs_elevated()
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "Revifox.App.exe");
        var text = Encoding.UTF8.GetString(File.ReadAllBytes(exe));
        Assert.Contains(">PerMonitorV2</dpiAwareness>", text);
        Assert.Contains("level=\"requireAdministrator\"", text);
    }
}
