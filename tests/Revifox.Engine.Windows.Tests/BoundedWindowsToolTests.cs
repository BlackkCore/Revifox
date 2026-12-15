using Revifox.Windows;
using System.Diagnostics;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class BoundedWindowsToolTests
{
    [Fact]
    public void Windows_tool_drains_both_streams_and_refuses_pre_cancelled_launch()
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (var arg in new[] { "/d", "/c", "echo stdout & echo stderr 1>&2" }) start.ArgumentList.Add(arg);
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        Assert.True(BoundedWindowsTool.Run(new ProcessStartInfo("missing-fixture-executable.exe"), TimeSpan.FromSeconds(5), cancelled.Token).Cancelled);
        var result = BoundedWindowsTool.Run(start, TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("stdout", result.StdOut);
        Assert.Contains("stderr", result.StdErr);
    }

    [Fact]
    public void Windows_tool_reports_timeout_while_its_child_is_waiting_on_a_pipe()
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
            RedirectStandardInput = true,
        };
        foreach (var arg in new[] { "/d", "/c", "set /p revifox_fixture=" }) start.ArgumentList.Add(arg);
        var result = BoundedWindowsTool.Run(start, TimeSpan.FromMilliseconds(300), TestContext.Current.CancellationToken);
        Assert.False(result.Cancelled);
        Assert.Equal(-1, result.ExitCode);
        Assert.Contains("exceeded", result.StdErr);
    }
}
