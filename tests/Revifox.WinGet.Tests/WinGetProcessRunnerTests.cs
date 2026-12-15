namespace Revifox.WinGet.Tests;

/// <summary>The runner's path and output rules, without ever launching winget.</summary>
public sealed class WinGetProcessRunnerTests
{
    [Fact]
    public void Winget_is_only_ever_the_users_app_alias_never_a_bare_name()
    {
        var root = Path.Combine(Path.GetTempPath(), "revifox-winget-" + Guid.NewGuid().ToString("N"));
        try
        {
            Assert.Null(WinGetProcessRunner.Resolve(root));       // not there: not installed, no PATH search
            Assert.Null(WinGetProcessRunner.Resolve(null));
            Assert.Null(WinGetProcessRunner.Resolve(""));
            var dir = Directory.CreateDirectory(Path.Combine(root, "Microsoft", "WindowsApps")).FullName;
            File.WriteAllText(Path.Combine(dir, "winget.exe"), "");
            Assert.Equal(Path.Combine(dir, "winget.exe"), WinGetProcessRunner.Resolve(root));
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public async Task Output_over_the_cap_is_refused_not_cut()
    {
        Assert.Equal("abc", await WinGetProcessRunner.ReadCappedAsync(new StringReader("abc"), 3, TestContext.Current.CancellationToken));
        Assert.Null(await WinGetProcessRunner.ReadCappedAsync(new StringReader(new string('x', 20_000)), 10_000, TestContext.Current.CancellationToken));
    }
}
