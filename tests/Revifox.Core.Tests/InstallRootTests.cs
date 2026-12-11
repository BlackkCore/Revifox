using Revifox.Core;

namespace Revifox.Core.Tests;

/// <summary>Setup records the chosen folder in HKLM (admin-only); the app, engine and watcher trust that one folder.</summary>
public sealed class InstallRootTests
{
    [Fact]
    public void Without_a_record_the_default_Program_Files_folder_is_the_install_root()
    {
        Assert.Equal(AppPaths.DefaultInstallRoot, AppPaths.ResolveInstallRoot(null));
        Assert.EndsWith(@"\Revifox", AppPaths.DefaultInstallRoot, StringComparison.Ordinal);
    }

    [Fact]
    public void The_recorded_folder_replaces_the_default()
    {
        const string chosen = @"D:\My Tools\Revifox\";
        var root = AppPaths.ResolveInstallRoot(chosen);

        Assert.Equal(@"D:\My Tools\Revifox", root);
        Assert.Equal(RuntimeMode.Installed, AppPaths.DetectRuntimeMode(@"D:\My Tools\Revifox\Revifox.App.exe", [root]));
        Assert.Equal(RuntimeMode.Portable, AppPaths.DetectRuntimeMode(@"D:\My Tools\RevifoxEvil\Revifox.App.exe", [root]));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Revifox")]
    [InlineData(@"\\server\share\Revifox")]
    [InlineData(@"C:\")]
    [InlineData(@"C:\Tools\..")]
    public void A_record_that_is_not_a_plain_local_folder_is_ignored(string recorded) =>
        Assert.Equal(AppPaths.DefaultInstallRoot, AppPaths.ResolveInstallRoot(recorded));
}
