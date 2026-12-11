using Revifox.Core;

namespace Revifox.Core.Tests;

public class DevPathsTests
{
    [Fact]
    public void DefaultDatabasePath_IsUnderLocalAppDataDevFolder_AndCreatesNothing()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var expectedDir = Path.Combine(local, "Revifox-dev");
        var expectedFile = Path.Combine(expectedDir, "measurements.db");
        var fileExistedBefore = File.Exists(expectedFile);
        var dirExistedBefore = Directory.Exists(expectedDir);

        var path = DevPaths.DefaultDatabasePath;

        Assert.StartsWith(local, path);
        Assert.EndsWith(Path.Combine("Revifox-dev", "measurements.db"), path);
        Assert.Equal(expectedFile, path);
        Assert.Equal(fileExistedBefore, File.Exists(expectedFile));
        Assert.Equal(dirExistedBefore, Directory.Exists(expectedDir));
    }
}
