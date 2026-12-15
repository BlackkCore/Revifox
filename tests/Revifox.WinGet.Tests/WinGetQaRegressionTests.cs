using Revifox.WinGet;
using Xunit;

namespace Revifox.WinGet.Tests;

public sealed class WinGetQaRegressionTests
{
    [Fact]
    public void ParseSearchTable_handles_east_asian_wide_characters_and_truncation_footer()
    {
        // Exact real-world WinGet v1.11.510 output for `winget search --query chrome --source winget`
        const string output = """
            Name                                            Id                              Version       Match
            -------------------------------------------------------------------------------------------------------------
            Google Chrome                                   Google.Chrome                   157.0.8103.79 Moniker: chrome
            115浏览器                                       115.115Chrome                   36.0.1        
            <additional entries truncated due to result limit>
            """;

        var rows = WinGetDiscoveryClient.ParseSearchTable(output, "winget");
        Assert.NotNull(rows);
        Assert.Equal(2, rows!.Count);
        Assert.Equal(("Google Chrome", "Google.Chrome", "157.0.8103.79"), rows[0]);
        Assert.Equal(("115浏览器", "115.115Chrome", "36.0.1"), rows[1]);
    }

    [Fact]
    public void ParseUpgradeTable_handles_east_asian_wide_characters_and_plus_in_package_id()
    {
        const string output = """
            Name                                                   Id                            Version       Available     Source
            -----------------------------------------------------------------------------------------------------------------------
            Microsoft Visual C++ 2015-2022 Redistributable (x86) … Microsoft.VCRedist.2015+.x86  14.42.34438.0 14.52.37029.0 winget
            115浏览器                                              115.115Chrome                 35.0.0        36.0.1        winget
            2 upgrades available.
            """;

        var rows = WinGetReader.ParseUpgradeTable(output);
        Assert.NotNull(rows);
        Assert.Equal(2, rows!.Count);
        Assert.Equal("Microsoft.VCRedist.2015+.x86", rows[0].Id);
        Assert.Equal("14.52.37029.0", rows[0].AvailableVersion);
        Assert.Equal("115.115Chrome", rows[1].Id);
        Assert.Equal("36.0.1", rows[1].AvailableVersion);
    }

    [Fact]
    public void QuoteArg_preserves_single_backslashes_in_windows_paths_with_spaces()
    {
        const string exePath = @"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.26.509.0_x64__8wekyb3d8bbwe\winget.exe";
        var quoted = WindowsDualContextWinGetLauncher.QuoteArg(exePath);

        Assert.Equal($"\"{exePath}\"", quoted);
        Assert.DoesNotContain(@"\\", quoted);

        // Trailing backslash before closing quote MUST be doubled per CommandLineToArgvW rules.
        Assert.Equal("\"C:\\Program Files\\\\\"", WindowsDualContextWinGetLauncher.QuoteArg(@"C:\Program Files\"));
        // Embedded quote must be escaped.
        Assert.Equal("\"say \\\"hi\\\"\"", WindowsDualContextWinGetLauncher.QuoteArg("say \"hi\""));
        // Simple token without spaces stays unquoted.
        Assert.Equal("7zip.7zip", WindowsDualContextWinGetLauncher.QuoteArg("7zip.7zip"));
    }
}
