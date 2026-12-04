namespace Revifox.WinGet.Tests;

public sealed class WinGetReaderTests
{
    private const string ExportJson = """
        {"$schema":"x","Sources":[{"Packages":[{"PackageIdentifier":"Git.Git","Version":"2.40.0"},{"PackageIdentifier":"Notepad++.Notepad++","Version":"8.5"}],"SourceDetails":{"Name":"winget"}}]}
        """;

    // Column positions come from the header: names and widths here are not English on purpose where it matters.
    private const string UpgradeTable =
        "   - \r\n" +
        "Name         Id                   Version Available Source\r\n" +
        "---------------------------------------------------------\r\n" +
        "Git          Git.Git              2.40.0  2.41.0    winget\r\n" +
        "Notepad++    Notepad++.Notepad++  8.5     8.6       winget\r\n" +
        "2 upgrades available.\r\n";

    private sealed class FakeRunner(string? export, string upgradeOutput, bool launched = true, int upgradeExit = 0, bool timedOut = false) : IWinGetProcessRunner
    {
        public List<string[]> Calls { get; } = [];

        public Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
        {
            Calls.Add([.. arguments]);
            if (!launched) return Task.FromResult(new WinGetProcessResult(false, 0, "", false));
            if (arguments[0] == "export")
            {
                if (export is not null) File.WriteAllText(arguments[arguments.ToList().IndexOf("-o") + 1], export);
                return Task.FromResult(new WinGetProcessResult(true, 0, "", false));
            }
            return Task.FromResult(new WinGetProcessResult(true, timedOut ? -1 : upgradeExit, upgradeOutput, timedOut));
        }
    }

    private static Task<WinGetInventory> Read(FakeRunner runner) => new WinGetReader(runner).ReadAsync();

    [Fact]
    public async Task Merges_the_export_with_the_upgrade_table_and_only_ever_lists()
    {
        var runner = new FakeRunner(ExportJson, UpgradeTable);
        var inv = await Read(runner);
        Assert.Equal(WinGetReadStatus.Ok, inv.Status);
        Assert.Equal(2, inv.Apps.Count);
        var git = inv.Apps.Single(a => a.Id == "Git.Git");
        Assert.Equal(("Git", "2.40.0", "2.41.0"), (git.Name, git.Version, git.AvailableVersion));
        Assert.Equal("8.6", inv.Apps.Single(a => a.Id == "Notepad++.Notepad++").AvailableVersion);

        // Read-only: exactly the two listing verbs, never an agreement flag, never a mutating verb.
        Assert.Equal(["export", "upgrade"], runner.Calls.Select(c => c[0]));
        Assert.DoesNotContain(runner.Calls.SelectMany(c => c), a => a.StartsWith("--accept", StringComparison.Ordinal) || a is "install" or "uninstall");
    }

    [Fact]
    public async Task A_row_that_does_not_line_up_fails_the_read_instead_of_silently_dropping_rows()
    {
        // A single-spaced row after a good one used to end the table early (an undercount); now it is a mismatch.
        var table = UpgradeTable.Replace("2 upgrades available.", "Wide Wide App Some.Id 1.0 2.0 winget" + Environment.NewLine + "2 upgrades available.");
        Assert.Equal(WinGetReadStatus.Failed, (await Read(new FakeRunner(ExportJson, table))).Status);
        // A footer whose count disagrees with the rows read is a mismatch too.
        Assert.Equal(WinGetReadStatus.Failed, (await Read(new FakeRunner(ExportJson, UpgradeTable.Replace("2 upgrades", "5 upgrades")))).Status);
    }

    [Fact]
    public async Task An_installed_app_without_an_update_has_no_available_version()
    {
        var inv = await Read(new FakeRunner(ExportJson, "No installed package found matching input criteria.\r\n"));
        Assert.Equal(WinGetReadStatus.Ok, inv.Status);
        Assert.All(inv.Apps, a => Assert.Null(a.AvailableVersion));
    }

    [Fact]
    public async Task A_missing_winget_is_NotInstalled()
    {
        var inv = await Read(new FakeRunner(null, "", launched: false));
        Assert.Equal(WinGetReadStatus.NotInstalled, inv.Status);
        Assert.Empty(inv.Apps);
    }

    [Theory]
    [InlineData("Nom          Id                   Version Dispo.    Source\r\n---------------------------------------------------------\r\nGit          Git.Git              2.40.0  2.41.0    winget\r\n", true)]   // localized header words parse the same
    [InlineData("Name Id Version Available Source Extra\r\n----------------------------------------------\r\nGit Git.Git 2.40.0 2.41.0 winget x\r\n", false)]                                 // 6 columns
    [InlineData("Name   Id    Version\r\n------------------------------\r\nGit    Git.Git   2.40.0\r\n", false)]                                                                // 3 columns
    [InlineData("Name         Id                   Version Available Source\r\n---------------------------------------------------------\r\nGit          Git.Git              2.40.0  2.41.0    winget\r\nBad          bad id!              1       2         winget\r\n", false)] // id outside the charset
    [InlineData("Name         Id                   Version Available Source\r\n---------------------------------------------------------\r\nGit       グットGit.Git     2.40.0  2.41.0    winget\r\n", false)]  // misaligned row
    [InlineData("████ garbage \u0001\u0002\r\nmore garbage\r\nstill garbage\r\nand more\r\n", false)]                                                          // no table, too long to be a message
    [InlineData("---------------------------------------------------------\r\nGit          Git.Git              2.40.0  2.41.0    winget\r\n", false)]      // dash line without a header
    public async Task Localized_or_garbled_upgrade_output(string table, bool ok)
    {
        var inv = await Read(new FakeRunner(ExportJson, table));
        Assert.Equal(ok ? WinGetReadStatus.Ok : WinGetReadStatus.Failed, inv.Status);
        if (!ok) Assert.Empty(inv.Apps);
    }

    [Fact]
    public async Task Timeout_nonzero_exit_and_bad_export_are_Failed()
    {
        Assert.Equal(WinGetReadStatus.Failed, (await Read(new FakeRunner(ExportJson, UpgradeTable, timedOut: true))).Status);
        Assert.Equal(WinGetReadStatus.Failed, (await Read(new FakeRunner(ExportJson, UpgradeTable, upgradeExit: 1))).Status);
        Assert.Equal(WinGetReadStatus.Failed, (await Read(new FakeRunner(null, UpgradeTable))).Status);             // export wrote nothing
        Assert.Equal(WinGetReadStatus.Failed, (await Read(new FakeRunner("{not json", UpgradeTable))).Status);
        Assert.Equal(WinGetReadStatus.Failed, (await Read(new FakeRunner("""{"Sources":[{"Packages":[{"PackageIdentifier":"bad id"}]}]}""", UpgradeTable))).Status);
        Assert.Equal(WinGetReadStatus.Failed, (await Read(new FakeRunner("""{"Sources":[{"Packages":[null]}]}""", UpgradeTable))).Status);
    }
}
