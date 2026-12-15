using Revifox.Core;

namespace Revifox.WinGet.Tests;

public sealed class WinGetBulkTests
{
    private sealed class Fake(WinGetProcessResult result) : IWinGetProcessRunner
    {
        public List<IReadOnlyList<string>> Calls { get; } = [];
        public Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) { Calls.Add(arguments); return Task.FromResult(result); }
    }

    [Theory]
    [InlineData("Mozilla.Firefox")]
    [InlineData("7zip.7zip")]
    [InlineData("Notepad++.Notepad++")]
    [InlineData("Python.Python.3.13")]
    [InlineData("Microsoft.Sysinternals.ProcessExplorer")]
    public void Real_package_ids_are_accepted(string id) => Assert.True(WinGetPackageId.IsValid(id));

    [Theory]
    [InlineData("")]
    [InlineData("nodot")]
    [InlineData("a.b c")]
    [InlineData("Git.Git & calc")]
    [InlineData("Git.Git;calc")]
    [InlineData("Git.Git|calc")]
    [InlineData("Git.\"Git\"")]
    [InlineData("Git.Git'")]
    [InlineData("Git.Git\n")]
    [InlineData("-Git.Git")]
    [InlineData("--source.evil")]
    [InlineData(".Git")]
    [InlineData("Git.")]
    [InlineData("C:\\x.exe")]
    [InlineData("a/b.c")]
    [InlineData("%PATH%.x")]
    [InlineData("$(calc).x")]
    public void Anything_that_is_not_a_package_id_is_refused(string id)
    {
        Assert.False(WinGetPackageId.IsValid(id));
        Assert.Null(WinGetBulk.Arguments(BulkAction.Install, id));
    }

    [Fact]
    public void The_id_is_passed_as_one_argument_of_a_fixed_list()
    {
        var install = WinGetBulk.Arguments(BulkAction.Install, "VideoLAN.VLC")!;
        Assert.Equal(["install", "--id", "VideoLAN.VLC", "-e", "--source", "winget", "--scope", "machine", "--silent", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"], install);
        var uninstall = WinGetBulk.Arguments(BulkAction.Uninstall, "VideoLAN.VLC")!;
        Assert.Equal("uninstall", uninstall[0]);
        Assert.DoesNotContain("--accept-package-agreements", uninstall);
        Assert.Contains("--scope", uninstall);
        Assert.Contains("machine", uninstall);
    }

    [Theory]
    [InlineData(0, false, BulkOutcome.Succeeded)]
    [InlineData(3010, false, BulkOutcome.RebootRequired)]
    [InlineData(-1978335189, false, BulkOutcome.NoUpdateAvailable)] // 0x8A15002B UPDATE_NOT_APPLICABLE: a distinct, honest outcome, not a generic failure
    [InlineData(-1978335212, false, BulkOutcome.PackageNotFound)]
    [InlineData(-1, true, BulkOutcome.TimedOut)]
    public async Task Each_app_gets_its_own_result(int exit, bool timedOut, BulkOutcome expected)
    {
        var fake = new Fake(new(true, exit, "", timedOut));
        var r = await WinGetBulk.RunAsync(fake, BulkAction.Install, "Git.Git", CancellationToken.None);
        Assert.Equal((expected, exit), (r.Outcome, r.ExitCode));
        Assert.Single(fake.Calls);
    }

    [Fact]
    public async Task A_missing_winget_is_unavailable_and_a_bad_id_never_reaches_the_runner()
    {
        var fake = new Fake(new(false, 0, "", false));
        Assert.Equal(BulkOutcome.Unavailable, (await WinGetBulk.RunAsync(fake, BulkAction.Uninstall, "Git.Git", CancellationToken.None)).Outcome);
        Assert.Equal(BulkOutcome.Failed, (await WinGetBulk.RunAsync(fake, BulkAction.Install, "Git.Git & calc", CancellationToken.None)).Outcome);
        Assert.Single(fake.Calls);
    }

    [Fact]
    public async Task The_real_runner_refuses_any_argument_list_that_is_not_the_exact_bulk_shape()
    {
        var runner = new WinGetBulkRunner();
        foreach (var args in new IReadOnlyList<string>[]
        {
            ["install", "--id", "Git.Git & calc", "-e"],
            ["install", "--id", "Git.Git", "--source", "evil"],
            ["source", "add", "--id", "Git.Git"],
            [],
        })
            Assert.False((await runner.RunAsync(args, TimeSpan.FromSeconds(1), CancellationToken.None)).Launched);
    }
}

public sealed class WinGetBulkResolveTests
{
    [Fact]
    public void The_newest_app_installer_is_chosen_by_version_number_not_by_text()
    {
        string[] names =
        [
            "Microsoft.DesktopAppInstaller_1.9.2.0_x64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_1.25.340.0_x64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_1.10.0.0_x64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_notaversion_x64__8wekyb3d8bbwe",
        ];
        Assert.Equal(names[1], WinGetBulkRunner.Newest(names));
        Assert.Null(WinGetBulkRunner.Newest([]));
        Assert.Null(WinGetBulkRunner.Newest([names[3]]));
    }

    [Fact]
    public void Windows_can_say_where_App_Installer_lives_on_this_machine()
    {
        // Real machine: when the user has winget (the per-user alias exists), the package lookup must find the protected copy too.
        var hasWinget = WinGetProcessRunner.Resolve(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)) is not null;
        var exe = WinGetBulkRunner.Resolve(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        if (hasWinget) Assert.True(exe is not null && File.Exists(exe) && exe.EndsWith("winget.exe", StringComparison.OrdinalIgnoreCase));
    }
}
