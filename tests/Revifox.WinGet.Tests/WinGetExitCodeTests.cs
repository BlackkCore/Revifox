using Revifox.Core;

namespace Revifox.WinGet.Tests;

/// <summary>One table, from Microsoft's published winget return codes.</summary>
public sealed class WinGetExitCodeTests
{
    [Theory]
    [InlineData(0, WinGetResultKind.Succeeded)]
    [InlineData(3010, WinGetResultKind.RestartRequired)]
    [InlineData(1641, WinGetResultKind.RestartRequired)]
    [InlineData(unchecked((int)0x8A150109), WinGetResultKind.RestartRequired)]   // INSTALL_REBOOT_REQUIRED_TO_FINISH
    [InlineData(unchecked((int)0x8A15010B), WinGetResultKind.RestartRequired)]   // INSTALL_REBOOT_INITIATED
    [InlineData(unchecked((int)0x8A150061), WinGetResultKind.AlreadyInstalled)]  // PACKAGE_ALREADY_INSTALLED
    [InlineData(unchecked((int)0x8A15010D), WinGetResultKind.AlreadyInstalled)]  // INSTALL_ALREADY_INSTALLED
    [InlineData(unchecked((int)0x8A15002B), WinGetResultKind.NoUpdateAvailable)] // UPDATE_NOT_APPLICABLE
    [InlineData(unchecked((int)0x8A150014), WinGetResultKind.PackageNotFound)]   // NO_APPLICATIONS_FOUND (never a success)
    [InlineData(unchecked((int)0x8A150017), WinGetResultKind.PackageNotFound)]   // NO_MANIFEST_FOUND
    [InlineData(unchecked((int)0x8A150010), WinGetResultKind.NoApplicableInstaller)]
    [InlineData(unchecked((int)0x8A150011), WinGetResultKind.Failed)]            // INSTALLER_HASH_MISMATCH
    [InlineData(unchecked((int)0x8A150107), WinGetResultKind.Failed)]            // INSTALL_NO_NETWORK
    [InlineData(1, WinGetResultKind.Failed)]
    [InlineData(-1, WinGetResultKind.Failed)]
    public void Every_known_code_maps_to_one_honest_kind(int code, WinGetResultKind expected) =>
        Assert.Equal(expected, WinGetExitCodes.Classify(code));

    [Theory]
    [InlineData(0, BulkOutcome.Succeeded)]
    [InlineData(1641, BulkOutcome.RebootRequired)]
    [InlineData(unchecked((int)0x8A150061), BulkOutcome.AlreadyInstalled)]
    [InlineData(unchecked((int)0x8A15002B), BulkOutcome.NoUpdateAvailable)]
    [InlineData(unchecked((int)0x8A150014), BulkOutcome.PackageNotFound)]
    [InlineData(unchecked((int)0x8A150011), BulkOutcome.Failed)]
    public async Task Bulk_run_reports_the_distinct_outcome(int code, BulkOutcome expected)
    {
        var runner = new FixedRunner(new WinGetProcessResult(true, code, "", false));
        var r = await WinGetBulk.RunAsync(runner, BulkAction.Install, "7zip.7zip", TestContext.Current.CancellationToken);
        Assert.Equal(expected, r.Outcome);
    }

    [Fact]
    public async Task Broker_does_not_call_not_found_a_success_and_asks_the_other_context_before_giving_up()
    {
        var launcher = new ScriptedLauncher(elevated: unchecked((int)0x8A150010), user: unchecked((int)0x8A150014));
        var res = await new WinGetDualContextBroker(launcher).ExecuteAsync(DualContextAction.Install, "7zip.7zip", TestContext.Current.CancellationToken);
        Assert.Equal(BulkOutcome.PackageNotFound, res.Outcome);
        Assert.Equal(["elevated", "user"], launcher.Order); // machine had no fitting installer, user scope then says the package does not exist: final
    }

    [Fact]
    public async Task Broker_reports_already_installed_and_restart_required_distinctly()
    {
        var ct = TestContext.Current.CancellationToken;
        var already = await new WinGetDualContextBroker(new ScriptedLauncher(unchecked((int)0x8A150061), 0)).ExecuteAsync(DualContextAction.Install, "7zip.7zip", ct);
        Assert.Equal(BulkOutcome.AlreadyInstalled, already.Outcome);
        var restart = await new WinGetDualContextBroker(new ScriptedLauncher(unchecked((int)0x8A150109), 0)).ExecuteAsync(DualContextAction.Update, "7zip.7zip", ct);
        Assert.Equal(BulkOutcome.RebootRequired, restart.Outcome);
        var noUpdate = await new WinGetDualContextBroker(new ScriptedLauncher(unchecked((int)0x8A15002B), 0)).ExecuteAsync(DualContextAction.Update, "7zip.7zip", ct);
        Assert.Equal(BulkOutcome.NoUpdateAvailable, noUpdate.Outcome);
    }

    [Fact]
    public async Task Uninstall_of_a_machine_package_that_is_per_user_retries_in_the_user_context()
    {
        var launcher = new ScriptedLauncher(elevated: unchecked((int)0x8A150014), user: 0);
        var res = await new WinGetDualContextBroker(launcher).ExecuteAsync(DualContextAction.Uninstall, "7zip.7zip", TestContext.Current.CancellationToken);
        Assert.Equal(BulkOutcome.Succeeded, res.Outcome);
        Assert.Equal(ExecutionAccountContext.InteractiveUser, res.ContextUsed);
    }

    [Fact]
    public void Elevated_winget_is_only_ever_the_protected_package_not_the_user_alias_or_path()
    {
        // No App Installer under this fake Program Files, so there is nothing to run: null, never "winget.exe" or the alias.
        var empty = Path.Combine(Path.GetTempPath(), "revifox-pf-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(empty);
        try { Assert.Null(WinGetBulkRunner.Resolve(empty)); }
        finally { Directory.Delete(empty, true); }
        var live = WindowsDualContextWinGetLauncher.ResolveWinGetExe();
        Assert.True(live is null || live.Contains(@"\WindowsApps\Microsoft.DesktopAppInstaller_", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class FixedRunner(WinGetProcessResult r) : IWinGetProcessRunner
    {
        public Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) => Task.FromResult(r);
    }

    // "show" calls (scope detection) get an empty answer so the package is treated as machine-scoped.
    private sealed class ScriptedLauncher(int elevated, int user) : IDualContextProcessLauncher
    {
        public List<string> Order { get; } = [];
        public bool IsInteractiveUserDifferentFromProcess() => false;
        public Task<WinGetProcessResult> RunElevatedAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct)
        {
            if (args[0] == "show") return Task.FromResult(new WinGetProcessResult(true, 1, "", false));
            Order.Add("elevated");
            return Task.FromResult(new WinGetProcessResult(true, elevated, "", false));
        }
        public Task<WinGetProcessResult> RunAsInteractiveUserAsync(IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct)
        {
            Order.Add("user");
            return Task.FromResult(new WinGetProcessResult(true, user, "", false));
        }
    }
}
