using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Updater;

namespace Revifox.App.Tests.Shell;

/// <summary>the scan-only edition has no engine or helper, so Settings must not be a way to elevate or install full Revifox.</summary>
public sealed class DiagnosisOnlyUpdateTests
{
    private sealed class CountingUpdates : IAppUpdateService
    {
        public int Calls;
        public bool IsConfigured => true;
        public string CurrentVersion => "1.1.0";
        public Task<GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct) { Calls++; return Task.FromResult(new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.UpToDate, "")); }
        public Task<GitHubDownloadVerifyResult> DownloadAndVerifyAsync(AvailableReleaseInfo release, CancellationToken ct) { Calls++; throw new InvalidOperationException(); }
        public bool LaunchVerifiedInstaller(string verifiedMsiPath, string expectedSha256) { Calls++; return true; }
    }

    [Fact]
    public async Task The_scan_only_composition_never_reaches_an_update_transport_download_or_installer_even_if_one_is_supplied()
    {
        var fake = new CountingUpdates();
        var services = new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), new PrivateDiagnosisOnlyEngineClient(), diagnosisOnly: true, updates: fake);

        Assert.IsType<DiagnosisOnlyAppUpdateService>(services.Updates);
        Assert.False(services.Updates.IsConfigured);

        var vm = new SettingsViewModel(services);
        await vm.CheckForUpdatesAsync(TestContext.Current.CancellationToken);
        vm.ConfirmInstallUpdate = true;
        await vm.DownloadAndInstallUpdateAsync(TestContext.Current.CancellationToken);

        Assert.False(vm.CheckForUpdatesCommand.CanExecute(null));
        Assert.False(vm.DownloadAndInstallUpdateCommand.CanExecute(null));
        Assert.False(vm.HasAvailableUpdate);
        Assert.Equal(0, fake.Calls);
        Assert.Equal(Revifox.App.Resources.Strings.Get("UpdatesDiagnosisOnly"), vm.UpdateStatus);
    }

    [Fact]
    public void The_shell_host_composes_the_disabled_updater_for_a_live_scan_only_build_in_both_runtime_modes()
    {
        foreach (var mode in new[] { Revifox.Core.RuntimeMode.Installed, Revifox.Core.RuntimeMode.Portable })
        {
            var host = new ShellHost(new ShellOptions(null, "en", ThemeChoice.Light, UiMode.Simple, "home"), "unused.db",
                data: new FixtureAppData(FixtureScenario.Healthy), runtimeMode: mode, diagnosisOnly: true, portableHelperAvailable: true);
            Assert.IsType<DiagnosisOnlyAppUpdateService>(host.CreateRuntimeServices().Updates);
        }
    }
}
