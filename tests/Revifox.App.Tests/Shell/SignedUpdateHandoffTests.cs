using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Updater;

namespace Revifox.App.Tests.Shell;

/// <summary>The updater replaces files this app and its engine hold, so the app must get out of the way once it has started it.</summary>
public sealed class SignedUpdateHandoffTests
{
    private sealed class Updates(bool launches) : IAppUpdateService
    {
        public bool IsConfigured => true;
        public string CurrentVersion => "1.1.0";
        public Task<GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct) => Task.FromResult(new GitHubUpdateCheckResult(
            GitHubUpdateCheckStatus.UpdateAvailable, "", new AvailableReleaseInfo(new SemanticVersion(1, 1, 1), "v1.1.1", "Revifox 1.1.1", "", false, DateTimeOffset.UnixEpoch,
                "payload-x64.rvfx", "https://github.com/x/y/releases/download/v1.1.1/payload-x64.rvfx", 1, "https://github.com/x/y/releases/download/v1.1.1/SHA256SUMS.txt", null)));
        public Task<GitHubDownloadVerifyResult> DownloadAndVerifyAsync(AvailableReleaseInfo release, CancellationToken ct) =>
            Task.FromResult(new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.ReadyToInstall, "", @"C:\downloads\native-1.1.1", new string('a', 64)));
        public bool LaunchVerifiedInstaller(string verifiedMsiPath, string expectedSha256) => launches;
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)]
    public async Task The_app_closes_only_when_the_updater_really_started(bool launches, int closes)
    {
        var closed = 0;
        var services = new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), new PrivateDiagnosisOnlyEngineClient(), updates: new Updates(launches))
        {
            CloseForUpdate = () => closed++,
        };
        var vm = new SettingsViewModel(services);
        await vm.CheckForUpdatesAsync(TestContext.Current.CancellationToken);
        vm.ConfirmInstallUpdate = true;

        await vm.DownloadAndInstallUpdateAsync(TestContext.Current.CancellationToken);

        Assert.Equal(closes, closed);
    }
}
