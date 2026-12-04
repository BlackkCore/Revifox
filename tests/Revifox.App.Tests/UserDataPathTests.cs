using System.IO;
using Revifox.App.Quarantine;
using Revifox.App.Shell;

namespace Revifox.App.Tests;

// Shares a collection with the test that sets REVIFOX_QUARANTINE_DIR: environment variables are process-wide, so the two must not run at once.
[Collection("ProcessEnvironment")]
public sealed class UserDataPathTests
{
    private static readonly string User = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revifox");

    [Fact]
    public void Settings_are_saved_in_the_Revifox_folder() =>
        Assert.Equal(Path.Combine(User, "settings.json"), SettingsStore.DefaultPath());

    [Fact]
    public void Quarantined_files_go_to_the_Revifox_folder() =>
        Assert.Equal(Path.Combine(User, "Quarantine"), LocalUserQuarantineService.DefaultRoot());
}
