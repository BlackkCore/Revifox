namespace Revifox.Core.Tests;

public class StartupItemTests
{
    [Theory]
    [InlineData(StartupSource.RunKeyMachine, "OneDrive", "hklm-run:onedrive")]
    [InlineData(StartupSource.RunKeyUser, "OneDrive", "hkcu-run:onedrive")]
    [InlineData(StartupSource.RunKey32, "Foo Bar", "hklm32-run:foo bar")]
    [InlineData(StartupSource.StartupFolderMachine, "A.lnk", "startup-machine:a.lnk")]
    [InlineData(StartupSource.StartupFolderUser, "A.LNK", "startup-user:a.lnk")]
    [InlineData(StartupSource.ScheduledTaskLogon, "\\T\\x", "task-logon:\\t\\x")]
    [InlineData(StartupSource.ServiceAuto, "Spooler", "service-auto:spooler")]
    public void MakeId_IsDeterministicAndCaseFolded(StartupSource source, string name, string expected) =>
        Assert.Equal(expected, StartupItem.MakeId(source, name));

    [Fact]
    public void StartupSource_NumericValuesArePinned_BecauseTheyAreStoredAsInt()
    {
        var expected = new Dictionary<string, int>
        {
            ["RunKeyMachine"] = 0, ["RunKeyUser"] = 1, ["RunKey32"] = 2, ["StartupFolderMachine"] = 3,
            ["StartupFolderUser"] = 4, ["ScheduledTaskLogon"] = 5, ["ServiceAuto"] = 6,
        };
        Assert.Equal(expected, Enum.GetValues<StartupSource>().ToDictionary(s => s.ToString(), s => (int)s));
    }

    [Fact]
    public void MakeId_IgnoresNameCasing() =>
        Assert.Equal(StartupItem.MakeId(StartupSource.RunKeyUser, "ABC"), StartupItem.MakeId(StartupSource.RunKeyUser, "abc"));
}
