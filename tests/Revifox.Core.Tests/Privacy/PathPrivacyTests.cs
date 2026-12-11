namespace Revifox.Core.Tests;

public class PathPrivacyTests
{
    private const string Fake = @"C:\Users\someone";

    [Theory]
    [InlineData(@"C:\Users\someone\AppData\app.exe", @"%USERPROFILE%\AppData\app.exe")]
    [InlineData(@"c:\users\SOMEONE\AppData\app.exe", @"%USERPROFILE%\AppData\app.exe")]
    [InlineData(@"C:\Users\someone", "%USERPROFILE%")]
    [InlineData(@"C:\Users\someone\", @"%USERPROFILE%\")]
    public void Normalize_ReplacesLeadingProfilePrefix(string input, string expected) =>
        Assert.Equal(expected, PathPrivacy.Normalize(input, Fake));

    [Theory]
    [InlineData(@"C:\Users\someoneelse\x.exe")]
    [InlineData(@"C:\Program Files\App\app.exe")]
    [InlineData("")]
    public void Normalize_LeavesOtherPathsAlone(string input) =>
        Assert.Equal(input, PathPrivacy.Normalize(input, Fake));

    [Theory]
    [InlineData("\"C:\\Users\\someone\\AppData\\X.exe\" /background", "\"%USERPROFILE%\\AppData\\X.exe\" /background")]
    [InlineData(@"C:\Users\someone\X.exe /dir C:\Users\someone\data", @"%USERPROFILE%\X.exe /dir %USERPROFILE%\data")]
    [InlineData("\"C:\\Users\\someone\\a.exe\" --cfg=\"c:\\users\\SOMEONE\\b.cfg\"", "\"%USERPROFILE%\\a.exe\" --cfg=\"%USERPROFILE%\\b.cfg\"")]
    [InlineData("\"C:\\Users\\someone\"", "\"%USERPROFILE%\"")]
    public void Normalize_ReplacesProfileInsideCommandLines(string input, string expected) =>
        Assert.Equal(expected, PathPrivacy.Normalize(input, Fake));

    [Theory]
    [InlineData("\"C:\\Users\\someoneelse\\x.exe\" /a")]
    [InlineData(@"C:\Program Files\App\app.exe --dir C:\Users\someoneelse\y")]
    public void Normalize_DoesNotMatchSiblingAccounts(string input) =>
        Assert.Equal(input, PathPrivacy.Normalize(input, Fake));

    [Theory]
    [InlineData(@"/config:C:\Users\someone\x", @"/config:%USERPROFILE%\x")]
    [InlineData(@"-pC:\Users\someone\x", @"-p%USERPROFILE%\x")]
    [InlineData(@"\\?\C:\Users\someone\x", @"\\?\%USERPROFILE%\x")]
    [InlineData(@"file:///C:\Users\someone", @"file:///%USERPROFILE%")]
    [InlineData("--user-data-dir=C:/Users/someone/AppData", "--user-data-dir=%USERPROFILE%/AppData")]
    public void Normalize_ReplacesProfileAfterColonLetterOrSlashPrefixes(string input, string expected) =>
        Assert.Equal(expected, PathPrivacy.Normalize(input, Fake));

    [Theory]
    [InlineData(@"C:\Users\other\x.exe /a", @"%USERS%\<user>\x.exe /a")]
    [InlineData("\"c:/users/Other/AppData/x.exe\" /b", "\"%USERS%\\<user>/AppData/x.exe\" /b")]
    [InlineData(@"C:\Users\SOMEON~1\AppData\x", @"%USERS%\<user>\AppData\x")]       // 8.3 short name of an account
    [InlineData(@"--dir=D:\Users\other", @"--dir=%USERS%\<user>")]
    [InlineData(@"C:\Users\someoneelse\x.exe", @"%USERS%\<user>\x.exe")]
    [InlineData(@"C:\Users\someone\a C:\Users\other\b", @"%USERPROFILE%\a %USERS%\<user>\b")]
    public void Sanitize_ReplacesOtherAccountsToo(string input, string expected) =>
        Assert.Equal(expected, PathPrivacy.Sanitize(input, Fake));

    [Theory]
    [InlineData(@"C:\Users\Public\Desktop\x.lnk")]
    [InlineData(@"C:\Users\Default\NTUSER.DAT")]
    [InlineData(@"C:\Users\All Users\Microsoft")]
    [InlineData(@"C:\Program Files\Users\x")]
    public void Sanitize_KeepsSharedUserFoldersAndOtherPaths(string input) =>
        Assert.Equal(input, PathPrivacy.Sanitize(input, Fake));

    [Fact]
    public void Sanitize_ReplacesSidsAndProfile()
    {
        const string sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        Assert.Equal(@"%USERPROFILE%\a <sid> x\<sid>\y", PathPrivacy.Sanitize($@"C:\Users\someone\a {sid} x\{sid.ToLowerInvariant()}\y", Fake));
        Assert.Equal("S-1-5-18", PathPrivacy.Sanitize("S-1-5-18", Fake));
    }

    [Fact]
    public void Normalize_ToleratesTrailingSeparatorOnProfileDir() =>
        Assert.Equal(@"%USERPROFILE%\x", PathPrivacy.Normalize(@"C:\Users\someone\x", Fake + @"\"));

    [Fact]
    public void Normalize_DefaultsToTheCurrentUsersProfile()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.Equal(@"%USERPROFILE%\x", PathPrivacy.Normalize(Path.Combine(profile, "x")));
    }
}
