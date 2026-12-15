using System.IO;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Revifox.App.Tests.Shell;

/// <summary>The repository's licence files, and that the packaging scripts ship them. The built ZIP is checked by build-portable.ps1.</summary>
public sealed class LicensingAndPackagingTests
{
    private static string Repo([CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", ".."));
    private static string Read(params string[] parts) => File.ReadAllText(Path.Combine([Repo(), .. parts]));

    [Fact]
    public void LICENSE_is_the_unmodified_GNU_GPL_version_3()
    {
        var bytes = File.ReadAllBytes(Path.Combine(Repo(), "LICENSE"));
        Assert.Equal("3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986", Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant());
    }

    [Fact]
    public void README_states_the_licence_the_copyright_and_the_logo_rule_and_asks_for_no_CLA()
    {
        var readme = Read("README.md");
        Assert.Contains("GPL-3.0-only", readme);
        Assert.Contains("© 2026 BlackCore", readme);
        Assert.Contains("(LICENSE)", readme);
        Assert.Contains("endorse", readme);
        Assert.DoesNotContain("not chosen yet", readme);

        Assert.DoesNotContain("CLA", readme);
        Assert.DoesNotContain("Contributor License Agreement", readme);
    }

    [Theory]
    [InlineData("Microsoft.Data.Sqlite")]
    [InlineData("WPF-UI 4.3.0")]
    [InlineData("SQLitePCLRaw 3.0.5")]
    [InlineData("SQLite (public domain)")]
    [InlineData("License notice for zstd")]
    [InlineData("License notice for ANTLR 4")]
    [InlineData("License for Project Wycheproof")]
    [InlineData("License notice for Intel Decimal Floating-Point Math Library")]
    [InlineData("D3DCompiler_47_cor3.dll")]
    [InlineData("PresentationNative_cor3.dll")]
    [InlineData("vcruntime140_cor3.dll")]
    [InlineData("wpfgfx_cor3.dll")]
    [InlineData("Microsoft.DiaSymReader.Native.amd64.dll")]
    public void Third_party_notices_name_what_ships(string text) => Assert.Contains(text, Read("THIRD-PARTY-NOTICES.txt"));

    [Fact]
    public void The_portable_usage_and_verification_guides_match_the_portable_only_release()
    {
        var usage = Read("docs", "USAGE.md");
        Assert.Contains("Revifox-1.0.1-win-x64.zip", usage);
        Assert.Contains("Revifox.App.exe", usage);
        Assert.DoesNotContain("Revifox-Setup-x64.exe", usage);

        var verify = Read("docs", "RELEASE-AND-VERIFY.md");
        Assert.Contains("SHA256SUMS.txt", verify);
        Assert.Contains("Revifox-public-key.asc", verify);
        Assert.Contains(".sig256", verify);
        Assert.Contains("SmartScreen", verify);

        var portable = Read("tools", "packaging", "build-portable.ps1");
        Assert.Contains("LICENSE", portable);
        Assert.Contains("THIRD-PARTY-NOTICES.txt", portable);
        Assert.Contains("SHA256SUMS.txt", portable);
    }

    [Fact]
    public void The_portable_package_stages_and_requires_the_licence_and_notices()
    {
        var portable = Read("tools", "packaging", "build-portable.ps1");
        Assert.Contains("'LICENSE-EXCEPTION.txt'", portable);
        Assert.Contains("'THIRD-PARTY-NOTICES.txt'", portable);
        Assert.Contains("licenses", portable);
        Assert.Contains("Portable staging directory is missing required file", portable);
        Assert.DoesNotContain("Probes", portable); // the scan probe helper was removed with the legacy scan
    }
}
