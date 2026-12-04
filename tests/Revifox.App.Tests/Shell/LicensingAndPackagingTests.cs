using System.IO;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Revifox.App.Tests.Shell;

/// <summary>The repository's licence files, and that the packaging scripts ship them. The built ZIP and MSI are checked by build-release.ps1 and by hand.</summary>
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
    public void README_states_the_licence_and_the_copyright_and_CONTRIBUTING_asks_for_no_CLA()
    {
        var readme = Read("README.md");
        Assert.Contains("GPL-3.0-only", readme);
        Assert.Contains("© 2026 BlackCore", readme);
        Assert.Contains("(LICENSE)", readme);
        Assert.Contains("(BRAND-POLICY.md)", readme);
        Assert.DoesNotContain("not chosen yet", readme);

        var contributing = Read("CONTRIBUTING.md");
        Assert.Contains("GPL-3.0-only", contributing);
        Assert.DoesNotContain("CLA", contributing);
        Assert.DoesNotContain("Contributor License Agreement", contributing);

        Assert.Contains("endorse", Read("BRAND-POLICY.md"));
    }

    [Theory]
    [InlineData("Microsoft.Data.Sqlite")]
    [InlineData("System.CodeDom")]
    [InlineData("System.Diagnostics.EventLog")]
    [InlineData("System.Management")]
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
    public void Both_package_profiles_stage_and_require_the_licence_and_notices_and_the_ZIP_is_checked_for_them()
    {
        var package = Read("tools", "packaging", "build-package.ps1");
        Assert.Contains("'LICENSE', 'LICENSE-EXCEPTION.txt', 'THIRD-PARTY-NOTICES.txt'", package);
        Assert.Contains("licenses\\MICROSOFT-DOTNET-LIBRARY-LICENSE.txt", package);
        Assert.Contains("licenses\\MICROSOFT-WINDOWS-SDK-LICENSE.txt", package);
        Assert.Contains("licenses\\README.txt", package);

        var release = Read("tools", "packaging", "build-release.ps1");
        Assert.Contains("'LICENSE-EXCEPTION.txt'", release);
        Assert.Contains("'licenses/MICROSOFT-DOTNET-LIBRARY-LICENSE.txt'", release);
        Assert.Contains("'licenses/MICROSOFT-WINDOWS-SDK-LICENSE.txt'", release);
        Assert.Contains("Scan-only ZIP is missing $doc", release);
        Assert.Contains("MSI stage is missing $doc", release);
    }
}
