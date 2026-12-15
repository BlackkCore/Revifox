using Revifox.WinGet;
using Xunit;

namespace Revifox.WinGet.Tests;

public sealed class WinGetDiscoveryClientTests
{
    [Fact]
    public async Task SearchAsync_reconciles_installed_update_and_not_installed_states_from_verified_source()
    {
        const string table = """
            Name            Id                 Version Source
            -------------------------------------------------
            7-Zip           7zip.7zip          24.09   winget
            Git             Git.Git            2.47.1  winget
            Notepad++       Notepad++.Notepad++ 8.7.1  winget
            """;

        var runner = new FakeRunner(new WinGetProcessResult(true, 0, table, false));
        var client = new WinGetDiscoveryClient(runner);
        var installed = new[]
        {
            new WinGetPackage("7zip.7zip", "7-Zip", "24.09", null),
            new WinGetPackage("Git.Git", "Git", "2.46.0", "2.47.1"),
        };

        var result = await client.SearchAsync("tools", "winget", installed, TestContext.Current.CancellationToken);

        Assert.Equal(WinGetDiscoveryStatus.Ok, result.Status);
        Assert.True(result.ReadOnly);
        Assert.Equal(3, result.Packages.Count);

        Assert.Equal(WinGetPackageState.InstalledCurrent, result.Packages[0].State);
        Assert.Equal(WinGetPackageState.UpdateAvailable, result.Packages[1].State);
        Assert.Equal("2.47.1", result.Packages[1].AvailableVersion);
        Assert.Equal(WinGetPackageState.NotInstalled, result.Packages[2].State);
        Assert.All(result.Packages, p => Assert.True(p.SourceVerified));
    }

    [Fact]
    public async Task InspectPackageAsync_parses_verified_publisher_version_scope_and_sha256()
    {
        var sha = new string('a', 64);
        var showOutput = $"""
            Found 7-Zip [7zip.7zip]
            Version: 24.09
            Publisher: Igor Pavlov
            Installer:
              Installer Type: msi
              Scope: machine
              Installer SHA256: {sha}
            """;

        var client = new WinGetDiscoveryClient(new FakeRunner(new WinGetProcessResult(true, 0, showOutput, false)));
        var detail = await client.InspectPackageAsync("7zip.7zip", "winget", [], TestContext.Current.CancellationToken);

        Assert.Equal(WinGetDiscoveryStatus.Ok, detail.Status);
        Assert.NotNull(detail.Package);
        Assert.Equal("Igor Pavlov", detail.Package!.Publisher);
        Assert.Equal("24.09", detail.Package.Version);
        Assert.Equal(WinGetInstallScope.Machine, detail.Package.Scope);
        Assert.Equal(sha, detail.Package.InstallerSha256);
        Assert.Equal(WinGetPackageState.NotInstalled, detail.Package.State);
    }

    [Fact]
    public async Task MissingWinGet_Offline_AgreementRequired_and_UnverifiedSource_fail_closed_truthfully()
    {
        var ct = TestContext.Current.CancellationToken;

        var missing = await new WinGetDiscoveryClient(new FakeRunner(new WinGetProcessResult(false, 0, "", false)))
            .SearchAsync("git", "winget", null, ct);
        Assert.Equal(WinGetDiscoveryStatus.NotInstalled, missing.Status);

        var offline = await new WinGetDiscoveryClient(new FakeRunner(new WinGetProcessResult(true, unchecked((int)0x80072EE7), "No internet connection", false)))
            .SearchAsync("git", "winget", null, ct);
        Assert.Equal(WinGetDiscoveryStatus.Offline, offline.Status);

        var agreement = await new WinGetDiscoveryClient(new FakeRunner(new WinGetProcessResult(true, unchecked((int)0x8A150046), "", false)))
            .SearchAsync("git", "winget", null, ct);
        Assert.Equal(WinGetDiscoveryStatus.AgreementRequired, agreement.Status);

        var unverified = await new WinGetDiscoveryClient(new FakeRunner(new WinGetProcessResult(true, 0, "", false)))
            .SearchAsync("git", "my-custom-feed", null, ct);
        Assert.Equal(WinGetDiscoveryStatus.SourceUnverified, unverified.Status);

        var flagInjection = await new WinGetDiscoveryClient(new FakeRunner(new WinGetProcessResult(true, 0, "", false)))
            .SearchAsync("--accept-source-agreements", "winget", null, ct);
        Assert.Equal(WinGetDiscoveryStatus.Failed, flagInjection.Status);
    }

    [Theory]
    [InlineData(unchecked((int)0x8A150014), WinGetDiscoveryStatus.PackageNotFound)]
    [InlineData(unchecked((int)0x8A150016), WinGetDiscoveryStatus.Ambiguous)]
    [InlineData(unchecked((int)0x8A150044), WinGetDiscoveryStatus.Failed)]
    [InlineData(unchecked((int)0x8A150056), WinGetDiscoveryStatus.Failed)]
    [InlineData(unchecked((int)0x8A150107), WinGetDiscoveryStatus.Offline)]
    public async Task Discovery_uses_documented_return_codes_without_relying_on_English_output(
        int exitCode, WinGetDiscoveryStatus expected)
    {
        var client = new WinGetDiscoveryClient(new FakeRunner(new WinGetProcessResult(true, exitCode, "", false)));
        var ct = TestContext.Current.CancellationToken;
        Assert.Equal(expected, (await client.InspectPackageAsync("Vendor.Tool", ct: ct)).Status);
        if (expected == WinGetDiscoveryStatus.PackageNotFound)
        {
            var search = await client.SearchAsync("Vendor", ct: ct);
            Assert.Equal(WinGetDiscoveryStatus.Ok, search.Status);
            Assert.Empty(search.Packages);
        }
    }

    [Fact]
    public async Task ListSourcesAsync_distinguishes_official_from_third_party_sources()
    {
        const string table = """
            Name    Argument                                          Explicit
            ------------------------------------------------------------------
            msstore https://storeedgefd.dsx.mp.microsoft.com/v9.0     false
            winget  https://cdn.winget.microsoft.com/cache            false
            custom  https://example.invalid/winget                    false
            """;

        var (status, sources) = await new WinGetDiscoveryClient(new FakeRunner(new WinGetProcessResult(true, 0, table, false), table))
            .ListSourcesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(WinGetDiscoveryStatus.Ok, status);
        Assert.Equal(3, sources.Count);
        Assert.True(sources.Single(s => s.Name == "winget").IsOfficialTrusted);
        Assert.True(sources.Single(s => s.Name == "msstore").IsOfficialTrusted);
        Assert.False(sources.Single(s => s.Name == "custom").IsOfficialTrusted);
    }

    [Fact]
    public async Task Discovery_refuses_a_same_named_source_with_an_unverified_endpoint()
    {
        const string sources = "Name    Argument\n-------------------\nwinget  https://example.invalid/catalog\n";
        var runner = new FakeRunner(new WinGetProcessResult(true, 0, "", false), sources);
        var client = new WinGetDiscoveryClient(runner);
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal(WinGetDiscoveryStatus.SourceUnverified, (await client.SearchAsync("Vendor", ct: ct)).Status);
        Assert.Equal(WinGetDiscoveryStatus.SourceUnverified, (await client.InspectPackageAsync("Vendor.Tool", ct: ct)).Status);
        Assert.Equal(0, runner.NonSourceCalls);
    }

    private sealed class FakeRunner(WinGetProcessResult result, string sourceOutput =
        "Name    Argument\n-------------------\nwinget  https://cdn.winget.microsoft.com/cache\n") : IWinGetProcessRunner
    {
        public int NonSourceCalls { get; private set; }

        public Task<WinGetProcessResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
        {
            if (arguments[0] == "source")
                return Task.FromResult(new WinGetProcessResult(true, 0, sourceOutput, false));

            NonSourceCalls++;
            return Task.FromResult(result);
        }
    }
}
