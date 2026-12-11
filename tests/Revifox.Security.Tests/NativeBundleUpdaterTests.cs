using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Revifox.Core;
using Revifox.Updater;

namespace Revifox.Security.Tests;

public sealed class NativeBundleUpdaterTests : IDisposable
{
    private const string Repo = "https://github.com/example/revifox";
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("revifox-native-update-");
    public void Dispose() => _root.Delete(recursive: true);

    private static readonly string[] Names = ["checkpoint-x64.json", "release-x64.json", "inner-manifest-x64.json", "payload-x64.rvfx"];

    private sealed class Feed(string releasesJson, Dictionary<string, byte[]> files) : IGitHubReleaseTransport
    {
        public List<string> Downloaded { get; } = [];
        public Task<GitHubApiResponse> FetchReleasesAsync(Uri apiUri, CancellationToken ct) => Task.FromResult(new GitHubApiResponse(200, releasesJson));
        public Task<byte[]> DownloadBytesAsync(Uri url, long maxBytes, CancellationToken ct)
        {
            var name = url.Segments[^1];
            Downloaded.Add(name);
            return files.TryGetValue(name, out var bytes) && bytes.Length <= maxBytes ? Task.FromResult(bytes) : throw new HttpRequestException("missing or too large: " + name);
        }
    }

    private static (string Json, Dictionary<string, byte[]> Files) Release(string tag, bool omitPayload = false, bool tamper = false, string host = "github.com")
    {
        var files = Names.ToDictionary(n => n, n => Encoding.UTF8.GetBytes("bytes of " + n + tag));
        var sums = string.Join('\n', files.Select(f => Convert.ToHexString(SHA256.HashData(f.Value)).ToLowerInvariant() + "  " + f.Key));
        files["SHA256SUMS.txt"] = Encoding.UTF8.GetBytes(sums);
        if (tamper) files["payload-x64.rvfx"] = Encoding.UTF8.GetBytes("a different payload");
        var assets = files.Keys.Where(n => !(omitPayload && n.StartsWith("payload", StringComparison.Ordinal)))
            .Select(n => new { name = n, size = files[n].Length, browser_download_url = $"https://{host}/example/revifox/releases/download/{tag}/{n}" });
        return (JsonSerializer.Serialize(new[] { new { tag_name = tag, name = "Revifox " + tag, body = "notes", draft = false, prerelease = false, assets } }), files);
    }

    private NativeBundleUpdater Updater(Feed feed, string current = "1.1.0", Func<string, string, bool>? start = null, string? image = null) =>
        new(Repo, current, feed, Path.Combine(_root.FullName, "downloads"), "x64", image ?? Path.Combine(_root.FullName, "updater", "Revifox.NativeInstall.exe"), start);

    [Fact]
    public async Task Discovery_needs_all_four_signed_bundle_files_and_a_newer_version_on_a_github_address()
    {
        var ok = Release("v1.1.1");
        var found = await Updater(new Feed(ok.Json, ok.Files)).CheckForUpdatesAsync(false, TestContext.Current.CancellationToken);
        Assert.Equal(GitHubUpdateCheckStatus.UpdateAvailable, found.Status);
        Assert.Equal("1.1.1", found.Available!.Version.ToString());

        foreach (var bad in new[] { Release("v1.1.1", omitPayload: true), Release("v1.1.1", host: "example.invalid"), Release("v1.1.0") })
        {
            var result = await Updater(new Feed(bad.Json, bad.Files)).CheckForUpdatesAsync(false, TestContext.Current.CancellationToken);
            Assert.Equal(GitHubUpdateCheckStatus.UpToDate, result.Status);
        }
    }

    [Fact]
    public async Task Download_checks_every_file_against_the_published_checksums_and_leaves_nothing_on_mismatch()
    {
        var ct = TestContext.Current.CancellationToken;
        var good = Release("v1.1.1");
        var feed = new Feed(good.Json, good.Files);
        var updater = Updater(feed);
        var release = (await updater.CheckForUpdatesAsync(false, ct)).Available!;
        var done = await updater.DownloadAsync(release, ct);
        Assert.Equal(GitHubDownloadVerifyStatus.ReadyToInstall, done.Status);
        // Local names are the verifier's fixed bundle names, whatever the architecture suffix on GitHub.
        Assert.Equal(["checkpoint.json", "inner-manifest.json", "payload.rvfx", "release.json"], Directory.EnumerateFiles(done.VerifiedMsiPath!).Select(Path.GetFileName).Order());

        var tampered = Release("v1.1.1", tamper: true);
        var badFeed = new Feed(tampered.Json, tampered.Files);
        // The published checksums describe the real payload, the served bytes differ.
        var sums = Release("v1.1.1").Files["SHA256SUMS.txt"];
        tampered.Files["SHA256SUMS.txt"] = sums;
        var badUpdater = Updater(badFeed);
        var badRelease = (await badUpdater.CheckForUpdatesAsync(false, ct)).Available!;
        var rejected = await badUpdater.DownloadAsync(badRelease, ct);
        Assert.Equal(GitHubDownloadVerifyStatus.RejectedHashMismatch, rejected.Status);
        Assert.False(Directory.Exists(done.VerifiedMsiPath));   // the failed attempt replaced and removed the earlier folder: never a half-trusted leftover

        // A release that is not newer than the running version is refused at download too.
        var old = Release("v1.1.0");
        var stale = new AvailableReleaseInfo(new SemanticVersion(1, 1, 0), "v1.1.0", "x", "", false, null, "payload-x64.rvfx",
            "https://github.com/example/revifox/releases/download/v1.1.0/payload-x64.rvfx", 10, "https://github.com/example/revifox/releases/download/v1.1.0/SHA256SUMS.txt", null);
        Assert.Equal(GitHubDownloadVerifyStatus.RejectedDowngrade, (await Updater(new Feed(old.Json, old.Files)).DownloadAsync(stale, ct)).Status);
    }

    [Fact]
    public async Task Launch_runs_only_the_installed_verifier_on_a_folder_under_the_download_root()
    {
        var ct = TestContext.Current.CancellationToken;
        var good = Release("v1.1.1");
        var calls = new List<(string Image, string Folder)>();
        var image = Path.Combine(_root.FullName, "updater", "Revifox.NativeInstall.exe");
        var updater = Updater(new Feed(good.Json, good.Files), start: (i, f) => { calls.Add((i, f)); return true; }, image: image);
        var release = (await updater.CheckForUpdatesAsync(false, ct)).Available!;
        var folder = (await updater.DownloadAsync(release, ct)).VerifiedMsiPath!;

        Assert.False(updater.Launch(folder));   // no installed verifier copy: an unmanaged copy cannot update itself
        Directory.CreateDirectory(Path.GetDirectoryName(image)!);
        File.WriteAllText(image, "installed verifier");
        Assert.False(updater.Launch(_root.FullName));   // outside the download root
        Assert.False(updater.Launch(""));
        Assert.Empty(calls);
        Assert.True(updater.Launch(folder));
        Assert.Equal([(image, folder)], calls);
    }
}
