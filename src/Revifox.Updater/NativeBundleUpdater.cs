using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Windows.Security;

namespace Revifox.Updater;

/// <summary>
/// The in-app update for the certificate-free native installation. GitHub is discovery and transport only: this class finds a newer release, downloads its four signed bundle
/// files and checks the transfer against SHA256SUMS.txt, then starts the installed verifier elevated with the downloaded folder. It decides nothing about authenticity:
/// the verifier copies the files into an admin-only folder and verifies the signature chain, the compiled roots and the persisted rollback floors there.
/// </summary>
public sealed class NativeBundleUpdater
{
    private readonly string _repositoryUrl;
    private readonly SemanticVersion _currentVersion;
    private readonly IGitHubReleaseTransport _transport;
    private readonly string _downloadDirectory;
    private readonly string _architecture;
    private readonly Func<string, string, bool> _startElevated;
    private readonly string _updaterImage;

    public NativeBundleUpdater(string? repositoryUrl, string currentVersion, IGitHubReleaseTransport transport, string? downloadDirectory = null,
        string? architecture = null, string? updaterImage = null, Func<string, string, bool>? startElevated = null)
    {
        _repositoryUrl = (repositoryUrl ?? "").Trim();
        _currentVersion = SemanticVersion.TryParse(currentVersion, out var v) && v is not null ? v : new SemanticVersion(1, 0, 1);
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _downloadDirectory = Path.GetFullPath(string.IsNullOrWhiteSpace(downloadDirectory) ? Path.Combine(AppPaths.DefaultUserStateDirectory, "updates") : downloadDirectory);
        _architecture = string.IsNullOrWhiteSpace(architecture) ? (RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64") : architecture.ToLowerInvariant();
        _updaterImage = updaterImage ?? Path.Combine(AppPaths.DefaultEngineDataDirectory, ProtectedNativeInstall.UpdaterFolder, "Revifox.NativeInstall.exe");
        _startElevated = startElevated ?? StartElevated;
    }

    public bool IsConfigured => GitHubReleaseUpdater.TryBuildReleasesApiUri(_repositoryUrl, out _);

    /// <summary>The four signed bundle files as published on a release, in the order they are fetched. The local name is the verifier's fixed bundle name.</summary>
    private IReadOnlyList<(string Remote, string Local)> Assets() =>
    [
        ($"checkpoint-{_architecture}.json", ProtectedNativeInstall.CheckpointFileName),
        ($"release-{_architecture}.json", ProtectedNativeInstall.ReleaseFileName),
        ($"inner-manifest-{_architecture}.json", NativeInstallPayload.ManifestName),
        ($"payload-{_architecture}.rvfx", ProtectedNativeInstall.PayloadFileName),
    ];

    public async Task<GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct)
    {
        if (!GitHubReleaseUpdater.TryBuildReleasesApiUri(_repositoryUrl, out var apiUri) || apiUri is null)
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.NotConfigured, "Update repository is not configured yet.");
        GitHubApiResponse response;
        try { response = await _transport.FetchReleasesAsync(apiUri, ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.OfflineOrNetworkError, "Could not reach GitHub Releases (" + ex.GetType().Name + ").");
        }
        if (response.StatusCode is 403 or 429)
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.RateLimited, "GitHub API rate limit reached. Try again later.", RateLimitResetUtc: response.RateLimitResetUtc);
        if (response.StatusCode is < 200 or >= 300 || string.IsNullOrWhiteSpace(response.Body))
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.OfflineOrNetworkError, $"GitHub Releases returned HTTP {response.StatusCode}.");
        List<GitHubReleaseDto>? releases;
        try { releases = JsonSerializer.Deserialize(response.Body, GitHubReleaseJsonContext.Default.ListGitHubReleaseDto); }
        catch (JsonException) { return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.InvalidResponse, "GitHub Releases response could not be parsed."); }

        var best = releases is null ? null : Select(releases, includePrereleases);
        return best is null
            ? new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.UpToDate, $"You are running the latest version ({_currentVersion}).")
            : new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.UpdateAvailable, $"Version {best.Version} is available.", best);
    }

    private AvailableReleaseInfo? Select(IReadOnlyList<GitHubReleaseDto> releases, bool includePrereleases)
    {
        AvailableReleaseInfo? best = null;
        foreach (var rel in releases)
        {
            if (rel is null || rel.Draft || !SemanticVersion.TryParse(rel.TagName, out var ver) || ver is null) continue;
            var pre = rel.Prerelease || ver.IsPrerelease;
            if ((pre && !includePrereleases) || ver.CompareTo(_currentVersion) <= 0) continue;
            var found = Assets().Select(a => rel.Assets.FirstOrDefault(x => string.Equals(x.Name, a.Remote, StringComparison.Ordinal))).ToList();
            var sums = rel.Assets.FirstOrDefault(a => string.Equals(a.Name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase));
            if (found.Any(a => a is null || !GitHubReleaseUpdater.IsAllowedGitHubDownloadUrl(a.BrowserDownloadUrl) || a.Size <= 0)
                || found[^1]!.Size > UpdateValidation.MaxInstallerBytes || found.Take(3).Any(a => a!.Size > TrustEnvelopeCodec.MaxEnvelopeBytes)
                || sums is null || !GitHubReleaseUpdater.IsAllowedGitHubDownloadUrl(sums.BrowserDownloadUrl)) continue;
            if (best is not null && ver.CompareTo(best.Version) <= 0) continue;
            var payload = found[^1]!;
            best = new AvailableReleaseInfo(ver, rel.TagName, GitHubReleaseUpdater.SanitizePlainText(string.IsNullOrWhiteSpace(rel.Name) ? rel.TagName : rel.Name, 120),
                GitHubReleaseUpdater.SanitizePlainText(rel.Body ?? "", GitHubReleaseUpdater.MaxReleaseNotesChars), pre, rel.PublishedAt, payload.Name, payload.BrowserDownloadUrl, payload.Size,
                sums.BrowserDownloadUrl, rel.HtmlUrl is not null && rel.HtmlUrl.StartsWith("https://github.com/", StringComparison.OrdinalIgnoreCase) ? rel.HtmlUrl : null);
        }
        return best;
    }

    /// <summary>Downloads the four files into a user-writable folder and checks the transfer against SHA256SUMS.txt. The result path is the folder; nothing here is trusted until the verifier authenticates the copy.</summary>
    public async Task<GitHubDownloadVerifyResult> DownloadAsync(AvailableReleaseInfo release, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(release);
        if (!IsConfigured) return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedNotConfigured, "Update repository is not configured.");
        if (release.Version.CompareTo(_currentVersion) <= 0)
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedDowngrade, "Refused downgrade: release is not newer than the installed version.");
        if (!GitHubReleaseUpdater.IsAllowedGitHubDownloadUrl(release.InstallerDownloadUrl) || string.IsNullOrWhiteSpace(release.ChecksumsDownloadUrl)
            || !release.InstallerDownloadUrl.EndsWith("/" + Assets()[^1].Remote, StringComparison.Ordinal))
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedInsecureUrl, "Update download address failed security validation.");
        var folder = Path.Combine(_downloadDirectory, "native-" + new string(release.Version.ToString().Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-').ToArray()));
        if (!AppPaths.IsPathUnderRoot(folder, _downloadDirectory) || !DirectoryAclGuard.VerifyNoReparsePointsInPath(_downloadDirectory).IsCompliant)
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedUntrustedLocation, "Download folder failed boundary checks.");

        var baseUrl = release.InstallerDownloadUrl[..(release.InstallerDownloadUrl.LastIndexOf('/') + 1)];
        string sums;
        try { sums = Encoding.UTF8.GetString(await _transport.DownloadBytesAsync(new Uri(release.ChecksumsDownloadUrl), 256 * 1024, ct).ConfigureAwait(false)); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.DownloadFailed, "Failed to download release checksums: " + ex.Message);
        }
        try
        {
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
            Directory.CreateDirectory(folder);
            string? checkpointSha = null;
            foreach (var (remote, local) in Assets())
            {
                var expected = GitHubReleaseUpdater.ParseExpectedSha256(sums, remote);
                if (expected is null) return Reject(folder, GitHubDownloadVerifyStatus.RejectedHashMismatch, "SHA256SUMS.txt did not list " + remote + ".");
                var limit = local == ProtectedNativeInstall.PayloadFileName ? UpdateValidation.MaxInstallerBytes : TrustEnvelopeCodec.MaxEnvelopeBytes;
                var bytes = await _transport.DownloadBytesAsync(new Uri(baseUrl + remote), limit, ct).ConfigureAwait(false);
                var actual = Convert.ToHexString(SHA256.HashData(bytes));
                if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(actual), Encoding.ASCII.GetBytes(expected.ToUpperInvariant())))
                    return Reject(folder, GitHubDownloadVerifyStatus.RejectedHashMismatch, "Downloaded " + remote + " does not match SHA256SUMS.txt.");
                File.WriteAllBytes(Path.Combine(folder, local), bytes);
                if (local == ProtectedNativeInstall.CheckpointFileName) checkpointSha = actual;
            }
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.ReadyToInstall, $"Downloaded Revifox {release.Version}; the protected installer verifies it next.", folder, checkpointSha);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or HttpRequestException or InvalidDataException)
        {
            return Reject(folder, GitHubDownloadVerifyStatus.DownloadFailed, "Failed to download the update: " + ex.Message);
        }
    }

    private static GitHubDownloadVerifyResult Reject(string folder, GitHubDownloadVerifyStatus status, string message)
    {
        try { Directory.Delete(folder, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return new GitHubDownloadVerifyResult(status, message);
    }

    /// <summary>Starts the installed verifier elevated (the user sees Windows' own prompt). False when it is not installed, so an unmanaged copy cannot update itself.</summary>
    public bool Launch(string bundleFolder)
    {
        if (string.IsNullOrWhiteSpace(bundleFolder)) return false;
        var folder = Path.GetFullPath(bundleFolder);
        if (!AppPaths.IsPathUnderRoot(folder, _downloadDirectory) || !DirectoryAclGuard.VerifyNoReparsePointsInPath(folder).IsCompliant || !File.Exists(_updaterImage)) return false;
        try { return _startElevated(_updaterImage, folder); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException) { return false; }
    }

    private static bool StartElevated(string image, string folder)
    {
        var start = new ProcessStartInfo(image) { UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(image)! };
        start.ArgumentList.Add("update");
        start.ArgumentList.Add(folder);
        start.ArgumentList.Add("--from-app");   // keeps the window open so the person can read the outcome
        using var process = Process.Start(start);
        return process is not null;
    }
}
