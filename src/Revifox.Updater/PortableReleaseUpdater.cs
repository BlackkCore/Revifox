using Revifox.Core;
using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;

namespace Revifox.Updater;

public sealed record PortableUpdateInfo(
    string CurrentVersion,
    string LatestVersion,
    bool UpdateAvailable,
    string ReleaseTitle,
    string ReleaseNotes,
    string ReleaseUrl,
    string? ZipDownloadUrl,
    string? Sha256SumsUrl,
    string StatusMessage,
    string? Sig256Url = null);

public sealed record PortableUpdateApplyResult(
    bool Succeeded,
    string Message,
    string? StagedFolder = null);

/// <summary>
/// Portable GitHub Releases updater for BlackkCore/Revifox (v1.0.0 and later).
/// Checks the latest release, verifies SHA-256 against SHA256SUMS.txt, and stages the portable update
/// without touching %ProgramData%\Revifox\ history or settings.
/// </summary>
public sealed class PortableReleaseUpdater
{
    public const string DefaultRepository = "BlackkCore/Revifox";
    private const long MaxZipBytes = 350L * 1024 * 1024;

    private readonly string _repository;
    private readonly string _currentVersion;
    private readonly string _publicKeyPem;
    private readonly Func<string, CancellationToken, Task<string>> _getStringAsync;
    private readonly Func<string, string, CancellationToken, Task> _downloadFileAsync;

    // The version this assembly was built as (from the project Version property), used when the caller gives none.
    private static string OwnVersion { get; } = typeof(PortableReleaseUpdater).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
        .Cast<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion.Split('+')[0] ?? "0.0.0";

    public PortableReleaseUpdater(
        string? currentVersion = null,
        string repository = DefaultRepository,
        Func<string, CancellationToken, Task<string>>? getStringAsync = null,
        Func<string, string, CancellationToken, Task>? downloadFileAsync = null,
        string? publicKeyPem = null)
    {
        _currentVersion = string.IsNullOrWhiteSpace(currentVersion) ? OwnVersion : currentVersion.TrimStart('v', 'V');
        _repository = string.IsNullOrWhiteSpace(repository) ? DefaultRepository : repository.Trim();
        _publicKeyPem = publicKeyPem ?? UpdateSignatureKey.PublicKeyPem;
        _getStringAsync = getStringAsync ?? FetchStringAsync;
        _downloadFileAsync = downloadFileAsync ?? DownloadBoundedFileAsync;
    }

    public async Task<PortableUpdateInfo> CheckForUpdateAsync(CancellationToken ct = default)
    {
        var apiUrl = $"https://api.github.com/repos/{_repository}/releases/latest";
        try
        {
            var json = await _getStringAsync(apiUrl, ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            var tag = root.TryGetProperty("tag_name", out var t) ? (t.GetString() ?? "") : "";
            var latest = tag.TrimStart('v', 'V');
            // The tag becomes a folder name below, so only a plain version is accepted.
            if (!IsPlainVersion(latest))
                return new PortableUpdateInfo(_currentVersion, _currentVersion, false, "", "", $"https://github.com/{_repository}/releases", null, null, RuntimeText.T("upd.badTag", "The latest release has no usable version number."));
            var title = root.TryGetProperty("name", out var n) ? (n.GetString() ?? tag) : tag;
            var notes = root.TryGetProperty("body", out var b) ? (b.GetString() ?? "") : "";
            var htmlUrl = root.TryGetProperty("html_url", out var h) ? (h.GetString() ?? $"https://github.com/{_repository}/releases") : $"https://github.com/{_repository}/releases";

            string? zipUrl = null;
            string? shaUrl = null;
            string? sig256Url = null;
            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var a in assets.EnumerateArray())
                {
                    var name = a.TryGetProperty("name", out var an) ? (an.GetString() ?? "") : "";
                    var url = a.TryGetProperty("browser_download_url", out var au) ? (au.GetString() ?? "") : "";
                    if (name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) && name.Contains("win-x64", StringComparison.OrdinalIgnoreCase))
                        zipUrl = url;
                    else if (name.EndsWith(".zip.sig256", StringComparison.OrdinalIgnoreCase) && name.Contains("win-x64", StringComparison.OrdinalIgnoreCase))
                        sig256Url = url;
                    else if (name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                        shaUrl = url;
                }
            }

            var newer = CompareVersions(latest, _currentVersion) > 0;
            var msg = newer
                ? RuntimeText.T("upd.available", "Update available: v{0} (installed: v{1}).", latest, _currentVersion)
                : RuntimeText.T("upd.current", "Revifox v{0} is up to date.", _currentVersion);

            return new PortableUpdateInfo(_currentVersion, latest, newer, title, notes, htmlUrl, zipUrl, shaUrl, msg, sig256Url);
        }
        catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            return new PortableUpdateInfo(_currentVersion, _currentVersion, false, "", "", $"https://github.com/{_repository}/releases", null, null,
                RuntimeText.T("upd.noRelease", "Revifox v{0} is up to date (no newer GitHub release published yet).", _currentVersion));
        }
        catch (Exception ex)
        {
            return new PortableUpdateInfo(_currentVersion, _currentVersion, false, "", "", $"https://github.com/{_repository}/releases", null, null,
                RuntimeText.T("upd.checkFailed", "Could not check GitHub Releases: {0}", ex.Message));
        }
    }

    public async Task<PortableUpdateApplyResult> DownloadAndVerifyUpdateAsync(PortableUpdateInfo info, string stagingRoot, CancellationToken ct = default)
    {
        if (!info.UpdateAvailable || string.IsNullOrWhiteSpace(info.ZipDownloadUrl) || string.IsNullOrWhiteSpace(info.Sha256SumsUrl))
            return new PortableUpdateApplyResult(false, RuntimeText.T("upd.noAssets", "No verified portable ZIP and SHA256SUMS.txt assets are available for this release."));

        Directory.CreateDirectory(stagingRoot);
        var zipName = Path.GetFileName(new Uri(info.ZipDownloadUrl).AbsolutePath);
        var zipPath = Path.Combine(stagingRoot, zipName);
        var extractDir = Path.Combine(stagingRoot, $"Revifox-{info.LatestVersion}");

        try
        {
            var sumsText = await _getStringAsync(info.Sha256SumsUrl, ct).ConfigureAwait(false);
            var expectedHash = ParseExpectedSha256(sumsText, zipName);
            if (string.IsNullOrEmpty(expectedHash))
                return new PortableUpdateApplyResult(false, RuntimeText.T("upd.noSumEntry", "SHA256SUMS.txt did not contain an entry for {0}.", zipName));

            await _downloadFileAsync(info.ZipDownloadUrl, zipPath, ct).ConfigureAwait(false);

            var actualHash = ComputeSha256Hex(zipPath);
            if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(zipPath); } catch { }
                return new PortableUpdateApplyResult(false, RuntimeText.T("upd.shaFailed", "SHA-256 verification failed for the downloaded portable package. Update aborted."));
            }

            var hasPinnedKey = !string.IsNullOrWhiteSpace(_publicKeyPem) && _publicKeyPem.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal);
            if (!hasPinnedKey)
            {
                try { File.Delete(zipPath); } catch { }
                return new PortableUpdateApplyResult(false, RuntimeText.T("upd.noKey", "Update signature verification public key is missing or invalid. Update aborted."));
            }

            if (string.IsNullOrWhiteSpace(info.Sig256Url))
            {
                try { File.Delete(zipPath); } catch { }
                return new PortableUpdateApplyResult(false, RuntimeText.T("upd.noSig", "Release is missing the required .sig256 cryptographic signature asset. Update aborted."));
            }

            var sig256Text = await _getStringAsync(info.Sig256Url, ct).ConfigureAwait(false);
            if (!VerifyEcdsaP256Signature(zipPath, sig256Text, _publicKeyPem))
            {
                try { File.Delete(zipPath); } catch { }
                return new PortableUpdateApplyResult(false, RuntimeText.T("upd.sigFailed", "ECDSA P-256 signature verification failed for the downloaded portable package. Update aborted."));
            }

            if (Directory.Exists(extractDir)) Directory.Delete(extractDir, recursive: true);
            ZipFile.ExtractToDirectory(zipPath, extractDir);
            try { File.Delete(zipPath); } catch { }

            return new PortableUpdateApplyResult(true,
                RuntimeText.T("upd.verified", "Portable update v{0} verified (SHA-256 and ECDSA P-256 signature verified) and extracted to {1}. Your settings and Undo history in ProgramData are preserved.", info.LatestVersion, extractDir),
                extractDir);
        }
        catch (Exception ex)
        {
            return new PortableUpdateApplyResult(false, RuntimeText.T("upd.failed", "Portable update failed: {0}", ex.Message));
        }
    }

    private static string UserAgentValue { get; } = "Revifox/" + (typeof(PortableReleaseUpdater).Assembly
        .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
        .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion.Split('+')[0] ?? "1");

    public static bool IsPlainVersion(string v) =>
        System.Text.RegularExpressions.Regex.IsMatch(v, @"^\d{1,5}(\.\d{1,5}){1,3}(-[0-9A-Za-z.]{1,20})?\z");

    public static string? ParseExpectedSha256(string sha256SumsText, string fileName)
    {
        foreach (var raw in sha256SumsText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && parts[0].Length == 64)
            {
                var candidate = parts[^1].TrimStart('*');
                if (string.Equals(candidate, fileName, StringComparison.OrdinalIgnoreCase))
                    return parts[0];
            }
        }
        return null;
    }

    public static string ComputeSha256Hex(string filePath)
    {
        using var fs = File.OpenRead(filePath);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    /// <summary>
    /// Verifies a base64-encoded RFC 3279 DER ECDSA P-256 SHA-256 signature (compatible with
    /// <c>openssl dgst -sha256 -sign key.pem file.zip | base64 -w0</c>) against a PEM public key.
    /// </summary>
    public static bool VerifyEcdsaP256Signature(string filePath, string base64Signature, string publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(base64Signature) || string.IsNullOrWhiteSpace(publicKeyPem))
            return false;

        try
        {
            var sigBytes = Convert.FromBase64String(base64Signature.Trim());
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            using var fs = File.OpenRead(filePath);
            return ecdsa.VerifyData(fs, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch
        {
            return false;
        }
    }

    public static int CompareVersions(string a, string b)
    {
        if (Version.TryParse(CleanVersion(a), out var va) && Version.TryParse(CleanVersion(b), out var vb))
            return va.CompareTo(vb);
        return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private static string CleanVersion(string v)
    {
        var dash = v.IndexOf('-');
        return (dash >= 0 ? v[..dash] : v).TrimStart('v', 'V');
    }

    private static async Task<string> FetchStringAsync(string url, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgentValue);
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        using var resp = await http.GetAsync(url, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
    }

    private static async Task DownloadBoundedFileAsync(string url, string destination, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgentValue);
        using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        if (resp.Content.Headers.ContentLength is > MaxZipBytes)
            throw new InvalidOperationException("Update archive exceeds maximum size.");

        await using var input = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        var buf = new byte[81920];
        long total = 0;
        int read;
        while ((read = await input.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > MaxZipBytes) throw new InvalidOperationException("Update archive exceeded maximum size.");
            await output.WriteAsync(buf.AsMemory(0, read), ct).ConfigureAwait(false);
        }
    }
}
