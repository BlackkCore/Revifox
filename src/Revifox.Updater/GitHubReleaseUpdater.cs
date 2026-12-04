using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Revifox.Core;
using Revifox.Ipc.Server;
using Revifox.Windows.Security;

namespace Revifox.Updater;

public sealed record GitHubReleaseAssetDto
{
    [JsonPropertyName("name")] public string Name { get; init; } = "";
    [JsonPropertyName("size")] public long Size { get; init; }
    [JsonPropertyName("browser_download_url")] public string BrowserDownloadUrl { get; init; } = "";
}

public sealed record GitHubReleaseDto
{
    [JsonPropertyName("tag_name")] public string TagName { get; init; } = "";
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("body")] public string? Body { get; init; }
    [JsonPropertyName("draft")] public bool Draft { get; init; }
    [JsonPropertyName("prerelease")] public bool Prerelease { get; init; }
    [JsonPropertyName("published_at")] public DateTimeOffset? PublishedAt { get; init; }
    [JsonPropertyName("html_url")] public string? HtmlUrl { get; init; }
    [JsonPropertyName("assets")] public IReadOnlyList<GitHubReleaseAssetDto> Assets { get; init; } = [];
}

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(List<GitHubReleaseDto>))]
[JsonSerializable(typeof(GitHubReleaseDto))]
internal sealed partial class GitHubReleaseJsonContext : JsonSerializerContext;

public enum GitHubUpdateCheckStatus
{
    NotConfigured,
    UpToDate,
    UpdateAvailable,
    OfflineOrNetworkError,
    RateLimited,
    InvalidResponse,
}

public sealed record AvailableReleaseInfo(
    SemanticVersion Version,
    string TagName,
    string DisplayName,
    string ReleaseNotes,
    bool IsPrerelease,
    DateTimeOffset? PublishedAtUtc,
    string InstallerFileName,
    string InstallerDownloadUrl,
    long InstallerSizeBytes,
    string? ChecksumsDownloadUrl,
    string? ReleasePageUrl);

public sealed record GitHubUpdateCheckResult(
    GitHubUpdateCheckStatus Status,
    string Message,
    AvailableReleaseInfo? Available = null,
    DateTimeOffset? RateLimitResetUtc = null);

public enum GitHubDownloadVerifyStatus
{
    ReadyToInstall,
    RejectedNotConfigured,
    RejectedDowngrade,
    RejectedInsecureUrl,
    DownloadFailed,
    RejectedHashMismatch,
    RejectedBadSignature,
    RejectedInvalidMsi,
    RejectedUntrustedLocation,
}

public sealed record GitHubDownloadVerifyResult(
    GitHubDownloadVerifyStatus Status,
    string Message,
    string? VerifiedMsiPath = null,
    string? ActualSha256 = null);

/// <summary>Transport seam for GitHub Releases API and asset downloads so local fixture tests run offline without network access.</summary>
public interface IGitHubReleaseTransport
{
    Task<GitHubApiResponse> FetchReleasesAsync(Uri apiUri, CancellationToken ct);
    Task<byte[]> DownloadBytesAsync(Uri url, long maxBytes, CancellationToken ct);
}

public sealed record GitHubApiResponse(int StatusCode, string? Body, DateTimeOffset? RateLimitResetUtc = null);

/// <summary>Production HTTPS-only GitHub Releases transport (no redirects to HTTP, strict size limits, User-Agent header).</summary>
public sealed class HttpGitHubReleaseTransport : IGitHubReleaseTransport, IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _ownsClient;

    public HttpGitHubReleaseTransport(HttpClient? client = null, string? userAgentVersion = null)
    {
        if (client is not null)
        {
            _http = client;
            _ownsClient = false;
        }
        else
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = true,
                MaxAutomaticRedirections = 5,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            };
            _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
            _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Revifox", userAgentVersion ?? typeof(HttpGitHubReleaseTransport).Assembly.GetName().Version?.ToString(3) ?? "0.0.0"));
            _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            _http.DefaultRequestHeaders.Add("X-GitHub-Api-Version", "2022-11-28");
            _ownsClient = true;
        }
    }

    public async Task<GitHubApiResponse> FetchReleasesAsync(Uri apiUri, CancellationToken ct)
    {
        if (!string.Equals(apiUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("GitHub API URL must use HTTPS.");

        using var response = await _http.GetAsync(apiUri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        DateTimeOffset? resetUtc = null;
        if (response.Headers.TryGetValues("X-RateLimit-Reset", out var vals)
            && long.TryParse(vals.FirstOrDefault(), NumberStyles.None, CultureInfo.InvariantCulture, out var unix))
        {
            resetUtc = DateTimeOffset.FromUnixTimeSeconds(unix);
        }

        if (!response.IsSuccessStatusCode)
            return new GitHubApiResponse((int)response.StatusCode, null, resetUtc);

        var bytes = await ReadBoundedAsync(response, 2 * 1024 * 1024, ct).ConfigureAwait(false);
        return new GitHubApiResponse((int)response.StatusCode, Encoding.UTF8.GetString(bytes), resetUtc);
    }

    public async Task<byte[]> DownloadBytesAsync(Uri url, long maxBytes, CancellationToken ct)
    {
        if (!string.Equals(url.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Download URL must use HTTPS.");

        using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (response.RequestMessage?.RequestUri is { } finalUri
            && !string.Equals(finalUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Refused redirect to non-HTTPS URL.");
        }
        response.EnsureSuccessStatusCode();
        return await ReadBoundedAsync(response, maxBytes, ct).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadBoundedAsync(HttpResponseMessage response, long maxBytes, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength is { } len && len > maxBytes)
            throw new InvalidOperationException($"Response size ({len}) exceeds allowed limit ({maxBytes}).");

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buf = new byte[16384];
        long total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (read == 0) break;
            total += read;
            if (total > maxBytes) throw new InvalidOperationException($"Download exceeded maximum allowed size ({maxBytes} bytes).");
            ms.Write(buf, 0, read);
        }
        return ms.ToArray();
    }

    public void Dispose()
    {
        if (_ownsClient) _http.Dispose();
    }
}

/// <summary>
/// Standalone Authenticode + pinned SHA-256 publisher thumbprint verifier for downloaded installers (usable by the unelevated UI
/// without referencing <c>Revifox.Engine.*</c>). Runs <c>WinVerifyTrust</c> and compares the signer's SHA-256 thumbprint in constant time.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PinnedAuthenticodeVerifier : ISignatureVerifier
{
    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private readonly IReadOnlyList<string> _pins;

    public PinnedAuthenticodeVerifier(IEnumerable<string>? pinnedSha256Thumbprints)
    {
        _pins = (pinnedSha256Thumbprints ?? [])
            .Select(p => p?.Replace(" ", "", StringComparison.Ordinal).Replace(":", "", StringComparison.Ordinal).Trim().ToUpperInvariant())
            .Where(static p => p is { Length: 64 } && p.All(c => (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')))
            .Cast<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public bool IsSignedByUs(string imagePath)
    {
        if (_pins.Count == 0 || string.IsNullOrWhiteSpace(imagePath) || !Path.IsPathFullyQualified(imagePath) || !File.Exists(imagePath))
            return false;
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(imagePath).IsCompliant)
            return false;
        if (RunWinVerifyTrust(imagePath) != 0)
            return false;

        using var cert = TryExtractSignerCertificate(imagePath);
        if (cert is null) return false;
        var actual = Encoding.ASCII.GetBytes(cert.GetCertHashString(HashAlgorithmName.SHA256).ToUpperInvariant());
        foreach (var pin in _pins)
        {
            var expected = Encoding.ASCII.GetBytes(pin);
            if (actual.Length == expected.Length && CryptographicOperations.FixedTimeEquals(actual, expected))
                return true;
        }
        return false;
    }

    private static int RunWinVerifyTrust(string filePath)
    {
        var fileInfoPtr = nint.Zero;
        var filePathPtr = nint.Zero;
        try
        {
            filePathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfo = new WinTrustFileInfo { cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(), pcwszFilePath = filePathPtr };
            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2,
                fdwRevocationChecks = 0,
                dwUnionChoice = 1,
                pFile = fileInfoPtr,
                dwStateAction = 1,
                dwProvFlags = 0x00000004,
            };
            var action = WinTrustActionGenericVerifyV2;
            var status = WinVerifyTrust(nint.Zero, ref action, ref data);
            data.dwStateAction = 2;
            _ = WinVerifyTrust(nint.Zero, ref action, ref data);
            return status;
        }
        finally
        {
            if (fileInfoPtr != nint.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
            if (filePathPtr != nint.Zero) Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    private static X509Certificate2? TryExtractSignerCertificate(string filePath)
    {
        nint store = nint.Zero, msg = nint.Zero, siPtr = nint.Zero, ctxPtr = nint.Zero;
        try
        {
            if (!CryptQueryObject(1, filePath, 1 << 10, 1 << 1, 0, out _, out _, out _, out store, out msg, nint.Zero) || store == nint.Zero || msg == nint.Zero)
                return null;
            uint size = 0;
            if (!CryptMsgGetParam(msg, 6, 0, nint.Zero, ref size) || size == 0) return null;
            siPtr = Marshal.AllocHGlobal((int)size);
            if (!CryptMsgGetParam(msg, 6, 0, siPtr, ref size)) return null;
            var si = Marshal.PtrToStructure<CmsgSignerInfo>(siPtr);
            var lookup = new CertInfo { Issuer = si.Issuer, SerialNumber = si.SerialNumber };
            ctxPtr = CertFindCertificateInStore(store, 0x00010001, 0, 0x000B0000, ref lookup, nint.Zero);
            if (ctxPtr == nint.Zero) return null;
            var ctx = Marshal.PtrToStructure<CertContext>(ctxPtr);
            if (ctx.pbCertEncoded == nint.Zero || ctx.cbCertEncoded == 0) return null;
            var raw = new byte[ctx.cbCertEncoded];
            Marshal.Copy(ctx.pbCertEncoded, raw, 0, raw.Length);
            return X509CertificateLoader.LoadCertificate(raw);
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException) { return null; }
        finally
        {
            if (ctxPtr != nint.Zero) CertFreeCertificateContext(ctxPtr);
            if (siPtr != nint.Zero) Marshal.FreeHGlobal(siPtr);
            if (msg != nint.Zero) CryptMsgClose(msg);
            if (store != nint.Zero) CertCloseStore(store, 0);
        }
    }

    [StructLayout(LayoutKind.Sequential)] private struct WinTrustFileInfo { public uint cbStruct; public nint pcwszFilePath; public nint hFile; public nint pgKnownSubject; }
    [StructLayout(LayoutKind.Sequential)] private struct WinTrustData { public uint cbStruct; public nint pPolicyCallbackData; public nint pSIPClientData; public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice; public nint pFile; public uint dwStateAction; public nint hWVTStateData; public nint pwszURLReference; public uint dwProvFlags; public uint dwUIContext; public nint pSignatureSettings; }
    [StructLayout(LayoutKind.Sequential)] private struct CryptoApiBlob { public uint cbData; public nint pbData; }
    [StructLayout(LayoutKind.Sequential)] private struct CryptAlgorithmIdentifier { public nint pszObjId; public CryptoApiBlob Parameters; }
    [StructLayout(LayoutKind.Sequential)] private struct CryptAttributes { public uint cAttr; public nint rgAttr; }
    [StructLayout(LayoutKind.Sequential)] private struct CmsgSignerInfo { public uint dwVersion; public CryptoApiBlob Issuer; public CryptoApiBlob SerialNumber; public CryptAlgorithmIdentifier HashAlgorithm; public CryptAlgorithmIdentifier HashEncryptionAlgorithm; public CryptoApiBlob EncryptedHash; public CryptAttributes AuthAttrs; public CryptAttributes UnauthAttrs; }
    [StructLayout(LayoutKind.Sequential)] private struct CryptBitBlob { public uint cbData; public nint pbData; public uint cUnusedBits; }
    [StructLayout(LayoutKind.Sequential)] private struct CertPublicKeyInfo { public CryptAlgorithmIdentifier Algorithm; public CryptBitBlob PublicKey; }
    [StructLayout(LayoutKind.Sequential)] private struct CertInfo { public uint dwVersion; public CryptoApiBlob SerialNumber; public CryptAlgorithmIdentifier SignatureAlgorithm; public CryptoApiBlob Issuer; public long NotBefore; public long NotAfter; public CryptoApiBlob Subject; public CertPublicKeyInfo SubjectPublicKeyInfo; public CryptBitBlob IssuerUniqueId; public CryptBitBlob SubjectUniqueId; public uint cExtension; public nint rgExtension; }
    [StructLayout(LayoutKind.Sequential)] private struct CertContext { public uint dwCertEncodingType; public nint pbCertEncoded; public uint cbCertEncoded; public nint pCertInfo; public nint hCertStore; }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)][return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptQueryObject(uint dwObjectType, [MarshalAs(UnmanagedType.LPWStr)] string pvObject, uint dwExpectedContentTypeFlags, uint dwExpectedFormatTypeFlags, uint dwFlags, out uint pdwMsgAndCertEncodingType, out uint pdwContentType, out uint pdwFormatType, out nint phCertStore, out nint phMsg, nint ppvContext);
    [DllImport("crypt32.dll", SetLastError = true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)][return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptMsgGetParam(nint hCryptMsg, uint dwParamType, uint dwIndex, nint pvData, ref uint pcbData);
    [DllImport("crypt32.dll", SetLastError = true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint CertFindCertificateInStore(nint hCertStore, uint dwCertEncodingType, uint dwFindFlags, uint dwFindType, ref CertInfo pvFindPara, nint pPrevCertContext);
    [DllImport("crypt32.dll", SetLastError = true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)][return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertFreeCertificateContext(nint pCertContext);
    [DllImport("crypt32.dll", SetLastError = true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)][return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptMsgClose(nint hCryptMsg);
    [DllImport("crypt32.dll", SetLastError = true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)][return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertCloseStore(nint hCertStore, uint dwFlags);
}

/// <summary>
/// E7: Secure GitHub Releases updater.
/// Inactive until a valid <c>https://github.com/&lt;owner&gt;/&lt;repo&gt;</c> URL is configured.
/// Supports stable (default) and opt-in pre-release channels, SemVer 2.0 comparison, downgrade refusal,
/// SHA-256 verification against <c>SHA256SUMS.txt</c>, Authenticode + pinned publisher verification,
/// and MSI <c>UpgradeCode</c> + <c>ProductVersion</c> binding before launching any installer.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class GitHubReleaseUpdater
{
    public const int MaxReleaseNotesChars = 4000;
    private readonly string _repositoryUrl;
    private readonly SemanticVersion _currentVersion;
    private readonly string _architectureSuffix;
    private readonly IGitHubReleaseTransport _transport;
    private readonly ISignatureVerifier _signatureVerifier;
    private readonly IMsiPackageInspector _msiInspector;
    private readonly string _downloadDirectory;
    private readonly string _expectedUpgradeCode;

    public GitHubReleaseUpdater(
        string? repositoryUrl,
        string currentVersion,
        IGitHubReleaseTransport transport,
        ISignatureVerifier signatureVerifier,
        IMsiPackageInspector? msiInspector = null,
        string? downloadDirectory = null,
        string? architecture = null,
        string? expectedUpgradeCode = null)
    {
        _repositoryUrl = (repositoryUrl ?? "").Trim();
        _currentVersion = SemanticVersion.TryParse(currentVersion, out var v) && v is not null
            ? v
            : new SemanticVersion(1, 0, 1);
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _signatureVerifier = signatureVerifier ?? throw new ArgumentNullException(nameof(signatureVerifier));
        _msiInspector = msiInspector ?? new WindowsMsiPackageInspector();
        _downloadDirectory = string.IsNullOrWhiteSpace(downloadDirectory)
            ? Path.Combine(AppPaths.DefaultUserStateDirectory, "updates")
            : Path.GetFullPath(downloadDirectory);
        _architectureSuffix = string.IsNullOrWhiteSpace(architecture)
            ? (RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64")
            : architecture.ToLowerInvariant();
        _expectedUpgradeCode = WindowsMsiPackageInspector.NormalizeGuid(expectedUpgradeCode ?? AppUpdateManager.DefaultUpgradeCode);
    }

    public bool IsConfigured => TryBuildReleasesApiUri(_repositoryUrl, out _);

    public SemanticVersion CurrentVersion => _currentVersion;

    public static bool TryBuildReleasesApiUri(string? repoUrl, out Uri? apiUri)
    {
        apiUri = null;
        if (string.IsNullOrWhiteSpace(repoUrl)) return false;
        var m = GitHubRepoUrlShape().Match(repoUrl.Trim().TrimEnd('/'));
        if (!m.Success) return false;
        var owner = m.Groups[1].Value;
        var repo = m.Groups[2].Value;
        apiUri = new Uri($"https://api.github.com/repos/{owner}/{repo}/releases?per_page=20");
        return true;
    }

    public async Task<GitHubUpdateCheckResult> CheckForUpdatesAsync(bool includePrereleases, CancellationToken ct)
    {
        if (!TryBuildReleasesApiUri(_repositoryUrl, out var apiUri) || apiUri is null)
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.NotConfigured, "Update repository is not configured yet.");

        GitHubApiResponse response;
        try
        {
            response = await _transport.FetchReleasesAsync(apiUri, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.OfflineOrNetworkError, "Could not reach GitHub Releases (" + ex.GetType().Name + ").");
        }

        if (response.StatusCode is 403 or 429)
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.RateLimited, "GitHub API rate limit reached. Try again later.", RateLimitResetUtc: response.RateLimitResetUtc);

        if (response.StatusCode < 200 || response.StatusCode >= 300 || string.IsNullOrWhiteSpace(response.Body))
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.OfflineOrNetworkError, $"GitHub Releases returned HTTP {response.StatusCode}.");

        List<GitHubReleaseDto>? releases;
        try
        {
            releases = JsonSerializer.Deserialize(response.Body, GitHubReleaseJsonContext.Default.ListGitHubReleaseDto);
        }
        catch (JsonException)
        {
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.InvalidResponse, "GitHub Releases response could not be parsed.");
        }

        if (releases is null || releases.Count == 0)
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.UpToDate, "No published releases were found.");

        var best = SelectBestRelease(releases, _currentVersion, includePrereleases, _architectureSuffix);
        if (best is null)
            return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.UpToDate, $"You are running the latest version ({_currentVersion}).");

        return new GitHubUpdateCheckResult(GitHubUpdateCheckStatus.UpdateAvailable, $"Version {best.Version} is available.", best);
    }

    public static AvailableReleaseInfo? SelectBestRelease(
        IReadOnlyList<GitHubReleaseDto> releases,
        SemanticVersion currentVersion,
        bool includePrereleases,
        string architectureSuffix = "x64")
    {
        AvailableReleaseInfo? best = null;
        foreach (var rel in releases)
        {
            if (rel is null || rel.Draft) continue;
            if (!SemanticVersion.TryParse(rel.TagName, out var ver) || ver is null) continue;
            var isPre = rel.Prerelease || ver.IsPrerelease;
            if (isPre && !includePrereleases) continue;
            // Strict downgrade and same-version prevention: candidate must be strictly newer than current.
            if (ver.CompareTo(currentVersion) <= 0) continue;

            var msi = FindInstallerAsset(rel.Assets, architectureSuffix);
            if (msi is null || !UpdateValidation.IsSafeMsiFileName(msi.Name)) continue;
            if (!IsAllowedGitHubDownloadUrl(msi.BrowserDownloadUrl)) continue;
            if (msi.Size <= 0 || msi.Size > UpdateValidation.MaxInstallerBytes) continue;

            var sums = rel.Assets.FirstOrDefault(a => string.Equals(a.Name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase));
            var sumsUrl = sums is not null && IsAllowedGitHubDownloadUrl(sums.BrowserDownloadUrl) ? sums.BrowserDownloadUrl : null;

            if (best is null || ver.CompareTo(best.Version) > 0)
            {
                best = new AvailableReleaseInfo(
                    ver,
                    rel.TagName,
                    SanitizePlainText(string.IsNullOrWhiteSpace(rel.Name) ? rel.TagName : rel.Name, 120),
                    SanitizePlainText(rel.Body ?? "", MaxReleaseNotesChars),
                    isPre,
                    rel.PublishedAt,
                    msi.Name,
                    msi.BrowserDownloadUrl,
                    msi.Size,
                    sumsUrl,
                    rel.HtmlUrl is not null && rel.HtmlUrl.StartsWith("https://github.com/", StringComparison.OrdinalIgnoreCase) ? rel.HtmlUrl : null);
            }
        }
        return best;
    }

    public async Task<GitHubDownloadVerifyResult> DownloadAndVerifyAsync(AvailableReleaseInfo release, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(release);
        if (!IsConfigured)
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedNotConfigured, "Update repository is not configured.");
        if (release.Version.CompareTo(_currentVersion) <= 0)
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedDowngrade, "Refused downgrade: release is not newer than the installed version.");
        if (!IsAllowedGitHubDownloadUrl(release.InstallerDownloadUrl) || !UpdateValidation.IsSafeMsiFileName(release.InstallerFileName))
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedInsecureUrl, "Installer download URL or file name failed security validation.");
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(_downloadDirectory).IsCompliant)
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedUntrustedLocation, "Download folder contains a reparse point.");

        // 1. SHA256SUMS.txt is required: fetch and parse the expected digest first (fail closed on a missing file, entry or match).
        if (string.IsNullOrWhiteSpace(release.ChecksumsDownloadUrl))
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedHashMismatch, "The release has no SHA256SUMS.txt, so the installer cannot be verified.");
        string? expectedSha256;
        try
        {
            var sumsBytes = await _transport.DownloadBytesAsync(new Uri(release.ChecksumsDownloadUrl), 256 * 1024, ct).ConfigureAwait(false);
            expectedSha256 = ParseExpectedSha256(Encoding.UTF8.GetString(sumsBytes), release.InstallerFileName);
            if (expectedSha256 is null)
                return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedHashMismatch, "SHA256SUMS.txt did not list a valid SHA-256 for the installer.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.DownloadFailed, "Failed to download release checksums: " + ex.Message);
        }

        // 2. Download installer bytes with strict size enforcement.
        byte[] msiBytes;
        try
        {
            msiBytes = await _transport.DownloadBytesAsync(new Uri(release.InstallerDownloadUrl), Math.Min(release.InstallerSizeBytes, UpdateValidation.MaxInstallerBytes), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.DownloadFailed, "Failed to download installer: " + ex.Message);
        }

        if (msiBytes.Length != release.InstallerSizeBytes)
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedHashMismatch, "Downloaded installer size does not match release metadata.");

        var actualSha256 = Convert.ToHexString(SHA256.HashData(msiBytes));
        if (!ConstantTimeHexEquals(actualSha256, expectedSha256))
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedHashMismatch, "Downloaded installer SHA-256 does not match SHA256SUMS.txt.");

        // 3. Stage atomically to a safe local file before Authenticode and MSI metadata verification.
        Directory.CreateDirectory(_downloadDirectory);
        var tempPath = Path.Combine(_downloadDirectory, release.InstallerFileName + ".tmp-" + Guid.NewGuid().ToString("N"));
        var finalPath = Path.Combine(_downloadDirectory, release.InstallerFileName);
        if (!AppPaths.IsPathUnderRoot(finalPath, _downloadDirectory)
            || !DirectoryAclGuard.VerifyNoReparsePointsInPath(finalPath).IsCompliant)
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedUntrustedLocation, "Installer target path failed boundary checks.");

        try
        {
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(msiBytes);
                fs.Flush(flushToDisk: true);
            }

            // 4. Verify Authenticode signature + pinned publisher thumbprint BEFORE accepting or running.
            if (!_signatureVerifier.IsSignedByUs(tempPath))
            {
                TryDelete(tempPath);
                return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedBadSignature, "Downloaded installer failed Authenticode signature or trusted publisher verification.");
            }

            // 5. Verify MSI UpgradeCode and ProductVersion (monotonicity + exact binding to release core version).
            if (!_msiInspector.TryReadMetadata(tempPath, out var meta, out var err) || meta is null)
            {
                TryDelete(tempPath);
                return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedInvalidMsi, "MSI metadata verification failed: " + err);
            }
            if (!string.Equals(WindowsMsiPackageInspector.NormalizeGuid(meta.UpgradeCode), _expectedUpgradeCode, StringComparison.OrdinalIgnoreCase))
            {
                TryDelete(tempPath);
                return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedInvalidMsi, "Installer UpgradeCode does not match Revifox.");
            }
            if (!Version.TryParse(meta.ProductVersion?.Trim(), out var msiVer))
            {
                TryDelete(tempPath);
                return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedInvalidMsi, "Installer ProductVersion is invalid.");
            }
            var normMsi = new Version(msiVer.Major, Math.Max(0, msiVer.Minor), Math.Max(0, msiVer.Build));
            if (normMsi != release.Version.CoreVersion || normMsi < _currentVersion.CoreVersion)
            {
                TryDelete(tempPath);
                return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedDowngrade, $"Installer ProductVersion ({normMsi}) does not match release version ({release.Version.CoreVersion}) or is a downgrade.");
            }

            // Same core, different label (1.1.0-rc.1 offered as 1.1.0) is caught by the installer's own full version.
            if (!SemanticVersion.TryParse(meta.SemVer, out var msiSemVer) || msiSemVer!.CompareTo(release.Version) != 0)
            {
                TryDelete(tempPath);
                return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedDowngrade, $"Installer version ({meta.SemVer ?? "none"}) does not match release version ({release.Version}).");
            }

            File.Move(tempPath, finalPath, overwrite: true);
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.ReadyToInstall, $"Verified Revifox {release.Version} installer.", finalPath, actualSha256);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(tempPath);
            return new GitHubDownloadVerifyResult(GitHubDownloadVerifyStatus.RejectedUntrustedLocation, "Could not stage verified installer: " + ex.Message);
        }
    }

    /// <summary>
    /// Re-validates the installer at the moment of use and starts it. The file is held open without write or delete sharing, so it cannot be
    /// changed, renamed or replaced (nor any folder above it) from the check until msiexec ends or this process does. The signature check and
    /// msiexec get the held handle's own resolved path, so a link swapped into the requested path cannot point them at another file.
    /// shortcut: if setup closes this app mid-install the hold ends with it; an elevated copy to an admin-only folder would close that window.
    /// </summary>
    public bool LaunchVerifiedInstaller(string msiPath, string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(msiPath) || string.IsNullOrWhiteSpace(expectedSha256)) return false;
        FileStream? hold = null;
        try
        {
            var path = Path.GetFullPath(msiPath);
            if (!AppPaths.IsPathUnderRoot(path, _downloadDirectory)) return false;
            hold = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var held = FinalPath(hold.SafeFileHandle);
            if (held is null
                || !DirectoryAclGuard.VerifyNoReparsePointsInPath(path).IsCompliant
                || !ConstantTimeHexEquals(Convert.ToHexString(SHA256.HashData(hold)), expectedSha256)
                || !_signatureVerifier.IsSignedByUs(held))
                return false;
            var finished = StartInstaller(held);
            var running = hold;
            hold = null;
            _ = finished.ContinueWith(_ => running.Dispose(), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            return true;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
        finally { hold?.Dispose(); }
    }

    /// <summary>The local path of the file the handle is open on, every link resolved; null for anything else.</summary>
    private static string? FinalPath(Microsoft.Win32.SafeHandles.SafeFileHandle handle)
    {
        var buffer = new char[1024];
        var length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
        if (length == 0 || length >= buffer.Length) return null;
        var path = new string(buffer, 0, (int)length);
        return path.StartsWith(@"\\?\", StringComparison.Ordinal) && path.Length > 6 && path[5] == ':' ? path[4..] : null;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(Microsoft.Win32.SafeHandles.SafeFileHandle file, [Out] char[] path, uint chars, uint flags);

    /// <summary>Starts setup for a verified path; the task completes when it ends. Tests replace it.</summary>
    internal Func<string, Task> StartInstaller { get; set; } = static path =>
    {
        var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
            Arguments = $"/i \"{path}\"",
            UseShellExecute = true,
        }) ?? throw new InvalidOperationException("Windows Installer did not start.");
        return process.WaitForExitAsync().ContinueWith(_ => process.Dispose(), TaskScheduler.Default);
    };

    public static string? ParseExpectedSha256(string checksumsText, string fileName)
    {
        if (string.IsNullOrWhiteSpace(checksumsText) || string.IsNullOrWhiteSpace(fileName)) return null;
        foreach (var rawLine in checksumsText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            var m = ChecksumLineShape().Match(line);
            if (!m.Success) continue;
            var hex = m.Groups[1].Value.ToUpperInvariant();
            var name = m.Groups[2].Value.TrimStart('*');
            if (string.Equals(name, fileName, StringComparison.OrdinalIgnoreCase))
                return hex;
        }
        return null;
    }

    public static bool IsAllowedGitHubDownloadUrl(string? url)
    {
        if (!UpdateValidation.TryValidateHttpsUri(url, out var uri) || uri is null) return false;
        var host = uri.Host;
        return host.Equals("github.com", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase)
            || host.Equals("api.github.com", StringComparison.OrdinalIgnoreCase);
    }

    private static GitHubReleaseAssetDto? FindInstallerAsset(IReadOnlyList<GitHubReleaseAssetDto> assets, string arch)
    {
        var suffix = $"-{arch}.msi";
        return assets.FirstOrDefault(a =>
            a is not null
            && a.Name.StartsWith("Revifox-", StringComparison.OrdinalIgnoreCase)
            && a.Name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
    }

    private static string SanitizePlainText(string raw, int maxChars)
    {
        if (string.IsNullOrEmpty(raw)) return "";
        var sb = new StringBuilder(Math.Min(raw.Length, maxChars));
        foreach (var ch in raw)
        {
            if (sb.Length >= maxChars) break;
            if (ch is '\r' or '\n' or '\t' || !char.IsControl(ch))
                sb.Append(ch);
        }
        return sb.ToString().Trim();
    }

    private static bool ConstantTimeHexEquals(string a, string b)
    {
        var ba = Encoding.ASCII.GetBytes(a.ToUpperInvariant());
        var bb = Encoding.ASCII.GetBytes(b.ToUpperInvariant());
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    [GeneratedRegex(@"^https://github\.com/([A-Za-z0-9][A-Za-z0-9._-]{0,38})/([A-Za-z0-9._-]{1,100})\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GitHubRepoUrlShape();

    [GeneratedRegex(@"^([0-9A-Fa-f]{64})\s+\*?([^\s]+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex ChecksumLineShape();
}
