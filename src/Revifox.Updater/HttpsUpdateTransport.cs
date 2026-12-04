using System.Net;
using System.Net.Http;
using Revifox.Catalog;

namespace Revifox.Updater;

/// <summary>
/// Production HTTPS-only download transport with strict redirect validation and size caps (spec §10, §18; threats T9, T11).
/// Sends no telemetry or device identifiers.
/// </summary>
public sealed class HttpsUpdateTransport : IAppUpdateTransport, ICatalogUpdateTransport, IDisposable
{
    private const long MaxMetadataBytes = 128 * 1024;
    private readonly HttpClient _http;
    private readonly bool _ownsClient;

    public HttpsUpdateTransport(HttpClient? httpClient = null)
    {
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsClient = false;
        }
        else
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false, // Prevent silent HTTPS -> HTTP downgrade redirects.
                AutomaticDecompression = System.Net.DecompressionMethods.None,
            };
            _http = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(30),
            };
            _ownsClient = true;
        }
    }

    public async Task<byte[]> DownloadAsync(Uri httpsUri, long maxBytes, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(httpsUri);
        if (!string.Equals(httpsUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Only HTTPS update URIs are permitted.");
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxBytes, 0);

        using var response = await _http.GetAsync(httpsUri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is { } len && len > maxBytes)
            throw new InvalidOperationException("Update payload exceeds declared maximum size.");

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[16 * 1024];
        long total = 0;
        int read;
        while ((read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > maxBytes)
                throw new InvalidOperationException("Update payload stream exceeded maximum allowed size.");
            ms.Write(buffer, 0, read);
        }
        return ms.ToArray();
    }

    /// <summary>Fetches <c>keylist.json</c> and <c>app-manifest.json</c> from an HTTPS release base URL.</summary>
    public async Task<AppUpdateManifestBundle> FetchAppManifestBundleAsync(Uri httpsBaseUri, CancellationToken ct)
    {
        var baseUri = EnsureTrailingSlashHttps(httpsBaseUri);
        var keyList = await DownloadAsync(new Uri(baseUri, CatalogFiles.KeyList), MaxMetadataBytes, ct).ConfigureAwait(false);
        var manifest = await DownloadAsync(new Uri(baseUri, "app-manifest.json"), MaxMetadataBytes, ct).ConfigureAwait(false);
        return new AppUpdateManifestBundle(keyList, manifest);
    }

    /// <summary>Fetches a signed catalog bundle from an HTTPS base URL with strict size caps.</summary>
    public async Task<CatalogBundle> FetchBundleAsync(Uri httpsBaseUri, CancellationToken ct)
    {
        var baseUri = EnsureTrailingSlashHttps(httpsBaseUri);
        var keyList = await DownloadAsync(new Uri(baseUri, CatalogFiles.KeyList), CatalogVerifier.MaxSignedDocumentBytes, ct).ConfigureAwait(false);
        var manifestBytes = await DownloadAsync(new Uri(baseUri, CatalogFiles.Manifest), CatalogVerifier.MaxSignedDocumentBytes, ct).ConfigureAwait(false);
        var timestamp = await TryDownloadOptionalAsync(new Uri(baseUri, CatalogFiles.Timestamp), CatalogVerifier.MaxSignedDocumentBytes, ct).ConfigureAwait(false);
        var revocations = await TryDownloadOptionalAsync(new Uri(baseUri, CatalogFiles.Revocations), CatalogVerifier.MaxSignedDocumentBytes, ct).ConfigureAwait(false);

        var artifacts = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        if (CatalogCodec.TryDecodeManifest(manifestBytes, out var decoded) && decoded?.Payload?.Artifacts is { Count: <= CatalogVerifier.MaxArtifacts } listed)
        {
            long remaining = CatalogVerifier.MaxBundleBytes;
            foreach (var art in listed)
            {
                if (string.IsNullOrWhiteSpace(art.Name) || art.Name.Contains('/') || art.Name.Contains('\\') || art.Name.Contains(".."))
                    continue;
                if (remaining <= 0) break;
                var data = await DownloadAsync(new Uri(baseUri, art.Name), remaining, ct).ConfigureAwait(false);
                remaining -= data.Length;
                artifacts[art.Name] = data;
            }
        }

        return new CatalogBundle(keyList, manifestBytes, timestamp, revocations, artifacts);
    }

    private async Task<byte[]?> TryDownloadOptionalAsync(Uri httpsUri, long maxBytes, CancellationToken ct)
    {
        using var response = await _http.GetAsync(httpsUri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is { } len && len > maxBytes)
            throw new InvalidOperationException("Optional update document exceeds declared maximum size.");

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[16 * 1024];
        long total = 0;
        int read;
        while ((read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > maxBytes)
                throw new InvalidOperationException("Optional update document stream exceeded maximum allowed size.");
            ms.Write(buffer, 0, read);
        }
        return ms.ToArray();
    }

    private static Uri EnsureTrailingSlashHttps(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Only HTTPS update URIs are permitted.");
        var text = uri.AbsoluteUri;
        return text.EndsWith('/') ? uri : new Uri(text + "/", UriKind.Absolute);
    }

    public void Dispose()
    {
        if (_ownsClient) _http.Dispose();
    }
}
