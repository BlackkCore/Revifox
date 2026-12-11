using System.IO;
using System.Net.Http;
using Revifox.Ipc.Contracts;
using Revifox.Updater;

namespace Revifox.App.Engine;

/// <summary>
/// Fetches the newly signed catalog freshness files (timestamp, revocations, optionally a rotated key list) from one fixed GitHub release. GitHub is transport only: the bytes are handed to
/// the elevated engine unread, and the engine's verification (pinned root signatures, expiry, stored high-water marks) alone decides. Nothing is fetched when the user turned update checks off.
/// </summary>
public sealed class CatalogMetadataFeed(string repositoryUrl, IGitHubReleaseTransport transport, Func<bool> enabled)
{
    public const string ReleaseTag = "catalog-metadata";
    public const string TimestampAsset = "timestamp.json";
    public const string RevocationsAsset = "revocations.json";
    public const string KeyListAsset = "keylist.json";

    public async Task<RefreshCatalogBody?> FetchAsync(CancellationToken ct)
    {
        if (!enabled() || !GitHubReleaseUpdater.TryBuildReleasesApiUri(repositoryUrl, out _)) return null;
        var baseUrl = repositoryUrl.TrimEnd('/') + "/releases/download/" + ReleaseTag + "/";
        var timestamp = await Get(baseUrl + TimestampAsset, ct).ConfigureAwait(false);
        var revocations = await Get(baseUrl + RevocationsAsset, ct).ConfigureAwait(false);
        if (timestamp is null || revocations is null) return null;
        var keyList = await Get(baseUrl + KeyListAsset, ct).ConfigureAwait(false);   // present only around a rotation
        return new RefreshCatalogBody { Timestamp = Convert.ToBase64String(timestamp), Revocations = Convert.ToBase64String(revocations), KeyList = keyList is null ? null : Convert.ToBase64String(keyList) };
    }

    private async Task<byte[]?> Get(string url, CancellationToken ct)
    {
        if (!GitHubReleaseUpdater.IsAllowedGitHubDownloadUrl(url)) return null;
        try
        {
            var bytes = await transport.DownloadBytesAsync(new Uri(url), RequestValidator.MaxCatalogMetadataBytes, ct).ConfigureAwait(false);
            return bytes.Length is > 0 and <= RequestValidator.MaxCatalogMetadataBytes ? bytes : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidOperationException) { return null; }
    }
}
