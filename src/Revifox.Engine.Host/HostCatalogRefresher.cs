using Revifox.Catalog;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;

namespace Revifox.Engine.Host;

/// <summary>
/// Keeps newly signed catalog freshness metadata (timestamp, revocations, rotated key list) in the engine's verified catalog store. It trusts nothing it is given: the store verifies the
/// pinned root's signatures, expiry and every stored high-water mark, so a replayed, older, mismatched or forged file leaves the previous good catalog untouched. A running session keeps the
/// catalog it started with; the next session serves the refreshed one.
/// </summary>
internal sealed class HostCatalogRefresher(string catalogDirectory, string engineVersion, byte[] rootKey, Func<DateTimeOffset> clock, TextWriter log) : ICatalogFreshnessRefresher
{
    public RefreshCatalogReply Refresh(byte[] timestamp, byte[] revocations, byte[]? keyList)
    {
        if (rootKey.Length == 0 || !Directory.Exists(catalogDirectory)) return new RefreshCatalogReply { Outcome = CatalogRefreshOutcome.Unavailable };
        try
        {
            var store = new CatalogStore(new DiskCatalogDirectory(catalogDirectory), engineVersion, rootKey);
            var result = store.RefreshFreshness(timestamp, revocations, keyList, clock());
            log.WriteLine($"catalog-refresh: {result.Verification.Status} reason={result.Verification.Reason} stored={result.Swapped} ioFailed={result.IoFailed}");
            if (result.IoFailed) return new RefreshCatalogReply { Outcome = CatalogRefreshOutcome.Unavailable };
            return result.Swapped
                ? new RefreshCatalogReply { Outcome = CatalogRefreshOutcome.Refreshed, CatalogVersion = result.Verification.NewState?.HighestAcceptedVersion }
                : new RefreshCatalogReply { Outcome = CatalogRefreshOutcome.Rejected };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            log.WriteLine($"catalog-refresh: unavailable {ex.GetType().Name}");
            return new RefreshCatalogReply { Outcome = CatalogRefreshOutcome.Unavailable };
        }
    }
}
