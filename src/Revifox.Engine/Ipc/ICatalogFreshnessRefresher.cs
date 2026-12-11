using Revifox.Ipc.Contracts;

namespace Revifox.Engine.Ipc;

/// <summary>Verifies newly signed catalog freshness metadata against the pinned root and the stored high-water marks, and keeps it only if every check passes. Supplied by the host composition.</summary>
public interface ICatalogFreshnessRefresher
{
    RefreshCatalogReply Refresh(byte[] timestamp, byte[] revocations, byte[]? keyList);
}
