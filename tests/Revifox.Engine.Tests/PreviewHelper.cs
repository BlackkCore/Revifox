using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;

namespace Revifox.Engine.Tests;

/// <summary>What the app does before a live apply: preview the same body (under a sibling batch id) and send back the engine's per-entry digests.</summary>
internal static class PreviewHelper
{
    public static ApplyBatchBody Previewed(this RequestHandler handler, ApplyBatchBody body)
    {
        var plan = handler.PlanBatch(body with { BatchId = body.BatchId + "-p", PreviewDigests = null }, CancellationToken.None);
        return body with { PreviewDigests = [.. plan.Entries.Where(e => e.Digest is not null).Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! })] };
    }
}
