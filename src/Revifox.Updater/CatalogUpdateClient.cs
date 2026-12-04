using Revifox.Catalog;

namespace Revifox.Updater;

/// <summary>
/// Signed, monotonic, interruption-safe catalog update client (spec §18, §21; threats T9, T10; M7-4).
/// Reuses <see cref="CatalogStore"/> and <see cref="CatalogVerifier"/> directly:
/// <list type="bullet">
///   <item>Enforces HTTPS-only update URLs and an explicit opt-out switch (<see cref="OnlineChecksEnabled"/>).</item>
///   <item>Rejects wrong keys, tampered files, downgrades, replays, expired key lists, and incompatible schemas while keeping the last good catalog intact.</item>
///   <item>When offline, when the server is unreachable, or when the timestamp is stale, keeps the last good catalog working and surfaces <see cref="CatalogUpdateReport.FreshnessUnconfirmedWarning"/> (spec §18: warning, never a block).</item>
/// </list>
/// </summary>
public sealed class CatalogUpdateClient
{
    private readonly CatalogStore _store;
    private readonly ICatalogUpdateTransport _transport;
    private readonly Func<DateTimeOffset> _clock;

    public CatalogUpdateClient(CatalogStore store, ICatalogUpdateTransport transport, Func<DateTimeOffset>? clock = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public bool OnlineChecksEnabled { get; set; } = true;

    public async Task<CatalogUpdateReport> CheckAndUpdateAsync(
        string endpointUrl,
        IReadOnlySet<string>? appliedEntryIds = null,
        CancellationToken ct = default)
    {
        var now = _clock();

        if (!OnlineChecksEnabled)
            return FallbackReport(CatalogUpdateOutcome.DisabledKeptLastGood, now, appliedEntryIds, "Online catalog checks are disabled; using local verified catalog.");

        if (!UpdateValidation.TryValidateHttpsUri(endpointUrl, out var httpsUri) || httpsUri is null)
            return FallbackReport(CatalogUpdateOutcome.RejectedKeptLastGood, now, appliedEntryIds, "Catalog update endpoint must use HTTPS; keeping last good catalog.");

        CatalogBundle bundle;
        try
        {
            bundle = await _transport.FetchBundleAsync(httpsUri, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return FallbackReport(
                CatalogUpdateOutcome.OfflineKeptLastGood,
                now,
                appliedEntryIds,
                $"Could not reach catalog update endpoint ({ex.GetType().Name}); can't confirm the catalog is current, keeping last good catalog.",
                forceFreshnessWarning: true);
        }

        var result = _store.Update(bundle, now, appliedEntryIds);
        if (result.Swapped)
        {
            var stale = result.Verification.Warnings.Contains(VerificationWarning.CatalogFreshnessUnconfirmed);
            return new CatalogUpdateReport(
                CatalogUpdateOutcome.Updated,
                FreshnessUnconfirmedWarning: stale,
                ActiveCatalogVersion: result.Verification.NewState?.HighestAcceptedVersion,
                Message: stale
                    ? "Catalog updated, but freshness timestamp could not be confirmed."
                    : "Catalog updated and verified.",
                ActiveCatalog: result.Verification);
        }

        var outcome = result.IoFailed ? CatalogUpdateOutcome.IoFailedKeptLastGood : CatalogUpdateOutcome.RejectedKeptLastGood;
        var reason = result.IoFailed
            ? "Catalog update was interrupted during storage write; recovered and kept last good catalog."
            : $"Rejected candidate catalog ({result.Verification.Reason}); kept last good catalog.";
        return FallbackReport(outcome, now, appliedEntryIds, reason);
    }

    private CatalogUpdateReport FallbackReport(
        CatalogUpdateOutcome outcome,
        DateTimeOffset now,
        IReadOnlySet<string>? appliedEntryIds,
        string message,
        bool forceFreshnessWarning = false)
    {
        var active = _store.Load(now, appliedEntryIds);
        if (active is null)
        {
            return new CatalogUpdateReport(
                CatalogUpdateOutcome.NoCatalogAvailable,
                FreshnessUnconfirmedWarning: true,
                ActiveCatalogVersion: null,
                Message: message + " No previously verified local catalog exists.");
        }

        var warn = forceFreshnessWarning || active.Warnings.Contains(VerificationWarning.CatalogFreshnessUnconfirmed);
        return new CatalogUpdateReport(
            outcome,
            FreshnessUnconfirmedWarning: warn,
            ActiveCatalogVersion: active.NewState?.HighestAcceptedVersion,
            Message: message,
            ActiveCatalog: active);
    }
}
