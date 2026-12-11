using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Revifox.Catalog;

namespace Revifox.Engine;

public enum AuthorizedPlanActionKind
{
    ApplyBatch,
    UndoChange,
    RevertAll,
    KeepCurrent,
    UndoRun,
}

/// <summary>One exact host-resolved effect shown in the protected elevated confirmation UI.</summary>
public sealed record AuthorizedPlanItem(
    string ItemId,
    string TargetKey,
    string TargetAccountSid,
    string ActionSummary,
    string BeforeState,
    string AfterState,
    string BeforeFingerprint,
    Reversibility Reversibility,
    bool RequiresReboot = false,
    int OpIndex = 0,
    string OperationIdentity = "");

/// <summary>
/// Authoritative host-formed privileged transaction plan bound to connection, requester, target account,
/// elevated actor, ordered digest, before-states, epochs, expiry and a unique one-use transaction ID.
/// </summary>
public sealed record AuthorizedPlanV1
{
    public const int CurrentSchemaVersion = 1;
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromMinutes(2);

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;
    public required string TransactionId { get; init; }
    public required string ConnectionNonce { get; init; }
    public required AuthorizedPlanActionKind ActionKind { get; init; }
    public required string RequesterSid { get; init; }
    public required string RequesterLogonId { get; init; }
    public required int RequesterSessionId { get; init; }
    public required string TargetAccountSid { get; init; }
    public required string ElevatedActorSid { get; init; }
    public required long ReleaseEpoch { get; init; }
    public required long CatalogEpoch { get; init; }
    public required long PolicyEpoch { get; init; }
    public required string CatalogDigest { get; init; }
    public required string OrderedPlanDigest { get; init; }
    public required long CreatedAtUnix { get; init; }
    public required long ExpiresAtUnix { get; init; }
    public required IReadOnlyList<AuthorizedPlanItem> Items { get; init; }

    /// <summary>True when UAC elevated with a different administrator account than the requesting user.</summary>
    public bool UsesAlternateAdminCredentials =>
        !string.Equals(RequesterSid, ElevatedActorSid, StringComparison.OrdinalIgnoreCase);
}

/// <summary>How a protected confirmation ended. Closed on purpose: there is no fifth value and no value that is "approved unless something went wrong".</summary>
public enum ConsentOutcome { Approved, Denied, Expired, Unavailable }

/// <summary>Positive approval receipt returned by the protected elevated confirmation UI for one exact plan.</summary>
public sealed record ProtectedConsentReceipt
{
    public required bool Approved { get; init; }
    public required string TransactionId { get; init; }
    public required string ConnectionNonce { get; init; }
    public required string OrderedPlanDigest { get; init; }
    public required string RequesterSid { get; init; }
    public required string TargetAccountSid { get; init; }
    public required string ElevatedActorSid { get; init; }
    public required long ReleaseEpoch { get; init; }
    public required long CatalogEpoch { get; init; }
    public required long PolicyEpoch { get; init; }
    public required long ApprovedAtUnix { get; init; }
    public required long ExpiresAtUnix { get; init; }
    public string DenialReason { get; init; } = "";
    /// <summary>The one explicit result of asking: only <see cref="ConsentOutcome.Approved"/> may ever lead to a change.</summary>
    public ConsentOutcome Outcome { get; init; } = ConsentOutcome.Denied;
    /// <summary>True when the screen could not be shown, so nobody declined: a failure, not a decision. Never approved.</summary>
    public bool Unavailable => Outcome == ConsentOutcome.Unavailable;

    public static ProtectedConsentReceipt Failed(AuthorizedPlanV1 plan, string reason, DateTimeOffset nowUtc) => Deny(plan, reason, nowUtc) with { Outcome = ConsentOutcome.Unavailable };

    /// <summary>The authorization window ended (or the connection went away) before anyone decided.</summary>
    public static ProtectedConsentReceipt Expire(AuthorizedPlanV1 plan, string reason, DateTimeOffset nowUtc) => Deny(plan, reason, nowUtc) with { Outcome = ConsentOutcome.Expired };

    public static ProtectedConsentReceipt Deny(AuthorizedPlanV1 plan, string reason, DateTimeOffset nowUtc) => new()
    {
        Approved = false,
        TransactionId = plan.TransactionId,
        ConnectionNonce = plan.ConnectionNonce,
        OrderedPlanDigest = plan.OrderedPlanDigest,
        RequesterSid = plan.RequesterSid,
        TargetAccountSid = plan.TargetAccountSid,
        ElevatedActorSid = plan.ElevatedActorSid,
        ReleaseEpoch = plan.ReleaseEpoch,
        CatalogEpoch = plan.CatalogEpoch,
        PolicyEpoch = plan.PolicyEpoch,
        ApprovedAtUnix = nowUtc.ToUnixTimeSeconds(),
        ExpiresAtUnix = plan.ExpiresAtUnix,
        DenialReason = reason,
    };

    public static ProtectedConsentReceipt Approve(AuthorizedPlanV1 plan, DateTimeOffset nowUtc) => new()
    {
        Approved = true,
        Outcome = ConsentOutcome.Approved,
        TransactionId = plan.TransactionId,
        ConnectionNonce = plan.ConnectionNonce,
        OrderedPlanDigest = plan.OrderedPlanDigest,
        RequesterSid = plan.RequesterSid,
        TargetAccountSid = plan.TargetAccountSid,
        ElevatedActorSid = plan.ElevatedActorSid,
        ReleaseEpoch = plan.ReleaseEpoch,
        CatalogEpoch = plan.CatalogEpoch,
        PolicyEpoch = plan.PolicyEpoch,
        ApprovedAtUnix = nowUtc.ToUnixTimeSeconds(),
        ExpiresAtUnix = plan.ExpiresAtUnix,
    };
}

/// <summary>Protected elevated confirmation boundary. UAC alone never grants plan authority.</summary>
public interface IProtectedConsentGate
{
    ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct);
}

/// <summary>Fail-closed default consent gate: refuses all live privileged writes unless a protected confirmation UI explicitly approves.</summary>
public sealed class FailClosedConsentGate : IProtectedConsentGate
{
    public static FailClosedConsentGate Instance { get; } = new();

    public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct) =>
        ProtectedConsentReceipt.Deny(plan, "No protected confirmation UI is attached; failing closed.", DateTimeOffset.UtcNow);
}

/// <summary>Deterministic canonical digest and strict receipt revalidation for host-formed plans.</summary>
public static class PlanConsentValidator
{
    public static string ComputeOrderedPlanDigest(
        AuthorizedPlanActionKind actionKind,
        string connectionNonce,
        string requesterSid,
        string requesterLogonId,
        int requesterSessionId,
        string targetAccountSid,
        string elevatedActorSid,
        long releaseEpoch,
        long catalogEpoch,
        long policyEpoch,
        string catalogDigest,
        IReadOnlyList<AuthorizedPlanItem> items)
    {
        var sb = new StringBuilder();
        void Field(string? v)
        {
            if (v is null) sb.Append("~;");
            else sb.Append(v.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(v).Append(';');
        }

        sb.Append("revifox-plan-v1;");
        Field(actionKind.ToString());
        Field(connectionNonce);
        Field(requesterSid);
        Field(requesterLogonId);
        Field(requesterSessionId.ToString(CultureInfo.InvariantCulture));
        Field(targetAccountSid);
        Field(elevatedActorSid);
        Field(releaseEpoch.ToString(CultureInfo.InvariantCulture));
        Field(catalogEpoch.ToString(CultureInfo.InvariantCulture));
        Field(policyEpoch.ToString(CultureInfo.InvariantCulture));
        Field(catalogDigest);
        Field(items.Count.ToString(CultureInfo.InvariantCulture));
        foreach (var item in items)
        {
            Field(item.ItemId);
            Field(item.OpIndex.ToString(CultureInfo.InvariantCulture));
            Field(item.OperationIdentity);
            Field(item.TargetKey);
            Field(item.TargetAccountSid);
            Field(item.ActionSummary);
            Field(item.BeforeState);
            Field(item.AfterState);
            Field(item.BeforeFingerprint);
            Field(item.Reversibility.ToString());
            Field(item.RequiresReboot ? "1" : "0");
        }

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    public static bool ValidateReceipt(
        AuthorizedPlanV1 currentRecomputedPlan,
        ProtectedConsentReceipt? receipt,
        DateTimeOffset nowUtc,
        out string error)
    {
        error = "";
        if (receipt is null || !receipt.Approved)
        {
            error = string.IsNullOrWhiteSpace(receipt?.DenialReason) ? "Protected consent was denied." : receipt.DenialReason;
            return false;
        }
        var nowUnix = nowUtc.ToUnixTimeSeconds();
        if (nowUnix >= receipt.ExpiresAtUnix || nowUnix >= currentRecomputedPlan.ExpiresAtUnix)
        {
            error = "Protected consent receipt has expired.";
            return false;
        }
        if (receipt.ApprovedAtUnix > nowUnix + 60)
        {
            error = "Protected consent approval timestamp is in the future.";
            return false;
        }
        if (!string.Equals(receipt.TransactionId, currentRecomputedPlan.TransactionId, StringComparison.Ordinal))
        {
            error = "Consent receipt TransactionId does not match the current plan.";
            return false;
        }
        if (!string.Equals(receipt.ConnectionNonce, currentRecomputedPlan.ConnectionNonce, StringComparison.Ordinal))
        {
            error = "Consent receipt ConnectionNonce does not match this IPC connection.";
            return false;
        }
        if (!string.Equals(receipt.RequesterSid, currentRecomputedPlan.RequesterSid, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(receipt.TargetAccountSid, currentRecomputedPlan.TargetAccountSid, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(receipt.ElevatedActorSid, currentRecomputedPlan.ElevatedActorSid, StringComparison.OrdinalIgnoreCase))
        {
            error = "Consent receipt principal bindings (requester/target/elevated actor) do not match.";
            return false;
        }
        if (receipt.ReleaseEpoch != currentRecomputedPlan.ReleaseEpoch
            || receipt.CatalogEpoch != currentRecomputedPlan.CatalogEpoch
            || receipt.PolicyEpoch != currentRecomputedPlan.PolicyEpoch)
        {
            error = "Consent receipt epochs do not match current release/catalog/policy epochs.";
            return false;
        }

        var a = Encoding.ASCII.GetBytes(receipt.OrderedPlanDigest);
        var b = Encoding.ASCII.GetBytes(currentRecomputedPlan.OrderedPlanDigest);
        if (a.Length != b.Length || !CryptographicOperations.FixedTimeEquals(a, b))
        {
            error = "Authoritative plan digest changed between confirmation and execution.";
            return false;
        }

        return true;
    }
}
