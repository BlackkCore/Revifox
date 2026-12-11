using Revifox.Catalog;
using Revifox.Core;
using Revifox.Ipc.Contracts;

namespace Revifox.Engine;

/// <summary>One Run value found by the engine's OWN enumeration. Deliberately no command line or path: the engine never hands one to a caller or into a catalog entry.</summary>
public sealed record DiscoveredStartup(RunScope Scope, string Name, string Token, EnabledState? State, bool PublisherIsMicrosoft, bool PolicyControlled, string Fingerprint);

/// <summary>The engine's Run-key enumeration. A token is resolved ONLY by enumerating and comparing tokens, never by decoding one.</summary>
public interface IStartupEnumerator
{
    IReadOnlyList<DiscoveredStartup> Enumerate();
}

/// <summary>
/// What binding needs besides the enumeration: the SID the engine runs as and the IPC caller's SID. The pipe's caller policy only admits the launching
/// user, so the host passes that SID as <paramref name="CallerUserSid"/>. An empty SID never matches (fail closed).
/// </summary>
public sealed record StartupBindingSource(IStartupEnumerator Enumerator, string EngineUserSid, string CallerUserSid)
{
    /// <summary>HKCU belongs to the engine's account: it is the caller's hive only when both SIDs are the same non-empty SID.</summary>
    public bool SameUser => !string.IsNullOrEmpty(EngineUserSid) && string.Equals(EngineUserSid, CallerUserSid, StringComparison.OrdinalIgnoreCase);
}

/// <summary>Outcome of <see cref="StartupBinder.Bind"/>: either a concrete single-use entry, or a refusal whose reason never echoes the token or the item's name.</summary>
public sealed record StartupBindResult(CatalogEntry? Entry, string? TargetId, string? Fingerprint, string Reason, bool DiagnosisOnly)
{
    public bool Bound => Entry is not null;
}

/// <summary>
/// Turns the ONE signed discovered-startup template plus a token into a concrete catalog entry that then takes the normal lint, authorization,
/// executor, journal and undo path. The result is made per request and never stored, so it is single use. The bound entry keeps the template's
/// id, tier, tested range and dependency checks and only has its (placeholder) target replaced by the enumerated token, with
/// <see cref="CatalogEntry.TargetTemplate"/> cleared; the journal therefore records the real target and undo never sees the placeholder.
/// Eligibility is decided here, not by the UI: Run-key items only, nothing protected, Microsoft/Windows, policy-controlled or unreadable,
/// and HKCU items only when the engine runs as the caller.
/// </summary>
public static partial class StartupBinder
{
    /// <summary>A well-formed startup token as the UI sends it (same shape the IPC validator accepts).</summary>
    public static bool IsToken(string? s) => RequestValidator.IsStartupToken(s) && StartupTargetToken.ScopeOf(s!) is not null;

    /// <summary>
    /// The id a bound operation targets: the token with '.' replaced by '-', because lint rejects a dotted reserved prefix ("hkcu.") as a namespaced alias.
    /// Never decoded back: the adapter finds the item by enumerating and comparing this id.
    /// </summary>
    public static string TargetIdFor(string token) => StartupTargetToken.BoundTargetId(token);

    /// <summary>The shape of an id made by <see cref="TargetIdFor"/>: only such an id is resolved by enumeration, anything else is a legacy catalog name.</summary>
    public static bool IsBoundTargetId(string? id) => TemplateTargets.IsBoundTargetId(id);

    public static StartupBindResult Bind(CatalogEntry template, string token, StartupBindingSource source)
    {
        StartupBindResult No(string why, bool diagnosisOnly = false) => new(null, null, null, why, diagnosisOnly);
        if (template is null || source?.Enumerator is null) return No("startup binding is not available");
        if (template.TargetTemplate != TargetTemplate.DiscoveredRunEntry) return No("not a startup template");
        var t = EngineAuthorization.SnapshotEntry(template);
        if (t.Tier != Tier.NeedsOk || t.Reversibility != Reversibility.Reversible) return No("a discovered startup item needs the user's OK and must be reversible");
        if (!IsToken(token)) return No("not a startup item token");

        var steps = new[] { t.Operations, t.Detect, t.Apply, t.Verify, t.Undo ?? [] };
        var all = steps.SelectMany(s => s).ToList();
        if (t.Apply.Count == 0 || all.Any(o => o is not DisableStartupEntry) || all.Cast<DisableStartupEntry>().Select(o => o.Entry.Value).Distinct(StringComparer.Ordinal).Count() != 1
            || t.Apply.Cast<DisableStartupEntry>().Any(o => o.State != EnabledState.Disabled))
            return No("the startup template is malformed");

        var hits = source.Enumerator.Enumerate().Where(e => e is not null && string.Equals(e.Token, token, StringComparison.Ordinal)).ToList();
        if (hits.Count == 0) return No("this startup item was not found (it may have been removed)");
        if (hits.Count > 1) return No("more than one startup item has this token: refused as ambiguous");
        var item = hits[0];
        if (string.IsNullOrEmpty(item.Name) || StartupTargetToken.For(item.Scope, item.Name) != token) return No("the enumeration does not match this token");

        if (SecurityDenyList.IsProtected(item.Name) || SecurityDenyList.IsProtected(token)) return No("a protected security item is never changed");
        if (item.PublisherIsMicrosoft || TargetPolicy.LooksMicrosoftOrWindows(item.Name)) return No("a Microsoft or Windows startup item is never offered");
        if (item.PolicyControlled || Fingerprints.IsPolicyControlled(item.Fingerprint))
            return No("diagnosis-only: this startup item is controlled by organizational policy", diagnosisOnly: true);
        if (item.State is null) return No("this startup item has a state the engine does not recognize");
        if (item.Scope == RunScope.CurrentUser && !source.SameUser)
            return No("diagnosis-only: this is another user's startup item, so the engine does not change it", diagnosisOnly: true);

        var targetId = TargetIdFor(token);
        var id = new EngineTargetId(targetId);
        IReadOnlyList<Operation> Retarget(IReadOnlyList<Operation> list) => list.Select(o => (Operation)((DisableStartupEntry)o with { Entry = id })).ToList();
        var bound = t with
        {
            TargetTemplate = null,
            Operations = Retarget(t.Operations), Detect = Retarget(t.Detect), Apply = Retarget(t.Apply), Verify = Retarget(t.Verify),
            Undo = t.Undo is null ? null : Retarget(t.Undo),
        };
        return new(bound, targetId, item.Fingerprint, "", false);
    }
}

/// <summary>Test double: a fixed list of Run values (nothing real is read).</summary>
public sealed class FakeStartupEnumerator : IStartupEnumerator
{
    private readonly List<DiscoveredStartup> _items = [];

    public FakeStartupEnumerator Add(RunScope scope, string name, EnabledState? state = EnabledState.Enabled, bool microsoft = false, bool policy = false, string? fingerprint = null)
    {
        var token = StartupTargetToken.For(scope, name);
        _items.Add(new(scope, name, token, state, microsoft, policy, fingerprint ?? $"image:{token},policy:none"));
        return this;
    }

    public IReadOnlyList<DiscoveredStartup> Enumerate() => _items.ToList();
}
