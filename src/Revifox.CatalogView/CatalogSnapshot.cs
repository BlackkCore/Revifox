using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.CatalogView;

public enum CatalogCategory { Other, Startup, Debloat, Gaming, Cleanup }

public enum CatalogTier { Safe, NeedsOk }

public sealed record StartupCatalogDecision(ManualAvailabilityStatus ManualAvailability, RecommendationStatus RecommendationStatus, string ManualReason)
{
    public bool IsManuallyEligible => ManualAvailability == ManualAvailabilityStatus.Eligible;
    public bool IsRecommended => RecommendationStatus == RecommendationStatus.Recommended;
}

public enum CatalogReversibility { Reversible, PartlyReversible, NotReversible }

/// <summary>The highest validation status any feature version of the entry has reached. Everything shipped today is FakeTested (dry-run only).</summary>
public enum CatalogValidation { Draft, FakeTested, DevPcValidated, BetaValidated, Released }

/// <summary>One change an entry would make, as display text: which closed operation, on which engine-defined target, to which value.</summary>
public sealed record CatalogOperationInfo(string Kind, string Target, string Value);

/// <summary>One catalog entry as the app shows it. Plain types only: nothing here can apply, run or resolve anything.</summary>
public sealed record CatalogEntryInfo(
    string Id,
    string Title,
    string Explanation,
    CatalogTier Tier,
    CatalogReversibility Reversibility,
    CatalogValidation Validation,
    CatalogCategory Category,
    IReadOnlyList<string> TargetIds,
    bool IsTemplate,
    IReadOnlyList<string> ProfileIds)
{
    public IReadOnlyList<CatalogOperationInfo> Operations { get; init; } = [];
    public IReadOnlyList<string> Prerequisites { get; init; } = [];
    public IReadOnlyList<string> DependencyChecks { get; init; } = [];
    public IReadOnlyList<string> FeatureVersions { get; init; } = [];
    /// <summary>The catalog's name for the kind of target a template entry is bound to ("DiscoveredRunEntry", "SelectedGame"); null for an ordinary entry.</summary>
    public string? Template { get; init; }
}

public sealed record CatalogProfileInfo(string Id, string Title, string Explanation, CatalogTier Tier, IReadOnlyList<string> EntryIds);

/// <summary>
/// The lint-clean part of the shipped catalog. Fail closed: an entry with any lint error, a duplicated id, or a profile that is itself faulty or lists
/// a hidden entry is not in here; a catalog-level error or an unreadable directory leaves <see cref="Available"/> false and the lists empty.
/// </summary>
public sealed class CatalogSnapshot
{
    private readonly IReadOnlyDictionary<string, CatalogEntryInfo> _byId;
    private readonly IReadOnlyDictionary<string, CatalogEntryInfo> _byStartupTarget;

    private readonly IReadOnlyDictionary<string, CatalogEntry> _sources = new Dictionary<string, CatalogEntry>();

    internal CatalogSnapshot(IReadOnlyList<CatalogEntryInfo> entries, IReadOnlyList<CatalogProfileInfo> profiles, IReadOnlyDictionary<string, CatalogEntryInfo> byStartupTarget, int hiddenEntries, int hiddenProfiles, IReadOnlyDictionary<string, CatalogEntry> sources)
    {
        _sources = sources;
        Available = true;
        Entries = entries;
        Profiles = profiles;
        HiddenEntryCount = hiddenEntries;
        HiddenProfileCount = hiddenProfiles;
        _byId = entries.ToDictionary(e => e.Id, StringComparer.Ordinal);
        _byStartupTarget = byStartupTarget;
    }

    private CatalogSnapshot()
    {
        Entries = [];
        Profiles = [];
        _byId = new Dictionary<string, CatalogEntryInfo>();
        _byStartupTarget = new Dictionary<string, CatalogEntryInfo>();
    }

    /// <summary>No catalog could be read or trusted.</summary>
    public static CatalogSnapshot Unavailable { get; } = new();

    /// <summary>A catalog is there but failed its checks, so none of it is used.</summary>
    public static CatalogSnapshot Rejected { get; } = new() { WasRejected = true };

    public bool WasRejected { get; private init; }

    public bool Available { get; }

    /// <summary>Entries sorted by id, template entries included (a screen lists only the ones where <see cref="CatalogEntryInfo.IsTemplate"/> is false).</summary>
    public IReadOnlyList<CatalogEntryInfo> Entries { get; }

    public IReadOnlyList<CatalogProfileInfo> Profiles { get; }

    public int HiddenEntryCount { get; }

    public int HiddenProfileCount { get; }

    /// <summary>Label for one entry on this PC (see <see cref="EntryAvailability"/>). Unknown id: preview only.</summary>
    public EntryAvailability AvailabilityFor(string id, PcFacts pc, DateTimeOffset now) =>
        id is not null && _sources.TryGetValue(id, out var entry) ? EntryAvailabilityRules.Evaluate(entry, pc, now) : new(AvailabilityKind.Unknown);

    public CatalogEntryInfo? Find(string id) => id is not null && _byId.TryGetValue(id, out var e) ? e : null;
    public StartupCatalogDecision? EvaluateStartup(string entryId, TypedStartupTarget target, string command,
        RuleFindingV1? finding, UserIntentPreferences intent, WindowsPolicySecurityInventory? policy, DateTimeOffset now)
    {
        if (!_sources.TryGetValue(entryId, out var entry)) return null;
        if (intent.IsProtected(entryId, target.TargetRef))
            return new(ManualAvailabilityStatus.BlockedByProtection, RecommendationStatus.BlockedByIntent, "This startup registration is protected.");
        var expanded = Environment.ExpandEnvironmentVariables(command);
        if (SecurityDenyList.IsProtected(target.DisplayName) || SecurityDenyList.IsProtected(expanded)
            || TargetPolicy.LooksMicrosoftOrWindows(target.DisplayName)
            || expanded.Contains(@"\Microsoft", StringComparison.OrdinalIgnoreCase)
            || expanded.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase)
            || expanded.Contains(@"\Program Files\Windows ", StringComparison.OrdinalIgnoreCase)
            || expanded.Contains(@"\Program Files (x86)\Windows ", StringComparison.OrdinalIgnoreCase))
            return Refuse(ManualAvailabilityStatus.BlockedByPolicy, "This Windows or security registration is protected.");
        if (!StartupRecommendation.EntryTargetsRegistration(entry, target) || target.ApprovalEnabled is null
            || entry.DependencyChecks.Count > 0 || entry.PrerequisiteEntryIds is { Count: > 0 })
            return Refuse(ManualAvailabilityStatus.BlockedBySafetyUnknown, "The startup registration or its prerequisites require host verification.");

        var os = policy?.Os;
        var admission = CatalogAdmissionGate.Evaluate(entry, os?.FeatureVersion ?? "",
            ValidationGate.EditionOf(os?.Edition), ValidationGate.ArchitectureOf(os?.Architecture),
            policy?.ManagedPc.State ?? ManagedPcState.PossiblyManaged, now, inventory: policy, requirePolicyInventory: true);
        if (!admission.Admitted) return Refuse(admission.ManualBlockStatus, admission.Reason);
        if (target.ApprovalEnabled == false)
            return new(ManualAvailabilityStatus.AlreadyDesired, RecommendationStatus.NotRecommendedHealthy, "This startup registration is already disabled.");
        var recommendation = StartupRecommendation.Evaluate(entry, target, finding, intent);
        return new(ManualAvailabilityStatus.Eligible, recommendation.Status, recommendation.Reason);

        static StartupCatalogDecision Refuse(ManualAvailabilityStatus status, string reason) =>
            new(status, RecommendationStatus.BlockedByEligibility, reason);
    }

    /// <summary>
    /// The entry that turns off the Run value <paramref name="runValueName"/> of <paramref name="scope"/>, or null. A startup target matches either the engine
    /// token for that scope and name or the plain value name (Run value names are case-insensitive, so is the match). The template entry never matches:
    /// it is bound by the engine, not by name.
    /// </summary>
    public CatalogEntryInfo? ForRunValue(RunScope scope, string runValueName)
    {
        if (string.IsNullOrEmpty(runValueName)) return null;
        return _byStartupTarget.TryGetValue(StartupTargetToken.For(scope, runValueName), out var byToken) ? byToken
            : _byStartupTarget.TryGetValue(runValueName, out var byName) ? byName : null;
    }
}
