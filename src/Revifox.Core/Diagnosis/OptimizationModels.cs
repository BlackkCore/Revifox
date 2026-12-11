namespace Revifox.Core;

/// <summary>
/// User-selected optimization aggressiveness profile.
/// Defaults strictly to <see cref="Conservative"/>. All levels uphold compatibility, safety, policy, and protections.
/// </summary>
public enum OptimizationProfileLevel
{
    Conservative = 0,
    Balanced = 1,
    Aggressive = 2,
}

/// <summary>Normalized evidence confidence classification for rule evaluation.</summary>
public enum EvidenceConfidence
{
    Confirmed = 0,
    Unknown = 1,
    Unsupported = 2,
    Conflicting = 3,
    Stale = 4,
}

/// <summary>Independent manual action availability output on <c>CandidateDecisionV1</c>.</summary>
public enum ManualAvailabilityStatus
{
    Eligible = 0,
    AlreadyDesired = 1,
    BlockedByPolicy = 2,
    BlockedByProtection = 3,
    BlockedByCompatibility = 4,
    BlockedBySafetyUnknown = 5,
    BlockedByConflict = 6,
    Unsupported = 7,
}

/// <summary>Independent automatic recommendation output on <c>CandidateDecisionV1</c>.</summary>
public enum RecommendationStatus
{
    Recommended = 0,
    NotRecommendedHealthy = 1,
    NeedsMeasurement = 2,
    SuppressedByDismissal = 3,
    BlockedByIntent = 4,
    BlockedByProfileLevel = 5,
    BlockedByEligibility = 6,
}

/// <summary>Evidence domain for deterministic optimization rules.</summary>
public enum OptimizationDomain
{
    BootStartup = 0,
    StorageSpace = 1,
    MemoryBackground = 2,
    GamingCapture = 3,
    PowerThrottle = 4,
    AppearancePreference = 5,
    PrivacyPreference = 6,
}

/// <summary>
/// Independent user intent, profile level, protections, and dismissals.
/// Explicitly distinguishes a dismissed suggestion (hides automatic recommendation only) from a protected
/// target (kept visible and blocks both automatic recommendation and manual mutation until protection is changed).
/// </summary>
public sealed record UserIntentPreferences
{
    public static UserIntentPreferences Default { get; } = new();

    public OptimizationProfileLevel ProfileLevel { get; init; } = OptimizationProfileLevel.Conservative;

    // Independent objective preferences
    public bool PrioritizeGaming { get; init; }
    public bool PrioritizeResponsiveness { get; init; } = true;
    public bool PrioritizeProductivity { get; init; }
    public bool PrioritizeBattery { get; init; }

    // Explicit opt-in preference domains (never auto-recommended as "speed tweaks" solely because they exist)
    public bool AllowAppearanceChanges { get; init; }
    public bool AllowPrivacyChanges { get; init; }
    public bool AllowPointerChanges { get; init; }
    public bool UsesScreenRecordingOrStreaming { get; init; }

    /// <summary>Targets explicitly protected by the user (blocks both recommendations and manual changes while kept visible).</summary>
    public IReadOnlySet<string> ProtectedTargetRefs { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Catalog entry IDs explicitly protected/excluded by the user.</summary>
    public IReadOnlySet<string> ProtectedEntryIds { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Dismissed automatic recommendations (<c>ruleId:targetRef</c> or <c>entryId</c>); manual path stays eligible.</summary>
    public IReadOnlySet<string> DismissedRecommendationKeys { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    public bool IsProtected(string? entryId, string? targetRef) =>
        (!string.IsNullOrWhiteSpace(entryId) && ProtectedEntryIds.Contains(entryId))
        || (!string.IsNullOrWhiteSpace(targetRef) && ProtectedTargetRefs.Contains(targetRef));

    public bool IsDismissed(string? ruleId, string? entryId, string? targetRef) =>
        (!string.IsNullOrWhiteSpace(entryId) && DismissedRecommendationKeys.Contains(entryId))
        || (!string.IsNullOrWhiteSpace(targetRef) && DismissedRecommendationKeys.Contains(targetRef))
        || (!string.IsNullOrWhiteSpace(ruleId) && !string.IsNullOrWhiteSpace(targetRef)
            && DismissedRecommendationKeys.Contains($"{ruleId}:{targetRef}"));
}

/// <summary>
/// Score-free, evidence-backed finding emitted by deterministic Core rule evaluators.
/// Carries explicit confidence, provenance evidence IDs, rule version, and optional measurement request.
/// </summary>
public sealed record RuleFindingV1(
    string RuleId,
    OptimizationDomain Domain,
    string TargetRef,
    EvidenceConfidence Confidence,
    bool HasActionableBenefitEvidence,
    string Explanation,
    IReadOnlyList<string> EvidenceIds,
    string RuleVersion,
    string? MeasurementRequest = null,
    IReadOnlyDictionary<string, string>? MeasuredFacts = null,
    string? OwnerPseudoKey = null,
    string? CommandFingerprint = null,
    string? OperationTargetId = null);
