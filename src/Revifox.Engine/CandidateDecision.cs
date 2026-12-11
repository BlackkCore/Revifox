using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

/// <summary>
/// Single authoritative candidate decision.
/// Produces TWO independent outputs from one shared safety/compatibility evaluation:
/// <see cref="ManualAvailability"/> (eligible even without benefit measurements) and
/// <see cref="RecommendationStatus"/> (requires fresh machine-specific attribution, user intent, and profile level).
/// </summary>
public sealed record CandidateDecisionV1(
    string CandidateId,
    string EntryId,
    string TargetRef,
    string? RuleId,
    OptimizationDomain Domain,
    Tier Tier,
    Reversibility Reversibility,
    OptimizationProfileLevel RequiredProfileLevel,
    ManualAvailabilityStatus ManualAvailability,
    string ManualReason,
    RecommendationStatus RecommendationStatus,
    string RecommendationReason,
    EvidenceConfidence Confidence,
    IReadOnlyList<string> EvidenceIds,
    string? MeasurementRequest,
    IReadOnlyList<string> Dependencies,
    IReadOnlyList<string> Conflicts,
    IReadOnlyList<string> Warnings,
    bool RequiresExplicitConsent,
    bool RequiresReboot,
    bool IsProtectedByUser)
{
    public bool IsManuallyEligible => ManualAvailability == ManualAvailabilityStatus.Eligible;
    public bool IsRecommended => RecommendationStatus == RecommendationStatus.Recommended;
}

/// <summary>
/// Input context for evaluating a candidate catalog entry + live target in the optimization pipeline.
/// </summary>
public sealed record CandidateEvaluationContext(
    string FeatureVersion,
    PcProfile Pc,
    ITargetEnumerator Targets,
    ISystemAdapter? Adapter,
    IDependencyProbe? Dependencies,
    UserIntentPreferences Intent,
    DateTimeOffset NowUtc,
    WindowsPolicySecurityInventory? PolicySecurity = null,
    DeviceInventorySnapshot? Devices = null,
    bool RequireExactTupleAdmission = true,
    bool RequirePolicySafetyInventory = false);
