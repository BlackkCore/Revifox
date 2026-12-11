using Revifox.Core;

namespace Revifox.Catalog;

/// <summary>startup recommendation rule shared by the read-only app and privileged planning.</summary>
public static class StartupRecommendation
{
    public static OptimizationProfileLevel RequiredLevel(CatalogEntry entry) => (entry.Tier, entry.Reversibility) switch
    {
        (Tier.Safe, Reversibility.Reversible) => OptimizationProfileLevel.Conservative,
        (Tier.NeedsOk, Reversibility.Reversible) => OptimizationProfileLevel.Balanced,
        _ => OptimizationProfileLevel.Aggressive,
    };

    public static (RecommendationStatus Status, string Reason) Evaluate(CatalogEntry entry, TypedStartupTarget target,
        RuleFindingV1? finding, UserIntentPreferences intent)
    {
        if (intent.ProfileLevel < RequiredLevel(entry))
            return (RecommendationStatus.BlockedByProfileLevel, $"This change requires the {RequiredLevel(entry)} profile.");
        if (finding is null)
            return (RecommendationStatus.NeedsMeasurement, "Fresh, target-specific startup evidence is required.");
        if (!Matches(entry, target, finding))
            return (RecommendationStatus.NeedsMeasurement, "Startup evidence does not establish the rule, operation, owner and command.");
        if (finding.Confidence == EvidenceConfidence.Unsupported)
            return (RecommendationStatus.BlockedByEligibility, finding.Explanation);
        if (finding.Confidence != EvidenceConfidence.Confirmed)
            return (RecommendationStatus.NeedsMeasurement, finding.Explanation);
        if (finding.HasActionableBenefitEvidence && intent.IsDismissed(StartupRuleThresholds.RuleId, entry.Id, target.TargetRef))
            return (RecommendationStatus.SuppressedByDismissal, "The startup recommendation was dismissed.");
        return (finding.HasActionableBenefitEvidence ? RecommendationStatus.Recommended : RecommendationStatus.NotRecommendedHealthy,
            finding.Explanation);
    }

    private static bool Matches(CatalogEntry entry, TypedStartupTarget target, RuleFindingV1 finding)
    {
        if (target.RunScope is not { } scope || string.IsNullOrWhiteSpace(target.DisplayName)) return false;
        var token = StartupTargetToken.For(scope, target.DisplayName);
        var operationTarget = StartupTargetToken.BoundTargetId(token);
        return target.TargetRef == token && finding.TargetRef == token && finding.RuleId == StartupRuleThresholds.RuleId
            && finding.Domain == OptimizationDomain.BootStartup
            && !string.IsNullOrWhiteSpace(target.OwnerPseudoKey) && target.OwnerPseudoKey != "UNKNOWN"
            && finding.OwnerPseudoKey == target.OwnerPseudoKey
            && !string.IsNullOrWhiteSpace(target.CommandFingerprint) && finding.CommandFingerprint == target.CommandFingerprint
            && finding.OperationTargetId == operationTarget
            && EntryTargetsRegistration(entry, target);
    }

    public static bool EntryTargetsRegistration(CatalogEntry entry, TypedStartupTarget target) =>
        entry.Apply is { Count: > 0 } && entry.Apply.All(op => op is DisableStartupEntry { State: EnabledState.Disabled } startup
            && (startup.Entry.Value == StartupTargetToken.BoundTargetId(target.TargetRef)
                || string.Equals(startup.Entry.Value, target.DisplayName, StringComparison.OrdinalIgnoreCase)
                || (entry.TargetTemplate == TargetTemplate.DiscoveredRunEntry && startup.Entry.Value == TemplateTargets.DiscoveredRunPlaceholder)));
}
