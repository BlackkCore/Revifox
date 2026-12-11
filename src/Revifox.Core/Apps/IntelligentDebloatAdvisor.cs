using Revifox.Core.Optimization;

namespace Revifox.Core.Apps;

/// <summary>
/// Ordered-by-impact alternatives for Intelligent Debloat:
/// 1. Keep -> 2. Disable startup -> 3. Reduce background activity -> 4. Repair -> 5. Disable optional feature -> 6. Manual removal.
/// </summary>
public enum DebloatRecommendedAction
{
    KeepApplication = 0,
    DisableStartupBehavior = 1,
    ReduceBackgroundActivity = 2,
    RepairApplication = 3,
    DisableOptionalFeature = 4,
    ManualRemovalOnly = 5,
}

public sealed record DebloatEvidenceContext(
    bool HasCredibleStartupImpact = false,
    bool HasVerifiedBackgroundResourceCost = false,
    bool HasCrashOrRepairSignal = false,
    string? MappedOptionalFeatureName = null);

public sealed record DebloatRecommendation(
    string PackageId,
    string DisplayName,
    DebloatRecommendedAction RecommendedAction,
    bool ManualRemovalAvailable,
    bool SelectedByDefault,
    bool UsageUnknownPreserved,
    long? EstimatedReclaimableBytes,
    string Reason,
    IReadOnlyList<DebloatRecommendedAction> OrderedAlternatives);

public sealed record IntelligentDebloatReport(
    DateTimeOffset GeneratedAtUtc,
    IReadOnlyList<DebloatRecommendation> Items);

/// <summary>
/// Intelligent Debloat Advisor combining attribution with removal and recovery options.
/// Always recommends reversible alternatives before removal, never classifies unobserved apps as unnecessary,
/// preserves shared-host uncertainty and protected dependencies, and keeps manual removal eligibility independent.
/// </summary>
public static class IntelligentDebloatAdvisor
{
    public static IntelligentDebloatReport Evaluate(
        SoftwareInventoryAttributionReport attribution,
        IReadOnlyDictionary<string, DebloatEvidenceContext>? evidenceByPackageId = null,
        ISet<string>? userExcludedPackageIds = null)
    {
        ArgumentNullException.ThrowIfNull(attribution);
        var items = new List<DebloatRecommendation>(attribution.Packages.Count);

        foreach (var pkg in attribution.Packages)
        {
            var excluded = userExcludedPackageIds is not null && userExcludedPackageIds.Contains(pkg.PackageId);
            var ev = evidenceByPackageId is not null && evidenceByPackageId.TryGetValue(pkg.PackageId, out var found)
                ? found
                : new DebloatEvidenceContext();

            items.Add(EvaluatePackage(pkg, ev, excluded));
        }

        return new IntelligentDebloatReport(attribution.ObservedAtUtc, items);
    }

    public static DebloatRecommendation EvaluatePackage(
        SoftwarePackageRecord pkg,
        DebloatEvidenceContext evidence,
        bool userExcluded = false)
    {
        ArgumentNullException.ThrowIfNull(pkg);
        ArgumentNullException.ThrowIfNull(evidence);

        var isProtected = pkg.Protection != SoftwareProtectionCategory.None || userExcluded;
        var hasSharedHostOnly = pkg.UncertainComponents.Any(c => c.Confidence == AttributionConfidence.SharedHostUncertain)
            && pkg.LinkedServices.Count == 0 && pkg.LinkedStartupEntries.Count == 0 && pkg.LinkedScheduledTasks.Count == 0;
        var usageUnknown = pkg.Activity == ObservedActivityState.NotObservedInSample;

        // Manual removal eligibility is strictly independent from automated recommendations (only blocked by protection/exclusion).
        var manualRemovalAvailable = !isProtected;

        // 1. Protected or user-excluded -> Keep only.
        if (isProtected)
        {
            return new(
                pkg.PackageId,
                pkg.DisplayName,
                DebloatRecommendedAction.KeepApplication,
                ManualRemovalAvailable: false,
                SelectedByDefault: false,
                UsageUnknownPreserved: usageUnknown,
                pkg.EstimatedReclaimableBytes,
                userExcluded
                    ? "Excluded by user preference; kept untouched."
                    : $"Protected ({pkg.Protection}); never recommended or eligible for removal.",
                [DebloatRecommendedAction.KeepApplication]);
        }

        // Build ordered alternatives from lowest-impact reversible to highest-impact.
        var alternatives = new List<DebloatRecommendedAction> { DebloatRecommendedAction.KeepApplication };

        var hasVerifiedStartup = pkg.LinkedStartupEntries.Any(s => s.Confidence == AttributionConfidence.Verified && s.IsEnabledOrAutoStart == true);
        if (hasVerifiedStartup)
            alternatives.Add(DebloatRecommendedAction.DisableStartupBehavior);

        var hasVerifiedBackground = pkg.LinkedServices.Any(s => s.Confidence == AttributionConfidence.Verified && s.IsEnabledOrAutoStart == true)
            || pkg.LinkedScheduledTasks.Any(t => t.Confidence == AttributionConfidence.Verified && t.IsEnabledOrAutoStart == true);
        if (hasVerifiedBackground)
            alternatives.Add(DebloatRecommendedAction.ReduceBackgroundActivity);

        if (evidence.HasCrashOrRepairSignal)
            alternatives.Add(DebloatRecommendedAction.RepairApplication);

        var hasAllowedOptionalFeature = WindowsServicingPolicy.IsAllowedOptionalFeature(evidence.MappedOptionalFeatureName);
        if (hasAllowedOptionalFeature)
            alternatives.Add(DebloatRecommendedAction.DisableOptionalFeature);

        alternatives.Add(DebloatRecommendedAction.ManualRemovalOnly);

        // 2. Prefer reversible startup disable when credible startup impact is verified.
        if (hasVerifiedStartup && evidence.HasCredibleStartupImpact)
        {
            return new(
                pkg.PackageId,
                pkg.DisplayName,
                DebloatRecommendedAction.DisableStartupBehavior,
                manualRemovalAvailable,
                SelectedByDefault: false,
                UsageUnknownPreserved: usageUnknown,
                pkg.EstimatedReclaimableBytes,
                "Verified startup entry with credible boot/logon impact; disable reversible startup behavior before considering removal.",
                alternatives);
        }

        // 3. Prefer reducing verified background activity before removal.
        if (hasVerifiedBackground && evidence.HasVerifiedBackgroundResourceCost)
        {
            return new(
                pkg.PackageId,
                pkg.DisplayName,
                DebloatRecommendedAction.ReduceBackgroundActivity,
                manualRemovalAvailable,
                SelectedByDefault: false,
                UsageUnknownPreserved: usageUnknown,
                pkg.EstimatedReclaimableBytes,
                "Verified background service/task resource consumption; reduce reversible background activity before considering removal.",
                alternatives);
        }

        // 4. Prefer repair when crash/fault signal exists.
        if (evidence.HasCrashOrRepairSignal)
        {
            return new(
                pkg.PackageId,
                pkg.DisplayName,
                DebloatRecommendedAction.RepairApplication,
                manualRemovalAvailable,
                SelectedByDefault: false,
                UsageUnknownPreserved: usageUnknown,
                pkg.EstimatedReclaimableBytes,
                "Application fault/crash signal detected; try repair before removal.",
                alternatives);
        }

        // 5. Optional feature disable when mapped to an allowlisted non-security Windows optional feature.
        if (hasAllowedOptionalFeature)
        {
            return new(
                pkg.PackageId,
                pkg.DisplayName,
                DebloatRecommendedAction.DisableOptionalFeature,
                manualRemovalAvailable,
                SelectedByDefault: false,
                UsageUnknownPreserved: usageUnknown,
                pkg.EstimatedReclaimableBytes,
                $"Mapped to reversible optional feature '{evidence.MappedOptionalFeatureName}'.",
                alternatives);
        }

        // 6. Never recommend removal merely because usage was unobserved or host attribution is shared/uncertain.
        var keepReason = hasSharedHostOnly
            ? "Only shared-host components were observed; attribution is uncertain — keep application (manual removal remains independently available)."
            : usageUnknown
                ? "Usage was not observed in the sample; unobserved usage never implies an app is unnecessary — keep application (manual removal remains independently available)."
                : "No measured startup/background problem; keep application (manual removal remains independently available).";

        return new(
            pkg.PackageId,
            pkg.DisplayName,
            DebloatRecommendedAction.KeepApplication,
            manualRemovalAvailable,
            SelectedByDefault: false,
            UsageUnknownPreserved: usageUnknown,
            pkg.EstimatedReclaimableBytes,
            keepReason,
            alternatives);
    }
}
