using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

/// <summary>
/// Deterministic startup candidate decision builder replacing the legacy Safe-only planner for the
/// <c>BOOT.STARTUP</c> slice.
/// Resolves shared safety, exact compatibility tuple, policy, user protections, live already-desired state,
/// and dependencies ONCE, then emits independent <see cref="CandidateDecisionV1.ManualAvailability"/> and
/// <see cref="CandidateDecisionV1.RecommendationStatus"/> outputs.
/// </summary>
public static class StartupCandidatePlanner
{
    public static CandidateDecisionV1 EvaluateStartupCandidate(
        CatalogEntry boundStartupEntry,
        TypedStartupTarget target,
        RuleFindingV1? startupFinding,
        CandidateEvaluationContext context,
        bool isAlreadyDisabled = false)
    {
        ArgumentNullException.ThrowIfNull(boundStartupEntry);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(context);

        var entry = EngineAuthorization.SnapshotEntry(boundStartupEntry);
        var intent = context.Intent ?? UserIntentPreferences.Default;
        var candidateId = $"{entry.Id}:{target.TargetRef}";
        var isProtected = intent.IsProtected(entry.Id, target.TargetRef);
        var requiredLevel = DetermineRequiredProfileLevel(entry);
        var evIds = startupFinding?.EvidenceIds ?? [];
        var confidence = startupFinding?.Confidence ?? EvidenceConfidence.Unknown;
        var measReq = startupFinding?.MeasurementRequest ?? "Measure post-logon startup CPU/I/O across Cold boots to evaluate automatic recommendation.";

        // Shared Step 1: User explicit protection (kept visible; blocks BOTH manual and automatic until protection is changed).
        if (isProtected)
        {
            const string msg = "Target is explicitly protected by user settings; change protections before modifying.";
            return Build(ManualAvailabilityStatus.BlockedByProtection, msg, RecommendationStatus.BlockedByIntent, msg);
        }

        // Shared Step 2: Managed PC / policy control (blocked in BOTH manual and recommendation paths across ALL profile levels!).
        if (context.Pc.ManagedState != ManagedPcState.Unmanaged
            || context.PolicySecurity?.ManagedPc.State is not (null or ManagedPcState.Unmanaged))
        {
            const string msg = "Blocked by organizational management policy across all optimization levels.";
            return Build(ManualAvailabilityStatus.BlockedByPolicy, msg, RecommendationStatus.BlockedByEligibility, msg);
        }

        // Shared Step 3: Protected security target or Microsoft/Windows startup item.
        if (SecurityDenyList.IsProtected(target.DisplayName)
            || SecurityDenyList.IsProtected(target.TargetRef)
            || TargetPolicy.LooksMicrosoftOrWindows(target.DisplayName))
        {
            const string msg = "Protected Windows or security startup component is never modified.";
            return Build(ManualAvailabilityStatus.BlockedByPolicy, msg, RecommendationStatus.BlockedByEligibility, msg);
        }

        // Shared Step 4: Single authoritative exact admission contract.
        if (context.RequireExactTupleAdmission)
        {
            var admission = ExactAdmissionGate.Evaluate(
                entry,
                context.FeatureVersion,
                context.Pc,
                context.NowUtc,
                context.Devices,
                context.PolicySecurity,
                requirePolicyInventory: context.RequirePolicySafetyInventory);
            if (!admission.Admitted)
                return Build(admission.ManualBlockStatus, admission.Reason, RecommendationStatus.BlockedByEligibility, admission.Reason);
        }

        // Shared Step 5: Pending reboot / unknown safety state (even when RequireExactTupleAdmission is false).
        if (context.PolicySecurity is { } ps && (ps.PendingReboot.AnyRebootPending || ps.PendingReboot.AnySignalUnknownOrDenied))
        {
            const string msg = "Windows pending-reboot safety state is active, unknown, or denied; complete restart before modifying startup items.";
            return Build(ManualAvailabilityStatus.BlockedBySafetyUnknown, msg, RecommendationStatus.BlockedByEligibility, msg);
        }

        // Shared Step 6: Already desired state (disabled).
        if (isAlreadyDisabled || target.ApprovalEnabled == false)
        {
            const string msg = "Startup item is already disabled (already in desired state).";
            return Build(ManualAvailabilityStatus.AlreadyDesired, msg, RecommendationStatus.NotRecommendedHealthy, msg);
        }

        // Shared Step 7: Only exact Run-key targets bound to a matching DisableStartupEntry catalog operation are supported.
        if (target.RunScope is null)
        {
            const string msg = "Only Run-key startup targets with exact StartupApproved rollback are supported for mutation.";
            return Build(ManualAvailabilityStatus.Unsupported, msg, RecommendationStatus.BlockedByEligibility, msg);
        }

        var expectedBoundId = StartupBinder.TargetIdFor(StartupTargetToken.For(target.RunScope.Value, target.DisplayName));
        var hasMatchingStartupOp = entry.Apply is { Count: > 0 }
            && entry.Apply.All(op => op is DisableStartupEntry d
                && (string.Equals(d.Entry.Value, expectedBoundId, StringComparison.Ordinal)
                    || string.Equals(d.Entry.Value, target.DisplayName, StringComparison.OrdinalIgnoreCase)));
        if (!hasMatchingStartupOp)
        {
            const string msg = "Catalog operation is not bound to this exact discovered startup target.";
            return Build(ManualAvailabilityStatus.Unsupported, msg, RecommendationStatus.BlockedByEligibility, msg);
        }

        // Shared Step 8: Live target enumeration + policy + dependency authorization via EngineAuthorization.
        var auth = EngineAuthorization.AuthorizeForward(new ForwardAuthRequest(
            Entry: entry,
            SpecificOp: null,
            LiveTarget: null,
            FeatureVersion: context.FeatureVersion,
            Pc: context.Pc,
            Targets: context.Targets,
            Dependencies: context.Dependencies,
            RequireLiveGate: false,
            ExplicitOptIn: false,
            ApprovedEntryIds: null,
            PersistedMinimum: DependencyPolicy.Unestablished,
            EnforceMinimumValidationInDryRun: false,
            RequireApprovalEvenInDryRun: false,
            Now: context.NowUtc));

        if (!auth.Authorized)
        {
            var manStatus = auth.FailureKind switch
            {
                ForwardAuthFailureKind.PolicyControlled or ForwardAuthFailureKind.ManagedPc => ManualAvailabilityStatus.BlockedByPolicy,
                ForwardAuthFailureKind.Incompatible or ForwardAuthFailureKind.Unvalidated => ManualAvailabilityStatus.BlockedByCompatibility,
                ForwardAuthFailureKind.DependencyBlocked => ManualAvailabilityStatus.BlockedByConflict,
                _ => ManualAvailabilityStatus.BlockedBySafetyUnknown,
            };
            return Build(manStatus, auth.Reason, RecommendationStatus.BlockedByEligibility, auth.Reason);
        }

        // ---- Shared safety passed! Manual path is ELIGIBLE even if ZERO boot history exists! ----
        const string manualOk = "Eligible for manual selection with exact byte-level StartupApproved rollback.";

        var recommendation = StartupRecommendation.Evaluate(entry, target, startupFinding, intent);
        return Build(ManualAvailabilityStatus.Eligible, manualOk, recommendation.Status, recommendation.Reason);

        CandidateDecisionV1 Build(ManualAvailabilityStatus manual, string manualWhy, RecommendationStatus rec, string recWhy) =>
            new(
                CandidateId: candidateId,
                EntryId: entry.Id,
                TargetRef: target.TargetRef,
                RuleId: StartupRuleThresholds.RuleId,
                Domain: OptimizationDomain.BootStartup,
                Tier: entry.Tier,
                Reversibility: entry.Reversibility,
                RequiredProfileLevel: requiredLevel,
                ManualAvailability: manual,
                ManualReason: manualWhy,
                RecommendationStatus: rec,
                RecommendationReason: recWhy,
                Confidence: confidence,
                EvidenceIds: evIds,
                MeasurementRequest: rec == RecommendationStatus.NeedsMeasurement ? measReq : null,
                Dependencies: [],
                Conflicts: [],
                Warnings: [],
                RequiresExplicitConsent: entry.Tier == Tier.NeedsOk || entry.Reversibility != Reversibility.Reversible,
                RequiresReboot: false,
                IsProtectedByUser: isProtected);
    }

    internal static OptimizationProfileLevel DetermineRequiredProfileLevel(CatalogEntry entry) =>
        StartupRecommendation.RequiredLevel(entry);
}
