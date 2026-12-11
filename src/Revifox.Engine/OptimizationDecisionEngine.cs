using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

/// <summary>One candidate input to <see cref="OptimizationDecisionEngine"/>.</summary>
public sealed record CandidateInput(
    CatalogEntry Entry,
    OptimizationDomain Domain,
    string TargetRef,
    RuleFindingV1? Finding = null,
    bool IsAlreadyDesired = false,
    bool RequiresReboot = false,
    bool ConflictsWithRunningGame = false,
    IReadOnlyList<string>? PrerequisiteCandidateIds = null,
    string? ExclusiveDomainKey = null,
    string? ExpectedOwnerPseudoKey = null,
    string? ExpectedCommandFingerprint = null,
    TypedStartupTarget? LiveStartupTarget = null);

/// <summary>Explicit plan-level outcome distinguishing genuinely healthy systems from missing evidence, blocks, and suppressions.</summary>
public enum PlanOutcomeStatus
{
    HasRecommendations = 0,
    HealthyNoAction = 1,
    InsufficientEvidence = 2,
    Blocked = 3,
    Suppressed = 4,
}

/// <summary>Deterministic output of combining user selections with dependencies, conflicts, and ordering (step 4).</summary>
public sealed record OptimizationPlanOutput(
    IReadOnlyList<CandidateDecisionV1> AllDecisions,
    IReadOnlyList<CandidateDecisionV1> RecommendedDecisions,
    IReadOnlyList<CandidateDecisionV1> ManuallyEligibleDecisions,
    IReadOnlyList<CandidateDecisionV1> OrderedSelectedBatch,
    IReadOnlyList<string> HeldConflictCandidateIds,
    IReadOnlyList<string> ConflictReasons,
    bool HealthyNoAction,
    PlanOutcomeStatus OutcomeStatus = PlanOutcomeStatus.InsufficientEvidence);

/// <summary>
/// Single authoritative optimization decision and batch-planning engine.
/// Evaluates signed candidates once for shared safety/compatibility/policy/protections, emits independent
/// <see cref="CandidateDecisionV1.ManualAvailability"/> and <see cref="CandidateDecisionV1.RecommendationStatus"/>,
/// topologically orders prerequisites, detects cycles and conflicting desired states, holds only the affected
/// conflict subset while leaving independent choices selectable, and never adds dependencies silently after consent.
/// </summary>
public static class OptimizationDecisionEngine
{
    public static OptimizationPlanOutput Evaluate(
        IReadOnlyList<CandidateInput> candidates,
        CandidateEvaluationContext context,
        IReadOnlySet<string>? userSelectedCandidateIds = null,
        bool runningGameDetected = false)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        ArgumentNullException.ThrowIfNull(context);

        var intent = context.Intent ?? UserIntentPreferences.Default;
        var decisions = new List<CandidateDecisionV1>(candidates.Count);
        var byId = new Dictionary<string, (CandidateInput Input, CandidateDecisionV1 Decision)>(StringComparer.Ordinal);
        var held = new HashSet<string>(StringComparer.Ordinal);
        var conflictReasons = new List<string>();

        // Detect duplicate canonical candidate identities deterministically and fail closed
        // instead of silently overwriting earlier entries in byId.
        var canonicalCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var canonicalFirstInput = new Dictionary<string, CandidateInput>(StringComparer.OrdinalIgnoreCase);
        foreach (var cand in candidates)
        {
            var canonKey = CanonicalCandidateId(cand.Entry.Id, cand.TargetRef);
            canonicalCounts[canonKey] = canonicalCounts.GetValueOrDefault(canonKey) + 1;
            canonicalFirstInput.TryAdd(canonKey, cand);
        }

        var duplicateKeys = canonicalCounts
            .Where(kv => kv.Value > 1)
            .Select(kv => kv.Key)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var emittedDuplicates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var cand in candidates)
        {
            var canonKey = CanonicalCandidateId(cand.Entry.Id, cand.TargetRef);
            if (duplicateKeys.Contains(canonKey))
            {
                if (!emittedDuplicates.Add(canonKey)) continue;
                var first = canonicalFirstInput[canonKey];
                const string dupMsg = "Duplicate canonical candidate identity detected; rejected fail-closed.";
                var dupDecision = new CandidateDecisionV1(
                    CandidateId: canonKey,
                    EntryId: first.Entry.Id,
                    TargetRef: first.TargetRef.Trim(),
                    RuleId: first.Finding?.RuleId,
                    Domain: first.Domain,
                    Tier: first.Entry.Tier,
                    Reversibility: first.Entry.Reversibility,
                    RequiredProfileLevel: StartupCandidatePlanner.DetermineRequiredProfileLevel(first.Entry),
                    ManualAvailability: ManualAvailabilityStatus.BlockedByConflict,
                    ManualReason: dupMsg,
                    RecommendationStatus: RecommendationStatus.BlockedByEligibility,
                    RecommendationReason: dupMsg,
                    Confidence: EvidenceConfidence.Unknown,
                    EvidenceIds: [],
                    MeasurementRequest: null,
                    Dependencies: first.PrerequisiteCandidateIds ?? [],
                    Conflicts: ["duplicate-candidate-id"],
                    Warnings: [],
                    RequiresExplicitConsent: true,
                    RequiresReboot: first.RequiresReboot,
                    IsProtectedByUser: false);
                decisions.Add(dupDecision);
                byId[dupDecision.CandidateId] = (first, dupDecision);
                held.Add(dupDecision.CandidateId);
                conflictReasons.Add($"Duplicate canonical candidate identity '{canonKey}' ({canonicalCounts[canonKey]} occurrences); rejected fail-closed.");
                continue;
            }

            var decision = EvaluateSingle(cand, context, intent, runningGameDetected);
            decisions.Add(decision);
            byId[decision.CandidateId] = (cand, decision);
        }

        // Deterministic total order: user objective priority, domain, operation category, then stable CandidateId.
        var orderedAll = decisions
            .OrderBy(d => ObjectivePriorityRank(d.Domain, intent))
            .ThenBy(d => (int)d.Domain)
            .ThenBy(d => OperationSortKey(byId[d.CandidateId].Input.Entry), StringComparer.Ordinal)
            .ThenBy(d => d.CandidateId, StringComparer.Ordinal)
            .ToArray();

        var recommended = orderedAll.Where(d => d.IsRecommended).ToArray();
        var manualEligible = orderedAll.Where(d => d.IsManuallyEligible).ToArray();

        // Step 4: Combine explicit user selections with prerequisites, cycles, and conflicting target desired states.
        var selectedIds = userSelectedCandidateIds is null
            ? new HashSet<string>(StringComparer.Ordinal)
            : userSelectedCandidateIds.Where(byId.ContainsKey).ToHashSet(StringComparer.Ordinal);

        // 4a. Reject ineligible selections into held set.
        foreach (var id in selectedIds)
        {
            var dec = byId[id].Decision;
            if (!dec.IsManuallyEligible)
            {
                held.Add(id);
                conflictReasons.Add($"'{id}' is not eligible ({dec.ManualAvailability}: {dec.ManualReason}).");
            }
        }

        // 4b. Check missing prerequisites (a dependency is NEVER selected silently after consent!).
        foreach (var id in selectedIds)
        {
            if (held.Contains(id)) continue;
            var prereqs = byId[id].Input.PrerequisiteCandidateIds;
            if (prereqs is null) continue;
            foreach (var p in prereqs)
            {
                if (!selectedIds.Contains(p))
                {
                    held.Add(id);
                    conflictReasons.Add($"'{id}' requires prerequisite '{p}' to be explicitly selected (dependencies are never added silently).");
                }
            }
        }

        // 4c. Detect conflicting desired states on the same (OperationKind, Target) OR mutually exclusive domain!
        var selectedActive = selectedIds.Where(id => !held.Contains(id)).ToList();
        var targetClaims = new Dictionary<string, List<(string CandidateId, string DesiredValue)>>(StringComparer.Ordinal);
        var exclusiveClaims = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        foreach (var id in selectedActive)
        {
            var input = byId[id].Input;
            if (!string.IsNullOrWhiteSpace(input.ExclusiveDomainKey))
            {
                if (!exclusiveClaims.TryGetValue(input.ExclusiveDomainKey, out var exList))
                    exclusiveClaims[input.ExclusiveDomainKey] = exList = [];
                exList.Add(id);
            }

            foreach (var op in input.Entry.Apply ?? [])
            {
                var key = OperationInfo.KindOf(op) + ":" + OperationInfo.TargetOf(op);
                var val = OperationInfo.ExpectedValue(op);
                if (!targetClaims.TryGetValue(key, out var list))
                    targetClaims[key] = list = [];
                list.Add((id, val));
            }
        }

        foreach (var (key, claims) in targetClaims)
        {
            if (claims.Count > 1 && claims.Select(c => c.DesiredValue).Distinct(StringComparer.Ordinal).Count() > 1)
            {
                foreach (var c in claims) held.Add(c.CandidateId);
                conflictReasons.Add($"Conflicting desired values on target '{key}' between [{string.Join(", ", claims.Select(c => c.CandidateId))}]; affected subset held.");
            }
        }

        foreach (var (domainKey, claimIds) in exclusiveClaims)
        {
            if (claimIds.Count > 1)
            {
                foreach (var cid in claimIds) held.Add(cid);
                conflictReasons.Add($"Mutually exclusive domain '{domainKey}' claimed by [{string.Join(", ", claimIds)}]; affected subset held.");
            }
        }

        // 4d. Topological sort of remaining selected candidates, detecting cycles fail-closed (holding only cyclic subset!).
        var remaining = selectedIds.Where(id => !held.Contains(id)).ToList();
        var (sortedBatch, cyclicIds) = TopologicalOrderWithCycleIsolation(remaining, byId);
        if (cyclicIds.Count > 0)
        {
            foreach (var cid in cyclicIds) held.Add(cid);
            conflictReasons.Add($"Dependency cycle detected among [{string.Join(", ", cyclicIds)}]; cyclic subset held while independent choices remain selectable.");
        }

        // 4e.: Transitively propagate any held/blocked/missing prerequisite through all dependents
        // while preserving unrelated executable candidates untouched!
        bool propagated;
        do
        {
            propagated = false;
            foreach (var id in selectedIds)
            {
                if (held.Contains(id)) continue;
                var prereqs = byId[id].Input.PrerequisiteCandidateIds;
                if (prereqs is null) continue;
                foreach (var p in prereqs)
                {
                    if (!selectedIds.Contains(p) || held.Contains(p))
                    {
                        held.Add(id);
                        conflictReasons.Add($"'{id}' held because prerequisite '{p}' is blocked or not selected.");
                        propagated = true;
                        break;
                    }
                }
            }
        } while (propagated);

        // Re-order final non-held executable set after transitive closure propagation.
        var finalRemaining = selectedIds.Where(id => !held.Contains(id)).ToList();
        var (finalSortedBatch, _) = TopologicalOrderWithCycleIsolation(finalRemaining, byId);

        // Explicitly distinguish genuinely healthy no-action from insufficient evidence,
        // blocked candidates, and user/profile suppressions. HealthyNoAction is true ONLY when at least one
        // candidate was evaluated and all evaluated candidates are genuinely NotRecommendedHealthy.
        var outcomeStatus = ClassifyPlanOutcome(orderedAll, recommended);
        var healthyNoAction = outcomeStatus == PlanOutcomeStatus.HealthyNoAction;
        return new OptimizationPlanOutput(
            orderedAll,
            recommended,
            manualEligible,
            finalSortedBatch,
            held.Order(StringComparer.Ordinal).ToArray(),
            conflictReasons,
            healthyNoAction,
            outcomeStatus);
    }

    private static string CanonicalCandidateId(string entryId, string targetRef) =>
        $"{entryId.Trim()}:{targetRef.Trim()}";

    private static PlanOutcomeStatus ClassifyPlanOutcome(
        IReadOnlyList<CandidateDecisionV1> all,
        IReadOnlyList<CandidateDecisionV1> recommended)
    {
        if (recommended.Count > 0) return PlanOutcomeStatus.HasRecommendations;
        if (all.Count == 0) return PlanOutcomeStatus.InsufficientEvidence;
        if (all.Any(d => d.RecommendationStatus == RecommendationStatus.BlockedByEligibility))
            return PlanOutcomeStatus.Blocked;
        if (all.Any(d => d.RecommendationStatus == RecommendationStatus.NeedsMeasurement))
            return PlanOutcomeStatus.InsufficientEvidence;
        if (all.Any(d => d.RecommendationStatus is RecommendationStatus.SuppressedByDismissal
            or RecommendationStatus.BlockedByIntent
            or RecommendationStatus.BlockedByProfileLevel))
            return PlanOutcomeStatus.Suppressed;
        return PlanOutcomeStatus.HealthyNoAction;
    }

    private static CandidateDecisionV1 EvaluateSingle(
        CandidateInput cand,
        CandidateEvaluationContext context,
        UserIntentPreferences intent,
        bool runningGameDetected)
    {
        var entry = EngineAuthorization.SnapshotEntry(cand.Entry);
        var candidateId = CanonicalCandidateId(entry.Id, cand.TargetRef);
        var isProtected = intent.IsProtected(entry.Id, cand.TargetRef);
        var isDismissed = intent.IsDismissed(cand.Finding?.RuleId, entry.Id, cand.TargetRef);
        var requiredLevel = StartupCandidatePlanner.DetermineRequiredProfileLevel(entry);
        var evIds = cand.Finding?.EvidenceIds ?? [];
        var confidence = cand.Finding?.Confidence ?? EvidenceConfidence.Unknown;
        var prereqs = cand.PrerequisiteCandidateIds ?? [];
        var warnings = new List<string>();
        var conflicts = new List<string>();

        if (isProtected)
        {
            const string msg = "Target is explicitly protected by user settings; change protections before modifying.";
            return Make(ManualAvailabilityStatus.BlockedByProtection, msg, RecommendationStatus.BlockedByIntent, msg);
        }

        if (context.Pc.ManagedState != ManagedPcState.Unmanaged
            || context.PolicySecurity?.ManagedPc.State is not (null or ManagedPcState.Unmanaged))
        {
            const string msg = "Blocked by organizational management policy across all optimization levels.";
            return Make(ManualAvailabilityStatus.BlockedByPolicy, msg, RecommendationStatus.BlockedByEligibility, msg);
        }

        if (context.PolicySecurity?.PendingReboot.AnyRebootPending == true)
        {
            const string msg = "A Windows reboot is pending; finish restarting before applying changes.";
            return Make(ManualAvailabilityStatus.BlockedBySafetyUnknown, msg, RecommendationStatus.BlockedByEligibility, msg);
        }

        if (cand.ConflictsWithRunningGame && runningGameDetected)
        {
            const string msg = "Held while a game is actively running.";
            conflicts.Add("running-game");
            return Make(ManualAvailabilityStatus.BlockedByConflict, msg, RecommendationStatus.BlockedByEligibility, msg);
        }

        // Exact admission check (unified contract across preview, selection, and execution).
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
                return Make(admission.ManualBlockStatus, admission.Reason, RecommendationStatus.BlockedByEligibility, admission.Reason);
        }

        if (cand.IsAlreadyDesired)
        {
            const string msg = "Target is already in the desired state.";
            return Make(ManualAvailabilityStatus.AlreadyDesired, msg, RecommendationStatus.NotRecommendedHealthy, msg);
        }

        // Engine authorization (lint + target enumeration + live policy + dependencies).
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
            Now: context.NowUtc,
            RequireExactTupleAdmission: context.RequireExactTupleAdmission,
            Devices: context.Devices,
            PolicySecurity: context.PolicySecurity,
            RequirePolicySafetyInventory: context.RequirePolicySafetyInventory));

        if (!auth.Authorized)
        {
            var manStatus = auth.FailureKind switch
            {
                ForwardAuthFailureKind.PolicyControlled or ForwardAuthFailureKind.ManagedPc => ManualAvailabilityStatus.BlockedByPolicy,
                ForwardAuthFailureKind.Incompatible or ForwardAuthFailureKind.Unvalidated => ManualAvailabilityStatus.BlockedByCompatibility,
                ForwardAuthFailureKind.DependencyBlocked => ManualAvailabilityStatus.BlockedByConflict,
                _ => ManualAvailabilityStatus.BlockedBySafetyUnknown,
            };
            return Make(manStatus, auth.Reason, RecommendationStatus.BlockedByEligibility, auth.Reason);
        }

        if (cand.RequiresReboot) warnings.Add("Restart required for change to take full effect.");
        if (entry.Reversibility != Reversibility.Reversible) warnings.Add("Irreversible action: requires explicit user consent.");

        // Shared safety passed -> Manual path is ELIGIBLE even without benefit measurements!
        const string manualOk = "Eligible for manual selection.";

        // Preference domains (Appearance, Privacy) are NEVER automatic speed recommendations solely because they exist!
        if (cand.Domain == OptimizationDomain.AppearancePreference)
        {
            return Make(
                ManualAvailabilityStatus.Eligible, manualOk,
                intent.AllowAppearanceChanges ? RecommendationStatus.NotRecommendedHealthy : RecommendationStatus.BlockedByIntent,
                intent.AllowAppearanceChanges
                    ? "Appearance preferences are opt-in manual choices, never automatic performance recommendations."
                    : "Appearance changes are disabled in user preferences (manual choice remains available).");
        }
        if (cand.Domain == OptimizationDomain.PrivacyPreference)
        {
            return Make(
                ManualAvailabilityStatus.Eligible, manualOk,
                intent.AllowPrivacyChanges ? RecommendationStatus.NotRecommendedHealthy : RecommendationStatus.BlockedByIntent,
                intent.AllowPrivacyChanges
                    ? "Privacy preferences are opt-in manual choices, never automatic performance recommendations."
                    : "Privacy changes are disabled in user preferences (manual choice remains available).");
        }

        // Meaningful preference enforcement (manual eligibility preserved independently!).
        if (cand.Domain == OptimizationDomain.PowerThrottle && intent.PrioritizeBattery)
        {
            return Make(
                ManualAvailabilityStatus.Eligible, manualOk,
                RecommendationStatus.BlockedByIntent,
                "Automatic power-boost recommendation suppressed because battery life is prioritized (manual selection remains available).");
        }
        if (cand.Domain == OptimizationDomain.GamingCapture && intent.UsesScreenRecordingOrStreaming)
        {
            return Make(
                ManualAvailabilityStatus.Eligible, manualOk,
                RecommendationStatus.BlockedByIntent,
                "Automatic capture-disable recommendation suppressed because screen recording/streaming is enabled in user preferences.");
        }

        if (cand.Domain == OptimizationDomain.BootStartup && cand.LiveStartupTarget is { } startupTarget)
        {
            var recommendation = startupTarget.TargetRef == cand.TargetRef
                ? StartupRecommendation.Evaluate(entry, startupTarget, cand.Finding, intent)
                : (RecommendationStatus.NeedsMeasurement, "Startup evidence does not match the candidate target.");
            return Make(ManualAvailabilityStatus.Eligible, manualOk, recommendation.Item1, recommendation.Item2);
        }

        if (isDismissed)
            return Make(ManualAvailabilityStatus.Eligible, manualOk, RecommendationStatus.SuppressedByDismissal, "Dismissed by user (manual choice remains available).");

        if (intent.ProfileLevel < requiredLevel)
            return Make(ManualAvailabilityStatus.Eligible, manualOk, RecommendationStatus.BlockedByProfileLevel, $"Requires {requiredLevel} profile (current: {intent.ProfileLevel}).");

        // Affirmative confirmed evidence is mandatory across ALL profile levels — including Aggressive!
        if (cand.Finding is null)
            return Make(ManualAvailabilityStatus.Eligible, manualOk, RecommendationStatus.NeedsMeasurement, "No fresh machine-specific attribution evidence available yet.");

        //: validate exact binding of finding to candidate target, domain, rule, owner, command fingerprint, and catalog operation.
        if (ValidateFindingBinding(cand, entry) is { } bindingMismatch)
            return Make(ManualAvailabilityStatus.Eligible, manualOk, RecommendationStatus.NeedsMeasurement, bindingMismatch);

        if (cand.Finding.Confidence is EvidenceConfidence.Unknown or EvidenceConfidence.Stale or EvidenceConfidence.Conflicting)
            return Make(ManualAvailabilityStatus.Eligible, manualOk, RecommendationStatus.NeedsMeasurement, cand.Finding.Explanation);

        if (cand.Finding.Confidence == EvidenceConfidence.Unsupported)
            return Make(ManualAvailabilityStatus.Eligible, manualOk, RecommendationStatus.BlockedByEligibility, cand.Finding.Explanation);

        if (!cand.Finding.HasActionableBenefitEvidence)
            return Make(ManualAvailabilityStatus.Eligible, manualOk, RecommendationStatus.NotRecommendedHealthy, cand.Finding.Explanation);

        return Make(ManualAvailabilityStatus.Eligible, manualOk, RecommendationStatus.Recommended, cand.Finding.Explanation);

        CandidateDecisionV1 Make(ManualAvailabilityStatus man, string manWhy, RecommendationStatus rec, string recWhy) =>
            new(
                CandidateId: candidateId,
                EntryId: entry.Id,
                TargetRef: cand.TargetRef,
                RuleId: cand.Finding?.RuleId,
                Domain: cand.Domain,
                Tier: entry.Tier,
                Reversibility: entry.Reversibility,
                RequiredProfileLevel: requiredLevel,
                ManualAvailability: man,
                ManualReason: manWhy,
                RecommendationStatus: rec,
                RecommendationReason: recWhy,
                Confidence: confidence,
                EvidenceIds: evIds,
                MeasurementRequest: rec == RecommendationStatus.NeedsMeasurement ? cand.Finding?.MeasurementRequest : null,
                Dependencies: prereqs,
                Conflicts: conflicts,
                Warnings: warnings,
                RequiresExplicitConsent: entry.Tier == Tier.NeedsOk || entry.Reversibility != Reversibility.Reversible || cand.RequiresReboot,
                RequiresReboot: cand.RequiresReboot,
                IsProtectedByUser: isProtected);
    }

    private static (IReadOnlyList<CandidateDecisionV1> Ordered, IReadOnlyList<string> Cyclic) TopologicalOrderWithCycleIsolation(
        List<string> ids,
        Dictionary<string, (CandidateInput Input, CandidateDecisionV1 Decision)> byId)
    {
        var set = ids.ToHashSet(StringComparer.Ordinal);
        var inDegree = set.ToDictionary(id => id, _ => 0, StringComparer.Ordinal);
        var dependents = set.ToDictionary(id => id, _ => new List<string>(), StringComparer.Ordinal);

        foreach (var id in set)
        {
            var prereqs = byId[id].Input.PrerequisiteCandidateIds;
            if (prereqs is null) continue;
            foreach (var p in prereqs)
            {
                if (set.Contains(p))
                {
                    dependents[p].Add(id);
                    inDegree[id]++;
                }
            }
        }

        // Deterministic tie-breaking: operation category then stable CandidateId.
        var ready = inDegree.Where(kv => kv.Value == 0).Select(kv => kv.Key).ToList();
        var ordered = new List<CandidateDecisionV1>(set.Count);

        while (ready.Count > 0)
        {
            ready.Sort((a, b) =>
            {
                var catCmp = StringComparer.Ordinal.Compare(OperationSortKey(byId[a].Input.Entry), OperationSortKey(byId[b].Input.Entry));
                return catCmp != 0 ? catCmp : StringComparer.Ordinal.Compare(a, b);
            });
            var cur = ready[0];
            ready.RemoveAt(0);
            ordered.Add(byId[cur].Decision);

            foreach (var dep in dependents[cur])
            {
                inDegree[dep]--;
                if (inDegree[dep] == 0) ready.Add(dep);
            }
        }

        var placed = ordered.Select(d => d.CandidateId).ToHashSet(StringComparer.Ordinal);
        var cyclic = set.Where(id => !placed.Contains(id)).Order(StringComparer.Ordinal).ToList();
        return (ordered, cyclic);
    }

    private static string? ValidateFindingBinding(CandidateInput cand, CatalogEntry entry)
    {
        var f = cand.Finding!;
        if (!string.Equals(f.TargetRef, cand.TargetRef, StringComparison.Ordinal))
            return $"Rejected unrelated-target evidence (finding targets '{f.TargetRef}', candidate targets '{cand.TargetRef}').";
        if (f.Domain != cand.Domain)
            return $"Rejected cross-domain evidence (finding domain '{f.Domain}', candidate domain '{cand.Domain}').";

        var expectedRule = cand.Domain switch
        {
            OptimizationDomain.BootStartup => StartupRuleThresholds.RuleId,
            OptimizationDomain.StorageSpace => DomainRuleEngine.RuleStorageSpace,
            OptimizationDomain.MemoryBackground => DomainRuleEngine.RuleMemoryBackground,
            OptimizationDomain.GamingCapture => DomainRuleEngine.RuleGamingCapture,
            OptimizationDomain.PowerThrottle => DomainRuleEngine.RulePowerThrottle,
            _ => null,
        };
        if (expectedRule is not null && !string.Equals(f.RuleId, expectedRule, StringComparison.Ordinal))
            return $"Rejected mismatched rule evidence (expected '{expectedRule}', found '{f.RuleId}').";

        if (!string.IsNullOrWhiteSpace(cand.ExpectedOwnerPseudoKey)
            && !string.Equals(f.OwnerPseudoKey, cand.ExpectedOwnerPseudoKey, StringComparison.Ordinal))
            return "Rejected evidence whose ownership does not match the candidate target.";

        if (!string.IsNullOrWhiteSpace(cand.ExpectedCommandFingerprint)
            && !string.Equals(f.CommandFingerprint, cand.ExpectedCommandFingerprint, StringComparison.Ordinal))
            return "Rejected evidence whose command fingerprint does not match the candidate target.";

        return cand.Domain == OptimizationDomain.BootStartup
            ? "Rejected startup evidence without an independently resolved operation, owner and command." : null;
    }

    private static int ObjectivePriorityRank(OptimizationDomain domain, UserIntentPreferences intent) => domain switch
    {
        OptimizationDomain.GamingCapture when intent.PrioritizeGaming => 0,
        OptimizationDomain.PowerThrottle when intent.PrioritizeGaming && !intent.PrioritizeBattery => 0,
        OptimizationDomain.BootStartup when intent.PrioritizeResponsiveness || intent.PrioritizeProductivity => 1,
        OptimizationDomain.MemoryBackground when intent.PrioritizeResponsiveness || intent.PrioritizeProductivity => 1,
        OptimizationDomain.StorageSpace when intent.PrioritizeProductivity => 1,
        _ => 2,
    };

    private static string OperationSortKey(CatalogEntry entry) =>
        entry.Apply is { Count: > 0 } ? OperationInfo.KindOf(entry.Apply[0]).ToString() : "None";
}
