using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Xunit;

namespace Revifox.Engine.Tests;

/// <summary>
/// 
/// - Explicitly distinguishes genuinely healthy no-action from insufficient evidence, blocked candidates,
/// and user/profile suppressions so HealthyNoAction is NEVER reported when evidence is missing, blocked, or suppressed.
/// - Deterministically rejects duplicate canonical candidate identities fail-closed (independent of casing/order)
/// without overwriting byId or allowing duplicates into recommendations, manual eligibility, or OrderedSelectedBatch.
/// </summary>
public sealed class PlanOutcomeAndDuplicateTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 19, 45, 0, TimeSpan.Zero);
    private const string Fv = "11-25H2";
    private static readonly PcProfile ProX64 = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    private static CatalogEntry MakeEntry(string id, string target, string fv = Fv, Tier tier = Tier.NeedsOk)
    {
        var apply = new SetRegistryValue { Setting = new EngineTargetId(target), Value = 0 };
        var undo = new SetRegistryValue { Setting = new EngineTargetId(target), Value = 1 };
        return new CatalogEntry
        {
            Id = id, Title = id, Explanation = id, Tier = tier, Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft, OemRole = OemRole.None,
            Compatibility = new Compatibility { FeatureVersions = [fv], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = fv, Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
            DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = fv, Build = 26200 }],
            Operations = [apply, undo], Detect = [apply], Apply = [apply], Verify = [apply], Undo = [undo],
        };
    }

    private static RuleFindingV1 ConfirmedGameDvrFinding(string targetRef) =>
        new(
            RuleId: "GAMING.CAPTURE",
            Domain: OptimizationDomain.GamingCapture,
            TargetRef: targetRef,
            Confidence: EvidenceConfidence.Confirmed,
            HasActionableBenefitEvidence: true,
            Explanation: "Background capture active during gameplay.",
            EvidenceIds: ["ev-game-1"],
            RuleVersion: "rule-03/1.1.0",
            MeasurementRequest: null,
            MeasuredFacts: new Dictionary<string, string>(StringComparer.Ordinal) { ["captureActive"] = "true" });

    [Fact]
    public void M1_distinguishes_genuinely_healthy_from_insufficient_evidence_blocked_and_suppressed_outcomes()
    {
        var world = new FakeSystemAdapter()
            .SeedRegistry("game-dvr.background-recording", 1)
            .SeedRegistry("visual-effects.transparency", 1);

        var gameEntry = MakeEntry("disable-bg-dvr", "game-dvr.background-recording");
        var visEntry = MakeEntry("disable-transparency", "visual-effects.transparency");

        var baseCtx = new CandidateEvaluationContext(
            Fv, ProX64, world, world, null,
            UserIntentPreferences.Default with { ProfileLevel = OptimizationProfileLevel.Balanced, AllowAppearanceChanges = true },
            Now);

        // 1) Genuinely healthy (already desired) -> HealthyNoAction = true, OutcomeStatus = HealthyNoAction!
        var healthyPlan = OptimizationDecisionEngine.Evaluate(
            [new CandidateInput(gameEntry, OptimizationDomain.GamingCapture, "game-dvr.background-recording", IsAlreadyDesired: true)],
            baseCtx);
        Assert.True(healthyPlan.HealthyNoAction);
        Assert.Equal(PlanOutcomeStatus.HealthyNoAction, healthyPlan.OutcomeStatus);

        // 2) Empty candidate list -> NOT HealthyNoAction (InsufficientEvidence)!
        var emptyPlan = OptimizationDecisionEngine.Evaluate([], baseCtx);
        Assert.False(emptyPlan.HealthyNoAction);
        Assert.Equal(PlanOutcomeStatus.InsufficientEvidence, emptyPlan.OutcomeStatus);

        // 3) Missing / insufficient measurement evidence -> NOT HealthyNoAction (InsufficientEvidence)!
        var needsMeasPlan = OptimizationDecisionEngine.Evaluate(
            [new CandidateInput(gameEntry, OptimizationDomain.GamingCapture, "game-dvr.background-recording", Finding: null)],
            baseCtx);
        Assert.False(needsMeasPlan.HealthyNoAction);
        Assert.Equal(PlanOutcomeStatus.InsufficientEvidence, needsMeasPlan.OutcomeStatus);

        // 4) Blocked by compatibility / managed policy -> NOT HealthyNoAction (Blocked)!
        var incompatibleEntry = MakeEntry("incompat-dvr", "game-dvr.background-recording", fv: "11-23H2") with { Reversibility = Reversibility.PartlyReversible };
        var blockedPlan = OptimizationDecisionEngine.Evaluate(
            [new CandidateInput(incompatibleEntry, OptimizationDomain.GamingCapture, "game-dvr.background-recording", Finding: ConfirmedGameDvrFinding("game-dvr.background-recording"))],
            baseCtx);
        Assert.False(blockedPlan.HealthyNoAction);
        Assert.Equal(PlanOutcomeStatus.Blocked, blockedPlan.OutcomeStatus);

        // 5) Suppressed by user intent (screen recording/streaming) or Conservative profile -> NOT HealthyNoAction (Suppressed)!
        var suppressedByIntent = OptimizationDecisionEngine.Evaluate(
            [new CandidateInput(gameEntry, OptimizationDomain.GamingCapture, "game-dvr.background-recording", Finding: ConfirmedGameDvrFinding("game-dvr.background-recording"))],
            baseCtx with { Intent = baseCtx.Intent with { UsesScreenRecordingOrStreaming = true } });
        Assert.False(suppressedByIntent.HealthyNoAction);
        Assert.Equal(PlanOutcomeStatus.Suppressed, suppressedByIntent.OutcomeStatus);

        var suppressedByProfile = OptimizationDecisionEngine.Evaluate(
            [new CandidateInput(gameEntry, OptimizationDomain.GamingCapture, "game-dvr.background-recording", Finding: ConfirmedGameDvrFinding("game-dvr.background-recording"))],
            baseCtx with { Intent = baseCtx.Intent with { ProfileLevel = OptimizationProfileLevel.Conservative } });
        Assert.False(suppressedByProfile.HealthyNoAction);
        Assert.Equal(PlanOutcomeStatus.Suppressed, suppressedByProfile.OutcomeStatus);

        // 6) Active recommendation -> HasRecommendations, HealthyNoAction = false!
        var recPlan = OptimizationDecisionEngine.Evaluate(
            [new CandidateInput(gameEntry, OptimizationDomain.GamingCapture, "game-dvr.background-recording", Finding: ConfirmedGameDvrFinding("game-dvr.background-recording"))],
            baseCtx);
        Assert.False(recPlan.HealthyNoAction);
        Assert.Equal(PlanOutcomeStatus.HasRecommendations, recPlan.OutcomeStatus);
        Assert.Single(recPlan.RecommendedDecisions);

        // 7) Mix of 1 healthy + 1 NeedsMeasurement -> InsufficientEvidence, NOT HealthyNoAction!
        var mixedPlan = OptimizationDecisionEngine.Evaluate(
            [
                new CandidateInput(visEntry, OptimizationDomain.AppearancePreference, "visual-effects.transparency", IsAlreadyDesired: true),
                new CandidateInput(gameEntry, OptimizationDomain.GamingCapture, "game-dvr.background-recording", Finding: null),
            ],
            baseCtx);
        Assert.False(mixedPlan.HealthyNoAction);
        Assert.Equal(PlanOutcomeStatus.InsufficientEvidence, mixedPlan.OutcomeStatus);
    }

    [Fact]
    public void M2_rejects_duplicate_canonical_candidate_identities_deterministically_and_preserves_unrelated_candidates()
    {
        var world = new FakeSystemAdapter()
            .SeedRegistry("visual-effects.transparency", 1)
            .SeedRegistry("visual-effects.animate-windows", 1)
            .SeedRegistry("shell.tips-and-suggestions", 1);

        var dupEntry1 = MakeEntry("dup-entry", "visual-effects.transparency");
        var dupEntry2 = MakeEntry("dup-entry", "visual-effects.transparency");
        var dependentEntry = MakeEntry("dep-entry", "visual-effects.animate-windows");
        var unrelatedEntry = MakeEntry("clean-entry", "shell.tips-and-suggestions");

        var dupId = "dup-entry:visual-effects.transparency";
        var depId = "dep-entry:visual-effects.animate-windows";
        var cleanId = "clean-entry:shell.tips-and-suggestions";

        var ctx = new CandidateEvaluationContext(
            Fv, ProX64, world, world, null,
            UserIntentPreferences.Default with { AllowAppearanceChanges = true, AllowPrivacyChanges = true },
            Now);

        // Same canonical identity with different case + whitespace -> MUST be detected as duplicate and rejected fail-closed!
        var inputsOrder1 = new[]
        {
            new CandidateInput(dupEntry1, OptimizationDomain.AppearancePreference, "visual-effects.transparency"),
            new CandidateInput(dupEntry2, OptimizationDomain.AppearancePreference, " VISUAL-EFFECTS.TRANSPARENCY "),
            new CandidateInput(dependentEntry, OptimizationDomain.AppearancePreference, "visual-effects.animate-windows", PrerequisiteCandidateIds: [dupId]),
            new CandidateInput(unrelatedEntry, OptimizationDomain.PrivacyPreference, "shell.tips-and-suggestions"),
        };

        var selected = new HashSet<string>(StringComparer.Ordinal) { dupId, depId, cleanId };
        var plan = OptimizationDecisionEngine.Evaluate(inputsOrder1, ctx, selected);

        // Duplicate rejected deterministically as a single blocked decision with duplicate-candidate-id conflict!
        var dupDecision = Assert.Single(plan.AllDecisions, d => d.CandidateId.Equals(dupId, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(ManualAvailabilityStatus.BlockedByConflict, dupDecision.ManualAvailability);
        Assert.Equal(RecommendationStatus.BlockedByEligibility, dupDecision.RecommendationStatus);
        Assert.Contains("duplicate-candidate-id", dupDecision.Conflicts);
        Assert.DoesNotContain(plan.ManuallyEligibleDecisions, d => d.CandidateId.Equals(dupId, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(plan.RecommendedDecisions, d => d.CandidateId.Equals(dupId, StringComparison.OrdinalIgnoreCase));

        // Duplicate AND its dependent are held; unrelated clean candidate survives in OrderedSelectedBatch!
        Assert.Contains(dupId, plan.HeldConflictCandidateIds);
        Assert.Contains(depId, plan.HeldConflictCandidateIds);
        Assert.DoesNotContain(cleanId, plan.HeldConflictCandidateIds);
        Assert.Equal([cleanId], plan.OrderedSelectedBatch.Select(d => d.CandidateId).ToArray());
        Assert.Contains(plan.ConflictReasons, r => r.Contains("Duplicate canonical candidate identity", StringComparison.OrdinalIgnoreCase));
    }
}
