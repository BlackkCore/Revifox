using Revifox.Catalog;
using Revifox.CatalogView;
using Revifox.Core;
using Revifox.Engine;
using Xunit;

namespace Revifox.Engine.Tests;

/// <summary>
/// T- (Engine + CatalogView): Supported manual theme/appearance choice without benefit measurements,
/// managed item blocked in both paths across all levels, no silent dependency addition when a prerequisite is deselected,
/// dismissal distinct from protection, and bijective Library route coverage audit.
/// </summary>
public sealed class UserIntentAndRouteCoverageTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 18, 15, 0, TimeSpan.Zero);

    private static CatalogEntry TransparencyEntry(string id = "disable-transparency-effects")
    {
        var apply = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var undo = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 1 };
        return new CatalogEntry
        {
            Id = id, Title = "Disable transparency", Explanation = "Appearance preference",
            Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft, OemRole = OemRole.None,
            Compatibility = new Compatibility { FeatureVersions = ["11-25H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = "11-25H2", Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
            DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = "11-25H2", Build = 26200 }],
            Operations = [apply, undo], Detect = [apply], Apply = [apply], Verify = [apply], Undo = [undo],
        };
    }

    [Fact]
    public void Eligible_manual_appearance_preference_works_without_measurements_and_is_never_auto_recommended()
    {
        var world = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var entry = TransparencyEntry();
        var cand = new CandidateInput(entry, OptimizationDomain.AppearancePreference, "visual-effects.transparency", Finding: null);

        var ctx = new CandidateEvaluationContext(
            "11-25H2",
            new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
            world, world, null,
            new UserIntentPreferences { ProfileLevel = OptimizationProfileLevel.Aggressive, AllowAppearanceChanges = true },
            Now);

        var plan = OptimizationDecisionEngine.Evaluate([cand], ctx, new HashSet<string> { $"{entry.Id}:visual-effects.transparency" });
        var dec = Assert.Single(plan.AllDecisions);

        // Eligible for manual choice WITHOUT any performance measurement, yet NEVER an automatic performance recommendation!
        Assert.Equal(ManualAvailabilityStatus.Eligible, dec.ManualAvailability);
        Assert.Equal(RecommendationStatus.NotRecommendedHealthy, dec.RecommendationStatus);
        Assert.Empty(plan.RecommendedDecisions);
        Assert.Single(plan.OrderedSelectedBatch);
    }

    [Fact]
    public void Deselecting_a_prerequisite_holds_dependent_instead_of_silently_adding_the_prerequisite()
    {
        var world = new FakeSystemAdapter()
            .Put(OperationKind.SetServiceStartType, "svc-base", "start:Manual", "image:b,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-child", "start:Manual", "image:c,policy:none");

        static CatalogEntry Svc(string id, string name)
        {
            var d = new SetServiceStartType { Service = new EngineTargetId(name), StartType = ServiceStartType.Disabled };
            var m = new SetServiceStartType { Service = new EngineTargetId(name), StartType = ServiceStartType.Manual };
            return new CatalogEntry
            {
                Id = id, Title = id, Explanation = id, Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible,
                TargetPublisher = TargetPublisher.ThirdParty, OemRole = OemRole.None,
                Compatibility = new Compatibility { FeatureVersions = ["11-25H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
                Validation = [new ValidationRecord { FeatureVersion = "11-25H2", Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
                DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = "11-25H2", Build = 26200 }],
                Operations = [d, m], Detect = [d], Apply = [d], Verify = [d], Undo = [m],
            };
        }

        var baseCand = new CandidateInput(Svc("e-base", "svc-base"), OptimizationDomain.BootStartup, "svc-base");
        var childCand = new CandidateInput(Svc("e-child", "svc-child"), OptimizationDomain.BootStartup, "svc-child", PrerequisiteCandidateIds: ["e-base:svc-base"]);
        var ctx = new CandidateEvaluationContext(
            "11-25H2",
            new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
            world, world, null, new UserIntentPreferences { ProfileLevel = OptimizationProfileLevel.Balanced }, Now);

        // User selects ONLY child (omitting base): base MUST NOT be added silently; child is held!
        var missingPrereq = OptimizationDecisionEngine.Evaluate([baseCand, childCand], ctx, new HashSet<string> { "e-child:svc-child" });
        Assert.Empty(missingPrereq.OrderedSelectedBatch);
        Assert.Contains("e-child:svc-child", missingPrereq.HeldConflictCandidateIds);

        // User explicitly selects BOTH child and base -> ordered topologically: base BEFORE child!
        var bothSelected = OptimizationDecisionEngine.Evaluate([baseCand, childCand], ctx, new HashSet<string> { "e-child:svc-child", "e-base:svc-base" });
        Assert.Empty(bothSelected.HeldConflictCandidateIds);
        Assert.Equal(["e-base:svc-base", "e-child:svc-child"], bothSelected.OrderedSelectedBatch.Select(d => d.CandidateId).ToArray());
    }

    [Fact]
    public void Route_auditor_detects_missing_routes_orphans_and_duplicates()
    {
        var e1 = TransparencyEntry("entry-1");
        var e2 = TransparencyEntry("entry-2");

        var ok = CatalogRouteAuditor.Audit([e1, e2], [
            new LibraryRouteRecord("entry-1", "Appearance", "/library/appearance/entry-1"),
            new LibraryRouteRecord("entry-2", "Appearance", "/library/appearance/entry-2"),
        ]);
        Assert.True(ok.IsComplete);

        var broken = CatalogRouteAuditor.Audit([e1, e2], [
            new LibraryRouteRecord("entry-1", "Appearance", "/library/appearance/entry-1"),
            new LibraryRouteRecord("entry-1", "Appearance", "/library/appearance/entry-1-dup"),
            new LibraryRouteRecord("orphan-99", "Appearance", "/library/appearance/orphan-99"),
        ]);
        Assert.False(broken.IsComplete);
        Assert.Equal(["entry-2"], broken.MissingEntryIds);
        Assert.Equal(["orphan-99"], broken.OrphanedRouteEntryIds);
        Assert.Equal(["entry-1"], broken.DuplicateRouteEntryIds);
    }

    [Fact]
    public void All_levels_uphold_policy_and_dismissal_remains_distinct_from_protection()
    {
        var world = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var entry = TransparencyEntry();
        var finding = new RuleFindingV1(
            RuleId: "STORAGE.SPACE",
            Domain: OptimizationDomain.StorageSpace,
            TargetRef: "visual-effects.transparency",
            Confidence: EvidenceConfidence.Confirmed,
            HasActionableBenefitEvidence: true,
            Explanation: "Confirmed storage evidence",
            EvidenceIds: ["ev-1"],
            RuleVersion: "1.0");
        var cand = new CandidateInput(entry, OptimizationDomain.StorageSpace, "visual-effects.transparency", Finding: finding);

        // 1) All levels uphold managed/policy blocks in both manual and recommendation paths
        foreach (var level in new[] { OptimizationProfileLevel.Conservative, OptimizationProfileLevel.Balanced, OptimizationProfileLevel.Aggressive })
        {
            var managedCtx = new CandidateEvaluationContext(
                "11-25H2",
                new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Managed, ["Intune"])),
                world, world, null,
                new UserIntentPreferences { ProfileLevel = level },
                Now);
            var managedPlan = OptimizationDecisionEngine.Evaluate([cand], managedCtx, new HashSet<string> { $"{entry.Id}:visual-effects.transparency" });
            var dec = Assert.Single(managedPlan.AllDecisions);
            Assert.Equal(ManualAvailabilityStatus.BlockedByPolicy, dec.ManualAvailability);
            Assert.Equal(RecommendationStatus.BlockedByEligibility, dec.RecommendationStatus);
            Assert.Empty(managedPlan.OrderedSelectedBatch);
        }

        // 2) Dismissal suppresses automatic recommendation while keeping manual selection eligible
        var dismissedCtx = new CandidateEvaluationContext(
            "11-25H2",
            new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
            world, world, null,
            new UserIntentPreferences
            {
                ProfileLevel = OptimizationProfileLevel.Balanced,
                DismissedRecommendationKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "STORAGE.SPACE:visual-effects.transparency" },
            },
            Now);
        var dismissedPlan = OptimizationDecisionEngine.Evaluate([cand], dismissedCtx, new HashSet<string> { $"{entry.Id}:visual-effects.transparency" });
        var dismissedDec = Assert.Single(dismissedPlan.AllDecisions);
        Assert.Equal(ManualAvailabilityStatus.Eligible, dismissedDec.ManualAvailability);
        Assert.Equal(RecommendationStatus.SuppressedByDismissal, dismissedDec.RecommendationStatus);
        Assert.Empty(dismissedPlan.RecommendedDecisions);
        Assert.Single(dismissedPlan.OrderedSelectedBatch);

        // 3) Protection blocks BOTH manual and automatic recommendation
        var protectedCtx = new CandidateEvaluationContext(
            "11-25H2",
            new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
            world, world, null,
            new UserIntentPreferences
            {
                ProfileLevel = OptimizationProfileLevel.Aggressive,
                ProtectedEntryIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { entry.Id },
            },
            Now);
        var protectedPlan = OptimizationDecisionEngine.Evaluate([cand], protectedCtx, new HashSet<string> { $"{entry.Id}:visual-effects.transparency" });
        var protectedDec = Assert.Single(protectedPlan.AllDecisions);
        Assert.Equal(ManualAvailabilityStatus.BlockedByProtection, protectedDec.ManualAvailability);
        Assert.Equal(RecommendationStatus.BlockedByIntent, protectedDec.RecommendationStatus);
        Assert.Empty(protectedPlan.OrderedSelectedBatch);
    }
}
