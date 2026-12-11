using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

public sealed class SafeFixPlannerTests
{
    private static Finding ActionableBootFinding() => new(
        Id: "startup.count.high",
        Kind: FindingKind.StartupLoad,
        Severity: FindingSeverity.Warning,
        Basis: EvidenceBasis.ObservedCount,
        EvidenceKeys: [FindingsKeys.StartupCount],
        Facts: [FindingFact.Num("startup.count", 15)],
        MetricItCanMove: nameof(HealthScoreKind.Boot),
        Actionability: FindingActionability.Actionable,
        EstimatedGain: null,
        Suppressed: false);

    private static Finding DiagnosisOnlyBootFinding() => ActionableBootFinding() with
    {
        Actionability = FindingActionability.DiagnosisOnly,
    };

    [Fact]
    public void Healthy_pc_with_no_actionable_findings_receives_zero_Safe_recommendations()
    {
        var world = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var entries = new[] { EntryFx.Startup() };

        var none = SafeFixPlanner.SelectSafeFixes([], entries, EntryFx.Fv, EntryFx.Pc, world);
        Assert.Empty(none.RecommendedSafeEntries);
        Assert.True(none.HealthyPcRuleApplied);

        var diagOnly = SafeFixPlanner.SelectSafeFixes([DiagnosisOnlyBootFinding()], entries, EntryFx.Fv, EntryFx.Pc, world);
        Assert.Empty(diagOnly.RecommendedSafeEntries);
        Assert.True(diagOnly.HealthyPcRuleApplied);
    }

    [Fact]
    public void Actionable_boot_finding_offers_eligible_Safe_startup_and_excludes_NeedsOk_Microsoft_policy_and_unknown_OEM()
    {
        var world = new FakeSystemAdapter()
            .SeedStartup("foo-helper", EnabledState.Enabled)
            .SeedStartup("ms-startup", EnabledState.Enabled)
            .MarkMicrosoft(OperationKind.DisableStartupEntry, "ms-startup")
            .SeedStartup("pol-startup", EnabledState.Enabled)
            .MarkPolicyControlled(OperationKind.DisableStartupEntry, "pol-startup")
            .SeedService("foo-svc", ServiceStartType.Manual);

        var safeGood = EntryFx.Startup("safe-good", "foo-helper");
        var forgedMicrosoft = EntryFx.Startup("forged-ms", "ms-startup");
        var policyItem = EntryFx.Startup("pol-item", "pol-startup");
        var needsOk = EntryFx.Service("foo-svc", id: "needs-ok-svc");
        var unknownOem = EntryFx.Startup("oem-unknown", "foo-helper") with { OemRole = OemRole.UnknownOem };

        var sel = SafeFixPlanner.SelectSafeFixes(
            [ActionableBootFinding()],
            [safeGood, forgedMicrosoft, policyItem, needsOk, unknownOem],
            EntryFx.Fv,
            EntryFx.Pc,
            world);

        Assert.False(sel.HealthyPcRuleApplied);
        Assert.False(sel.ManagedPcBanner);
        var chosen = Assert.Single(sel.RecommendedSafeEntries);
        Assert.Equal("safe-good", chosen.Id);
        Assert.Equal(4, sel.Excluded.Count);

        // End-to-end dry-run through Executor plans the selected Safe entry without applying.
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var report = EntryFx.Executor(journal, world).Execute("b-safe-dry", sel.RecommendedSafeEntries, EntryFx.Dry());
        Assert.True(report.DryRun);
        Assert.Equal(EntryDisposition.Planned, Assert.Single(report.Entries).Disposition);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Managed_pc_gets_banner_and_zero_Safe_fixes_in_default_DiagnosisOnly_mode()
    {
        var world = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled);
        var sel = SafeFixPlanner.SelectSafeFixes(
            [ActionableBootFinding()],
            [EntryFx.Startup()],
            EntryFx.Fv,
            EntryFx.Managed(ManagedPcState.Managed),
            world);

        Assert.True(sel.ManagedPcBanner);
        Assert.Equal(ManagedPcState.Managed, sel.ManagedPcState);
        Assert.Empty(sel.RecommendedSafeEntries);
    }
}
