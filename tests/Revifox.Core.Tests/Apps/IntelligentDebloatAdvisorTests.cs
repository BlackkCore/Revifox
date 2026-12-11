using Revifox.Core;
using Revifox.Core.Apps;

namespace Revifox.Core.Tests.Apps;

public sealed class IntelligentDebloatAdvisorTests
{
    private static SoftwarePackageRecord MakePkg(
        string id,
        SoftwareProtectionCategory protection = SoftwareProtectionCategory.None,
        ObservedActivityState activity = ObservedActivityState.NotObservedInSample,
        IReadOnlyList<SoftwareComponentLink>? startups = null,
        IReadOnlyList<SoftwareComponentLink>? services = null,
        IReadOnlyList<SoftwareComponentLink>? uncertain = null) =>
        new(
            PackageId: id,
            DisplayName: id,
            Publisher: "Vendor",
            Version: "1.0",
            Kind: SoftwarePackageKind.Win32Msi,
            IsMachineWide: true,
            OwnerSidHash: null,
            IsProvisionedForFutureUsers: false,
            InstallDateUtc: null,
            EstimatedReclaimableBytes: 250L << 20,
            Protection: protection,
            Recommendation: SoftwareRecommendationKind.EligibleManualRemoval,
            RecommendationReason: "test",
            Activity: activity,
            LinkedServices: services ?? [],
            LinkedStartupEntries: startups ?? [],
            LinkedScheduledTasks: [],
            UncertainComponents: uncertain ?? []);

    [Fact]
    public void Debloat_prefers_reversible_startup_and_background_before_removal_and_never_flags_unobserved_as_unnecessary()
    {
        var startupLink = new SoftwareComponentLink(SoftwareComponentKind.StartupEntry, "st1", "VendorTray", "tray.exe", true, ObservedActivityState.ObservedActive, AttributionConfidence.Verified, "verified");
        var svcLink = new SoftwareComponentLink(SoftwareComponentKind.Service, "svc1", "VendorBgSvc", "bg.exe", true, ObservedActivityState.ObservedActive, AttributionConfidence.Verified, "verified");
        var sharedLink = new SoftwareComponentLink(SoftwareComponentKind.Service, "svchost", "Shared", "svchost.exe", true, ObservedActivityState.ObservedActive, AttributionConfidence.SharedHostUncertain, "svchost");

        var report = new SoftwareInventoryAttributionReport(
            DateTimeOffset.UtcNow,
            [
                MakePkg("app.startup", startups: [startupLink]),
                MakePkg("app.bg", services: [svcLink]),
                MakePkg("app.unobserved", activity: ObservedActivityState.NotObservedInSample),
                MakePkg("app.shared", uncertain: [sharedLink]),
                MakePkg("app.protected", protection: SoftwareProtectionCategory.DriverOrHardwareUtility),
                MakePkg("app.excluded"),
            ],
            [],
            SourceStatus.Ok, SourceStatus.Ok, SourceStatus.Ok, ReadOnly: true);

        var evidence = new Dictionary<string, DebloatEvidenceContext>
        {
            ["app.startup"] = new(HasCredibleStartupImpact: true),
            ["app.bg"] = new(HasVerifiedBackgroundResourceCost: true),
        };

        var result = IntelligentDebloatAdvisor.Evaluate(report, evidence, new HashSet<string> { "app.excluded" });

        // 1. Reversible startup disable preferred before removal; manual removal remains independently available.
        var st = result.Items.Single(i => i.PackageId == "app.startup");
        Assert.Equal(DebloatRecommendedAction.DisableStartupBehavior, st.RecommendedAction);
        Assert.True(st.ManualRemovalAvailable);
        Assert.False(st.SelectedByDefault);
        Assert.Equal([DebloatRecommendedAction.KeepApplication, DebloatRecommendedAction.DisableStartupBehavior, DebloatRecommendedAction.ManualRemovalOnly], st.OrderedAlternatives);

        // 2. Reversible background reduction preferred before removal.
        var bg = result.Items.Single(i => i.PackageId == "app.bg");
        Assert.Equal(DebloatRecommendedAction.ReduceBackgroundActivity, bg.RecommendedAction);
        Assert.True(bg.ManualRemovalAvailable);

        // 3. Unobserved usage NEVER recommends removal; keeps application while manual removal stays independent.
        var unobs = result.Items.Single(i => i.PackageId == "app.unobserved");
        Assert.Equal(DebloatRecommendedAction.KeepApplication, unobs.RecommendedAction);
        Assert.True(unobs.UsageUnknownPreserved);
        Assert.True(unobs.ManualRemovalAvailable);

        // 4. Shared host keeps application.
        var sh = result.Items.Single(i => i.PackageId == "app.shared");
        Assert.Equal(DebloatRecommendedAction.KeepApplication, sh.RecommendedAction);

        // 5. Protected and user-excluded are never eligible for manual removal.
        Assert.False(result.Items.Single(i => i.PackageId == "app.protected").ManualRemovalAvailable);
        Assert.False(result.Items.Single(i => i.PackageId == "app.excluded").ManualRemovalAvailable);
    }
}
