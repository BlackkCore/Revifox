using Revifox.Core;
using Xunit;

namespace Revifox.Core.Tests;

public sealed class SoftwareAttributionAnalyzerTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 22, 0, 0, TimeSpan.Zero);

    [Fact]
    public void TrueRecommendation_attributes_startup_service_and_task_and_prefers_reversible_startup_first()
    {
        var snapshot = MakeSnapshot(
            apps: [new InstalledApp("arp:spotify", "Spotify Music", "Spotify AB", "1.2.50", Now.AddDays(-20), IsMachineWide: false)],
            services: [new ServiceInventoryItem("SpotifyUpdateSvc", 2, false, "fp1", "spotifyupdater.exe", ObservedActivityState.ObservedActive, InventoryActionScope.ReadOnlyDiagnostic, EvidenceQuality.Reported)],
            tasks: [new ScheduledTaskInventoryItem("task-hash-1", "SpotifyAutoLaunch", InventoryActionScope.ReadOnlyDiagnostic, EvidenceQuality.Reported)]);

        var startups = new[]
        {
            new StartupItem("hkcu-run:spotify", StartupSource.RunKeyUser, "Spotify", @"C:\Users\u\AppData\Roaming\Spotify\Spotify.exe --autostart", Enabled: true, Publisher: "Spotify AB"),
        };

        var report = SoftwareAttributionAnalyzer.Analyze(snapshot, startups);

        Assert.True(report.ReadOnly);
        var pkg = Assert.Single(report.Packages);
        Assert.Equal(SoftwareProtectionCategory.None, pkg.Protection);
        Assert.Equal(SoftwareRecommendationKind.OptimizeStartupFirst, pkg.Recommendation);
        Assert.False(pkg.IsSelectedByDefault);
        Assert.Equal(ObservedActivityState.ObservedActive, pkg.Activity);
        Assert.Single(pkg.LinkedStartupEntries);
        Assert.Single(pkg.LinkedServices);
        Assert.Single(pkg.LinkedScheduledTasks);
        Assert.All(pkg.LinkedStartupEntries, l => Assert.Equal(AttributionConfidence.Verified, l.Confidence));
    }

    [Fact]
    public void ProtectedNegative_blocks_frameworks_store_drivers_security_accessibility_system_and_user_exclusions()
    {
        var snapshot = MakeSnapshot(
            apps:
            [
                new InstalledApp("sys:1", "Windows Core Host", "Microsoft", "10.0", null, true, IsSystemComponent: true),
                new InstalledApp("upd:1", "Security Update KB5001", "Microsoft", "1.0", null, true, IsUpdate: true),
                new InstalledApp("drv:nv", "NVIDIA Graphics Driver", "NVIDIA Corporation", "566.0", null, true),
                new InstalledApp("sec:av", "Windows Defender Guard", "Microsoft", "4.18", null, true),
                new InstalledApp("a11y:nvda", "NVDA Screen Reader", "NV Access", "2026.1", null, true),
                new InstalledApp("usr:keep", "Obsidian Notes", "Dynalist Inc.", "1.7.0", null, false),
            ],
            services: [],
            tasks: []);

        var appx = new[]
        {
            new AppXPackageDescriptor("Microsoft.VCLibs.140.00_8wekyb3d8bbwe", "Microsoft.VCLibs.140.00_14.0_x64__8wekyb3d8bbwe", "Microsoft VCLibs", "Microsoft", "14.0", "sid-hash-1", false, IsFramework: true),
            new AppXPackageDescriptor("Microsoft.WindowsStore_8wekyb3d8bbwe", "Microsoft.WindowsStore_22400_x64__8wekyb3d8bbwe", "Microsoft Store", "Microsoft", "22400", "sid-hash-1", true),
        };

        var startups = new[]
        {
            new StartupItem("hklm-run:nv", StartupSource.RunKeyMachine, "NVIDIA Overlay", @"C:\Program Files\NVIDIA\nvcontainer.exe", Enabled: true, Publisher: "NVIDIA Corporation"),
        };

        var report = SoftwareAttributionAnalyzer.Analyze(
            snapshot,
            startups,
            appx,
            userExcludedPackageIds: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "usr:keep" });

        Assert.Equal(8, report.Packages.Count);
        Assert.All(report.Packages, p =>
        {
            Assert.NotEqual(SoftwareProtectionCategory.None, p.Protection);
            Assert.Equal(SoftwareRecommendationKind.Protected, p.Recommendation);
            Assert.False(p.IsSelectedByDefault);
        });
    }

    [Fact]
    public void SharedHostAndAmbiguousOwnership_preserve_uncertainty_instead_of_guessing()
    {
        var snapshot = MakeSnapshot(
            apps:
            [
                new InstalledApp("arp:contoso-a", "Contoso Studio Alpha", "Contoso", "1.0", null, true),
                new InstalledApp("arp:contoso-b", "Contoso Studio Beta", "Contoso", "2.0", null, true),
                new InstalledApp("arp:acme", "Acme Telemetry Companion", "Acme", "3.0", null, true),
            ],
            services:
            [
                new ServiceInventoryItem("AcmeHostedSvc", 2, false, "fp-sh", "svchost.exe", ObservedActivityState.NotObservedInSample, InventoryActionScope.ReadOnlyDiagnostic, EvidenceQuality.Reported),
                new ServiceInventoryItem("ContosoSharedSvc", 2, false, "fp-amb", "contosohelper.exe", ObservedActivityState.NotObservedInSample, InventoryActionScope.ReadOnlyDiagnostic, EvidenceQuality.Reported),
            ],
            tasks: []);

        var report = SoftwareAttributionAnalyzer.Analyze(snapshot);

        var acme = report.Packages.Single(p => p.PackageId == "arp:acme");
        Assert.Empty(acme.LinkedServices);
        var sharedLink = Assert.Single(acme.UncertainComponents);
        Assert.Equal(AttributionConfidence.SharedHostUncertain, sharedLink.Confidence);
        Assert.Equal(SoftwareRecommendationKind.KeepOrUnknownAttribution, acme.Recommendation);

        var alpha = report.Packages.Single(p => p.PackageId == "arp:contoso-a");
        var beta = report.Packages.Single(p => p.PackageId == "arp:contoso-b");
        Assert.Empty(alpha.LinkedServices);
        Assert.Empty(beta.LinkedServices);
        Assert.Contains(alpha.UncertainComponents, u => u.Confidence == AttributionConfidence.AmbiguousUnknown);
        Assert.Contains(beta.UncertainComponents, u => u.Confidence == AttributionConfidence.AmbiguousUnknown);
        Assert.Equal(SoftwareRecommendationKind.KeepOrUnknownAttribution, alpha.Recommendation);
        Assert.Equal(SoftwareRecommendationKind.KeepOrUnknownAttribution, beta.Recommendation);
    }

    [Fact]
    public void IndependentlyEligibleManualRemoval_is_never_preselected_and_preserves_unknown_activity()
    {
        var snapshot = MakeSnapshot(
            apps: [new InstalledApp("arp:clipchamp-legacy", "Legacy Photo Collage Maker", "ExampleCo", "4.2", Now.AddMonths(-6), IsMachineWide: false)],
            services: [],
            tasks: []);

        var appx = new[]
        {
            new AppXPackageDescriptor("ExampleCo.FunGames_12345", "ExampleCo.FunGames_1.0_x64__12345", "FunGames Trial", "ExampleCo", "1.0", "sid-hash-2", IsProvisionedForFutureUsers: true, EstimatedReclaimableBytes: 420_000_000),
        };

        var report = SoftwareAttributionAnalyzer.Analyze(snapshot, appXPackages: appx);

        Assert.Equal(2, report.Packages.Count);
        Assert.All(report.Packages, p =>
        {
            Assert.Equal(SoftwareRecommendationKind.EligibleManualRemoval, p.Recommendation);
            Assert.False(p.IsSelectedByDefault);
            Assert.Equal(ObservedActivityState.NotObservedInSample, p.Activity);
        });

        var provisioned = report.Packages.Single(p => p.Kind == SoftwarePackageKind.ProvisionedAppX);
        Assert.True(provisioned.IsProvisionedForFutureUsers);
        Assert.Equal(420_000_000, provisioned.EstimatedReclaimableBytes);
    }

    private static ExpandedInventorySnapshot MakeSnapshot(
        IReadOnlyList<InstalledApp> apps,
        IReadOnlyList<ServiceInventoryItem> services,
        IReadOnlyList<ScheduledTaskInventoryItem> tasks) =>
        new(
            ScanId: "scan-app01",
            ObservedAtUtc: Now,
            Duration: TimeSpan.FromMilliseconds(40),
            Canceled: false,
            ServicesStatus: SourceStatus.Ok,
            Services: services,
            TasksStatus: SourceStatus.Ok,
            ScheduledTasks: tasks,
            AppsStatus: SourceStatus.Ok,
            Apps: apps,
            ProcessCountersStatus: SourceStatus.Ok,
            ObservedProcessCount: 12,
            Evidence: []);
}
