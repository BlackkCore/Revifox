using Revifox.Core;
using Xunit;

namespace Revifox.Core.Tests.Hardware;

public sealed class DriverFaultAdvisorTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 22, 30, 0, TimeSpan.Zero);

    private static readonly string[] AllowedOfficialHosts =
    [
        "www.dell.com", "pcsupport.lenovo.com", "support.hp.com", "www.asus.com",
        "www.acer.com", "www.msi.com", "support.microsoft.com", "www.gigabyte.com",
        "www.samsung.com", "knowledgebase.frame.work", "mysupport.razer.com",
        "www.intel.com", "www.amd.com", "www.nvidia.com", "www.realtek.com",
        "www.qualcomm.com", "www.mediatek.com",
    ];

    [Fact]
    public void TunedLaptopWithCorrelatedGpuFault_recommends_official_OEM_first_and_never_auto_installs()
    {
        var firmware = new FirmwareAndSleepInfo(
            FirmwareMode.Uefi, "LENOVO", "N3AET82W", "LENOVO", "21CB000BUS",
            SupportsModernStandbyS0Ix: true, SupportsS3Sleep: false, SupportsS4Hibernate: true,
            SupportsFastS4: true, LidPresent: true, SystemBatteriesPresent: true, EvidenceQuality.Reported);

        var pnp = new[]
        {
            new PnpDeviceFaultInfo(
                "fp-gpu-nv", "NVIDIA GeForce RTX 4060 Laptop GPU", "Display", "10DE", "28A0",
                ConfigManagerErrorCode: 43, DriverVersion: "31.0.15.5186", DriverProvider: "NVIDIA",
                InfName: "oem42.inf", DriverDateUtc: Now.AddMonths(-6), EvidenceQuality.Reported),
        };

        var gpus = new[]
        {
            new GpuAdapterInfo("gpu0", "fp-gpu-intel", "8086", "A7A0", "Intel(R) Iris(R) Xe Graphics", 134217728, "31.0.101.5333", false, TriStateCapability.Unknown, EvidenceQuality.Reported, "CIM:Win32_VideoController"),
            new GpuAdapterInfo("gpu1", "fp-gpu-nv", "10DE", "28A0", "NVIDIA GeForce RTX 4060 Laptop GPU", 8589934592, "31.0.15.5186", false, TriStateCapability.Unknown, EvidenceQuality.Reported, "CIM:Win32_VideoController"),
        };

        var events = new[]
        {
            new TimelineEvent(Now.AddHours(-2), TimelineEventKind.AppCrash, "nvcontainer.exe crashed", "in NVIDIA display module"),
            new TimelineEvent(Now.AddDays(-1), TimelineEventKind.DriverInstalled, "NVIDIA Display Driver 31.0.15.5186", "oem42.inf"),
        };

        var report = DriverFaultAdvisor.Analyze(
            Now, SourceStatus.Ok, pnp, SourceStatus.Ok, gpus, firmware, SourceStatus.Ok, events);

        Assert.True(report.ReadOnly);
        Assert.False(report.OnlineLookupAvailable);
        Assert.True(report.IsTunedLaptopOrHybrid);
        Assert.Equal("LENOVO", report.OemManufacturer);

        var nvAdvisory = report.Advisories.First();
        Assert.Equal(DriverAdvisorySeverity.CorrelatedFault, nvAdvisory.Severity);
        Assert.False(nvAdvisory.AutoDownloadOrInstallAllowed);
        Assert.False(nvAdvisory.IsDocumentedFixVerified);
        Assert.Contains(nvAdvisory.CorrelatedEvidence, e => e.Contains("ConfigManagerErrorCode=43"));
        Assert.Contains(nvAdvisory.CorrelatedEvidence, e => e.Contains("AppCrash") || e.Contains("DriverInstalled"));

        // Official OEM portal MUST be first for tuned laptop / hybrid GPU.
        Assert.Equal(DriverSourcePriority.OfficialOemFirst, nvAdvisory.RecommendedSources[0].Priority);
        Assert.Contains("lenovo.com", nvAdvisory.RecommendedSources[0].OfficialUrl, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(DriverSourcePriority.OfficialSiliconVendor, nvAdvisory.RecommendedSources[1].Priority);
        Assert.Contains("nvidia.com", nvAdvisory.RecommendedSources[1].OfficialUrl, StringComparison.OrdinalIgnoreCase);
        AssertAllOfficialHttpsLinks(report);
    }

    [Fact]
    public void DesktopHealthySystem_reports_no_fault_observed_and_honest_offline_state()
    {
        var firmware = new FirmwareAndSleepInfo(
            FirmwareMode.Uefi, "American Megatrends", "F12", "Gigabyte Technology Co., Ltd.", "B650 AORUS ELITE",
            SupportsModernStandbyS0Ix: false, SupportsS3Sleep: true, SupportsS4Hibernate: true,
            SupportsFastS4: true, LidPresent: false, SystemBatteriesPresent: false, EvidenceQuality.Reported);

        var pnp = new[]
        {
            new PnpDeviceFaultInfo("fp-amd-gpu", "AMD Radeon RX 7800 XT", "Display", "1002", "747E", 0, "32.0.11021.1011", "Advanced Micro Devices, Inc.", "oem12.inf", Now.AddMonths(-1), EvidenceQuality.Reported),
        };

        var report = DriverFaultAdvisor.Analyze(
            Now, SourceStatus.Ok, pnp, SourceStatus.Ok, [], firmware, SourceStatus.Ok, []);

        Assert.False(report.IsTunedLaptopOrHybrid);
        var item = Assert.Single(report.Advisories);
        Assert.Equal(DriverAdvisorySeverity.HealthyNoFaultObserved, item.Severity);
        Assert.False(item.AutoDownloadOrInstallAllowed);
        Assert.False(item.IsDocumentedFixVerified);
        Assert.Equal(DriverSourcePriority.OfficialSiliconVendor, item.RecommendedSources[0].Priority);
        Assert.Contains("amd.com", item.RecommendedSources[0].OfficialUrl, StringComparison.OrdinalIgnoreCase);
        AssertAllOfficialHttpsLinks(report);
    }

    [Fact]
    public void UnavailableOrDeniedTelemetry_preserves_honest_uncertainty_without_guessing()
    {
        var report = DriverFaultAdvisor.Analyze(
            Now, SourceStatus.AccessDenied, [], SourceStatus.NotAvailable, [], firmware: null, crashLogStatus: SourceStatus.AccessDenied, reliabilityEvents: []);

        Assert.True(report.ReadOnly);
        Assert.False(report.OnlineLookupAvailable);
        var item = Assert.Single(report.Advisories);
        Assert.Equal(DriverAdvisorySeverity.UncertainOrOffline, item.Severity);
        Assert.False(item.AutoDownloadOrInstallAllowed);
        Assert.Contains("AccessDenied", item.Summary, StringComparison.OrdinalIgnoreCase);
        AssertAllOfficialHttpsLinks(report);
    }

    private static void AssertAllOfficialHttpsLinks(DriverDiagnosticsReport report)
    {
        foreach (var advisory in report.Advisories)
        {
            Assert.False(advisory.AutoDownloadOrInstallAllowed);
            foreach (var link in advisory.RecommendedSources)
            {
                var uri = new Uri(link.OfficialUrl);
                Assert.Equal(Uri.UriSchemeHttps, uri.Scheme);
                Assert.Contains(uri.Host, AllowedOfficialHosts);
            }
        }
    }
}
