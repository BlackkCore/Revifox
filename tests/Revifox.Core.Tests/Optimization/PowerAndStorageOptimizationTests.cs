using Revifox.Core;
using Revifox.Core.Optimization;

namespace Revifox.Core.Tests.Optimization;

public sealed class PowerAndStorageOptimizationTests
{
    private static CpuTopologyInfo HybridCpu => new(
        Architecture: "X64",
        PhysicalCores: 16,
        LogicalProcessors: 24,
        ProcessorGroups: 1,
        NumaNodes: 1,
        HasSmt: true,
        IsHybrid: true,
        EfficiencyClasses: [new(1, 8, 16), new(0, 8, 8)],
        Quality: EvidenceQuality.Measured);

    private static FirmwareAndSleepInfo LaptopS0IxFirmware => new(
        FirmwareMode: FirmwareMode.Uefi,
        BiosVendor: "OEM",
        BiosVersion: "1.0",
        BaseboardManufacturer: "OEM",
        BaseboardProduct: "Laptop",
        SupportsModernStandbyS0Ix: true,
        SupportsS3Sleep: false,
        SupportsS4Hibernate: true,
        SupportsFastS4: true,
        LidPresent: true,
        SystemBatteriesPresent: true,
        Quality: EvidenceQuality.Measured);

    private static FirmwareAndSleepInfo DesktopFirmware => new(
        FirmwareMode: FirmwareMode.Uefi,
        BiosVendor: "OEM",
        BiosVersion: "2.0",
        BaseboardManufacturer: "OEM",
        BaseboardProduct: "Desktop",
        SupportsModernStandbyS0Ix: false,
        SupportsS3Sleep: true,
        SupportsS4Hibernate: true,
        SupportsFastS4: true,
        LidPresent: false,
        SystemBatteriesPresent: false,
        Quality: EvidenceQuality.Measured);

    // ---- Advanced CPU & Power Optimization ----

    [Fact]
    public void Cat02P_laptop_S0Ix_hybrid_keeps_AC_only_protects_S4_and_blocks_unsafe_global_tweaks()
    {
        var plan = new PowerPlanSnapshot(
            ActiveSchemeGuid: "381b4222-f694-41f0-9685-ff5bb260df2e",
            IsOemCustomScheme: false,
            AcProcessorMinState: 5,
            DcProcessorMinState: 5,
            FastStartupEnabled: true,
            HibernationEnabled: true);

        var assessment = PowerOptimizationPlanner.Evaluate(
            LaptopS0IxFirmware,
            HybridCpu,
            new PowerState(OnAc: true, BatteryPercent: 90, BatterySaver: false, PowerMode: "Balanced"),
            plan);

        Assert.Equal(SystemFormFactor.LaptopOrPortable, assessment.FormFactor);
        Assert.True(assessment.IsHybridCpu);

        var acProposal = Assert.Single(assessment.Proposals, p => p.ProposalId == "ac-processor-min-state");
        Assert.Equal(PowerProposalDisposition.EligibleReversible, acProposal.Disposition);
        Assert.True(acProposal.AppliesToAc);
        Assert.False(acProposal.AppliesToDc);

        var fastStartup = Assert.Single(assessment.Proposals, p => p.ProposalId == "fast-startup-s4-protection");
        Assert.Equal(PowerProposalDisposition.ManualGuidanceOnly, fastStartup.Disposition);

        Assert.All(
            assessment.Proposals.Where(p => p.ProposalId is "global-core-parking-and-idle-disable" or "bcd-clock-and-timer-tweaks"),
            p => Assert.Equal(PowerProposalDisposition.BlockedUnsafe, p.Disposition));
    }

    [Fact]
    public void Cat02P_OEM_custom_scheme_is_preserved_and_policy_controlled_blocks_tuning()
    {
        var oemAssessment = PowerOptimizationPlanner.Evaluate(
            DesktopFirmware,
            HybridCpu,
            new PowerState(OnAc: true, BatteryPercent: null, BatterySaver: false, PowerMode: "OEM"),
            new PowerPlanSnapshot("custom-oem", IsOemCustomScheme: true, AcProcessorMinState: 5, DcProcessorMinState: 5, FastStartupEnabled: false, HibernationEnabled: false));

        Assert.Contains(oemAssessment.Proposals, p => p.ProposalId == "oem-power-scheme-preservation" && p.Disposition == PowerProposalDisposition.ManualGuidanceOnly);
        Assert.DoesNotContain(oemAssessment.Proposals, p => p.Disposition == PowerProposalDisposition.EligibleReversible);

        var policyAssessment = PowerOptimizationPlanner.Evaluate(
            DesktopFirmware,
            HybridCpu,
            new PowerState(OnAc: true, BatteryPercent: null, BatterySaver: false, PowerMode: "Balanced"),
            new PowerPlanSnapshot("balanced", IsOemCustomScheme: false, AcProcessorMinState: 5, DcProcessorMinState: 5, FastStartupEnabled: false, HibernationEnabled: false, PolicyControlled: true));

        Assert.True(policyAssessment.PolicyControlled);
        Assert.DoesNotContain(policyAssessment.Proposals, p => p.Disposition == PowerProposalDisposition.EligibleReversible);
    }

    [Fact]
    public void Cat02P_unknown_firmware_telemetry_defers_instead_of_assuming_desktop()
    {
        var unknownFw = LaptopS0IxFirmware with { LidPresent = null, SystemBatteriesPresent = null, Quality = EvidenceQuality.Unknown };
        var assessment = PowerOptimizationPlanner.Evaluate(
            unknownFw,
            HybridCpu,
            new PowerState(OnAc: null, BatteryPercent: null, BatterySaver: null, PowerMode: null));

        Assert.Equal(SystemFormFactor.Unknown, assessment.FormFactor);
        Assert.Contains(assessment.Proposals, p => p.Disposition == PowerProposalDisposition.InsufficientEvidence);
        Assert.DoesNotContain(assessment.Proposals, p => p.Disposition == PowerProposalDisposition.EligibleReversible);
    }

    // ---- Storage Optimization ----

    [Fact]
    public void Cat02S_healthy_nvme_with_os_trim_off_and_low_space_proposes_only_reversible_settings()
    {
        var disks = new[]
        {
            new StorageHealth("disk0", StorageMediaType.Ssd, StorageBusType.Nvme, 1_000_000_000_000, WearPercentUsed: 12, TemperatureC: 42, ReadErrorsTotal: 0, SourceStatus.Ok),
        };
        var trim = new[]
        {
            new StorageTrimCapabilityInfo("disk0", "C:\\", StorageBusType.Nvme, StorageMediaType.Ssd, TriStateCapability.Supported, OsTrimEnabled: false, EvidenceQuality.Measured, "IOCTL"),
        };
        var volumes = new[]
        {
            new StorageVolumeStatus("disk0", "C:\\", TotalBytes: 500L << 30, FreeBytes: 10L << 30, StorageSenseEnabled: false, PolicyControlled: false),
        };

        var assessment = StorageOptimizationEvaluator.Evaluate(disks, trim, volumes);

        Assert.Contains(assessment.Findings, f => f.FindingId == "enable-os-trim" && f.Disposition == StorageProposalDisposition.EligibleReversibleSetting);
        Assert.Contains(assessment.Findings, f => f.FindingId == "volume-low-free-space" && f.Disposition == StorageProposalDisposition.ReadOnlyHealthAlert);
        Assert.Contains(assessment.Findings, f => f.FindingId == "enable-storage-sense" && f.Disposition == StorageProposalDisposition.EligibleReversibleSetting);
    }

    [Fact]
    public void Cat02S_skips_USB_and_HDD_preserves_unknown_TRIM_and_blocks_degraded_or_policy_media()
    {
        var disks = new[]
        {
            new StorageHealth("disk0", StorageMediaType.Ssd, StorageBusType.Nvme, 500_000_000_000, WearPercentUsed: 92, TemperatureC: 50, ReadErrorsTotal: 3, SourceStatus.Ok),
            new StorageHealth("disk1", StorageMediaType.Ssd, StorageBusType.Usb, 500_000_000_000, null, null, null, SourceStatus.NotAvailable),
            new StorageHealth("disk2", StorageMediaType.Hdd, StorageBusType.Sata, 2_000_000_000_000, 0, 35, 0, SourceStatus.Ok),
            new StorageHealth("disk3", StorageMediaType.Ssd, StorageBusType.Sata, 500_000_000_000, 5, 36, 0, SourceStatus.Ok),
        };
        var trim = new[]
        {
            new StorageTrimCapabilityInfo("disk0", "C:\\", StorageBusType.Nvme, StorageMediaType.Ssd, TriStateCapability.Supported, OsTrimEnabled: false, EvidenceQuality.Measured, "IOCTL"),
            new StorageTrimCapabilityInfo("disk1", "D:\\", StorageBusType.Usb, StorageMediaType.Ssd, TriStateCapability.Unknown, OsTrimEnabled: false, EvidenceQuality.Inferred, "IOCTL"),
            new StorageTrimCapabilityInfo("disk2", "E:\\", StorageBusType.Sata, StorageMediaType.Hdd, TriStateCapability.Unsupported, OsTrimEnabled: false, EvidenceQuality.Measured, "IOCTL"),
            new StorageTrimCapabilityInfo("disk3", "F:\\", StorageBusType.Sata, StorageMediaType.Ssd, TriStateCapability.Unknown, OsTrimEnabled: null, EvidenceQuality.Denied, "IOCTL", "Access denied"),
        };

        var assessment = StorageOptimizationEvaluator.Evaluate(disks, trim);

        Assert.Contains(assessment.Findings, f => f.DiskId == "disk0" && f.FindingId == "storage-health-degraded" && f.Disposition == StorageProposalDisposition.ReadOnlyHealthAlert);
        Assert.Contains(assessment.Findings, f => f.DiskId == "disk0" && f.FindingId == "trim-blocked-degraded-media" && f.Disposition == StorageProposalDisposition.BlockedDegradedOrPolicy);
        Assert.Contains(assessment.Findings, f => f.DiskId == "disk1" && f.FindingId == "trim-skipped-usb" && f.Disposition == StorageProposalDisposition.SkippedInapplicable);
        Assert.Contains(assessment.Findings, f => f.DiskId == "disk2" && f.FindingId == "trim-skipped-hdd" && f.Disposition == StorageProposalDisposition.SkippedInapplicable);
        Assert.Contains(assessment.Findings, f => f.DiskId == "disk3" && f.FindingId == "trim-capability-unknown" && f.Disposition == StorageProposalDisposition.PreservedUnknownTelemetry);
        Assert.DoesNotContain(assessment.Findings, f => f.Disposition == StorageProposalDisposition.EligibleReversibleSetting);
    }
}
