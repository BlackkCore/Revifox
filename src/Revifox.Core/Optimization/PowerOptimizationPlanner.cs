namespace Revifox.Core.Optimization;

public enum SystemFormFactor { Unknown, Desktop, LaptopOrPortable }

public enum PowerProposalDisposition { EligibleReversible, ManualGuidanceOnly, BlockedUnsafe, InsufficientEvidence }

public sealed record PowerPlanSnapshot(
    string? ActiveSchemeGuid,
    bool IsOemCustomScheme,
    uint? AcProcessorMinState,
    uint? DcProcessorMinState,
    bool? FastStartupEnabled,
    bool? HibernationEnabled,
    bool PolicyControlled = false);

public sealed record PowerOptimizationProposal(
    string ProposalId,
    string Title,
    PowerProposalDisposition Disposition,
    bool AppliesToAc,
    bool AppliesToDc,
    string Reason,
    string? SafetyConstraint = null);

public sealed record PowerOptimizationAssessment(
    SystemFormFactor FormFactor,
    bool? SupportsModernStandbyS0Ix,
    bool? IsHybridCpu,
    bool PolicyControlled,
    IReadOnlyList<PowerOptimizationProposal> Proposals);

/// <summary>
/// deterministic CPU &amp; power optimization planner.
/// Enforces AC/DC separation, laptop/S0ix/S4 safety, OEM default preservation, and hard rejection of
/// unsafe global core-parking, idle-state, BCD clock, or timer-resolution prescriptions.
/// </summary>
public static class PowerOptimizationPlanner
{
    public static readonly IReadOnlyList<string> AlwaysRejectedUnsafeTweaks =
    [
        "disable-cpu-core-parking-globally",
        "disable-processor-idle-states",
        "force-bcd-useplatformclock",
        "force-global-timer-resolution",
    ];

    public static PowerOptimizationAssessment Evaluate(
        FirmwareAndSleepInfo firmware,
        CpuTopologyInfo cpu,
        PowerState power,
        PowerPlanSnapshot? currentPlan = null)
    {
        ArgumentNullException.ThrowIfNull(firmware);
        ArgumentNullException.ThrowIfNull(cpu);
        ArgumentNullException.ThrowIfNull(power);

        var formFactor = ClassifyFormFactor(firmware);
        var policyControlled = currentPlan?.PolicyControlled == true;
        var proposals = new List<PowerOptimizationProposal>();

        // 1. Always-rejected unsafe global CPU/timer tweaks (negative contract).
        proposals.Add(new PowerOptimizationProposal(
            ProposalId: "global-core-parking-and-idle-disable",
            Title: "Disable CPU core parking / idle states globally",
            Disposition: PowerProposalDisposition.BlockedUnsafe,
            AppliesToAc: false,
            AppliesToDc: false,
            Reason: cpu.IsHybrid
                ? "Rejected: hybrid CPU topology requires Windows Thread Director and OS core-parking/idle coordination; disabling them increases heat, power draw, and scheduling regressions."
                : "Rejected: disabling CPU core parking or idle states globally increases heat and power draw without guaranteed workload improvement.",
            SafetyConstraint: "Protected hard block"));

        proposals.Add(new PowerOptimizationProposal(
            ProposalId: "bcd-clock-and-timer-tweaks",
            Title: "BCD useplatformclock / forced global timer resolution",
            Disposition: PowerProposalDisposition.BlockedUnsafe,
            AppliesToAc: false,
            AppliesToDc: false,
            Reason: "Rejected: global HPET/BCD clock overrides and forced global timer resolution are high-risk, platform-dependent, and excluded from Revifox.",
            SafetyConstraint: "Protected hard block"));

        // 2. Policy-controlled guard.
        if (policyControlled)
        {
            proposals.Add(new PowerOptimizationProposal(
                ProposalId: "ac-power-tuning",
                Title: "AC power-plan responsiveness tuning",
                Disposition: PowerProposalDisposition.BlockedUnsafe,
                AppliesToAc: false,
                AppliesToDc: false,
                Reason: "Blocked: Windows power settings are controlled by Group Policy / MDM.",
                SafetyConstraint: "Policy-controlled"));
            return new PowerOptimizationAssessment(formFactor, firmware.SupportsModernStandbyS0Ix, cpu.IsHybrid, true, proposals);
        }

        // 3. Form-factor / telemetry completeness check.
        if (formFactor == SystemFormFactor.Unknown || firmware.Quality is EvidenceQuality.Unknown or EvidenceQuality.Denied or EvidenceQuality.Unsupported)
        {
            proposals.Add(new PowerOptimizationProposal(
                ProposalId: "ac-power-tuning",
                Title: "AC power-plan responsiveness tuning",
                Disposition: PowerProposalDisposition.InsufficientEvidence,
                AppliesToAc: false,
                AppliesToDc: false,
                Reason: "Deferred: firmware/sleep and battery presence telemetry is unavailable; desktop vs laptop safety cannot be assumed."));
            return new PowerOptimizationAssessment(formFactor, firmware.SupportsModernStandbyS0Ix, cpu.IsHybrid, false, proposals);
        }

        // 4. AC-only reversible processor responsiveness tuning (never touches DC on portable devices).
        if (currentPlan is { IsOemCustomScheme: true })
        {
            proposals.Add(new PowerOptimizationProposal(
                ProposalId: "oem-power-scheme-preservation",
                Title: "Preserve OEM custom power scheme",
                Disposition: PowerProposalDisposition.ManualGuidanceOnly,
                AppliesToAc: false,
                AppliesToDc: false,
                Reason: "OEM custom power scheme detected; preserve vendor thermal/fan/power-curve defaults rather than overwriting the scheme."));
        }
        else if (currentPlan?.AcProcessorMinState is { } acMin && acMin < 10)
        {
            proposals.Add(new PowerOptimizationProposal(
                ProposalId: "ac-processor-min-state",
                Title: "Raise AC minimum processor state slightly (AC only)",
                Disposition: PowerProposalDisposition.EligibleReversible,
                AppliesToAc: true,
                AppliesToDc: false,
                Reason: formFactor == SystemFormFactor.LaptopOrPortable
                    ? "Eligible on AC power only; DC battery settings remain untouched to preserve battery life and thermals."
                    : "Eligible on AC power with exact prior index recorded for Undo.",
                SafetyConstraint: formFactor == SystemFormFactor.LaptopOrPortable ? "AC-only on portable hardware" : null));
        }

        // 5. Hibernation / Fast Startup safety (S4 + S0ix portable protection).
        if (currentPlan?.FastStartupEnabled == true)
        {
            if (formFactor == SystemFormFactor.LaptopOrPortable || firmware.SupportsModernStandbyS0Ix == true)
            {
                proposals.Add(new PowerOptimizationProposal(
                    ProposalId: "fast-startup-s4-protection",
                    Title: "Keep Fast Startup / S4 hibernation defaults on portable/S0ix systems",
                    Disposition: PowerProposalDisposition.ManualGuidanceOnly,
                    AppliesToAc: false,
                    AppliesToDc: false,
                    Reason: "Portable or Modern Standby (S0ix) system detected; disabling hibernation/S4 can break critical-battery protection and resume reliability.",
                    SafetyConstraint: "Laptop/S0ix S4 protection"));
            }
            else if (firmware.SupportsS4Hibernate == true)
            {
                proposals.Add(new PowerOptimizationProposal(
                    ProposalId: "desktop-fast-startup-review",
                    Title: "Review Fast Startup on AC desktop",
                    Disposition: PowerProposalDisposition.ManualGuidanceOnly,
                    AppliesToAc: true,
                    AppliesToDc: false,
                    Reason: "Desktop without battery/S0ix; Fast Startup changes remain manual-review only unless troubleshooting cold-boot driver issues."));
            }
        }

        return new PowerOptimizationAssessment(
            FormFactor: formFactor,
            SupportsModernStandbyS0Ix: firmware.SupportsModernStandbyS0Ix,
            IsHybridCpu: cpu.IsHybrid,
            PolicyControlled: false,
            Proposals: proposals);
    }

    private static SystemFormFactor ClassifyFormFactor(FirmwareAndSleepInfo firmware)
    {
        if (firmware.LidPresent == true || firmware.SystemBatteriesPresent == true)
            return SystemFormFactor.LaptopOrPortable;
        if (firmware.LidPresent == false && firmware.SystemBatteriesPresent == false)
            return SystemFormFactor.Desktop;
        return SystemFormFactor.Unknown;
    }
}
