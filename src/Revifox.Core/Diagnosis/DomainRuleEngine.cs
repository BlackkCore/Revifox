using System.Globalization;

namespace Revifox.Core;

/// <summary>Normalized storage space evidence for <c>STORAGE.SPACE</c>.</summary>
public sealed record StorageSpaceEvidence(
    string VolumeTargetRef,
    double? FreePercent,
    long? FreeBytes,
    long? EnumeratedRegenerableBytes,
    bool MediaFailing,
    EvidenceQuality Quality,
    DateTimeOffset ObservedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string EvidenceId);

/// <summary>Normalized memory pressure + background process evidence for <c>MEMORY.BACKGROUND</c>.</summary>
public sealed record MemoryBackgroundEvidence(
    string ProcessTargetRef,
    bool IsKnownNonEssential,
    double? CommitPercent,
    double? HardPageReadsPerSec,
    long? ProcessPrivateBytes,
    bool WindowMatched,
    bool ProposesDisablingPaging,
    EvidenceQuality Quality,
    DateTimeOffset ObservedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string EvidenceId);

/// <summary>Normalized gaming capture evidence for <c>GAMING.CAPTURE</c>.</summary>
public sealed record GamingCaptureEvidence(
    string CaptureTargetRef,
    bool CaptureSubsystemActive,
    bool RelevantGpuOrFrameBottleneckObserved,
    bool WindowMatched,
    EvidenceQuality Quality,
    DateTimeOffset ObservedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string EvidenceId);

/// <summary>Normalized power &amp; thermal evidence for <c>POWER.THROTTLE</c>.</summary>
public sealed record PowerThrottleEvidence(
    string PowerTargetRef,
    bool? OnAcPower,
    bool WorkloadCorrelated,
    bool ThermalHeadroomConfirmed,
    bool ThermalThrottlingDetected,
    bool PlatformPowerPolicySupported,
    bool ProposesGlobalBruteForceCpuTuning,
    EvidenceQuality Quality,
    DateTimeOffset ObservedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string EvidenceId);

/// <summary>Bundled evidence fed into the score-free deterministic rule engine.</summary>
public sealed record DomainEvidenceBundle(
    DateTimeOffset NowUtc,
    UserIntentPreferences Intent,
    IReadOnlyList<StartupTargetEvidence>? StartupEvidence = null,
    IReadOnlyList<StartupObservationRecord>? HistoricalStartupObservations = null,
    IReadOnlyList<StorageSpaceEvidence>? StorageSpace = null,
    IReadOnlyList<MemoryBackgroundEvidence>? MemoryBackground = null,
    IReadOnlyList<GamingCaptureEvidence>? GamingCapture = null,
    IReadOnlyList<PowerThrottleEvidence>? PowerThrottle = null);

/// <summary>
/// Deterministic, score-free domain rule engine.
/// Never depends on any global numeric score, never invents performance gains, and never recommends
/// an optimization solely because a setting exists. A healthy machine yields zero actionable findings.
/// </summary>
public static class DomainRuleEngine
{
    public const string RuleVersion = "rule-01/1.1.0";
    public const string RuleStorageSpace = "STORAGE.SPACE";
    public const string RuleMemoryBackground = "MEMORY.BACKGROUND";
    public const string RuleGamingCapture = "GAMING.CAPTURE";
    public const string RulePowerThrottle = "POWER.THROTTLE";

    private const double StorageLowFreePercent = 15.0;
    private const long StorageLowFreeBytes = 20L * 1024 * 1024 * 1024;
    private const long MinUsefulReclaimBytes = 256L * 1024 * 1024;
    private const double PersistentCommitThresholdPct = 85.0;
    private const double SustainedHardPageReadsThreshold = 20.0;
    private const long MaterialProcessPrivateBytes = 256L * 1024 * 1024;

    public static IReadOnlyList<RuleFindingV1> EvaluateAll(DomainEvidenceBundle bundle, StartupRuleThresholds? startupThresholds = null)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        var intent = bundle.Intent ?? UserIntentPreferences.Default;
        var findings = new List<RuleFindingV1>();

        if (bundle.StartupEvidence is not null)
        {
            foreach (var s in bundle.StartupEvidence)
                findings.Add(StartupRuleEvaluator.Evaluate(s, bundle.HistoricalStartupObservations, bundle.NowUtc, startupThresholds));
        }

        if (bundle.StorageSpace is not null)
        {
            foreach (var st in bundle.StorageSpace)
                findings.Add(EvaluateStorageSpace(st, bundle.NowUtc));
        }

        if (bundle.MemoryBackground is not null)
        {
            foreach (var mem in bundle.MemoryBackground)
                findings.Add(EvaluateMemoryBackground(mem, bundle.NowUtc));
        }

        if (bundle.GamingCapture is not null)
        {
            foreach (var gc in bundle.GamingCapture)
                findings.Add(EvaluateGamingCapture(gc, intent, bundle.NowUtc));
        }

        if (bundle.PowerThrottle is not null)
        {
            foreach (var pw in bundle.PowerThrottle)
                findings.Add(EvaluatePowerThrottle(pw, bundle.NowUtc));
        }

        // Deterministic total order: domain, then rule ID, then targetRef.
        return findings
            .OrderBy(f => (int)f.Domain)
            .ThenBy(f => f.RuleId, StringComparer.Ordinal)
            .ThenBy(f => f.TargetRef, StringComparer.Ordinal)
            .ToArray();
    }

    public static RuleFindingV1 EvaluateStorageSpace(StorageSpaceEvidence ev, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(ev);
        if (ev.MediaFailing)
        {
            return new RuleFindingV1(
                RuleStorageSpace, OptimizationDomain.StorageSpace, ev.VolumeTargetRef,
                EvidenceConfidence.Unsupported, false,
                "Storage media health indicates failure; cleanup recommendations are refused to protect data.",
                [ev.EvidenceId], RuleVersion);
        }

        if (nowUtc > ev.ExpiresAtUtc || ev.Quality == EvidenceQuality.Stale)
        {
            return new RuleFindingV1(
                RuleStorageSpace, OptimizationDomain.StorageSpace, ev.VolumeTargetRef,
                EvidenceConfidence.Stale, false,
                "Storage space and regenerable-byte evidence is stale.",
                [ev.EvidenceId], RuleVersion,
                MeasurementRequest: "Re-measure free volume space and enumerated regenerable cache bytes.");
        }

        if (ev.Quality is EvidenceQuality.Unknown or EvidenceQuality.Denied or EvidenceQuality.Unsupported
            || ev.FreePercent is null || ev.EnumeratedRegenerableBytes is null)
        {
            return new RuleFindingV1(
                RuleStorageSpace, OptimizationDomain.StorageSpace, ev.VolumeTargetRef,
                ev.Quality == EvidenceQuality.Unsupported ? EvidenceConfidence.Unsupported : EvidenceConfidence.Unknown,
                false,
                "Free volume space or approved regenerable bytes could not be measured.",
                [ev.EvidenceId], RuleVersion,
                MeasurementRequest: "Measure volume free space and allowlisted regenerable locations.");
        }

        var isLowSpace = ev.FreePercent.Value < StorageLowFreePercent || (ev.FreeBytes.HasValue && ev.FreeBytes.Value < StorageLowFreeBytes);
        var usefulReclaim = ev.EnumeratedRegenerableBytes.Value >= MinUsefulReclaimBytes;

        var facts = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["freePercent"] = ev.FreePercent.Value.ToString("F1", CultureInfo.InvariantCulture),
            ["regenerableBytes"] = ev.EnumeratedRegenerableBytes.Value.ToString(CultureInfo.InvariantCulture),
        };

        if (!isLowSpace)
        {
            return new RuleFindingV1(
                RuleStorageSpace, OptimizationDomain.StorageSpace, ev.VolumeTargetRef,
                EvidenceConfidence.Confirmed, false,
                $"Volume free space ({ev.FreePercent.Value:F1}%) is healthy; no storage cleanup recommended.",
                [ev.EvidenceId], RuleVersion, MeasuredFacts: facts);
        }

        if (!usefulReclaim)
        {
            return new RuleFindingV1(
                RuleStorageSpace, OptimizationDomain.StorageSpace, ev.VolumeTargetRef,
                EvidenceConfidence.Confirmed, false,
                $"Enumerated regenerable bytes ({ev.EnumeratedRegenerableBytes.Value} B) are below the useful reclaim threshold; no cleanup recommended.",
                [ev.EvidenceId], RuleVersion, MeasuredFacts: facts);
        }

        return new RuleFindingV1(
            RuleStorageSpace, OptimizationDomain.StorageSpace, ev.VolumeTargetRef,
            EvidenceConfidence.Confirmed, true,
            $"Low volume free space ({ev.FreePercent.Value:F1}%) with {ev.EnumeratedRegenerableBytes.Value / (1024 * 1024)} MiB of approved regenerable bytes available (requires explicit irreversible consent).",
            [ev.EvidenceId], RuleVersion, MeasuredFacts: facts);
    }

    public static RuleFindingV1 EvaluateMemoryBackground(MemoryBackgroundEvidence ev, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(ev);
        if (ev.ProposesDisablingPaging)
        {
            return new RuleFindingV1(
                RuleMemoryBackground, OptimizationDomain.MemoryBackground, ev.ProcessTargetRef,
                EvidenceConfidence.Unsupported, false,
                "Disabling Windows paging is refused; it degrades stability without relieving commit pressure.",
                [ev.EvidenceId], RuleVersion);
        }

        if (nowUtc > ev.ExpiresAtUtc || ev.Quality == EvidenceQuality.Stale)
        {
            return new RuleFindingV1(
                RuleMemoryBackground, OptimizationDomain.MemoryBackground, ev.ProcessTargetRef,
                EvidenceConfidence.Stale, false,
                "Memory pressure and process sample are stale.",
                [ev.EvidenceId], RuleVersion,
                MeasurementRequest: "Capture fresh commit %, hard page reads/s, and matched process counters.");
        }

        if (ev.Quality is EvidenceQuality.Unknown or EvidenceQuality.Denied or EvidenceQuality.Unsupported
            || !ev.WindowMatched || !ev.IsKnownNonEssential
            || ev.CommitPercent is null || ev.HardPageReadsPerSec is null || ev.ProcessPrivateBytes is null)
        {
            return new RuleFindingV1(
                RuleMemoryBackground, OptimizationDomain.MemoryBackground, ev.ProcessTargetRef,
                EvidenceConfidence.Unknown, false,
                "Matched window commit pressure, paging rate, or non-essential process identity is not established.",
                [ev.EvidenceId], RuleVersion,
                MeasurementRequest: "Observe sustained commit %, hard page reads/s, and matched process private bytes.");
        }

        var facts = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["commitPercent"] = ev.CommitPercent.Value.ToString("F1", CultureInfo.InvariantCulture),
            ["hardPageReadsPerSec"] = ev.HardPageReadsPerSec.Value.ToString("F1", CultureInfo.InvariantCulture),
            ["privateBytes"] = ev.ProcessPrivateBytes.Value.ToString(CultureInfo.InvariantCulture),
        };

        // High allocated RAM alone NEVER triggers a recommendation without persistent commit + hard paging pressure!
        if (ev.CommitPercent.Value < PersistentCommitThresholdPct || ev.HardPageReadsPerSec.Value < SustainedHardPageReadsThreshold)
        {
            return new RuleFindingV1(
                RuleMemoryBackground, OptimizationDomain.MemoryBackground, ev.ProcessTargetRef,
                EvidenceConfidence.Confirmed, false,
                $"No sustained memory paging pressure detected (commit {ev.CommitPercent.Value:F1}%, hard page reads {ev.HardPageReadsPerSec.Value:F1}/s); high allocated RAM alone does not warrant changes.",
                [ev.EvidenceId], RuleVersion, MeasuredFacts: facts);
        }

        if (ev.ProcessPrivateBytes.Value < MaterialProcessPrivateBytes)
        {
            return new RuleFindingV1(
                RuleMemoryBackground, OptimizationDomain.MemoryBackground, ev.ProcessTargetRef,
                EvidenceConfidence.Confirmed, false,
                "Background process footprint is below material contribution threshold.",
                [ev.EvidenceId], RuleVersion, MeasuredFacts: facts);
        }

        return new RuleFindingV1(
            RuleMemoryBackground, OptimizationDomain.MemoryBackground, ev.ProcessTargetRef,
            EvidenceConfidence.Confirmed, true,
            $"Sustained commit pressure ({ev.CommitPercent.Value:F1}%) and hard page reads ({ev.HardPageReadsPerSec.Value:F1}/s) with non-essential background process using {ev.ProcessPrivateBytes.Value / (1024 * 1024)} MiB.",
            [ev.EvidenceId], RuleVersion, MeasuredFacts: facts);
    }

    public static RuleFindingV1 EvaluateGamingCapture(GamingCaptureEvidence ev, UserIntentPreferences intent, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(ev);
        if (intent.UsesScreenRecordingOrStreaming)
        {
            return new RuleFindingV1(
                RuleGamingCapture, OptimizationDomain.GamingCapture, ev.CaptureTargetRef,
                EvidenceConfidence.Confirmed, false,
                "User requires screen recording or streaming; capture preferences are preserved.",
                [ev.EvidenceId], RuleVersion);
        }

        if (nowUtc > ev.ExpiresAtUtc || ev.Quality == EvidenceQuality.Stale)
        {
            return new RuleFindingV1(
                RuleGamingCapture, OptimizationDomain.GamingCapture, ev.CaptureTargetRef,
                EvidenceConfidence.Stale, false,
                "Gaming capture observation is stale.",
                [ev.EvidenceId], RuleVersion,
                MeasurementRequest: "Measure capture subsystem impact during an active gaming workload.");
        }

        if (ev.Quality is EvidenceQuality.Unknown or EvidenceQuality.Denied or EvidenceQuality.Unsupported || !ev.WindowMatched)
        {
            return new RuleFindingV1(
                RuleGamingCapture, OptimizationDomain.GamingCapture, ev.CaptureTargetRef,
                EvidenceConfidence.Unknown, false,
                "Weak or unmatched gaming capture attribution; measure before recommending changes.",
                [ev.EvidenceId], RuleVersion,
                MeasurementRequest: "Run a matched gaming workload observation to confirm capture subsystem overhead.");
        }

        if (!ev.CaptureSubsystemActive || !ev.RelevantGpuOrFrameBottleneckObserved)
        {
            return new RuleFindingV1(
                RuleGamingCapture, OptimizationDomain.GamingCapture, ev.CaptureTargetRef,
                EvidenceConfidence.Confirmed, false,
                "Capture subsystem is not actively contending with a measured gaming bottleneck.",
                [ev.EvidenceId], RuleVersion);
        }

        if (!intent.PrioritizeGaming)
        {
            return new RuleFindingV1(
                RuleGamingCapture, OptimizationDomain.GamingCapture, ev.CaptureTargetRef,
                EvidenceConfidence.Confirmed, false,
                "Gaming objective is not enabled in user intent preferences.",
                [ev.EvidenceId], RuleVersion);
        }

        return new RuleFindingV1(
            RuleGamingCapture, OptimizationDomain.GamingCapture, ev.CaptureTargetRef,
            EvidenceConfidence.Confirmed, true,
            "Active capture subsystem overhead confirmed during a gaming bottleneck with no recording/streaming requirement.",
            [ev.EvidenceId], RuleVersion);
    }

    public static RuleFindingV1 EvaluatePowerThrottle(PowerThrottleEvidence ev, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(ev);
        if (ev.ProposesGlobalBruteForceCpuTuning)
        {
            return new RuleFindingV1(
                RulePowerThrottle, OptimizationDomain.PowerThrottle, ev.PowerTargetRef,
                EvidenceConfidence.Unsupported, false,
                "Global brute-force CPU tuning is refused; use documented workload-correlated power settings only.",
                [ev.EvidenceId], RuleVersion);
        }

        if (ev.ThermalThrottlingDetected)
        {
            return new RuleFindingV1(
                RulePowerThrottle, OptimizationDomain.PowerThrottle, ev.PowerTargetRef,
                EvidenceConfidence.Confirmed, false,
                "Thermal throttling is present; address cooling/thermal limits rather than raising power targets.",
                [ev.EvidenceId], RuleVersion);
        }

        if (!ev.PlatformPowerPolicySupported)
        {
            return new RuleFindingV1(
                RulePowerThrottle, OptimizationDomain.PowerThrottle, ev.PowerTargetRef,
                EvidenceConfidence.Unsupported, false,
                "Documented Windows power policy mechanism is not supported on this platform/firmware.",
                [ev.EvidenceId], RuleVersion);
        }

        if (nowUtc > ev.ExpiresAtUtc || ev.Quality == EvidenceQuality.Stale)
        {
            return new RuleFindingV1(
                RulePowerThrottle, OptimizationDomain.PowerThrottle, ev.PowerTargetRef,
                EvidenceConfidence.Stale, false,
                "Power/thermal observation is stale.",
                [ev.EvidenceId], RuleVersion,
                MeasurementRequest: "Re-measure AC/DC power state and thermal headroom under workload.");
        }

        if (ev.Quality is EvidenceQuality.Unknown or EvidenceQuality.Denied or EvidenceQuality.Unsupported
            || !ev.WorkloadCorrelated || !ev.ThermalHeadroomConfirmed || ev.OnAcPower is null)
        {
            return new RuleFindingV1(
                RulePowerThrottle, OptimizationDomain.PowerThrottle, ev.PowerTargetRef,
                EvidenceConfidence.Unknown, false,
                "Workload correlation, AC/DC state, or thermal headroom is not established.",
                [ev.EvidenceId], RuleVersion,
                MeasurementRequest: "Observe AC/DC state and thermal headroom during target workload.");
        }

        return new RuleFindingV1(
            RulePowerThrottle, OptimizationDomain.PowerThrottle, ev.PowerTargetRef,
            EvidenceConfidence.Confirmed, true,
            $"Documented power adjustment supported on {(ev.OnAcPower.Value ? "AC" : "battery")} with confirmed thermal headroom and workload correlation.",
            [ev.EvidenceId], RuleVersion);
    }
}
