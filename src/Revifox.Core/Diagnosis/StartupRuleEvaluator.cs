using System.Globalization;

namespace Revifox.Core;

/// <summary>Thresholds for deterministic <c>BOOT.STARTUP</c> attribution (no invented gains).</summary>
public sealed record StartupRuleThresholds
{
    public const string RuleId = "BOOT.STARTUP";
    public const string RuleVersion = "rule-01s/1.1.0";

    /// <summary>Minimum repeated valid boot observations required to confirm repeatable startup contribution.</summary>
    public int MinRepeatedObservations { get; init; } = 2;

    /// <summary>Minimum median post-logon CPU-ms above local noise floor.</summary>
    public double MinCpuMsAboveNoise { get; init; } = 250.0;

    /// <summary>Minimum median post-logon read bytes above local noise floor (alternative measurable I/O overlap).</summary>
    public long MinReadBytesAboveNoise { get; init; } = 4L * 1024 * 1024;

    /// <summary>Maximum age of historical Cold-boot observations eligible for repeatability corroboration.</summary>
    public TimeSpan MaxHistoryAge { get; init; } = TimeSpan.FromDays(30);

    /// <summary>Before/after validation contract: 3 comparable boots per condition (Comparison.MinSamples).</summary>
    public int MinComparableBootsForPhase4Validation { get; init; } = Comparison.MinSamples;

    /// <summary>Practical boot-time improvement threshold in milliseconds, used for validation.</summary>
    public double MinPracticalBootBenefitMs { get; init; } = 1_500.0;
}

/// <summary>
/// Deterministic <c>BOOT.STARTUP</c> rule evaluator.
/// Consumes <see cref="StartupTargetEvidence"/> and optional historical <see cref="StartupObservationRecord"/>s.
/// Requires a stable owned Run target, fresh Cold-boot evidence, repeated measurable contribution above noise,
/// and zero conflicting/ambiguous/protected signals. Never recommends solely because a startup item exists
/// or because total boot time was slow without target-specific attribution.
/// </summary>
public static class StartupRuleEvaluator
{
    public static StartupTargetEvidence? FindCurrentObservation(TypedStartupTarget target, BootLogonIdentity context,
        IReadOnlyList<StartupObservationRecord> observations, DateTimeOffset now)
    {
        if (!context.HasTrustworthyBootAndLogon || (target.RunScope == RunScope.CurrentUser && target.OwnerPseudoKey != context.OwnerPseudoKey))
            return null;
        var current = observations.LastOrDefault(o => o.BootId == context.BootId && o.LogonSessionId == context.LogonSessionId
            && o.TargetRef == target.TargetRef && o.OwnerPseudoKey == target.OwnerPseudoKey && o.CommandFingerprint == target.CommandFingerprint
            && o.ObservedAtUtc <= now && o.ExpiresAtUtc > now && o.Reason is null && IsComparable(o));
        return current is null ? null : new StartupTargetEvidence(target, current, current.LaunchMatched,
            null, current.ProcessCreationUtc, current.CpuMs, current.ReadBytes, current.WriteBytes, current.ReadinessMs,
            current.ReadinessSource, current.Quality, EligibleForRecommendation: true);
    }

    public static RuleFindingV1 Evaluate(
        StartupTargetEvidence currentEvidence,
        IReadOnlyList<StartupObservationRecord>? historicalObservations,
        DateTimeOffset nowUtc,
        StartupRuleThresholds? thresholds = null)
    {
        ArgumentNullException.ThrowIfNull(currentEvidence);
        var cfg = thresholds ?? new StartupRuleThresholds();
        var target = currentEvidence.Target;
        var obs = currentEvidence.Observation;
        var evIds = new List<string> { $"obs:{obs.BootId}:{target.TargetRef}" };

        // 1. Only stable native Run-key targets have exact reversible StartupApproved support in the startup slice.
        if (target.RunScope is null)
            return Emit(EvidenceConfidence.Unsupported, false, $"Startup source '{target.Source}' is outside the exact Run-key startup rule scope.");

        // 2. Already disabled -> no problem, no recommendation.
        if (target.ApprovalEnabled == false)
            return Emit(EvidenceConfidence.Confirmed, false, "Startup item is already disabled.");

        // missing owner, command fingerprint, or valid boot identity must fail closed as Unknown.
        if (string.IsNullOrWhiteSpace(target.OwnerPseudoKey) || string.Equals(target.OwnerPseudoKey, "UNKNOWN", StringComparison.OrdinalIgnoreCase))
            return Emit(EvidenceConfidence.Unknown, false, "Startup target ownership could not be established.", "Collect owner-bound startup discovery before recommending.");
        if (string.IsNullOrWhiteSpace(target.CommandFingerprint))
            return Emit(EvidenceConfidence.Unknown, false, "Startup target command fingerprint is missing; cannot verify target identity across boots.", "Capture command fingerprint during startup discovery.");
        if (string.IsNullOrWhiteSpace(obs.BootId) || string.Equals(obs.BootId, "boot:unknown", StringComparison.OrdinalIgnoreCase))
            return Emit(EvidenceConfidence.Unknown, false, "Boot identity is unknown; cannot correlate startup observations.", "Collect verified Cold-boot identity.");

        // 3. Stale evidence -> request fresh measurement.
        if (obs.ExpiresAtUtc.HasValue && nowUtc > obs.ExpiresAtUtc.Value)
            return Emit(EvidenceConfidence.Stale, false, "Startup launch evidence is stale and must be re-measured after a clean Cold boot.", "Capture fresh post-logon startup CPU/I/O counters on a Cold boot.");

        // 4. Denied / unknown / non-eligible attribution -> never guess from total boot time!
        if (currentEvidence.Quality is EvidenceQuality.Denied or EvidenceQuality.Unknown or EvidenceQuality.Unsupported)
        {
            var conf = currentEvidence.Quality == EvidenceQuality.Unsupported ? EvidenceConfidence.Unsupported : EvidenceConfidence.Unknown;
            return Emit(conf, false, $"Target attribution is not established ({currentEvidence.BlockReason ?? currentEvidence.Quality.ToString()}).", "Collect unblocked Cold-boot launch attribution for this startup target.");
        }

        if (!IsComparable(obs) || obs.TargetRef != target.TargetRef || obs.OwnerPseudoKey != target.OwnerPseudoKey
            || obs.CommandFingerprint != target.CommandFingerprint || obs.ObservedAtUtc > nowUtc
            || !obs.ExpiresAtUtc.HasValue || obs.Reason is not null)
            return Emit(EvidenceConfidence.Unknown, false, "Bounded launch attribution and comparable readiness conditions are required.");

        // 5. Healthy / unlaunched target in the post-logon window -> zero recommendation.
        if (!currentEvidence.LaunchMatched || !currentEvidence.EligibleForRecommendation)
        {
            return Emit(
                EvidenceConfidence.Confirmed,
                false,
                currentEvidence.LaunchMatched
                    ? $"Observed launch is not eligible for recommendation ({currentEvidence.BlockReason ?? "ineligible"})."
                    : "Target did not launch during the measured post-logon window; no startup benefit established.");
        }

        // 6. Combine current observation with matching historical Cold-boot observations for the exact same target & owner & command fingerprint.
        // Reject stale history, duplicate boot IDs, missing command fingerprints, and unmatched window/condition rows.
        var matchingValid = new List<StartupObservationRecord> { obs };
        var seenBootIds = new HashSet<string>(StringComparer.Ordinal) { obs.BootId };
        var hasConflict = false;
        if (historicalObservations is not null)
        {
            foreach (var h in historicalObservations)
            {
                if (!string.Equals(h.TargetRef, target.TargetRef, StringComparison.Ordinal)) continue;
                if (!string.Equals(h.OwnerPseudoKey, target.OwnerPseudoKey, StringComparison.Ordinal)) continue;
                if (string.IsNullOrWhiteSpace(h.BootId) || string.Equals(h.BootId, "boot:unknown", StringComparison.OrdinalIgnoreCase)) continue;
                if (h.BootType != BootType.Cold || h.Quality != EvidenceQuality.Measured) continue;
                if (!string.IsNullOrWhiteSpace(h.Reason)) continue; // unmatched condition / servicing / blocked historical observation
                if (!IsComparable(h) || h.ComparableContext != obs.ComparableContext || h.ReadinessSource != obs.ReadinessSource) continue;
                if (h.WindowMs != obs.WindowMs) continue; // unmatched post-logon observation window
                if (h.ObservedAtUtc > nowUtc.AddMinutes(5) || (nowUtc - h.ObservedAtUtc) > cfg.MaxHistoryAge) continue; // stale or future historical observation
                if (string.IsNullOrWhiteSpace(h.CommandFingerprint)) continue; // missing command fingerprint cannot prove same executable

                // Command fingerprint changed between boots -> conflicting observations!
                if (!string.Equals(h.CommandFingerprint, target.CommandFingerprint, StringComparison.Ordinal))
                {
                    hasConflict = true;
                    continue;
                }

                // Reject duplicate boot identities so one boot can never be counted twice!
                if (!seenBootIds.Add(h.BootId)) continue;

                if (h.LaunchMatched && h.CpuMs.HasValue && double.IsFinite(h.CpuMs.Value) && h.CpuMs.Value >= 0)
                {
                    matchingValid.Add(h);
                    evIds.Add($"obs:{h.BootId}:{target.TargetRef}");
                }
            }
        }

        if (hasConflict)
            return Emit(EvidenceConfidence.Conflicting, false, "Startup target command fingerprint changed across observed boots; observations conflict.", "Re-measure after confirming the updated startup target across Cold boots.");

        var cpuValues = matchingValid.Where(x => x.CpuMs.HasValue).Select(x => x.CpuMs!.Value).ToList();
        var readValues = matchingValid.Where(x => x.ReadBytes.HasValue).Select(x => (double)x.ReadBytes!.Value).ToList();
        var medianCpu = Stats.Median(cpuValues) ?? 0.0;
        var medianRead = Stats.Median(readValues) ?? 0.0;
        var facts = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["observations"] = matchingValid.Count.ToString(CultureInfo.InvariantCulture),
            ["medianCpuMs"] = medianCpu.ToString("F1", CultureInfo.InvariantCulture),
            ["medianReadBytes"] = ((long)medianRead).ToString(CultureInfo.InvariantCulture),
            ["minComparableBootsForValidation"] = cfg.MinComparableBootsForPhase4Validation.ToString(CultureInfo.InvariantCulture),
            ["practicalBenefitThresholdMs"] = cfg.MinPracticalBootBenefitMs.ToString("F0", CultureInfo.InvariantCulture),
        };

        if (matchingValid.Count < Math.Max(1, cfg.MinRepeatedObservations))
            return Emit(EvidenceConfidence.Unknown, false,
                $"Only {matchingValid.Count} valid Cold-boot observation(s) recorded; {cfg.MinRepeatedObservations} required to confirm repeatability above noise.",
                $"Observe {cfg.MinRepeatedObservations - matchingValid.Count} additional Cold boot(s) before recommending.",
                facts);

        var exceedsNoise = medianCpu >= cfg.MinCpuMsAboveNoise || medianRead >= cfg.MinReadBytesAboveNoise;
        if (!exceedsNoise)
            return Emit(EvidenceConfidence.Confirmed, false,
                $"Observed startup cost ({medianCpu:F1} ms CPU, {(long)medianRead} read bytes) is within local noise; no change recommended.",
                null,
                facts);

        return Emit(EvidenceConfidence.Confirmed, true,
            $"Repeated post-logon startup contribution confirmed across {matchingValid.Count} Cold boots ({medianCpu:F1} ms median CPU, {(long)medianRead} bytes median read).",
            null,
            facts);

        RuleFindingV1 Emit(
            EvidenceConfidence confidence,
            bool actionable,
            string explanation,
            string? measReq = null,
            IReadOnlyDictionary<string, string>? measuredFacts = null) =>
            new(
                StartupRuleThresholds.RuleId,
                OptimizationDomain.BootStartup,
                target.TargetRef,
                confidence,
                actionable,
                explanation,
                evIds,
                StartupRuleThresholds.RuleVersion,
                measReq,
                measuredFacts,
                OwnerPseudoKey: target.OwnerPseudoKey,
                CommandFingerprint: target.CommandFingerprint,
                OperationTargetId: target.RunScope is { } scope
                    ? StartupTargetToken.BoundTargetId(StartupTargetToken.For(scope, target.DisplayName)) : null);
    }

    private static bool IsComparable(StartupObservationRecord observation) =>
        observation.BootType == BootType.Cold && observation.Quality == EvidenceQuality.Measured
        && observation.LaunchMatched && !string.IsNullOrWhiteSpace(observation.LogonSessionId)
        && observation.ProcessCreationUtc.HasValue && !string.IsNullOrWhiteSpace(observation.ComparableContext)
        && observation.ReadinessMs is > 0 && double.IsFinite(observation.ReadinessMs.Value)
        && !string.IsNullOrWhiteSpace(observation.ReadinessSource)
        && observation.CpuMs is >= 0 && double.IsFinite(observation.CpuMs.Value)
        && observation.ReadBytes is >= 0 && observation.WriteBytes is >= 0;
}
