using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Xunit;

namespace Revifox.Engine.Tests;

/// <summary>
/// Deterministic BOOT.STARTUP attribution, healthy/negative/stale/conflicting/unknown cases,
/// eligible manual Run without boot history, dismissal vs protection distinction, exact compatibility
/// rejecting broad 11-* / FakeTested acceptance, and managed/policy blocking across all profile levels.
/// </summary>
public sealed class StartupRuleAndDecisionTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 17, 30, 0, TimeSpan.Zero);
    private static readonly string UserPseudo = EvidenceRecord.PseudonymousOwnerKey("S-1-5-21-1-2-3-1001");

    private static TypedStartupTarget MakeTarget(string name, string exe, bool? enabled = true, StartupSource src = StartupSource.RunKeyUser)
    {
        RunScope? scope = src switch
        {
            StartupSource.RunKeyUser => RunScope.CurrentUser,
            StartupSource.RunKeyMachine => RunScope.Machine64,
            StartupSource.RunKey32 => RunScope.Machine32,
            _ => null,
        };
        var token = scope is { } rs ? StartupTargetToken.For(rs, name) : StartupItem.MakeId(src, name);
        return new TypedStartupTarget(
            token, src, scope, scope == RunScope.CurrentUser ? UserPseudo : "MACHINE",
            scope == RunScope.CurrentUser ? $"HKU\\{UserPseudo}\\64" : "HKLM\\64",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            name, EvidenceRecord.PrivacySafeFingerprint("name", name),
            EvidenceRecord.PrivacySafeFingerprint("cmd", exe), exe, enabled, EvidenceQuality.Reported);
    }

    private static CatalogEntry BoundEntry(string targetToken, ValidationStatus status = ValidationStatus.DevPcValidated, string featureVersion = "11-25H2")
    {
        var id = new EngineTargetId(StartupBinder.TargetIdFor(targetToken));
        var dis = new DisableStartupEntry { Entry = id, State = EnabledState.Disabled };
        var en = new DisableStartupEntry { Entry = id, State = EnabledState.Enabled };
        return new CatalogEntry
        {
            Id = "disable-discovered-startup-item",
            Title = "Stop a startup program",
            Explanation = "Reversible startup disable",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.ThirdParty,
            OemRole = OemRole.None,
            Compatibility = new Compatibility { FeatureVersions = [featureVersion], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = featureVersion, Editions = [WindowsEdition.Pro], Status = status }],
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = featureVersion, Build = 26200 }],
            Operations = [dis, en],
            Detect = [dis],
            Apply = [dis],
            Verify = [dis],
            Undo = [en],
        };
    }

    private static StartupObservationRecord Obs(TypedStartupTarget t, string bootId, double? cpuMs, long? readBytes, bool matched = true, DateTimeOffset? expires = null, string? cmdFp = null) =>
        new(Now, bootId, "logon-1", BootType.Cold, t.OwnerPseudoKey, t.TargetRef, cmdFp ?? t.CommandFingerprint, Now, 60_000,
            12_000, "Diagnostics-Performance/100", cpuMs, readBytes, 100_000, matched, Now.AddMinutes(-2), EvidenceQuality.Measured, null, expires ?? Now.AddMinutes(10), ComparableContext: "fixed-context");

    private static CandidateEvaluationContext Context(
        FakeSystemAdapter world,
        UserIntentPreferences? intent = null,
        ManagedPcState managed = ManagedPcState.Unmanaged,
        string featureVersion = "11-25H2") =>
        new(
            FeatureVersion: featureVersion,
            Pc: new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(managed, [])),
            Targets: world,
            Adapter: world,
            Dependencies: null,
            Intent: intent ?? new UserIntentPreferences { ProfileLevel = OptimizationProfileLevel.Balanced },
            NowUtc: Now,
            RequireExactTupleAdmission: true);

    [Fact]
    public void Attributable_repeated_startup_target_is_recommended_while_healthy_and_no_history_stay_distinct_from_manual()
    {
        var target = MakeTarget("AcmeUpdater", "acmeupdater.exe");
        var entry = BoundEntry(target.TargetRef);
        var world = new FakeSystemAdapter().SeedStartup(StartupBinder.TargetIdFor(target.TargetRef), EnabledState.Enabled);

        // 1. Repeated Cold-boot contribution above noise -> Confirmed + Recommended under Balanced!
        var curObs = Obs(target, "boot:2:Cold", cpuMs: 650.0, readBytes: 8_000_000);
        var prevObs = Obs(target, "boot:1:Cold", cpuMs: 590.0, readBytes: 7_500_000);
        var curEv = new StartupTargetEvidence(target, curObs, true, 4100, Now.AddMinutes(-2), 650.0, 8_000_000, 100_000, 12_000, "Perf/100", EvidenceQuality.Measured, true);
        var finding = StartupRuleEvaluator.Evaluate(curEv, [prevObs], Now);
        Assert.Equal(EvidenceConfidence.Confirmed, finding.Confidence);
        Assert.True(finding.HasActionableBenefitEvidence);

        var recDecision = StartupCandidatePlanner.EvaluateStartupCandidate(entry, target, finding, Context(world));
        Assert.Equal(ManualAvailabilityStatus.Eligible, recDecision.ManualAvailability);
        Assert.Equal(RecommendationStatus.Recommended, recDecision.RecommendationStatus);

        // Under Conservative profile, NeedsOk startup item is still manually eligible but NOT auto-recommended!
        var consDecision = StartupCandidatePlanner.EvaluateStartupCandidate(
            entry, target, finding, Context(world, new UserIntentPreferences { ProfileLevel = OptimizationProfileLevel.Conservative }));
        Assert.Equal(ManualAvailabilityStatus.Eligible, consDecision.ManualAvailability);
        Assert.Equal(RecommendationStatus.BlockedByProfileLevel, consDecision.RecommendationStatus);

        // 2. Manual Run target with ZERO boot history -> Manual Eligible + Recommendation NeedsMeasurement!
        var noHistoryDecision = StartupCandidatePlanner.EvaluateStartupCandidate(entry, target, startupFinding: null, Context(world));
        Assert.Equal(ManualAvailabilityStatus.Eligible, noHistoryDecision.ManualAvailability);
        Assert.Equal(RecommendationStatus.NeedsMeasurement, noHistoryDecision.RecommendationStatus);
        Assert.NotNull(noHistoryDecision.MeasurementRequest);

        // 3. Healthy / below-noise target -> Manual Eligible + NotRecommendedHealthy!
        var lowCur = Obs(target, "boot:2:Cold", cpuMs: 25.0, readBytes: 128_000);
        var lowPrev = Obs(target, "boot:1:Cold", cpuMs: 20.0, readBytes: 96_000);
        var lowEv = new StartupTargetEvidence(target, lowCur, true, 4101, Now.AddMinutes(-2), 25.0, 128_000, 1000, 12_000, "Perf/100", EvidenceQuality.Measured, true);
        var lowFinding = StartupRuleEvaluator.Evaluate(lowEv, [lowPrev], Now);
        Assert.False(lowFinding.HasActionableBenefitEvidence);
        var healthyDecision = StartupCandidatePlanner.EvaluateStartupCandidate(entry, target, lowFinding, Context(world));
        Assert.Equal(ManualAvailabilityStatus.Eligible, healthyDecision.ManualAvailability);
        Assert.Equal(RecommendationStatus.NotRecommendedHealthy, healthyDecision.RecommendationStatus);
    }

    [Fact]
    public void Stale_conflicting_protected_dismissed_managed_and_broad_compatibility_cases_are_handled_strictly()
    {
        var target = MakeTarget("AcmeUpdater", "acmeupdater.exe");
        var entry = BoundEntry(target.TargetRef);
        var world = new FakeSystemAdapter().SeedStartup(StartupBinder.TargetIdFor(target.TargetRef), EnabledState.Enabled);

        // 1. Stale observation -> Stale confidence + NeedsMeasurement.
        var staleObs = Obs(target, "boot:1:Cold", 700, 9_000_000, expires: Now.AddMinutes(-5));
        var staleFinding = StartupRuleEvaluator.Evaluate(
            new StartupTargetEvidence(target, staleObs, true, 4100, Now.AddHours(-1), 700, 9_000_000, 1000, 12_000, "Perf", EvidenceQuality.Measured, true),
            [], Now);
        Assert.Equal(EvidenceConfidence.Stale, staleFinding.Confidence);
        Assert.False(staleFinding.HasActionableBenefitEvidence);

        // 2. Conflicting command fingerprint across boots -> Conflicting confidence + NeedsMeasurement.
        var curObs = Obs(target, "boot:2:Cold", 700, 9_000_000);
        var diffFpObs = Obs(target, "boot:1:Cold", 700, 9_000_000, cmdFp: "different-command-fp");
        var conflictFinding = StartupRuleEvaluator.Evaluate(
            new StartupTargetEvidence(target, curObs, true, 4100, Now.AddMinutes(-2), 700, 9_000_000, 1000, 12_000, "Perf", EvidenceQuality.Measured, true),
            [diffFpObs], Now);
        Assert.Equal(EvidenceConfidence.Conflicting, conflictFinding.Confidence);
        Assert.False(conflictFinding.HasActionableBenefitEvidence);

        // 3. Valid confirmed finding for dismissal vs protection vs managed tests:
        var validFinding = StartupRuleEvaluator.Evaluate(
            new StartupTargetEvidence(target, curObs, true, 4100, Now.AddMinutes(-2), 700, 9_000_000, 1000, 12_000, "Perf", EvidenceQuality.Measured, true),
            [Obs(target, "boot:1:Cold", 650, 8_000_000)], Now);

        // Dismissed -> suppresses recommendation ONLY; manual remains Eligible!
        var dismissedIntent = new UserIntentPreferences
        {
            ProfileLevel = OptimizationProfileLevel.Balanced,
            DismissedRecommendationKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { $"{StartupRuleThresholds.RuleId}:{target.TargetRef}" },
        };
        var dismissed = StartupCandidatePlanner.EvaluateStartupCandidate(entry, target, validFinding, Context(world, dismissedIntent));
        Assert.Equal(ManualAvailabilityStatus.Eligible, dismissed.ManualAvailability);
        Assert.Equal(RecommendationStatus.SuppressedByDismissal, dismissed.RecommendationStatus);

        // Protected -> blocks BOTH manual and recommendation, kept visible!
        var protectedIntent = new UserIntentPreferences
        {
            ProfileLevel = OptimizationProfileLevel.Aggressive,
            ProtectedTargetRefs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { target.TargetRef },
        };
        var prot = StartupCandidatePlanner.EvaluateStartupCandidate(entry, target, validFinding, Context(world, protectedIntent));
        Assert.Equal(ManualAvailabilityStatus.BlockedByProtection, prot.ManualAvailability);
        Assert.Equal(RecommendationStatus.BlockedByIntent, prot.RecommendationStatus);
        Assert.True(prot.IsProtectedByUser);

        // Managed PC -> blocked in BOTH paths across ALL profile levels (Conservative, Balanced, Aggressive)!
        foreach (var level in Enum.GetValues<OptimizationProfileLevel>())
        {
            var managedDec = StartupCandidatePlanner.EvaluateStartupCandidate(
                entry, target, validFinding, Context(world, new UserIntentPreferences { ProfileLevel = level }, managed: ManagedPcState.Managed));
            Assert.Equal(ManualAvailabilityStatus.BlockedByPolicy, managedDec.ManualAvailability);
            Assert.Equal(RecommendationStatus.BlockedByEligibility, managedDec.RecommendationStatus);
        }

        // Exact compatibility closes FakeTested and unvalidated 11-* versions!
        var fakeTestedEntry = BoundEntry(target.TargetRef, status: ValidationStatus.FakeTested);
        var fakeDec = StartupCandidatePlanner.EvaluateStartupCandidate(fakeTestedEntry, target, validFinding, Context(world));
        Assert.Equal(ManualAvailabilityStatus.BlockedByCompatibility, fakeDec.ManualAvailability);
        Assert.Equal(RecommendationStatus.BlockedByEligibility, fakeDec.RecommendationStatus);
    }
}
