using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Xunit;

namespace Revifox.Engine.Tests;

/// <summary>
/// Exact finding-to-target/operation/owner/command/domain/rule binding,
/// rejection of unrelated-target evidence, bounded CPU/I/O counter deltas, rejection of stale/duplicate-boot/
/// missing-fingerprint/unmatched-condition history, and preservation of 3-boot validation constants.
/// </summary>
public sealed class AttributionAndBindingTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 18, 0, 0, TimeSpan.Zero);
    private const string Fv = "11-25H2";
    private const string OwnerA = "USER:aaaa1111bbbb2222";
    private const string OwnerB = "USER:cccc3333dddd4444";

    private static CatalogEntry BoundStartupEntry(string boundTargetId, string entryId = "disable-startup")
    {
        var op = new DisableStartupEntry { Entry = new EngineTargetId(boundTargetId), State = EnabledState.Disabled };
        var undo = new DisableStartupEntry { Entry = new EngineTargetId(boundTargetId), State = EnabledState.Enabled };
        return new CatalogEntry
        {
            Id = entryId, Title = "Disable startup", Explanation = "Startup",
            Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.ThirdParty, OemRole = OemRole.None,
            Compatibility = new Compatibility { FeatureVersions = [Fv], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = Fv, Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
            DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = Fv, Build = 26200 }],
            Operations = [op, undo], Detect = [op], Apply = [op], Verify = [op], Undo = [undo],
        };
    }

    [Fact]
    public void Rejects_unrelated_target_wrong_owner_wrong_command_wrong_rule_and_unbound_catalog_operation()
    {
        var tokenA = StartupTargetToken.For(RunScope.CurrentUser, "AppA");
        var boundIdA = StartupBinder.TargetIdFor(tokenA);
        var tokenB = StartupTargetToken.For(RunScope.CurrentUser, "AppB");
        var boundIdB = StartupBinder.TargetIdFor(tokenB);

        var targetA = new TypedStartupTarget(
            TargetRef: tokenA, Source: StartupSource.RunKeyUser, RunScope: RunScope.CurrentUser,
            OwnerPseudoKey: OwnerA, HiveAndView: "HKCU\\64", SubKeyOrFolder: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            DisplayName: "AppA", NameFingerprint: "nf-a", CommandFingerprint: "cmd-fp-A",
            ExecutableFileName: "appa.exe", ApprovalEnabled: true, Quality: EvidenceQuality.Reported);
        var entryA = BoundStartupEntry(boundIdA);
        var entryB = BoundStartupEntry(boundIdB);

        var world = new FakeSystemAdapter()
            .Put(OperationKind.DisableStartupEntry, boundIdA, "enabled:Enabled", "policy:none")
            .Put(OperationKind.DisableStartupEntry, boundIdB, "enabled:Enabled", "policy:none");

        var ctx = new CandidateEvaluationContext(
            Fv,
            new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
            world, world, null,
            new UserIntentPreferences { ProfileLevel = OptimizationProfileLevel.Balanced },
            Now);

        // 1) Catalog entry bound to AppB cannot evaluate AppA -> Unsupported!
        var unboundOp = StartupCandidatePlanner.EvaluateStartupCandidate(entryB, targetA, null, ctx);
        Assert.Equal(ManualAvailabilityStatus.Unsupported, unboundOp.ManualAvailability);
        Assert.Equal(RecommendationStatus.BlockedByEligibility, unboundOp.RecommendationStatus);

        // 2) Finding for AppB passed to AppA -> rejected (NeedsMeasurement, NEVER Recommended)!
        var findingForB = new RuleFindingV1(StartupRuleThresholds.RuleId, OptimizationDomain.BootStartup, tokenB, EvidenceConfidence.Confirmed, true, "AppB heavy", ["ev-b"], "1.0", OwnerPseudoKey: OwnerA, CommandFingerprint: "cmd-fp-A");
        var unrelatedTarget = StartupCandidatePlanner.EvaluateStartupCandidate(entryA, targetA, findingForB, ctx);
        Assert.Equal(ManualAvailabilityStatus.Eligible, unrelatedTarget.ManualAvailability);
        Assert.Equal(RecommendationStatus.NeedsMeasurement, unrelatedTarget.RecommendationStatus);

        // 3) Finding with wrong owner or wrong command fingerprint -> rejected!
        var wrongOwner = new RuleFindingV1(StartupRuleThresholds.RuleId, OptimizationDomain.BootStartup, tokenA, EvidenceConfidence.Confirmed, true, "heavy", ["ev-a"], "1.0", OwnerPseudoKey: OwnerB, CommandFingerprint: "cmd-fp-A");
        Assert.Equal(RecommendationStatus.NeedsMeasurement, StartupCandidatePlanner.EvaluateStartupCandidate(entryA, targetA, wrongOwner, ctx).RecommendationStatus);

        var wrongCmd = new RuleFindingV1(StartupRuleThresholds.RuleId, OptimizationDomain.BootStartup, tokenA, EvidenceConfidence.Confirmed, true, "heavy", ["ev-a"], "1.0", OwnerPseudoKey: OwnerA, CommandFingerprint: "cmd-fp-OTHER");
        Assert.Equal(RecommendationStatus.NeedsMeasurement, StartupCandidatePlanner.EvaluateStartupCandidate(entryA, targetA, wrongCmd, ctx).RecommendationStatus);

        // 4) OptimizationDecisionEngine rejects cross-domain, wrong-rule, and unrelated-target findings!
        var wrongRule = new RuleFindingV1("STORAGE.SPACE", OptimizationDomain.BootStartup, tokenA, EvidenceConfidence.Confirmed, true, "wrong rule", ["ev-x"], "1.0");
        var plan = OptimizationDecisionEngine.Evaluate(
            [new CandidateInput(entryA, OptimizationDomain.BootStartup, tokenA, Finding: wrongRule, ExpectedOwnerPseudoKey: OwnerA, ExpectedCommandFingerprint: "cmd-fp-A")],
            ctx);
        Assert.Empty(plan.RecommendedDecisions);
        Assert.Equal(RecommendationStatus.NeedsMeasurement, Assert.Single(plan.AllDecisions).RecommendationStatus);

        var exact = wrongOwner with { OwnerPseudoKey = OwnerA, OperationTargetId = boundIdA };
        var exactPlan = OptimizationDecisionEngine.Evaluate(
            [new CandidateInput(entryA, OptimizationDomain.BootStartup, tokenA, exact, LiveStartupTarget: targetA)], ctx);
        Assert.Single(exactPlan.RecommendedDecisions);
        foreach (var missing in new[]
        {
            exact with { OwnerPseudoKey = null },
            exact with { CommandFingerprint = null },
            exact with { OperationTargetId = null },
            exact with { OperationTargetId = boundIdB },
        })
        {
            var decision = StartupCandidatePlanner.EvaluateStartupCandidate(entryA, targetA, missing, ctx);
            Assert.Equal(RecommendationStatus.NeedsMeasurement, decision.RecommendationStatus);
            var rejected = OptimizationDecisionEngine.Evaluate(
                [new CandidateInput(entryA, OptimizationDomain.BootStartup, tokenA, missing, LiveStartupTarget: targetA)], ctx);
            Assert.Empty(rejected.RecommendedDecisions);
            Assert.Equal(RecommendationStatus.NeedsMeasurement, Assert.Single(rejected.AllDecisions).RecommendationStatus);
        }
    }

    [Fact]
    public void Rejects_duplicate_boot_stale_history_missing_fingerprint_unmatched_window_and_computes_bounded_deltas()
    {
        var token = StartupTargetToken.For(RunScope.CurrentUser, "HeavyApp");
        var target = new TypedStartupTarget(
            TargetRef: token, Source: StartupSource.RunKeyUser, RunScope: RunScope.CurrentUser,
            OwnerPseudoKey: OwnerA, HiveAndView: "HKCU\\64", SubKeyOrFolder: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            DisplayName: "HeavyApp", NameFingerprint: "nf-h", CommandFingerprint: "cmd-fp-1",
            ExecutableFileName: "heavy.exe", ApprovalEnabled: true, Quality: EvidenceQuality.Reported);
        var currentObs = new StartupObservationRecord(Now, "boot:2:Cold", "logon2", BootType.Cold, OwnerA, token, "cmd-fp-1", Now, 60_000, 14_000, "Perf/100", 800.0, 12L << 20, 1024, true, Now.AddSeconds(-40), EvidenceQuality.Measured, null, Now.AddMinutes(15), ComparableContext: "fixed-context");
        var currentEv = new StartupTargetEvidence(target, currentObs, true, 1001, Now.AddSeconds(-40), 800.0, 12L << 20, 1024, 14_000, "Perf/100", EvidenceQuality.Measured, true, null);

        // All bad historical rows MUST be rejected so only 1 valid Cold boot remains (< 2 required):
        var badHistory = new[]
        {
            // Duplicate of current bootId
            currentObs with { RunAtUtc = Now.AddSeconds(5) },
            // Stale (> 30 days old)
            currentObs with { BootId = "boot:stale:Cold", ObservedAtUtc = Now.AddDays(-45) },
            // Missing command fingerprint
            currentObs with { BootId = "boot:nofp:Cold", ObservedAtUtc = Now.AddDays(-1), CommandFingerprint = "" },
            // Unmatched post-logon window (120s vs 60s)
            currentObs with { BootId = "boot:win:Cold", ObservedAtUtc = Now.AddDays(-1), WindowMs = 120_000 },
            // Unmatched condition (servicing overlap reason recorded)
            currentObs with { BootId = "boot:svc:Cold", ObservedAtUtc = Now.AddDays(-1), Reason = "update-servicing-overlap" },
        };

        var finding = StartupRuleEvaluator.Evaluate(currentEv, badHistory, Now);
        Assert.Equal(EvidenceConfidence.Unknown, finding.Confidence);
        Assert.False(finding.HasActionableBenefitEvidence);
        Assert.Equal("3", finding.MeasuredFacts!["minComparableBootsForValidation"]);
        Assert.Equal("1500", finding.MeasuredFacts["practicalBenefitThresholdMs"]);

        // Two distinct valid Cold boots -> Confirmed & actionable!
        var validHistory = new[] { currentObs with { BootId = "boot:1:Cold", ObservedAtUtc = Now.AddDays(-1) } };
        var okFinding = StartupRuleEvaluator.Evaluate(currentEv, validHistory, Now);
        Assert.Equal(EvidenceConfidence.Confirmed, okFinding.Confidence);
        Assert.True(okFinding.HasActionableBenefitEvidence);
        Assert.Equal(OwnerA, okFinding.OwnerPseudoKey);
        Assert.Equal("cmd-fp-1", okFinding.CommandFingerprint);
        Assert.False(StartupRuleEvaluator.Evaluate(currentEv,
            [validHistory.Single() with { ComparableContext = "different-power-workload" }], Now).HasActionableBenefitEvidence);

        // Bounded two-snapshot CPU/I/O delta computation rejects negative rollover and computes exact deltas!
        var tStart = Now.AddSeconds(-60);
        var s0 = ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([
            new ProcessCounterSample(1001, tStart, "heavy.exe", OwnerA, CpuMs: 100.0, ReadBytes: 1_000_000, WriteBytes: 10_000, SourceStatus.Ok),
            new ProcessCounterSample(1002, tStart, "rollover.exe", OwnerA, CpuMs: 500.0, ReadBytes: 5_000_000, WriteBytes: 50_000, SourceStatus.Ok),
        ]);
        var s1 = ReaderResult<IReadOnlyList<ProcessCounterSample>>.Ok([
            new ProcessCounterSample(1001, tStart, "heavy.exe", OwnerA, CpuMs: 450.0, ReadBytes: 7_000_000, WriteBytes: 25_000, SourceStatus.Ok),
            new ProcessCounterSample(1002, tStart, "rollover.exe", OwnerA, CpuMs: 200.0, ReadBytes: 1_000_000, WriteBytes: 5_000, SourceStatus.Ok),
        ]);
        var delta = StartupEvidenceJoinerCore.ComputeBoundedDelta(s0, s1);
        Assert.Equal(SourceStatus.Ok, delta.Status);
        var dHeavy = Assert.Single(delta.Data, d => d.ProcessId == 1001);
        Assert.Equal(350.0, dHeavy.CpuMs);
        Assert.Equal(6_000_000, dHeavy.ReadBytes);
        Assert.Equal(15_000, dHeavy.WriteBytes);
        var dBad = Assert.Single(delta.Data, d => d.ProcessId == 1002);
        Assert.Equal(SourceStatus.ReadError, dBad.CounterStatus);
        Assert.Null(dBad.CpuMs);
    }
}
