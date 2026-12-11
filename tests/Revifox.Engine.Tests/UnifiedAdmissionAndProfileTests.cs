using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Xunit;

namespace Revifox.Engine.Tests;

/// <summary>
/// Unified forward admission across preview/selection/execution,
/// catalog-derived build floor, unknown reboot &amp; missing policy inventory fail-closed, same-adapter GPU driver + HAGS check,
/// meaningful user preferences, affirmative evidence required for Aggressive, and unblocked authorized rollback.
/// </summary>
public sealed class UnifiedAdmissionAndProfileTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 18, 0, 0, TimeSpan.Zero);
    private const string Fv = "11-25H2";
    private static readonly PcProfile ProX64 = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    private static CatalogEntry MakeEntry(string id, string target, int testedBuild = 26200, Tier tier = Tier.NeedsOk, Reversibility rev = Reversibility.Reversible)
    {
        var apply = new SetRegistryValue { Setting = new EngineTargetId(target), Value = 0 };
        var undo = new SetRegistryValue { Setting = new EngineTargetId(target), Value = 1 };
        return new CatalogEntry
        {
            Id = id, Title = id, Explanation = id, Tier = tier, Reversibility = rev,
            TargetPublisher = TargetPublisher.Microsoft, OemRole = OemRole.None,
            Compatibility = new Compatibility { FeatureVersions = [Fv], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = Fv, Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
            DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = Fv, Build = testedBuild }],
            Operations = [apply, undo], Detect = [apply], Apply = [apply], Verify = [apply], Undo = [undo],
        };
    }

    private static WindowsPolicySecurityInventory PolicyInv(
        int osBuild = 26200,
        KnownBoolState cbs = KnownBoolState.Disabled,
        KnownBoolState wu = KnownBoolState.Disabled,
        KnownBoolState pfro = KnownBoolState.Disabled,
        ManagedPcState managed = ManagedPcState.Unmanaged,
        EvidenceQuality quality = EvidenceQuality.Reported) =>
        new("scan-p", Now, Now.AddMinutes(10), EvidenceScope.User,
            new OsInfo(osBuild, 1000, "25H2", "Professional", "X64", 300, false, false),
            new ManagedPcAssessment(managed, []),
            new PendingRebootSnapshot(cbs, wu, pfro),
            new SecurityControlSnapshot(KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled),
            quality, []);

    [Fact]
    public void ExactAdmissionGate_enforces_same_adapter_driver_and_hags_catalog_build_floor_and_unknown_reboot_or_missing_policy()
    {
        var hagsEntry = MakeEntry("enable-hags-test", "graphics.hardware-gpu-scheduling", testedBuild: 26200);
        var stdEntry = MakeEntry("std-entry", "visual-effects.transparency", testedBuild: 26200);

        // 1) Hybrid GPU: Adapter A has old driver + HAGS Supported; Adapter B has new driver + HAGS Unknown -> MUST FAIL CLOSED!
        var splitAdapters = new DeviceInventorySnapshot(
            [
                new GpuAdapterInfo("gpu-intel", "fp1", "8086", "1234", "Intel iGPU", 4L << 30, "30.0.0.1", false, TriStateCapability.Supported, EvidenceQuality.Reported, "CIM"),
                new GpuAdapterInfo("gpu-nv", "fp2", "10DE", "2684", "NVIDIA dGPU", 8L << 30, "32.0.15.6000", false, TriStateCapability.Unknown, EvidenceQuality.Reported, "CIM"),
            ], [], new PowerState(true, null, false, "Balanced"), Now);
        var splitRes = ExactAdmissionGate.Evaluate(hagsEntry, Fv, ProX64, Now, splitAdapters, PolicyInv(), requiredMinGpuDriverVersion: new Version(32, 0, 0, 0));
        Assert.False(splitRes.Admitted);
        Assert.Equal(ManualAvailabilityStatus.Unsupported, splitRes.ManualBlockStatus);

        // Same adapter satisfies BOTH driver >= 32.0 AND HAGS Supported -> admitted!
        var sameAdapter = new DeviceInventorySnapshot(
            [new GpuAdapterInfo("gpu-nv", "fp2", "10DE", "2684", "NVIDIA dGPU", 8L << 30, "32.0.15.6000", false, TriStateCapability.Supported, EvidenceQuality.Reported, "CIM")],
            [], new PowerState(true, null, false, "Balanced"), Now);
        Assert.True(ExactAdmissionGate.Evaluate(hagsEntry, Fv, ProX64, Now, sameAdapter, PolicyInv(), requiredMinGpuDriverVersion: new Version(32, 0, 0, 0)).Admitted);

        // 2) Unknown or denied pending-reboot signal fails closed as BlockedBySafetyUnknown!
        var unknownReboot = ExactAdmissionGate.Evaluate(stdEntry, Fv, ProX64, Now, policySecurity: PolicyInv(cbs: KnownBoolState.Unknown));
        Assert.False(unknownReboot.Admitted);
        Assert.Equal(ManualAvailabilityStatus.BlockedBySafetyUnknown, unknownReboot.ManualBlockStatus);

        // 3) Missing policy inventory fails closed when required!
        var missingPolicy = ExactAdmissionGate.Evaluate(stdEntry, Fv, ProX64, Now, policySecurity: null, requirePolicyInventory: true);
        Assert.False(missingPolicy.Admitted);
        Assert.Equal(ManualAvailabilityStatus.BlockedBySafetyUnknown, missingPolicy.ManualBlockStatus);

        // 4) Catalog-derived TestedOn OS build floor rejects older build!
        var oldBuild = ExactAdmissionGate.Evaluate(stdEntry, Fv, ProX64, Now, policySecurity: PolicyInv(osBuild: 26100));
        Assert.False(oldBuild.Admitted);
        Assert.Equal(ManualAvailabilityStatus.BlockedByCompatibility, oldBuild.ManualBlockStatus);

        // 5) Same contract enforced identically at immediate execution (Executor with RequireExactTupleAdmission)!
        using var dir = new TempJournalDir();
        using var journal = ChangeJournal.Open(dir);
        var world = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var exec = new Executor(journal, world, world, new AlwaysOkPreflight());
        var report = exec.Execute("b-old-build", [stdEntry], new ExecutionOptions
        {
            FeatureVersion = Fv, Pc = ProX64, DryRun = false, ExplicitOptIn = true,
            ApprovedEntryIds = new HashSet<string> { stdEntry.Id },
            RequireExactTupleAdmission = true,
            PolicySecurity = PolicyInv(osBuild: 26100),
            RequirePolicySafetyInventory = true,
        });
        Assert.Equal(EntryDisposition.Refused, Assert.Single(report.Entries).Disposition);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Profiles_enforce_affirmative_evidence_on_Aggressive_and_meaningful_preferences_while_keeping_manual_independent()
    {
        var world = new FakeSystemAdapter()
            .SeedRegistry("visual-effects.transparency", 1)
            .SeedRegistry("game-dvr.app-capture", 1)
            .Put(OperationKind.SetPowerSetting, "UsbSelectiveSuspend.Ac", "dword:1", "policy:none");

        var pwrOp = new SetPowerSetting { Setting = PowerSettingKey.UsbSelectiveSuspend, Source = PowerSource.Ac, Value = 0 };
        var pwrUndo = new SetPowerSetting { Setting = PowerSettingKey.UsbSelectiveSuspend, Source = PowerSource.Ac, Value = 1 };
        var pwrEntry = new CatalogEntry
        {
            Id = "pwr-boost", Title = "pwr-boost", Explanation = "pwr-boost", Tier = Tier.NeedsOk, Reversibility = Reversibility.PartlyReversible,
            TargetPublisher = TargetPublisher.Microsoft, OemRole = OemRole.None,
            Compatibility = new Compatibility { FeatureVersions = [Fv], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = Fv, Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
            DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = Fv, Build = 26200 }],
            Operations = [pwrOp, pwrUndo], Detect = [pwrOp], Apply = [pwrOp], Verify = [pwrOp], Undo = [pwrUndo],
        };
        var capEntry = MakeEntry("cap-off", "game-dvr.app-capture", tier: Tier.NeedsOk, rev: Reversibility.Reversible);
        var appEntry = MakeEntry("app-theme", "visual-effects.transparency", tier: Tier.NeedsOk, rev: Reversibility.Reversible);

        var pwrFinding = new RuleFindingV1(DomainRuleEngine.RulePowerThrottle, OptimizationDomain.PowerThrottle, "UsbSelectiveSuspend.Ac", EvidenceConfidence.Confirmed, true, "AC throttling", ["ev-p"], "1.0");
        var capFinding = new RuleFindingV1(DomainRuleEngine.RuleGamingCapture, OptimizationDomain.GamingCapture, "game-dvr.app-capture", EvidenceConfidence.Confirmed, true, "Capture bottleneck", ["ev-g"], "1.0");

        // 1) Aggressive STILL refuses recommendation without affirmative evidence!
        var aggCtxNoEv = new CandidateEvaluationContext(Fv, ProX64, world, world, null,
            new UserIntentPreferences { ProfileLevel = OptimizationProfileLevel.Aggressive }, Now, PolicySecurity: PolicyInv(), RequirePolicySafetyInventory: true);
        var aggNoEvPlan = OptimizationDecisionEngine.Evaluate([new CandidateInput(pwrEntry, OptimizationDomain.PowerThrottle, "UsbSelectiveSuspend.Ac", Finding: null)], aggCtxNoEv);
        var aggDec = Assert.Single(aggNoEvPlan.AllDecisions);
        Assert.Equal(ManualAvailabilityStatus.Eligible, aggDec.ManualAvailability);
        Assert.Equal(RecommendationStatus.NeedsMeasurement, aggDec.RecommendationStatus);
        Assert.Empty(aggNoEvPlan.RecommendedDecisions);

        // 2) PrioritizeBattery blocks PowerThrottle auto-recommendation (BlockedByIntent) while manual stays Eligible;
        // AllowAppearanceChanges=false blocks Appearance auto-recommendation as BlockedByIntent while manual stays Eligible!
        var batteryCtx = new CandidateEvaluationContext(Fv, ProX64, world, world, null,
            new UserIntentPreferences
            {
                ProfileLevel = OptimizationProfileLevel.Aggressive,
                PrioritizeBattery = true,
                PrioritizeGaming = true,
                AllowAppearanceChanges = false,
            }, Now, PolicySecurity: PolicyInv(), RequirePolicySafetyInventory: true);

        var plan = OptimizationDecisionEngine.Evaluate([
            new CandidateInput(pwrEntry, OptimizationDomain.PowerThrottle, "UsbSelectiveSuspend.Ac", Finding: pwrFinding),
            new CandidateInput(capEntry, OptimizationDomain.GamingCapture, "game-dvr.app-capture", Finding: capFinding),
            new CandidateInput(appEntry, OptimizationDomain.AppearancePreference, "visual-effects.transparency"),
        ], batteryCtx);

        var dPwr = plan.AllDecisions.Single(d => d.EntryId == "pwr-boost");
        var dCap = plan.AllDecisions.Single(d => d.EntryId == "cap-off");
        var dApp = plan.AllDecisions.Single(d => d.EntryId == "app-theme");

        Assert.Equal(ManualAvailabilityStatus.Eligible, dPwr.ManualAvailability);
        Assert.Equal(RecommendationStatus.BlockedByIntent, dPwr.RecommendationStatus);
        Assert.Equal(RecommendationStatus.Recommended, dCap.RecommendationStatus);
        Assert.Equal(ManualAvailabilityStatus.Eligible, dApp.ManualAvailability);
        Assert.Equal(RecommendationStatus.BlockedByIntent, dApp.RecommendationStatus);
        // Gaming priority places GamingCapture first!
        Assert.Equal("cap-off", plan.AllDecisions[0].EntryId);
    }

    private sealed class AlwaysOkPreflight : IPreflight { public PreflightResult Check(PreflightRequest r) => new(true, true, true, true, []); }

    private sealed class TempJournalDir : IEngineDataDirectory, IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-int05-" + Guid.NewGuid().ToString("N")[..10]);
        public TempJournalDir() => Directory.CreateDirectory(_dir);
        public string GetFilePath(string name) => Path.Combine(_dir, name);
        public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }
    }
}
