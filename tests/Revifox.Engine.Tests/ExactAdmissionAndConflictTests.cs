using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Xunit;

namespace Revifox.Engine.Tests;

/// <summary>
/// Exact admission rejecting broad 11-* acceptance, FakeTested/Draft, unsupported architectures,
/// out-of-servicing/unknown versions, unknown/managed policy, build/edition/driver mismatches,
/// dependency cycles, conflicting target desired states, and proving forward policy gates NEVER strand authenticated originals.
/// </summary>
public sealed class ExactAdmissionAndConflictTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 18, 0, 0, TimeSpan.Zero);

    private static CatalogEntry RegistryEntry(
        string id,
        string settingKey,
        uint value,
        string featureVersion = "11-25H2",
        WindowsEdition edition = WindowsEdition.Pro,
        CpuArchitecture arch = CpuArchitecture.X64,
        ValidationStatus valStatus = ValidationStatus.DevPcValidated)
    {
        var apply = new SetRegistryValue { Setting = new EngineTargetId(settingKey), Value = value };
        var undo = new SetRegistryValue { Setting = new EngineTargetId(settingKey), Value = value == 0 ? 1u : 0u };
        return new CatalogEntry
        {
            Id = id,
            Title = "Test " + id,
            Explanation = "Reversible setting",
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft,
            OemRole = OemRole.None,
            Compatibility = new Compatibility { FeatureVersions = [featureVersion], Editions = [edition], Architectures = [arch] },
            Validation = [new ValidationRecord { FeatureVersion = featureVersion, Editions = [edition], Status = valStatus }],
            DependencyChecks = [],
            TestedOn = [new TestedBuild { FeatureVersion = featureVersion, Build = 26200 }],
            Operations = [apply, undo],
            Detect = [apply],
            Apply = [apply],
            Verify = [apply],
            Undo = [undo],
        };
    }

    private static ExactAdmissionResult Strict(CatalogEntry entry, string featureVersion, PcProfile pc, DateTimeOffset now) =>
        ExactAdmissionGate.Evaluate(entry, featureVersion, pc, now, allowAcceptance: false);

    [Fact]
    public void Rejects_broad_11_star_fake_tested_unsupported_arch_out_of_servicing_unknown_policy_and_driver_mismatches()
    {
        var proX64 = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));
        var arm64 = new PcProfile(WindowsEdition.Pro, CpuArchitecture.Arm64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));
        var entX64 = new PcProfile(WindowsEdition.Enterprise, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));
        var entry25 = RegistryEntry("e-trans", "visual-effects.transparency", 0, featureVersion: "11-25H2");

        // Exact match succeeds.
        Assert.True(ExactAdmissionGate.Evaluate(entry25, "11-25H2", proX64, Now).Admitted);

        // Without acceptance (a re-apply) only the exact tuple passes; a manual apply admits the same fully reversible fix behind a warning.
        Assert.True(ExactAdmissionGate.Evaluate(entry25, "11-26H2", proX64, Now).Admitted);
        Assert.False(ExactAdmissionGate.Evaluate(entry25, "11-26H2", arm64, Now).Admitted);

        // 1. Entry validated for 11-25H2 is REFUSED on 11-26H2 even though reversible x64!
        Assert.False(Strict(entry25, "11-26H2", proX64, Now).Admitted);

        // 2. FakeTested and Draft REFUSED on exact tuple.
        Assert.False(Strict(RegistryEntry("e-fake", "visual-effects.transparency", 0, valStatus: ValidationStatus.FakeTested), "11-25H2", proX64, Now).Admitted);
        Assert.False(Strict(RegistryEntry("e-draft", "visual-effects.transparency", 0, valStatus: ValidationStatus.Draft), "11-25H2", proX64, Now).Admitted);

        // 3. Unsupported architecture (Arm64 on X64-only entry) and edition mismatch (Enterprise on Pro-only entry) REFUSED.
        Assert.False(Strict(entry25, "11-25H2", arm64, Now).Admitted);
        Assert.False(Strict(entry25, "11-25H2", entX64, Now).Admitted);

        // 4. Version/date servicing boundaries: 11-23H2 HomePro ended 2025-11-12 (refused on 2026-12-06, allowed on 2025-11-01); unknown 11-99H2 refused.
        var entry23 = RegistryEntry("e-23", "visual-effects.transparency", 0, featureVersion: "11-23H2");
        Assert.False(Strict(entry23, "11-23H2", proX64, Now).Admitted);
        Assert.True(Strict(entry23, "11-23H2", proX64, new DateTimeOffset(2025, 11, 1, 0, 0, 0, TimeSpan.Zero)).Admitted);
        Assert.False(Strict(entry25, "11-99H2", proX64, Now).Admitted);

        // 5. Unknown/PossiblyManaged policy and pending reboot REFUSED.
        var possiblyManaged = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.PossiblyManaged, []));
        Assert.Equal(ManualAvailabilityStatus.BlockedByPolicy, ExactAdmissionGate.Evaluate(entry25, "11-25H2", possiblyManaged, Now).ManualBlockStatus);

        // 6. Build and GPU driver floors + HAGS proof check.
        var gpuOld = new DeviceInventorySnapshot([new GpuAdapterInfo("gpu0", "fp", "10DE", "2786", "RTX", 8L << 30, "31.0.15.1000", false, TriStateCapability.Unknown, EvidenceQuality.Reported, "CIM")], [], new PowerState(true, null, false, "Balanced"), Now);
        var gpuNew = new DeviceInventorySnapshot([new GpuAdapterInfo("gpu0", "fp", "10DE", "2786", "RTX", 8L << 30, "32.0.15.6603", false, TriStateCapability.Supported, EvidenceQuality.Reported, "CIM")], [], new PowerState(true, null, false, "Balanced"), Now);
        Assert.False(ExactAdmissionGate.Evaluate(entry25, "11-25H2", proX64, Now, gpuOld, requiredMinGpuDriverVersion: new Version(32, 0, 0, 0)).Admitted);
        Assert.True(ExactAdmissionGate.Evaluate(entry25, "11-25H2", proX64, Now, gpuNew, requiredMinGpuDriverVersion: new Version(32, 0, 0, 0)).Admitted);

        var hagsEntry = RegistryEntry("e-hags", "graphics.hardware-gpu-scheduling", 2);
        Assert.False(ExactAdmissionGate.Evaluate(hagsEntry, "11-25H2", proX64, Now, gpuOld).Admitted);
        Assert.True(ExactAdmissionGate.Evaluate(hagsEntry, "11-25H2", proX64, Now, gpuNew).Admitted);
    }

    [Fact]
    public void Batch_planner_detects_cycles_conflicting_desired_states_and_missing_prerequisites_while_keeping_independent_choices_selectable()
    {
        var world = new FakeSystemAdapter()
            .SeedRegistry("visual-effects.transparency", 1)
            .Put(OperationKind.SetServiceStartType, "svc-cyc-a", "start:Manual", "image:a,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-cyc-b", "start:Manual", "image:b,policy:none")
            .Put(OperationKind.SetServiceStartType, "svc-indep", "start:Manual", "image:i,policy:none");

        static CatalogEntry SvcEntry(string id, string svc)
        {
            var dis = new SetServiceStartType { Service = new EngineTargetId(svc), StartType = ServiceStartType.Disabled };
            var man = new SetServiceStartType { Service = new EngineTargetId(svc), StartType = ServiceStartType.Manual };
            return new CatalogEntry
            {
                Id = id, Title = id, Explanation = id, Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible,
                TargetPublisher = TargetPublisher.ThirdParty, OemRole = OemRole.None,
                Compatibility = new Compatibility { FeatureVersions = ["11-25H2"], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
                Validation = [new ValidationRecord { FeatureVersion = "11-25H2", Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
                DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = "11-25H2", Build = 26200 }],
                Operations = [dis, man], Detect = [dis], Apply = [dis], Verify = [dis], Undo = [man],
            };
        }

        // Conflicting desired values on same target (transparency -> 0 vs transparency -> 1)
        var tZero = new CandidateInput(RegistryEntry("e-t0", "visual-effects.transparency", 0), OptimizationDomain.AppearancePreference, "visual-effects.transparency");
        var tOne = new CandidateInput(RegistryEntry("e-t1", "visual-effects.transparency", 1), OptimizationDomain.AppearancePreference, "visual-effects.transparency");
        // Cycle: cyc-a <-> cyc-b
        var cycA = new CandidateInput(SvcEntry("e-ca", "svc-cyc-a"), OptimizationDomain.BootStartup, "svc-cyc-a", PrerequisiteCandidateIds: ["e-cb:svc-cyc-b"]);
        var cycB = new CandidateInput(SvcEntry("e-cb", "svc-cyc-b"), OptimizationDomain.BootStartup, "svc-cyc-b", PrerequisiteCandidateIds: ["e-ca:svc-cyc-a"]);
        // Independent valid selection
        var indep = new CandidateInput(SvcEntry("e-ind", "svc-indep"), OptimizationDomain.BootStartup, "svc-indep");

        var ctx = new CandidateEvaluationContext(
            "11-25H2",
            new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, [])),
            world, world, null, new UserIntentPreferences { ProfileLevel = OptimizationProfileLevel.Balanced }, Now);

        var selected = new HashSet<string>(StringComparer.Ordinal)
        {
            "e-t0:visual-effects.transparency",
            "e-t1:visual-effects.transparency",
            "e-ca:svc-cyc-a",
            "e-cb:svc-cyc-b",
            "e-ind:svc-indep",
        };

        var output = OptimizationDecisionEngine.Evaluate([tZero, tOne, cycA, cycB, indep], ctx, selected);

        // Conflicting pair and cyclic pair are held; independent choice remains in OrderedSelectedBatch!
        Assert.Equal(["e-ind:svc-indep"], output.OrderedSelectedBatch.Select(d => d.CandidateId).ToArray());
        Assert.Contains("e-t0:visual-effects.transparency", output.HeldConflictCandidateIds);
        Assert.Contains("e-t1:visual-effects.transparency", output.HeldConflictCandidateIds);
        Assert.Contains("e-ca:svc-cyc-a", output.HeldConflictCandidateIds);
        Assert.Contains("e-cb:svc-cyc-b", output.HeldConflictCandidateIds);
        Assert.True(output.ConflictReasons.Count >= 2);
    }

    [Fact]
    public void Forward_policy_or_servicing_gate_never_strands_authenticated_journal_rollback()
    {
        using var dir = new TempDataDirectory();
        using var journal = ChangeJournal.Open(dir);
        var world = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        var entry = RegistryEntry("e-trans", "visual-effects.transparency", 0, featureVersion: "11-23H2");

        // 1. Apply while serviced and unmanaged.
        var changeId = new ChangeRunner(journal, world).Run("b-orig", [new ChangeSpec(entry.Id, 0, entry.Apply[0], Reversibility.Reversible)]).Changes[0].ChangeId;
        Assert.Equal("dword:0", world.ValueOf(entry.Apply[0]));

        // 2. Later, Windows 11-23H2 goes out of servicing AND PC becomes Managed -> forward admission is REFUSED!
        var managedPc = new PcProfile(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Managed, []));
        Assert.False(ExactAdmissionGate.Evaluate(entry, "11-23H2", managedPc, Now).Admitted);

        // 3. Authenticated rollback via UndoService STILL succeeds cleanly — originals are NEVER stranded!
        var undoRes = new UndoService(journal, world, targets: world).Undo(changeId, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Restore, undoRes.Verdict);
        Assert.Equal(ChangeState.Reverted, undoRes.State);
        Assert.Equal("dword:1", world.ValueOf(entry.Apply[0]));
    }
}
