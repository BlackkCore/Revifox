using System.Security.Cryptography;
using System.Text;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;

namespace Revifox.Engine.Tests;

/// <summary>
/// Adversarial regression tests for Engine hardening:
/// 1. Elimination of check-to-mutation (TOCTOU) gaps across Apply, Verify, Rollback, Undo, Recovery, and ReApply
/// via conditional <see cref="MutationPrecondition"/> enforcement at the <see cref="ISystemAdapter"/> boundary.
/// 2. Unforgeable verified catalog provenance for ReApply (forged, wrong-root, modified, stale, revoked,
/// incompatible, and unvalidated catalog entries, plus mutation-boundary revalidation).
/// </summary>
public sealed class EngineSecurityHardeningTests
{
    private const OperationKind Svc = OperationKind.SetServiceStartType;
    private const OperationKind Startup = OperationKind.DisableStartupEntry;

    private static (string Id, FakeSystemAdapter World, CatalogEntry Entry, SignedCatalogRig Rig) RevertedSignedService(
        ChangeJournal j,
        string service = "foo-svc",
        string entryId = "entry-a",
        string fp = "image:a1",
        ValidationStatus? status = ValidationStatus.DevPcValidated,
        CatalogEntry? customEntry = null)
    {
        var w = new FakeSystemAdapter().Put(Svc, service, "start:Manual", fp);
        var result = new ChangeRunner(j, w).Run($"u{j.HeadSeq}", [Ops.Spec(Ops.Svc(service), entryId)]);
        Assert.Equal(ChangeState.Verified, result.Changes[0].State);
        w.Put(Svc, service, "start:Manual", fp); // Windows reverted it
        var entry = customEntry ?? EntryFx.Service(service: service, id: entryId, status: status);
        var rig = EntryFx.SignedCatalog(entry);
        return (result.Changes[0].ChangeId, w, entry, rig);
    }

    // =========================================================================
    // 1. Contract pins: unforgeable provenance & required conditional mutation
    // =========================================================================

    [Fact]
    public void VerifiedCatalog_and_VerifiedCatalogEntry_have_no_public_constructors_and_ReApplyChecks_rejects_raw_CatalogEntry()
    {
        Assert.Empty(typeof(VerifiedCatalog).GetConstructors());
        Assert.Empty(typeof(VerifiedCatalogEntry).GetConstructors());
        Assert.DoesNotContain(typeof(ReApplyChecks).GetProperties(), p => p.PropertyType == typeof(CatalogEntry));
        Assert.Contains(typeof(ReApplyChecks).GetProperties(), p => p.PropertyType == typeof(VerifiedCatalogProvider));
    }

    // =========================================================================
    // 2. Apply mutation-boundary TOCTOU (changes injected right before Apply)
    // =========================================================================

    [Fact]
    public void Apply_mutation_boundary_refuses_state_change_and_target_replacement_without_mutating()
    {
        // Case A: target value changed between Detect/MarkApplying and adapter.Apply
        using (var dir = new TempDataDirectory())
        using (var j = ChangeJournal.Open(dir))
        {
            var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1");
            w.ChangeBefore(AdapterCall.Apply, 1, x => x.Put(Svc, "foo-svc", "start:Automatic", "image:v1"));
            var entry = EntryFx.Service("foo-svc", id: "disable-foo-svc");

            var report = EntryFx.Executor(j, w).Execute("b1", [entry], EntryFx.Real(entry.Id));

            Assert.True(report.Halted);
            Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc("foo-svc"))); // NOT overwritten!
            Assert.Equal(ChangeState.Conflict, Assert.Single(j.Changes("b1")).State);
        }

        // Case B: target binary image replaced right before adapter.Apply
        using (var dir = new TempDataDirectory())
        using (var j = ChangeJournal.Open(dir))
        {
            var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1");
            w.ChangeBefore(AdapterCall.Apply, 1, x => x.Put(Svc, "foo-svc", "start:Manual", "image:v2"));
            var entry = EntryFx.Service("foo-svc", id: "disable-foo-svc");

            var report = EntryFx.Executor(j, w).Execute("b1", [entry], EntryFx.Real(entry.Id));

            Assert.True(report.Halted);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("foo-svc"))); // NOT disabled!
            Assert.Equal(ChangeState.Conflict, Assert.Single(j.Changes("b1")).State);
        }
    }

    [Fact]
    public void Apply_mutation_boundary_refuses_policy_dependency_and_revoked_approval_without_mutating()
    {
        // Case A: policy applied via enumerator right before adapter.Apply
        using (var dir = new TempDataDirectory())
        using (var j = ChangeJournal.Open(dir))
        {
            var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1");
            w.ChangeBefore(AdapterCall.Apply, 1, x => x.MarkPolicyControlled(Svc, "foo-svc"));
            var entry = EntryFx.Service("foo-svc", id: "disable-foo-svc");

            var report = EntryFx.Executor(j, w).Execute("b1", [entry], EntryFx.Real(entry.Id));

            Assert.True(report.Halted);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("foo-svc")));
            Assert.Equal(ChangeState.NotApplied, Assert.Single(j.Changes("b1")).State);
        }

        // Case B: dependency becomes Present right before adapter.Apply
        using (var dir = new TempDataDirectory())
        using (var j = ChangeJournal.Open(dir))
        {
            var w = new FakeSystemAdapter().Put(Svc, "spooler", "start:Manual", "image:sp1").MarkMicrosoft(Svc, "spooler");
            var probe = new FakeDependencyProbe();
            w.ChangeBefore(AdapterCall.Apply, 1, _ => probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));
            var spooler = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };

            var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
            var report = exec.Execute("b1", [spooler], EntryFx.Real(spooler.Id));

            Assert.True(report.Halted);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));
            Assert.Equal(ChangeState.NotApplied, Assert.Single(j.Changes("b1")).State);
        }

        // Case C: NeedsOk user approval revoked right before adapter.Apply
        using (var dir = new TempDataDirectory())
        using (var j = ChangeJournal.Open(dir))
        {
            var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1");
            var entry = EntryFx.Service("foo-svc", id: "disable-foo-svc");
            var approved = new HashSet<string>(StringComparer.Ordinal) { entry.Id };
            w.ChangeBefore(AdapterCall.Apply, 1, _ => approved.Remove(entry.Id));

            var opts = EntryFx.Real() with { ApprovedEntryIds = approved };
            var report = EntryFx.Executor(j, w).Execute("b1", [entry], opts);

            Assert.True(report.Halted);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("foo-svc")));
            Assert.Equal(ChangeState.NotApplied, Assert.Single(j.Changes("b1")).State);
        }
    }

    // =========================================================================
    // 3. Verify & Rollback mutation-boundary TOCTOU
    // =========================================================================

    [Theory]
    [InlineData("state")]
    [InlineData("image")]
    [InlineData("policy-fp")]
    [InlineData("policy-enum")]
    [InlineData("dependency")]
    public void Rollback_mutation_boundary_refuses_intervening_changes_right_before_adapter_Undo(string race)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "spooler", "start:Manual", "image:sp1,policy:none")
            .MarkMicrosoft(Svc, "spooler")
            .FailOn(AdapterCall.Verify, 1);
        var probe = new FakeDependencyProbe();
        var spooler = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };

        // Inject race RIGHT BEFORE adapter.Undo (AFTER DetectForRollback AND rollbackGuard already passed!).
        w.ChangeBefore(AdapterCall.Undo, 1, x =>
        {
            switch (race)
            {
                case "state": x.Put(Svc, "spooler", "start:Automatic", "image:sp1,policy:none"); break;
                case "image": x.Put(Svc, "spooler", "start:Disabled", "image:sp2,policy:none"); break;
                case "policy-fp": x.Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:gpo"); break;
                case "policy-enum": x.MarkPolicyControlled(Svc, "spooler"); break;
                case "dependency": probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present); break;
            }
        });

        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        _ = exec.Execute("b1", [spooler], EntryFx.Real(spooler.Id));

        var expectedValue = race == "state" ? "start:Automatic" : "start:Disabled";
        Assert.Equal(expectedValue, w.ValueOf(Ops.Svc("spooler"))); // Undo MUST NOT have mutated target!
        var row = Assert.Single(j.Changes("b1"));
        Assert.Equal(ChangeState.Conflict, row.State);
    }

    [Fact]
    public void Verify_catches_target_replacement_or_policy_control_after_Apply_and_refuses_unsafe_rollback()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1");
        // Right before Verify, binary is replaced with image:v2 keeping start:Disabled!
        w.ChangeBefore(AdapterCall.Verify, 1, x => x.Put(Svc, "foo-svc", "start:Disabled", "image:v2"));

        var res = new ChangeRunner(j, w).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]);

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("foo-svc")));
        Assert.Equal(ChangeState.Conflict, Assert.Single(res.Changes).State);
    }

    // =========================================================================
    // 4. Undo mutation-boundary TOCTOU (changes injected right before Undo)
    // =========================================================================

    [Theory]
    [InlineData("state", UndoVerdict.Conflict, ChangeState.Conflict, "start:Automatic")]
    [InlineData("image", UndoVerdict.NoLongerApplicable, ChangeState.NoLongerApplicable, "start:Disabled")]
    [InlineData("policy-fp", UndoVerdict.PolicyControlled, ChangeState.Verified, "start:Disabled")]
    [InlineData("policy-enum", UndoVerdict.PolicyControlled, ChangeState.Verified, "start:Disabled")]
    public void Undo_mutation_boundary_refuses_intervening_changes_right_before_adapter_Undo(
        string race, UndoVerdict expectedVerdict, ChangeState expectedState, string expectedWorldValue)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1,policy:none");
        var id = new ChangeRunner(j, w).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]).Changes[0].ChangeId;

        w.ChangeBefore(AdapterCall.Undo, 1, x =>
        {
            switch (race)
            {
                case "state": x.Put(Svc, "foo-svc", "start:Automatic", "image:v1,policy:none"); break;
                case "image": x.Put(Svc, "foo-svc", "start:Disabled", "image:v2,policy:none"); break;
                case "policy-fp": x.Put(Svc, "foo-svc", "start:Disabled", "image:v1,policy:mdm"); break;
                case "policy-enum": x.MarkPolicyControlled(Svc, "foo-svc"); break;
            }
        });

        var r = new UndoService(j, w, targets: w).Undo(id, UndoOptions.Live);

        Assert.Equal(expectedVerdict, r.Verdict);
        Assert.False(r.WorldChanged);
        Assert.Equal(expectedState, r.State);
        Assert.Equal(expectedWorldValue, w.ValueOf(Ops.Svc("foo-svc"))); // NEVER mutated!
    }

    [Fact]
    public void Undo_RestoreAnyway_refuses_if_target_changes_again_right_before_adapter_Undo()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1");
        var id = new ChangeRunner(j, w).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]).Changes[0].ChangeId;
        w.Put(Svc, "foo-svc", "start:Automatic", "image:v1");

        // User approved RestoreAnyway for Automatic, but right before Undo executes it changed to AutomaticDelayed!
        w.ChangeBefore(AdapterCall.Undo, 1, x => x.Put(Svc, "foo-svc", "start:AutomaticDelayed", "image:v1"));

        var r = new UndoService(j, w, targets: w).Undo(id, new UndoOptions { DryRun = false, RestoreAnyway = true });

        Assert.Equal(UndoVerdict.Conflict, r.Verdict);
        Assert.False(r.WorldChanged);
        Assert.Equal("start:AutomaticDelayed", w.ValueOf(Ops.Svc("foo-svc")));
    }

    [Theory]
    [InlineData("state", ChangeState.Conflict, "enabled:Enabled")]
    [InlineData("image", ChangeState.NoLongerApplicable, "enabled:Disabled")]
    [InlineData("policy-enum", ChangeState.Conflict, "enabled:Disabled")]
    [InlineData("dependency", ChangeState.Conflict, "enabled:Disabled")]
    public void Entry_rollback_mutation_boundary_refuses_intervening_changes_right_before_adapter_Undo(
        string race, ChangeState expectedOp0State, string expectedOp0Value)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Startup, "foo-helper", "enabled:Enabled", "image:v1,policy:none")
            .Put(Startup, "bar-helper", "enabled:Enabled", "image:bar1,policy:none")
            .FailOn(AdapterCall.Apply, 2);
        var probe = new FakeDependencyProbe();
        var twoOps = EntryFx.Startup("two-ops", "foo-helper") with
        {
            DependencyChecks = [DependencyCheck.BatteryPresent],
            Operations = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper"), Ops.Startup("foo-helper", EnabledState.Enabled), Ops.Startup("bar-helper", EnabledState.Enabled)],
            Detect = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Apply = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Verify = [Ops.Startup("foo-helper"), Ops.Startup("bar-helper")],
            Undo = [Ops.Startup("foo-helper", EnabledState.Enabled), Ops.Startup("bar-helper", EnabledState.Enabled)],
        };

        // Inject race RIGHT BEFORE Undo #1 (when Executor rolls back op 0 after op 1 Apply failed, AFTER Assess already passed!).
        w.ChangeBefore(AdapterCall.Undo, 1, x =>
        {
            switch (race)
            {
                case "state": x.Put(Startup, "foo-helper", "enabled:Enabled", "image:v1,policy:none"); break;
                case "image": x.Put(Startup, "foo-helper", "enabled:Disabled", "image:v2,policy:none"); break;
                case "policy-enum": x.MarkPolicyControlled(Startup, "foo-helper"); break;
                case "dependency": probe.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present); break;
            }
        });

        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        _ = exec.Execute("b1", [twoOps], EntryFx.Real());

        var op0 = j.Changes("b1")[0];
        if (race == "state")
            Assert.Equal(ChangeState.Reverted, op0.State); // already reverted externally before undo
        else
            Assert.Equal(expectedOp0State, op0.State);
        Assert.Equal(expectedOp0Value, w.ValueOf(Ops.Startup("foo-helper")));
    }

    // =========================================================================
    // 5. Recovery mutation-boundary & policy/replacement detection
    // =========================================================================

    [Fact]
    public void Recovery_marks_conflict_when_target_becomes_policy_controlled_or_replaced_before_verify()
    {
        // Case A: policy applied during crash (in Applying state)
        using (var dir = new TempDataDirectory())
        {
            var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1,policy:none");
            using (var j1 = ChangeJournal.Open(dir))
            {
                var kill = new ScriptedKill(p => { if (p is { Step: Step.Apply, Phase: Phase.After }) throw new SimulatedCrash(p); });
                Assert.Throws<SimulatedCrash>(() => new ChangeRunner(j1, w, kill).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]));
            }
            w.Put(Svc, "foo-svc", "start:Disabled", "image:v1,policy:gpo");

            using var j2 = ChangeJournal.Open(dir);
            var rec = Recovery.Run(j2, w);
            Assert.Equal(0, rec.Completed);
            Assert.Equal(1, rec.NeedsDecision);
            Assert.Equal(ChangeState.Conflict, Assert.Single(j2.Changes("b1")).State);
        }

        // Case B: target binary replaced between RecoveryDetect and RecoveryVerify
        using (var dir = new TempDataDirectory())
        {
            var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1");
            using (var j1 = ChangeJournal.Open(dir))
            {
                var kill = new ScriptedKill(p => { if (p is { Step: Step.Apply, Phase: Phase.After }) throw new SimulatedCrash(p); });
                Assert.Throws<SimulatedCrash>(() => new ChangeRunner(j1, w, kill).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]));
            }
            w.ChangeBefore(AdapterCall.Verify, 1, x => x.Put(Svc, "foo-svc", "start:Disabled", "image:v2"));

            using var j2 = ChangeJournal.Open(dir);
            var rec = Recovery.Run(j2, w);
            Assert.Equal(0, rec.Completed);
            Assert.Equal(1, rec.NeedsDecision);
            Assert.Equal(ChangeState.Conflict, Assert.Single(j2.Changes("b1")).State);
        }
    }

    // =========================================================================
    // 6. Verified Catalog Provenance adversarial tests for ReApply
    // =========================================================================

    [Fact]
    public void ReApply_refuses_forged_wrong_root_unauthorized_catalog_key_and_tampered_stored_catalog()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry, trustedRig) = RevertedSignedService(j);
        using var _trusted = trustedRig;
        var svcPinned = new UndoService(j, w, targets: w, pinnedRootPublicKey: trustedRig.RootPublicKey);
        var appliesBefore = w.CallCount(AdapterCall.Apply);

        // 1. Forged catalog signed by an attacker's own root key (different from engine's pinned root!)
        using (var attackerRig = EntryFx.SignedCatalog(entry))
        {
            var checks = EntryFx.Checks(w, entry: entry, catalogSource: attackerRig.Provider);
            var r = svcPinned.ReApply(id, checks, dryRun: false);
            Assert.Equal(ReApplyOutcome.UntrustedCatalog, r.Outcome);
        }

        // 2. Bundle signed by an unauthorized catalog key rejected by CatalogStore -> empty store fails closed
        using (var emptyRig = new SignedCatalogRig())
        using (var rogueKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var badBundle = emptyRig.BuildBundle([entry], overrideCatalogSigner: rogueKey);
            var upd = emptyRig.Store.Update(badBundle, emptyRig.Now);
            Assert.False(upd.Swapped);
            Assert.Equal(VerificationStatus.Rejected, upd.Verification.Status);

            var r = svcPinned.ReApply(id, EntryFx.Checks(w, entry: entry, catalogSource: emptyRig.Provider), dryRun: false);
            Assert.Equal(ReApplyOutcome.UntrustedCatalog, r.Outcome);
        }

        // 3. Stored catalog.json tampered in directory after verification (artifact hash mismatch)
        var rawCat = trustedRig.Directory.Read(CatalogStore.Current, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName)!;
        var tamperedJson = Encoding.UTF8.GetString(rawCat).Replace("Stop the Foo helper", "Tampered title here", StringComparison.Ordinal);
        trustedRig.Directory.Write(CatalogStore.Current, CatalogFiles.ArtifactPrefix + Manifest.CatalogArtifactName, Encoding.UTF8.GetBytes(tamperedJson));
        Assert.Equal(ReApplyOutcome.UntrustedCatalog,
            svcPinned.ReApply(id, EntryFx.Checks(w, entry: entry, catalogSource: trustedRig.Provider), dryRun: false).Outcome);

        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void ReApply_refuses_modified_operation_or_reversibility_in_signed_catalog()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, _, _) = RevertedSignedService(j);
        var appliesBefore = w.CallCount(AdapterCall.Apply);

        // Signed catalog entry declares StartType = Manual (differs from journalled Disabled!)
        var modifiedOpEntry = EntryFx.Service("foo-svc", id: "entry-a") with
        {
            Operations = [Ops.Svc("foo-svc", ServiceStartType.Manual), Ops.Svc("foo-svc", ServiceStartType.Automatic)],
            Detect = [Ops.Svc("foo-svc", ServiceStartType.Manual)],
            Apply = [Ops.Svc("foo-svc", ServiceStartType.Manual)],
            Verify = [Ops.Svc("foo-svc", ServiceStartType.Manual)],
            Undo = [Ops.Svc("foo-svc", ServiceStartType.Automatic)],
        };
        using var modRig = EntryFx.SignedCatalog(modifiedOpEntry);
        var r = new UndoService(j, w, targets: w, pinnedRootPublicKey: modRig.RootPublicKey)
            .ReApply(id, EntryFx.Checks(w, entry: modifiedOpEntry, catalogSource: modRig.Provider), dryRun: false);

        Assert.Equal(ReApplyOutcome.Incompatible, r.Outcome);
        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void ReApply_refuses_stale_missing_timestamp_and_expired_key_catalogs()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry, rig) = RevertedSignedService(j);
        using var _ = rig;
        var svc = new UndoService(j, w, targets: w, pinnedRootPublicKey: rig.RootPublicKey);
        var appliesBefore = w.CallCount(AdapterCall.Apply);

        // 1. Missing timestamp -> StaleCatalog (both dry-run and live)
        using (var noTsRig = new SignedCatalogRig())
        {
            Assert.True(noTsRig.Publish([entry], includeTimestamp: false).Swapped);
            var checks = EntryFx.Checks(w, entry: entry, catalogSource: noTsRig.Provider);
            Assert.Equal(ReApplyOutcome.StaleCatalog, new UndoService(j, w, pinnedRootPublicKey: noTsRig.RootPublicKey).ReApply(id, checks, dryRun: true).Outcome);
            Assert.Equal(ReApplyOutcome.StaleCatalog, new UndoService(j, w, pinnedRootPublicKey: noTsRig.RootPublicKey).ReApply(id, checks, dryRun: false).Outcome);
        }

        // 2. Expired timestamp (clock advances 4 days past 3-day timestamp expiry) -> StaleCatalog
        rig.AdvanceClock(TimeSpan.FromDays(4));
        Assert.Equal(ReApplyOutcome.StaleCatalog, svc.ReApply(id, EntryFx.Checks(w, entry: entry, catalogSource: rig.Provider), dryRun: false).Outcome);

        // 3. Expired key list (clock advances 40 days past 30-day key expiry) -> StaleCatalog
        rig.AdvanceClock(TimeSpan.FromDays(40));
        Assert.Equal(ReApplyOutcome.StaleCatalog, svc.ReApply(id, EntryFx.Checks(w, entry: entry, catalogSource: rig.Provider), dryRun: false).Outcome);

        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    [Fact]
    public void ReApply_refuses_signed_revocation_and_blocks_rollback_to_previous_unrevoked_slot()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry, rig) = RevertedSignedService(j);
        using var _ = rig;
        var svc = new UndoService(j, w, targets: w, pinnedRootPublicKey: rig.RootPublicKey);
        var appliesBefore = w.CallCount(AdapterCall.Apply);

        // Publish a signed revocation revoking entry-a
        Assert.True(rig.Revoke([entry], entry.Id).Swapped);
        Assert.Equal(ReApplyOutcome.Revoked, svc.ReApply(id, EntryFx.Checks(w, entry: entry, catalogSource: rig.Provider), dryRun: true).Outcome);
        Assert.Equal(ReApplyOutcome.Revoked, svc.ReApply(id, EntryFx.Checks(w, entry: entry, catalogSource: rig.Provider), dryRun: false).Outcome);

        // Corrupt current manifest to try forcing fallback to previous slot -> CatalogStore applies newer revocations and still refuses!
        rig.Directory.Write(CatalogStore.Current, CatalogFiles.Manifest, Encoding.UTF8.GetBytes("corrupt"));
        var fallback = svc.ReApply(id, EntryFx.Checks(w, entry: entry, catalogSource: rig.Provider), dryRun: false);
        Assert.True(fallback.Outcome is ReApplyOutcome.Revoked or ReApplyOutcome.UntrustedCatalog, $"unexpected outcome: {fallback.Outcome}");

        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    // =========================================================================
    // 7. ReApply mutation-boundary TOCTOU (changes injected right before Apply)
    // =========================================================================

    [Theory]
    [InlineData("state", ReApplyOutcome.Conflict, "start:Automatic")]
    [InlineData("image", ReApplyOutcome.NoLongerApplicable, "start:Manual")]
    [InlineData("policy-fp", ReApplyOutcome.PolicyControlled, "start:Manual")]
    [InlineData("policy-enum", ReApplyOutcome.PolicyControlled, "start:Manual")]
    [InlineData("dependency", ReApplyOutcome.DependencyChanged, "start:Manual")]
    [InlineData("revoked-catalog", ReApplyOutcome.Revoked, "start:Manual")]
    [InlineData("stale-catalog", ReApplyOutcome.StaleCatalog, "start:Manual")]
    [InlineData("tampered-catalog", ReApplyOutcome.UntrustedCatalog, "start:Manual")]
    [InlineData("approval-revoked", ReApplyOutcome.Unvalidated, "start:Manual")]
    public void ReApply_mutation_boundary_revalidates_all_conditions_right_before_adapter_Apply(
        string race, ReApplyOutcome expectedOutcome, string expectedWorldValue)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var spooler = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };
        var (id, w, entry, rig) = RevertedSignedService(j, service: "spooler", entryId: "disable-spooler", fp: "image:sp1,policy:none", customEntry: spooler);
        using var _ = rig;
        w.MarkMicrosoft(Svc, "spooler");
        var probe = new FakeDependencyProbe();
        var approved = new HashSet<string>(StringComparer.Ordinal) { entry.Id };

        // Apply #1 was the initial seed; Apply #2 is ReApply's actual mutation call (AFTER UndoDetect, DetectOriginal, ApplyBoundaryGuard, MarkApplying!).
        w.ChangeBefore(AdapterCall.Apply, 2, x =>
        {
            switch (race)
            {
                case "state": x.Put(Svc, "spooler", "start:Automatic", "image:sp1,policy:none"); break;
                case "image": x.Put(Svc, "spooler", "start:Manual", "image:sp2,policy:none"); break;
                case "policy-fp": x.Put(Svc, "spooler", "start:Manual", "image:sp1,policy:gpo"); break;
                case "policy-enum": x.MarkPolicyControlled(Svc, "spooler"); break;
                case "dependency": probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present); break;
                case "revoked-catalog": Assert.True(rig.Revoke([entry], entry.Id).Swapped); break;
                case "stale-catalog": rig.AdvanceClock(TimeSpan.FromDays(10)); break;
                case "tampered-catalog": rig.Directory.Write(CatalogStore.Current, CatalogFiles.Manifest, Encoding.UTF8.GetBytes("tampered")); break;
                case "approval-revoked": approved.Remove(entry.Id); break;
            }
        });

        var checks = EntryFx.Checks(w, entry: entry, dependencies: probe, approved: approved, catalogSource: rig.Provider);
        var r = new UndoService(j, w, targets: w, pinnedRootPublicKey: rig.RootPublicKey).ReApply(id, checks, dryRun: false);

        Assert.Equal(expectedOutcome, r.Outcome);
        Assert.Equal(expectedWorldValue, w.ValueOf(Ops.Svc("spooler"))); // NEVER mutated!
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State); // original row NOT marked Reverted!
    }

    // =========================================================================
    // 8. Finding 3: Reentrant authorization & dependency callback safety
    // =========================================================================

    [Theory]
    [InlineData("state", "start:Automatic")]
    [InlineData("image", "start:Manual")]
    [InlineData("policy", "start:Manual")]
    [InlineData("reentrant-apply", "start:Manual")]
    public void FakeSystemAdapter_Apply_refuses_reentrant_mutation_inside_authorization_callback_even_when_callback_returns_approval(
        string mutation, string expectedValueAfter)
    {
        var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1,policy:none");
        var op = Ops.Svc("foo-svc");
        var expected = w.Detect(op);

        var pre = MutationPrecondition.Expecting(expected, _ =>
        {
            switch (mutation)
            {
                case "state":
                    w.Put(Svc, "foo-svc", "start:Automatic", "image:v1,policy:none");
                    break;
                case "image":
                    w.Put(Svc, "foo-svc", "start:Manual", "image:v2,policy:none");
                    break;
                case "policy":
                    w.MarkPolicyControlled(Svc, "foo-svc");
                    break;
                case "reentrant-apply":
                    var nested = w.Apply(op, MutationPrecondition.Expecting(expected));
                    Assert.Equal(AdapterOutcome.PreconditionFailed, nested.Outcome);
                    w.Put(Svc, "foo-svc", "start:Manual", "image:v1,policy:none"); // also bump revision
                    break;
            }
            return null; // callback approves!
        });

        var res = w.Apply(op, pre);

        Assert.Equal(AdapterOutcome.PreconditionFailed, res.Outcome);
        Assert.Equal(expectedValueAfter, w.ValueOf(op)); // MUST NOT overwrite the reentrantly mutated target!
    }

    [Theory]
    [InlineData("state", "start:Automatic")]
    [InlineData("image", "start:Disabled")]
    [InlineData("policy", "start:Disabled")]
    [InlineData("reentrant-undo", "start:Disabled")]
    public void FakeSystemAdapter_Undo_refuses_reentrant_mutation_inside_authorization_callback_even_when_callback_returns_approval(
        string mutation, string expectedValueAfter)
    {
        var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Disabled", "image:v1,policy:none");
        var op = Ops.Svc("foo-svc");
        var expected = w.Detect(op);
        var restore = new StateSnapshot(Svc, "foo-svc", "start:Manual", "image:v1,policy:none");

        var pre = MutationPrecondition.Expecting(expected, _ =>
        {
            switch (mutation)
            {
                case "state":
                    w.Put(Svc, "foo-svc", "start:Automatic", "image:v1,policy:none");
                    break;
                case "image":
                    w.Put(Svc, "foo-svc", "start:Disabled", "image:v2,policy:none");
                    break;
                case "policy":
                    w.MarkPolicyControlled(Svc, "foo-svc");
                    break;
                case "reentrant-undo":
                    var nested = w.Undo(op, restore, MutationPrecondition.Expecting(expected));
                    Assert.Equal(AdapterOutcome.PreconditionFailed, nested.Outcome);
                    w.Put(Svc, "foo-svc", "start:Disabled", "image:v1,policy:none"); // bump revision
                    break;
            }
            return null; // callback approves!
        });

        var res = w.Undo(op, restore, pre);

        Assert.Equal(AdapterOutcome.PreconditionFailed, res.Outcome);
        Assert.Equal(expectedValueAfter, w.ValueOf(op)); // MUST NOT overwrite the reentrantly mutated target!
    }

    [Fact]
    public void Executor_Apply_refuses_when_dependency_probe_mutates_target_reentrantly_at_mutation_boundary()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().Put(Svc, "spooler", "start:Manual", "image:sp1").MarkMicrosoft(Svc, "spooler");
        var spooler = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };

        // Probe #1 = Executor.Assess; Probe #2 = ChangeRunner applyGuard before MarkApplying;
        // Probe #3 = inside adapter.Apply's AuthorizationCheck -> mutates target on same thread and returns Absent (approval)!
        var calls = 0;
        var reentrantProbe = new ScriptedDependencyProbe(_ =>
        {
            if (++calls == 3)
                w.Put(Svc, "spooler", "start:Automatic", "image:sp1");
            return DependencyPresence.Absent;
        });

        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: reentrantProbe);
        var report = exec.Execute("b1", [spooler], EntryFx.Real(spooler.Id));

        Assert.True(calls >= 3);
        Assert.True(report.Halted);
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc("spooler"))); // MUST NOT be overwritten to Disabled!
        Assert.Equal(ChangeState.Conflict, Assert.Single(j.Changes("b1")).State);
    }

    [Fact]
    public void UndoService_refuses_when_RollbackGuard_mutates_target_reentrantly_at_mutation_boundary()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter().Put(Svc, "foo-svc", "start:Manual", "image:v1");
        var id = new ChangeRunner(j, w).Run("b1", [Ops.Spec(Ops.Svc("foo-svc"), "entry-a")]).Changes[0].ChangeId;

        var calls = 0;
        var opts = UndoOptions.Live with
        {
            RollbackGuard = (_, _) =>
            {
                // Call 1 = Assess, Call 2 = inside adapter.Undo AuthorizationCheck -> mutates target & approves!
                if (++calls == 2)
                    w.Put(Svc, "foo-svc", "start:Automatic", "image:v1");
                return null;
            },
        };

        var r = new UndoService(j, w, targets: w).Undo(id, opts);

        Assert.Equal(2, calls);
        Assert.Equal(UndoVerdict.Conflict, r.Verdict);
        Assert.False(r.WorldChanged);
        Assert.Equal("start:Automatic", w.ValueOf(Ops.Svc("foo-svc")));
    }

    // =========================================================================
    // 9. Finding 4: ReApply & Executor rollback fail closed on blocked/unresolved dependencies
    // =========================================================================

    [Theory]
    [InlineData("blocked")]
    [InlineData("throwing-probe")]
    [InlineData("catalog-revoked")]
    [InlineData("catalog-tampered")]
    public void ReApply_verification_failure_rollback_fails_closed_on_blocked_or_unresolved_dependencies_and_catalog_errors(string failureMode)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var spooler = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };
        var (id, w, entry, rig) = RevertedSignedService(j, service: "spooler", entryId: "disable-spooler", fp: "image:sp1,policy:none", customEntry: spooler);
        using var _ = rig;
        w.MarkMicrosoft(Svc, "spooler");
        var probe = new FakeDependencyProbe();

        // Initial Apply was #1, Verify #1. ReApply runs Apply #2 (succeeds) and Verify #2 (fails -> triggers RollBack).
        // Right before Verify #2, inject blocked dependency, throwing dependency probe, revoked catalog, or tampered catalog!
        w.FailOn(AdapterCall.Verify, 2, FaultMode.ReturnFailed, "verify failed");
        w.ChangeBefore(AdapterCall.Verify, 2, _ =>
        {
            switch (failureMode)
            {
                case "blocked": probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present); break;
                case "throwing-probe": probe.Unreadable(DependencyCheck.PrintersInstalled); break;
                case "catalog-revoked": Assert.True(rig.Revoke([entry], entry.Id).Swapped); break;
                case "catalog-tampered": rig.Directory.Write(CatalogStore.Current, CatalogFiles.Manifest, Encoding.UTF8.GetBytes("corrupt")); break;
            }
        });

        var checks = EntryFx.Checks(w, entry: entry, dependencies: probe, catalogSource: rig.Provider);
        var r = new UndoService(j, w, targets: w, pinnedRootPublicKey: rig.RootPublicKey).ReApply(id, checks, dryRun: false);

        Assert.Equal(0, w.CallCount(AdapterCall.Undo)); // RollBack MUST refuse BEFORE calling adapter.Undo!
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("spooler"))); // Current state preserved!
        Assert.Equal(ChangeState.Conflict, j.Get(r.NewChangeId!)!.State);
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State);
    }

    [Fact]
    public void Executor_verification_failure_rollback_fails_closed_when_dependency_probe_becomes_unreadable()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "spooler", "start:Manual", "image:sp1")
            .MarkMicrosoft(Svc, "spooler")
            .FailOn(AdapterCall.Verify, 1);
        var probe = new FakeDependencyProbe();
        w.ChangeBefore(AdapterCall.Verify, 1, _ => probe.Unreadable(DependencyCheck.PrintersInstalled));
        var spooler = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };

        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        _ = exec.Execute("b1", [spooler], EntryFx.Real(spooler.Id));

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("spooler")));
        Assert.Equal(ChangeState.Conflict, Assert.Single(j.Changes("b1")).State);
    }

    // =========================================================================
    // 10. Finding 5: Independent engine root trust required for ReApply
    // =========================================================================

    [Fact]
    public void ReApply_is_disabled_when_UndoService_has_no_independently_configured_root_pin()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry, rig) = RevertedSignedService(j);
        using var _ = rig;
        var appliesBefore = w.CallCount(AdapterCall.Apply);
        var checks = EntryFx.Checks(w, entry: entry, catalogSource: rig.Provider);

        // Default constructor (null pin) MUST disable ReApply in both dry-run and live modes!
        var defaultSvc = new UndoService(j, w, targets: w);
        Assert.Equal(ReApplyOutcome.UntrustedCatalog, defaultSvc.ReApply(id, checks, dryRun: true).Outcome);
        Assert.Equal(ReApplyOutcome.UntrustedCatalog, defaultSvc.ReApply(id, checks, dryRun: false).Outcome);

        // Empty pin MUST also fail closed!
        var emptyPinSvc = new UndoService(j, w, targets: w, pinnedRootPublicKey: []);
        Assert.Equal(ReApplyOutcome.UntrustedCatalog, emptyPinSvc.ReApply(id, checks, dryRun: false).Outcome);

        // Even an attacker who creates both CatalogStore AND VerifiedCatalogProvider with their own root key fails on default UndoService!
        using var attackerRig = EntryFx.SignedCatalog(entry);
        var attackerChecks = EntryFx.Checks(w, entry: entry, catalogSource: attackerRig.Provider);
        Assert.Equal(ReApplyOutcome.UntrustedCatalog, defaultSvc.ReApply(id, attackerChecks, dryRun: false).Outcome);

        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
        Assert.Equal(ChangeState.Verified, j.Get(id)!.State);
    }

    [Fact]
    public void ReApply_refuses_provider_substitution_and_wrong_root_in_both_dry_run_and_live_modes()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var (id, w, entry, trustedRig) = RevertedSignedService(j);
        using var _t = trustedRig;
        using var attackerRig = EntryFx.SignedCatalog(entry);
        var appliesBefore = w.CallCount(AdapterCall.Apply);

        // Engine independently pinned to trustedRig.RootPublicKey; caller substitutes attackerRig.Provider (self-consistent under attacker's root).
        var svc = new UndoService(j, w, targets: w, pinnedRootPublicKey: trustedRig.RootPublicKey);
        var substituted = EntryFx.Checks(w, entry: entry, catalogSource: attackerRig.Provider);

        Assert.Equal(ReApplyOutcome.UntrustedCatalog, svc.ReApply(id, substituted, dryRun: true).Outcome);
        Assert.Equal(ReApplyOutcome.UntrustedCatalog, svc.ReApply(id, substituted, dryRun: false).Outcome);
        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc()));
    }

    // =========================================================================
    // 11. Blocker 4: Restore-direction dependency safety across all rollback & undo paths
    // =========================================================================

    private static CatalogEntry ServiceToManual(string service, DependencyCheck requiredCheck, string id) =>
        EntryFx.Service(service, undo: ServiceStartType.Disabled, id: id) with
        {
            Operations = [Ops.Svc(service, ServiceStartType.Manual), Ops.Svc(service, ServiceStartType.Disabled)],
            Detect = [Ops.Svc(service, ServiceStartType.Manual)],
            Apply = [Ops.Svc(service, ServiceStartType.Manual)],
            Verify = [Ops.Svc(service, ServiceStartType.Manual)],
            Undo = [Ops.Svc(service, ServiceStartType.Disabled)],
            DependencyChecks = [requiredCheck],
        };

    [Theory]
    [InlineData("present")]
    [InlineData("unknown")]
    [InlineData("null-probe")]
    [InlineData("throwing-probe")]
    [InlineData("present-at-undo-boundary")]
    public void Executor_rollback_evaluates_restore_direction_dependencies_when_spooler_changes_Disabled_to_Manual(string mode)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none")
            .MarkMicrosoft(Svc, "spooler")
            .FailOn(AdapterCall.Verify, 1);

        var probe = mode == "null-probe" ? null : new FakeDependencyProbe();
        if (mode == "present")
            w.ChangeBefore(AdapterCall.Verify, 1, _ => probe!.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));
        else if (mode == "unknown")
            w.ChangeBefore(AdapterCall.Verify, 1, _ => probe!.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Unknown));
        else if (mode == "throwing-probe")
            w.ChangeBefore(AdapterCall.Verify, 1, _ => probe!.Unreadable(DependencyCheck.PrintersInstalled));
        else if (mode == "present-at-undo-boundary")
            w.ChangeBefore(AdapterCall.Undo, 1, _ => probe!.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));

        var entry = ServiceToManual("spooler", DependencyCheck.PrintersInstalled, "enable-spooler-manual");
        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        _ = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));

        // Forward Apply set start:Manual; rollback MUST fail closed and preserve start:Manual instead of restoring Disabled!
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));
        Assert.Equal(ChangeState.Conflict, Assert.Single(j.Changes("b1")).State);
        if (mode != "present-at-undo-boundary")
            Assert.Equal(0, w.CallCount(AdapterCall.Undo));
    }

    [Fact]
    public void Executor_rollback_restores_spooler_to_Disabled_when_probe_confirms_no_printers_installed()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none")
            .MarkMicrosoft(Svc, "spooler")
            .FailOn(AdapterCall.Verify, 1);
        var probe = new FakeDependencyProbe().Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent);

        var entry = ServiceToManual("spooler", DependencyCheck.PrintersInstalled, "enable-spooler-manual");
        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        _ = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));

        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("spooler")));
        Assert.Equal(ChangeState.RolledBack, Assert.Single(j.Changes("b1")).State);
        Assert.Contains(DependencyCheck.PrintersInstalled, probe.Asked);
    }

    [Theory]
    [InlineData("bthserv", DependencyCheck.BluetoothAdapter, "enable-bthserv-manual")]
    [InlineData("WSearch", DependencyCheck.SearchDependents, "enable-wsearch-manual")]
    public void Executor_rollback_evaluates_restore_direction_dependencies_for_other_sensitive_services(
        string service, DependencyCheck check, string entryId)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, service, "start:Disabled", "image:svc1,policy:none")
            .MarkMicrosoft(Svc, service)
            .FailOn(AdapterCall.Verify, 1);
        var probe = new FakeDependencyProbe();
        w.ChangeBefore(AdapterCall.Verify, 1, _ => probe.Set(check, DependencyPresence.Present));

        var entry = ServiceToManual(service, check, entryId);
        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        _ = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));

        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc(service)));
        Assert.Equal(ChangeState.Conflict, Assert.Single(j.Changes("b1")).State);
    }

    [Theory]
    [InlineData("present")]
    [InlineData("null-probe")]
    [InlineData("throwing-probe")]
    [InlineData("present-at-undo-boundary")]
    public void Executor_rollback_evaluates_restore_direction_dependencies_for_declared_BatteryPresent_on_service_restore(string mode)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none")
            .FailOn(AdapterCall.Verify, 1);

        var probe = mode == "null-probe" ? null : new FakeDependencyProbe();
        if (mode == "present")
            w.ChangeBefore(AdapterCall.Verify, 1, _ => probe!.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present));
        else if (mode == "throwing-probe")
            w.ChangeBefore(AdapterCall.Verify, 1, _ => probe!.Unreadable(DependencyCheck.BatteryPresent));
        else if (mode == "present-at-undo-boundary")
            w.ChangeBefore(AdapterCall.Undo, 1, _ => probe!.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present));

        var entry = ServiceToManual("BatteryHelperSvc", DependencyCheck.BatteryPresent, "enable-battery-helper");
        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        _ = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));

        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
        Assert.Equal(ChangeState.Conflict, Assert.Single(j.Changes("b1")).State);
    }

    [Theory]
    [InlineData("present")]
    [InlineData("unknown")]
    [InlineData("null-probe")]
    [InlineData("throwing-probe")]
    [InlineData("present-at-undo-boundary")]
    public void ReApply_rollback_evaluates_restore_direction_dependencies_when_spooler_changes_Disabled_to_Manual(string mode)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var entry = ServiceToManual("spooler", DependencyCheck.PrintersInstalled, "enable-spooler-manual");
        using var rig = EntryFx.SignedCatalog(entry);

        // Initial apply: spooler transitioned Disabled -> Manual (Verified), then reverted to Disabled by OS.
        var w = new FakeSystemAdapter()
            .Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none")
            .MarkMicrosoft(Svc, "spooler");
        var initProbe = new FakeDependencyProbe().Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent);
        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: initProbe);
        _ = exec.Execute("init", [entry], EntryFx.Real(entry.Id));
        var origId = Assert.Single(j.Changes("init")).ChangeId;
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));

        // OS sets spooler back to Disabled, prompting ReApply back to Manual.
        w.Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none");

        var reApplyProbe = mode == "null-probe" ? null : new FakeDependencyProbe();
        // Verify #2 (ReApply's Verify) fails -> triggers ReApply rollback trying to write start:Disabled!
        w.FailOn(AdapterCall.Verify, 2, FaultMode.ReturnFailed, "verify failed");
        if (mode == "present")
            w.ChangeBefore(AdapterCall.Verify, 2, _ => reApplyProbe!.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));
        else if (mode == "unknown")
            w.ChangeBefore(AdapterCall.Verify, 2, _ => reApplyProbe!.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Unknown));
        else if (mode == "throwing-probe")
            w.ChangeBefore(AdapterCall.Verify, 2, _ => reApplyProbe!.Unreadable(DependencyCheck.PrintersInstalled));
        else if (mode == "present-at-undo-boundary")
            w.ChangeBefore(AdapterCall.Undo, 1, _ => reApplyProbe!.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));

        var checks = EntryFx.Checks(w, entry: entry, dependencies: reApplyProbe, catalogSource: rig.Provider);
        var r = new UndoService(j, w, targets: w, pinnedRootPublicKey: rig.RootPublicKey, dependencies: reApplyProbe)
            .ReApply(origId, checks, dryRun: false);

        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler"))); // MUST preserve Manual, never restore Disabled!
        Assert.Equal(ChangeState.Conflict, j.Get(r.NewChangeId!)!.State);
        Assert.Equal(ChangeState.Verified, j.Get(origId)!.State);
    }

    [Theory]
    [InlineData("spooler-present")]
    [InlineData("spooler-throwing")]
    [InlineData("spooler-boundary")]
    [InlineData("battery-service-present")]
    public void MultiOp_entry_rollback_evaluates_restore_direction_dependencies_on_earlier_verified_operations(string mode)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);

        var isSpooler = mode.StartsWith("spooler", StringComparison.Ordinal);
        var svc0 = isSpooler ? "spooler" : "BatteryHelperSvc";
        var op0 = (Operation)Ops.Svc(svc0, ServiceStartType.Manual);
        var undo0 = (Operation)Ops.Svc(svc0, ServiceStartType.Disabled);
        var op1 = Ops.Svc("FooHelperSvc", ServiceStartType.Disabled);
        var undo1 = Ops.Svc("FooHelperSvc", ServiceStartType.Manual);
        var depCheck = isSpooler ? DependencyCheck.PrintersInstalled : DependencyCheck.BatteryPresent;

        var multiEntry = EntryFx.Startup("multi-restore-dep", "foo-helper") with
        {
            Tier = Tier.NeedsOk,
            Operations = [op0, undo0, op1, undo1],
            Detect = [op0, op1],
            Apply = [op0, op1],
            Verify = [op0, op1],
            Undo = [undo0, undo1],
            DependencyChecks = [depCheck],
        };

        var w = new FakeSystemAdapter()
            .Put(Svc, "FooHelperSvc", "start:Manual", "image:gu1,policy:none")
            .Put(Svc, svc0, "start:Disabled", "image:svc0,policy:none");
        if (isSpooler) w.MarkMicrosoft(Svc, "spooler");

        // Op 0 succeeds and is Verified. Op 1 fails Verify (and rolls back gupdate), triggering multi-op rollback of Op 0!
        var probe = new FakeDependencyProbe();
        w.FailOn(AdapterCall.Verify, 2, FaultMode.ReturnFailed, "op1 verify failed");
        if (mode is "spooler-present" or "battery-service-present")
            w.ChangeBefore(AdapterCall.Verify, 2, _ => probe.Set(depCheck, DependencyPresence.Present));
        else if (mode == "spooler-throwing")
            w.ChangeBefore(AdapterCall.Verify, 2, _ => probe.Unreadable(depCheck));
        else if (mode == "spooler-boundary")
            // Undo #1 is op1 (gupdate); Undo #2 is multi-op rollback of op0 (spooler)!
            w.ChangeBefore(AdapterCall.Undo, 2, _ => probe.Set(depCheck, DependencyPresence.Present));

        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
        _ = exec.Execute("b1", [multiEntry], EntryFx.Real(multiEntry.Id));

        var rows = j.Changes("b1").OrderBy(r => r.OpIndex).ToList();
        Assert.Equal(2, rows.Count);
        Assert.Equal(ChangeState.Conflict, rows[0].State); // Op 0 rollback MUST fail closed and record Conflict!
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc(svc0)));
    }

    [Fact]
    public void UndoService_Undo_and_RevertForUninstall_enforce_restore_direction_dependencies_and_fail_closed_even_with_RestoreAnyway()
    {
        // Case 1: Printer present, unavailable probe, throwing probe, and boundary flip ALL fail closed when undoing spooler Disabled -> Manual!
        foreach (var mode in new[] { "present", "present-restore-anyway", "null-probe", "throwing-probe", "boundary-flip" })
        {
            using var dir = new TempDataDirectory();
            using var j = ChangeJournal.Open(dir);
            var w = new FakeSystemAdapter()
                .Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none")
                .MarkMicrosoft(Svc, "spooler");
            var initExec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()),
                dependencies: new FakeDependencyProbe().Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent));
            var entry = ServiceToManual("spooler", DependencyCheck.PrintersInstalled, "enable-spooler-manual");
            _ = initExec.Execute("b1", [entry], EntryFx.Real(entry.Id));
            var id = Assert.Single(j.Changes("b1")).ChangeId;
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));

            IDependencyProbe? probe = mode == "null-probe" ? null : new FakeDependencyProbe();
            if (mode is "present" or "present-restore-anyway")
                ((FakeDependencyProbe)probe!).Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present);
            else if (mode == "throwing-probe")
                ((FakeDependencyProbe)probe!).Unreadable(DependencyCheck.PrintersInstalled);
            else if (mode == "boundary-flip")
                w.ChangeBefore(AdapterCall.Undo, 1, _ => ((FakeDependencyProbe)probe!).Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));

            var undoSvc = new UndoService(j, w, targets: w, dependencies: probe);
            var opts = UndoOptions.Live with { RestoreAnyway = mode == "present-restore-anyway" };
            var res = undoSvc.Undo(id, opts);

            Assert.Equal(UndoVerdict.Conflict, res.Verdict);
            Assert.False(res.WorldChanged);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler"))); // NEVER disabled!
            Assert.Equal(ChangeState.Conflict, j.Get(id)!.State);
        }

        // Case 2: RevertForUninstall fails closed and reports LeftAsIs cleanly when printer is present!
        {
            using var dir = new TempDataDirectory();
            using var j = ChangeJournal.Open(dir);
            var w = new FakeSystemAdapter()
                .Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none")
                .MarkMicrosoft(Svc, "spooler");
            var probe = new FakeDependencyProbe().Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent);
            var entry = ServiceToManual("spooler", DependencyCheck.PrintersInstalled, "enable-spooler-manual");
            _ = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe)
                .Execute("b1", [entry], EntryFx.Real(entry.Id));

            probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present);
            var uninstall = new UndoService(j, w, targets: w, dependencies: probe).RevertForUninstall(dryRun: false);
            Assert.False(uninstall.Clean);
            Assert.Single(uninstall.LeftAsIs);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));
        }

        // Case 3: Positive control — undoing spooler Disabled -> Manual SUCCEEDS when probe confirms no printers installed!
        {
            using var dir = new TempDataDirectory();
            using var j = ChangeJournal.Open(dir);
            var w = new FakeSystemAdapter()
                .Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none")
                .MarkMicrosoft(Svc, "spooler");
            var probe = new FakeDependencyProbe().Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent);
            var entry = ServiceToManual("spooler", DependencyCheck.PrintersInstalled, "enable-spooler-manual");
            _ = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe)
                .Execute("b1", [entry], EntryFx.Real(entry.Id));
            var id = Assert.Single(j.Changes("b1")).ChangeId;

            var res = new UndoService(j, w, targets: w, dependencies: probe).Undo(id, UndoOptions.Live);
            Assert.Equal(UndoVerdict.Restore, res.Verdict);
            Assert.True(res.WorldChanged);
            Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("spooler")));
        }

        // Case 4: Non-disabling restore (spooler Manual -> Disabled, printer added later, user undoes back to Manual) STILL succeeds!
        {
            using var dir = new TempDataDirectory();
            using var j = ChangeJournal.Open(dir);
            var w = new FakeSystemAdapter()
                .Put(Svc, "spooler", "start:Manual", "image:sp1,policy:none")
                .MarkMicrosoft(Svc, "spooler");
            var probe = new FakeDependencyProbe().Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent);
            var disableEntry = EntryFx.Service("spooler", id: "disable-spooler") with { DependencyChecks = [DependencyCheck.PrintersInstalled] };
            _ = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe)
                .Execute("b1", [disableEntry], EntryFx.Real(disableEntry.Id));
            var id = Assert.Single(j.Changes("b1")).ChangeId;
            Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("spooler")));

            probe.Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present);
            var res = new UndoService(j, w, targets: w, dependencies: probe).Undo(id, UndoOptions.Live);
            Assert.Equal(UndoVerdict.Restore, res.Verdict);
            Assert.True(res.WorldChanged);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));
        }

        // Case 5: Startup entry restoring enabled:Disabled with declared BatteryPresent fails closed when battery is present!
        {
            using var dir = new TempDataDirectory();
            using var j = ChangeJournal.Open(dir);
            var op = Ops.Startup("BatteryHelper", EnabledState.Enabled);
            var w = new FakeSystemAdapter().Put(OperationKind.DisableStartupEntry, "BatteryHelper", "enabled:Disabled", "image:bh1,policy:none");
            var batch = new ChangeRunner(j, w).Run("b1", [new ChangeSpec("enable-battery-helper", 0, op, Reversibility.Reversible)]);
            var id = Assert.Single(batch.Changes).ChangeId;
            Assert.Equal("enabled:Enabled", w.ValueOf(op));

            var probe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
            var res = new UndoService(j, w, targets: w, dependencies: probe)
                .Undo(id, UndoOptions.Live with { DependencyChecks = [DependencyCheck.BatteryPresent] });
            Assert.Equal(UndoVerdict.Conflict, res.Verdict);
            Assert.False(res.WorldChanged);
            Assert.Equal("enabled:Enabled", w.ValueOf(op));
        }
    }

    [Theory]
    [InlineData("present")]
    [InlineData("null-probe")]
    [InlineData("throwing-probe")]
    [InlineData("boundary-flip")]
    [InlineData("missing-metadata")]
    [InlineData("absent-allows")]
    public void Direct_ChangeRunner_rollback_evaluates_restore_direction_dependencies_and_fails_closed(string mode)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none")
            .FailOn(AdapterCall.Verify, 1);

        IDependencyProbe? probe = mode == "null-probe" ? null : new FakeDependencyProbe();
        if (mode == "present")
            ((FakeDependencyProbe)probe!).Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present);
        else if (mode == "throwing-probe")
            ((FakeDependencyProbe)probe!).Unreadable(DependencyCheck.PrintersInstalled);
        else if (mode == "boundary-flip")
            w.ChangeBefore(AdapterCall.Undo, 1, _ => ((FakeDependencyProbe)probe!).Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present));
        else if (mode is "absent-allows" or "missing-metadata")
            ((FakeDependencyProbe)probe!).Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent);

        IReadOnlyList<DependencyCheck>? persisted = mode == "missing-metadata" ? null : [DependencyCheck.PrintersInstalled];
        var spec = new ChangeSpec("enable-spooler-manual", 0, Ops.Svc("spooler", ServiceStartType.Manual), Reversibility.Reversible, persisted);
        var batch = new ChangeRunner(j, w, dependencies: probe).Run("b1", [spec]);
        var row = Assert.Single(batch.Changes);

        if (mode == "absent-allows")
        {
            Assert.Equal(ChangeState.RolledBack, row.State);
            Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("spooler")));
        }
        else
        {
            Assert.Equal(ChangeState.Conflict, row.State);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));
        }
    }

    // =========================================================================
    // 12. Blocker 1: Durable journal persistence of dependency checks across ALL undo paths
    // =========================================================================

    [Theory]
    [InlineData("undo-individual")]
    [InlineData("undo-weaken-attempt")]
    [InlineData("undo-restore-anyway")]
    [InlineData("revert-all")]
    [InlineData("revert-for-uninstall")]
    [InlineData("ipc-undo-without-catalog")]
    public void Persisted_BatteryPresent_check_is_enforced_across_every_undo_path_after_restart(string path)
    {
        using var dir = new TempDataDirectory();
        var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none");
        var entry = ServiceToManual("BatteryHelperSvc", DependencyCheck.BatteryPresent, "enable-battery-helper");
        string changeId;

        // 1. Apply via Executor with BatteryPresent absent, let it verify, then simulate full process restart (Dispose journal).
        using (var j1 = ChangeJournal.Open(dir))
        {
            var initProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
            var exec = new Executor(j1, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: initProbe);
            var report = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));
            Assert.Equal(EntryDisposition.Executed, Assert.Single(report.Entries).Disposition);
            var row = Assert.Single(j1.Changes("b1"));
            Assert.Equal(ChangeState.Verified, row.State);
            Assert.True(row.HasPersistedDependencyChecks);
            Assert.Equal([DependencyCheck.BatteryPresent], row.DependencyChecks);
            changeId = row.ChangeId;
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
        }

        // 2. Reload journal from disk in a brand-new ChangeJournal + UndoService (NO CatalogEntry in memory!)
        // and flip BatteryPresent -> Present.
        using var j2 = ChangeJournal.Open(dir);
        Assert.True(j2.Integrity.Ok);
        var reloaded = j2.Get(changeId)!;
        Assert.True(reloaded.HasPersistedDependencyChecks);
        Assert.Equal([DependencyCheck.BatteryPresent], reloaded.DependencyChecks);

        var liveProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
        var undoSvc = new UndoService(j2, w, targets: w, dependencies: liveProbe);

        switch (path)
        {
            case "undo-individual":
            {
                var r = undoSvc.Undo(changeId, UndoOptions.Live);
                Assert.Equal(UndoVerdict.Conflict, r.Verdict);
                Assert.False(r.WorldChanged);
                break;
            }
            case "undo-weaken-attempt":
            {
                // Caller tries to weaken persisted checks by passing empty DependencyChecks = [].
                var r = undoSvc.Undo(changeId, UndoOptions.Live with { DependencyChecks = [] });
                Assert.Equal(UndoVerdict.Conflict, r.Verdict);
                Assert.False(r.WorldChanged);
                break;
            }
            case "undo-restore-anyway":
            {
                var r = undoSvc.Undo(changeId, UndoOptions.Live with { RestoreAnyway = true, DependencyChecks = [] });
                Assert.Equal(UndoVerdict.Conflict, r.Verdict);
                Assert.False(r.WorldChanged);
                break;
            }
            case "revert-all":
            {
                var results = undoSvc.RevertAll(dryRun: false);
                var r = Assert.Single(results);
                Assert.Equal(UndoVerdict.Conflict, r.Verdict);
                Assert.False(r.WorldChanged);
                break;
            }
            case "revert-for-uninstall":
            {
                var uninstall = undoSvc.RevertForUninstall(dryRun: false);
                Assert.False(uninstall.Clean);
                Assert.Single(uninstall.LeftAsIs);
                Assert.Equal(UndoVerdict.Conflict, Assert.Single(uninstall.Results).Verdict);
                break;
            }
            case "ipc-undo-without-catalog":
            {
                // Even when the catalog no longer contains the entry, IPC Undo enforces the journal's persisted checks!
                var emptyCatalog = new InMemoryEngineCatalog([]);
                var ipcSettings = new EngineIpcSettings
                {
                    FeatureVersion = EntryFx.Fv,
                    Pc = EntryFx.Pc,
                    DryRun = false,
                    ExplicitOptIn = true,
                };
                var handler = new RequestHandler(
                    j2, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()),
                    emptyCatalog, ipcSettings, dependencies: liveProbe);
                // A preview with no fix list says why, instead of "unknown entry".
                Assert.Equal(ErrorCode.CatalogRejected, Assert.Throws<Revifox.Ipc.Server.RequestRejectedException>(() => handler.PlanBatch(
                    new ApplyBatchBody { BatchId = "p", EntryIds = [entry.Id], ApprovedEntryIds = [], Parameters = [] }, CancellationToken.None)).Code);
                var reply = handler.UndoChange(new UndoChangeBody { ChangeId = changeId, RestoreAnyway = true }, CancellationToken.None);
                Assert.Equal(WireUndoVerdict.Conflict, reply.Verdict);
                Assert.False(reply.WorldChanged);
                break;
            }
        }

        // In EVERY path: BatteryHelperSvc stays start:Manual, Undo never wrote Disabled, and journal records Conflict!
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
        Assert.Equal(ChangeState.Conflict, j2.Get(changeId)!.State);
        Assert.Contains(DependencyCheck.BatteryPresent, liveProbe.Asked);
    }

    [Theory]
    [InlineData("null-probe-revert-all")]
    [InlineData("throwing-probe-revert-all")]
    [InlineData("boundary-flip-revert-all")]
    [InlineData("boundary-flip-uninstall")]
    [InlineData("absent-allows-revert-for-uninstall")]
    public void Bulk_undo_handles_unavailable_throwing_boundary_flip_and_absent_BatteryPresent_after_restart(string mode)
    {
        using var dir = new TempDataDirectory();
        var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none");
        var entry = ServiceToManual("BatteryHelperSvc", DependencyCheck.BatteryPresent, "enable-battery-helper");
        string changeId;

        using (var j1 = ChangeJournal.Open(dir))
        {
            var initProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
            var exec = new Executor(j1, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: initProbe);
            _ = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));
            changeId = Assert.Single(j1.Changes("b1")).ChangeId;
        }

        using var j2 = ChangeJournal.Open(dir);
        IDependencyProbe? probe = mode == "null-probe-revert-all" ? null : new FakeDependencyProbe();
        if (mode == "throwing-probe-revert-all")
            ((FakeDependencyProbe)probe!).Unreadable(DependencyCheck.BatteryPresent);
        else if (mode is "boundary-flip-revert-all" or "boundary-flip-uninstall")
            w.ChangeBefore(AdapterCall.Undo, 1, _ => ((FakeDependencyProbe)probe!).Set(DependencyCheck.BatteryPresent, DependencyPresence.Present));
        else if (mode == "absent-allows-revert-for-uninstall")
            ((FakeDependencyProbe)probe!).Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);

        var undoSvc = new UndoService(j2, w, targets: w, dependencies: probe);

        if (mode == "absent-allows-revert-for-uninstall")
        {
            var uninstall = undoSvc.RevertForUninstall(dryRun: false);
            Assert.True(uninstall.Clean);
            Assert.Empty(uninstall.LeftAsIs);
            Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
            Assert.Equal(ChangeState.Reverted, j2.Get(changeId)!.State);
        }
        else if (mode == "boundary-flip-uninstall")
        {
            var uninstall = undoSvc.RevertForUninstall(dryRun: false);
            Assert.False(uninstall.Clean);
            Assert.Single(uninstall.LeftAsIs);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
            Assert.Equal(ChangeState.Conflict, j2.Get(changeId)!.State);
        }
        else
        {
            var results = undoSvc.RevertAll(dryRun: false);
            Assert.Equal(UndoVerdict.Conflict, Assert.Single(results).Verdict);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
            Assert.Equal(ChangeState.Conflict, j2.Get(changeId)!.State);
        }
    }

    [Fact]
    public void Legacy_and_missing_dependency_metadata_fail_closed_on_disabling_restore_and_detect_policy_tampering()
    {
        // Case A: True legacy journal DB (pre-change_policies schema: NO change_policies table at all!).
        using (var dir = new TempDataDirectory())
        {
            var w = new FakeSystemAdapter()
                .Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none")
                .Put(Svc, "foo-svc", "start:Manual", "image:fs1,policy:none");

            string disablingRestoreId;
            string nonDisablingRestoreId;
            using (var j1 = ChangeJournal.Open(dir))
            {
                // Plan two changes with null (legacy/missing) dependency metadata so their hashes match legacy v1 format.
                var batch = new ChangeRunner(j1, w).Run("legacy",
                [
                    new ChangeSpec("legacy-enable-bh", 0, Ops.Svc("BatteryHelperSvc", ServiceStartType.Manual), Reversibility.Reversible, DependencyChecks: null),
                    new ChangeSpec("legacy-disable-foo", 0, Ops.Svc("foo-svc", ServiceStartType.Disabled), Reversibility.Reversible, DependencyChecks: null),
                ]);
                disablingRestoreId = batch.Changes[0].ChangeId;
                nonDisablingRestoreId = batch.Changes[1].ChangeId;
                Assert.Equal(ChangeState.Verified, batch.Changes[0].State);
                Assert.Equal(ChangeState.Verified, batch.Changes[1].State);
            }

            // Drop change_policies completely to simulate an actual legacy journal.db created before this schema existed!
            Raw.Exec(dir.GetFilePath(ChangeJournal.FileName), "DROP TABLE change_policies;");

            using var jLegacy = ChangeJournal.Open(dir);
            Assert.True(jLegacy.Integrity.Ok);
            Assert.False(jLegacy.Get(disablingRestoreId)!.HasPersistedDependencyChecks);
            Assert.Null(jLegacy.Get(disablingRestoreId)!.DependencyChecks);

            // Even with a probe reporting Absent for everything AND RestoreAnyway = true AND empty DependencyChecks = [],
            // a disabling restore on a legacy/missing-metadata record MUST FAIL CLOSED!
            var allAbsentProbe = new FakeDependencyProbe();
            var undoSvc = new UndoService(jLegacy, w, targets: w, dependencies: allAbsentProbe);

            var r1 = undoSvc.Undo(disablingRestoreId, UndoOptions.Live with { RestoreAnyway = true, DependencyChecks = [] });
            Assert.Equal(UndoVerdict.Conflict, r1.Verdict);
            Assert.False(r1.WorldChanged);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));

            var uninstall = undoSvc.RevertForUninstall(dryRun: false);
            Assert.False(uninstall.Clean);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));

            // Meanwhile, the non-disabling restore (foo-svc: Disabled -> Manual) succeeded during RevertForUninstall!
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("foo-svc")));
            Assert.Equal(ChangeState.Reverted, jLegacy.Get(nonDisablingRestoreId)!.State);
        }

        // Case B: Tampering with persisted change_policies (weakening, deleting, or inserting orphan rows) breaks hash chain!
        foreach (var tamperSql in new[]
        {
            "UPDATE change_policies SET dependency_checks = '' WHERE change_id = 'b1:0';",
            "DELETE FROM change_policies WHERE change_id = 'b1:0';",
            "INSERT INTO change_policies(change_id, dependency_checks) VALUES('ghost:99', '');",
        })
        {
            using var dir = new TempDataDirectory();
            var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none");
            var entry = ServiceToManual("BatteryHelperSvc", DependencyCheck.BatteryPresent, "enable-battery-helper");
            using (var j1 = ChangeJournal.Open(dir))
            {
                var exec = new Executor(j1, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()),
                    dependencies: new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent));
                _ = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));
            }

            Raw.Exec(dir.GetFilePath(ChangeJournal.FileName), tamperSql);

            using var jTampered = ChangeJournal.Open(dir);
            Assert.False(jTampered.Integrity.Ok);
            Assert.Throws<JournalTamperedException>(() => jTampered.Changes());
        }
    }

    [Fact]
    public void ReApply_persists_dependency_checks_on_reapplied_row_and_enforces_them_on_bulk_undo_and_rollback()
    {
        using var dir = new TempDataDirectory();
        var entry = ServiceToManual("BatteryHelperSvc", DependencyCheck.BatteryPresent, "enable-battery-helper");
        using var rig = EntryFx.SignedCatalog(entry);
        var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none");
        string origId;
        string reAppliedId;

        using (var j1 = ChangeJournal.Open(dir))
        {
            var probe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
            var exec = new Executor(j1, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
            _ = exec.Execute("init", [entry], EntryFx.Real(entry.Id));
            origId = Assert.Single(j1.Changes("init")).ChangeId;

            // OS reverts BatteryHelperSvc back to Disabled; ReApply restores Manual as a new change row.
            w.Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none");
            var checks = EntryFx.Checks(w, entry: entry, dependencies: probe, catalogSource: rig.Provider);
            var re = new UndoService(j1, w, targets: w, pinnedRootPublicKey: rig.RootPublicKey, dependencies: probe)
                .ReApply(origId, checks, dryRun: false);
            Assert.Equal(ReApplyOutcome.ReApplied, re.Outcome);
            reAppliedId = re.NewChangeId!;
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
        }

        // Reload after restart: the re-applied row MUST carry persisted BatteryPresent and block bulk undo when Present!
        using (var j2 = ChangeJournal.Open(dir))
        {
            Assert.Equal([DependencyCheck.BatteryPresent], j2.Get(reAppliedId)!.DependencyChecks);
            var presentProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
            var bulk = new UndoService(j2, w, targets: w, dependencies: presentProbe).RevertAll(dryRun: false);
            Assert.Equal(UndoVerdict.Conflict, Assert.Single(bulk).Verdict);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
        }
    }

    [Fact]
    public void Recovery_never_mutates_targets_for_interrupted_dependency_sensitive_disabling_original()
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "spooler", "start:Disabled", "image:sp1,policy:none")
            .FailOn(AdapterCall.Verify, 1);

        // Crash right after VerifyFailed is committed, before rollback runs.
        var kill = new CrashAtKillPoint(new(0, Step.MarkVerifyFailed, Phase.After));
        var spec = new ChangeSpec("enable-spooler-manual", 0, Ops.Svc("spooler", ServiceStartType.Manual), Reversibility.Reversible);
        Assert.Throws<SimulatedCrash>(() => _ = new ChangeRunner(j, w, kill).Run("b1", [spec]));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));

        var appliesBefore = w.CallCount(AdapterCall.Apply);
        var undosBefore = w.CallCount(AdapterCall.Undo);
        var rec = Recovery.Run(j, w);

        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal(undosBefore, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("spooler")));
        Assert.Equal(1, rec.NeedsDecision);
    }

    // =========================================================================
    // 13. Consolidated Authorization Regressions (Findings 1 & 2)
    // =========================================================================

    [Fact]
    public void ReApply_cannot_bypass_persisted_dependency_requirement_when_newer_signed_catalog_omits_check()
    {
        // Finding 1: Apply signed BatteryHelperSvc disable entry with BatteryPresent (Absent),
        // restore to Manual, set probe Present, load newer signed catalog with same op and NO declared checks.
        // ReApply MUST evaluate persisted ∪ current checks both upfront and at the mutation boundary.
        using var dir = new TempDataDirectory();
        var originalEntry = EntryFx.Service("BatteryHelperSvc", id: "disable-battery-helper") with
        {
            DependencyChecks = [DependencyCheck.BatteryPresent],
        };
        var weakenedEntry = originalEntry with { DependencyChecks = [] };

        using var rig = EntryFx.SignedCatalog(originalEntry);
        var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Manual", "image:bh1,policy:none");

        using var j = ChangeJournal.Open(dir);
        var initProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
        var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: initProbe);
        var initReport = exec.Execute("init", [originalEntry], EntryFx.Real(originalEntry.Id));
        Assert.Equal(EntryDisposition.Executed, Assert.Single(initReport.Entries).Disposition);
        var origRow = Assert.Single(j.Changes("init"));
        Assert.Equal(ChangeState.Verified, origRow.State);
        Assert.Equal([DependencyCheck.BatteryPresent], origRow.DependencyChecks);
        Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("BatteryHelperSvc")));

        // Restore service to Manual and publish a newer signed catalog omitting DependencyChecks.
        w.Put(Svc, "BatteryHelperSvc", "start:Manual", "image:bh1,policy:none");
        Assert.True(rig.Publish([weakenedEntry]).Swapped);

        var appliesBefore = w.CallCount(AdapterCall.Apply);
        var svc = new UndoService(j, w, targets: w, pinnedRootPublicKey: rig.RootPublicKey);

        // Case A: Upfront check with probe Present (dry-run AND live) MUST refuse.
        var presentProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
        var upfrontChecks = EntryFx.Checks(w, entry: weakenedEntry, dependencies: presentProbe, catalogSource: rig.Provider);
        Assert.Equal(ReApplyOutcome.DependencyChanged, svc.ReApply(origRow.ChangeId, upfrontChecks, dryRun: true).Outcome);
        Assert.Equal(ReApplyOutcome.DependencyChanged, svc.ReApply(origRow.ChangeId, upfrontChecks, dryRun: false).Outcome);
        Assert.Equal(appliesBefore, w.CallCount(AdapterCall.Apply));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
        Assert.Contains(DependencyCheck.BatteryPresent, presentProbe.Asked);

        // Case B: Boundary check — probe is Absent upfront, flips to Present right before adapter.Apply #2.
        var boundaryProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
        w.ChangeBefore(AdapterCall.Apply, 2, _ => boundaryProbe.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present));
        var boundaryChecks = EntryFx.Checks(w, entry: weakenedEntry, dependencies: boundaryProbe, catalogSource: rig.Provider);
        var boundaryResult = svc.ReApply(origRow.ChangeId, boundaryChecks, dryRun: false);
        Assert.Equal(ReApplyOutcome.DependencyChanged, boundaryResult.Outcome);
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
        Assert.Equal(ChangeState.Verified, j.Get(origRow.ChangeId)!.State);
    }

    [Theory]
    [InlineData("executor")]
    [InlineData("direct-runner")]
    public void Immediate_rollback_enforces_planned_journal_policy_even_when_caller_mutates_dependency_list_after_plan(string mode)
    {
        // Finding 2: Mutable BatteryPresent list cleared after Planned commits while probe flips Present and Verify fails.
        // Both Executor and direct ChangeRunner MUST enforce the immutable integrity-checked planned policy.
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);
        var w = new FakeSystemAdapter()
            .Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none")
            .FailOn(AdapterCall.Verify, 1);

        var mutableChecks = new List<DependencyCheck> { DependencyCheck.BatteryPresent };
        var probe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
        w.ChangeBefore(AdapterCall.Verify, 1, _ =>
        {
            mutableChecks.Clear();
            probe.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
        });

        if (mode == "executor")
        {
            var entry = ServiceToManual("BatteryHelperSvc", DependencyCheck.BatteryPresent, "enable-battery-helper") with
            {
                DependencyChecks = mutableChecks,
            };
            var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
            _ = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));
        }
        else
        {
            var spec = new ChangeSpec(
                "enable-battery-helper",
                0,
                Ops.Svc("BatteryHelperSvc", ServiceStartType.Manual),
                Reversibility.Reversible,
                mutableChecks);
            _ = new ChangeRunner(j, w, dependencies: probe).Run("b1", [spec]);
        }

        Assert.Empty(mutableChecks);
        Assert.Equal(0, w.CallCount(AdapterCall.Undo));
        Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
        var row = Assert.Single(j.Changes("b1"));
        Assert.Equal(ChangeState.Conflict, row.State);
        Assert.Equal([DependencyCheck.BatteryPresent], row.DependencyChecks);
        Assert.Contains(DependencyCheck.BatteryPresent, probe.Asked);
    }

    [Theory]
    [InlineData("executor-apply-mutable-clear")]
    [InlineData("executor-multiop-rollback-mutable-clear")]
    [InlineData("undo-options-mutable-clear")]
    [InlineData("ipc-catalog-mutable-clear")]
    [InlineData("mutable-absent-allows")]
    public void Policy_immutability_invariant_holds_across_all_mutation_and_rollback_entry_points(string scenario)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);

        if (scenario == "executor-apply-mutable-clear")
        {
            var mutableChecks = new List<DependencyCheck> { DependencyCheck.BatteryPresent };
            var entry = EntryFx.Service("BatteryHelperSvc", id: "disable-battery-helper") with { DependencyChecks = mutableChecks };
            var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Manual", "image:bh1,policy:none");
            var probe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);

            // Mutate caller-owned list after planning, right before adapter.Apply, while dependency flips Present.
            w.ChangeBefore(AdapterCall.Apply, 1, _ =>
            {
                mutableChecks.Clear();
                probe.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
            });

            var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
            var report = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));

            Assert.True(report.Halted);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
            Assert.Equal([DependencyCheck.BatteryPresent], Assert.Single(j.Changes("b1")).DependencyChecks);
            return;
        }

        if (scenario == "executor-multiop-rollback-mutable-clear")
        {
            var mutableChecks = new List<DependencyCheck> { DependencyCheck.BatteryPresent };
            var op0 = (Operation)Ops.Svc("BatteryHelperSvc", ServiceStartType.Manual);
            var undo0 = (Operation)Ops.Svc("BatteryHelperSvc", ServiceStartType.Disabled);
            var op1 = Ops.Svc("FooHelperSvc", ServiceStartType.Disabled);
            var undo1 = Ops.Svc("FooHelperSvc", ServiceStartType.Manual);
            var multiEntry = EntryFx.Startup("multi-mut", "foo-helper") with
            {
                Tier = Tier.NeedsOk,
                Operations = [op0, undo0, op1, undo1],
                Detect = [op0, op1],
                Apply = [op0, op1],
                Verify = [op0, op1],
                Undo = [undo0, undo1],
                DependencyChecks = mutableChecks,
            };

            var w = new FakeSystemAdapter()
                .Put(Svc, "FooHelperSvc", "start:Manual", "image:gu1,policy:none")
                .Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none")
                .FailOn(AdapterCall.Apply, 2);
            var probe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
            w.ChangeBefore(AdapterCall.Apply, 2, _ =>
            {
                mutableChecks.Clear();
                probe.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
            });

            var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
            _ = exec.Execute("b1", [multiEntry], EntryFx.Real(multiEntry.Id));

            Assert.Empty(mutableChecks);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
            var rows = j.Changes("b1").OrderBy(r => r.OpIndex).ToList();
            Assert.Equal(ChangeState.Conflict, rows[0].State);
            Assert.Equal([DependencyCheck.BatteryPresent], rows[0].DependencyChecks);
            return;
        }

        if (scenario == "undo-options-mutable-clear")
        {
            // Row persisted with empty [], caller strengthens via mutable UndoOptions.DependencyChecks = [BatteryPresent],
            // then clears that list right before adapter.Undo while BatteryPresent flips Present.
            var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none");
            var batch = new ChangeRunner(j, w).Run("b1",
            [
                new ChangeSpec("enable-bh", 0, Ops.Svc("BatteryHelperSvc", ServiceStartType.Manual), Reversibility.Reversible, []),
            ]);
            var id = Assert.Single(batch.Changes).ChangeId;

            var mutableOptChecks = new List<DependencyCheck> { DependencyCheck.BatteryPresent };
            var probe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
            w.ChangeBefore(AdapterCall.Undo, 1, _ =>
            {
                mutableOptChecks.Clear();
                probe.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
            });

            var res = new UndoService(j, w, targets: w, dependencies: probe)
                .Undo(id, UndoOptions.Live with { DependencyChecks = mutableOptChecks });

            Assert.Empty(mutableOptChecks);
            Assert.Equal(UndoVerdict.Conflict, res.Verdict);
            Assert.False(res.WorldChanged);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
            return;
        }

        if (scenario == "ipc-catalog-mutable-clear")
        {
            var mutableChecks = new List<DependencyCheck> { DependencyCheck.BatteryPresent };
            var entry = EntryFx.Service("BatteryHelperSvc", id: "disable-battery-helper") with { DependencyChecks = mutableChecks };
            var catalog = new InMemoryEngineCatalog([entry]);
            // Mutate caller's list AFTER catalog construction, BEFORE IPC ApplyBatch!
            mutableChecks.Clear();

            var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Manual", "image:bh1,policy:none");
            var probe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
            var settings = new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true };
            var handler = new RequestHandler(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), catalog, settings, dependencies: probe);

            var reply = handler.ApplyBatch(handler.Previewed(new ApplyBatchBody
            {
                BatchId = "ipc-b1",
                EntryIds = [entry.Id],
                ApprovedEntryIds = [entry.Id],
                Parameters = [],
            }), CancellationToken.None);

            Assert.Equal(WireDisposition.Refused, Assert.Single(reply.Entries).Disposition);
            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
            return;
        }

        // Positive control: mutable list cleared after plan, probe stays Absent -> rollback succeeds cleanly.
        {
            var mutableChecks = new List<DependencyCheck> { DependencyCheck.BatteryPresent };
            var w = new FakeSystemAdapter()
                .Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none")
                .FailOn(AdapterCall.Verify, 1);
            var probe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
            w.ChangeBefore(AdapterCall.Verify, 1, _ => mutableChecks.Clear());

            var entry = ServiceToManual("BatteryHelperSvc", DependencyCheck.BatteryPresent, "enable-battery-helper") with
            {
                DependencyChecks = mutableChecks,
            };
            var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: probe);
            _ = exec.Execute("b1", [entry], EntryFx.Real(entry.Id));

            Assert.Equal(ChangeState.RolledBack, Assert.Single(j.Changes("b1")).State);
            Assert.Equal("start:Disabled", w.ValueOf(Ops.Svc("BatteryHelperSvc")));
            Assert.Contains(DependencyCheck.BatteryPresent, probe.Asked);
        }
    }

    [Theory]
    [InlineData("weaken-absent-preserves-persisted")]
    [InlineData("strengthen-upfront")]
    [InlineData("strengthen-boundary")]
    [InlineData("strengthen-absent-persists-new")]
    [InlineData("union-both-enforced")]
    [InlineData("midflight-catalog-strengthening-refuses")]
    [InlineData("midflight-catalog-weakening-enforces-planned")]
    [InlineData("midflight-catalog-weakening-absent-allows")]
    [InlineData("weaken-on-enable-rollback-enforces-persisted")]
    [InlineData("strengthen-on-enable-rollback-enforces-new")]
    public void ReApply_policy_monotonicity_invariant_holds_for_strengthening_weakening_union_and_rollback(string mode)
    {
        using var dir = new TempDataDirectory();
        using var j = ChangeJournal.Open(dir);

        if (mode is "weaken-on-enable-rollback-enforces-persisted" or "strengthen-on-enable-rollback-enforces-new")
        {
            var initialChecks = mode == "weaken-on-enable-rollback-enforces-persisted"
                ? new[] { DependencyCheck.BatteryPresent }
                : Array.Empty<DependencyCheck>();
            var updatedChecks = mode == "weaken-on-enable-rollback-enforces-persisted"
                ? Array.Empty<DependencyCheck>()
                : new[] { DependencyCheck.BatteryPresent };

            var initEntry = ServiceToManual("BatteryHelperSvc", DependencyCheck.BatteryPresent, "enable-battery-helper") with
            {
                DependencyChecks = initialChecks,
            };
            var nextEntry = initEntry with { DependencyChecks = updatedChecks };

            using var rig = EntryFx.SignedCatalog(initEntry);
            var w = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none");
            var initProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
            var exec = new Executor(j, w, w, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: initProbe);
            _ = exec.Execute("init", [initEntry], EntryFx.Real(initEntry.Id));
            var origId = Assert.Single(j.Changes("init")).ChangeId;

            // OS reverts to Disabled; newer signed catalog published; ReApply Verify #2 fails while BatteryPresent == Present!
            w.Put(Svc, "BatteryHelperSvc", "start:Disabled", "image:bh1,policy:none");
            Assert.True(rig.Publish([nextEntry]).Swapped);
            var reProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
            w.FailOn(AdapterCall.Verify, 2, FaultMode.ReturnFailed, "verify failed");
            w.ChangeBefore(AdapterCall.Verify, 2, _ => reProbe.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present));

            var checks = EntryFx.Checks(w, entry: nextEntry, dependencies: reProbe, catalogSource: rig.Provider);
            var res = new UndoService(j, w, targets: w, pinnedRootPublicKey: rig.RootPublicKey, dependencies: reProbe)
                .ReApply(origId, checks, dryRun: false);

            Assert.Equal("start:Manual", w.ValueOf(Ops.Svc("BatteryHelperSvc"))); // Rollback MUST refuse Disabled!
            var newRow = j.Get(res.NewChangeId!)!;
            Assert.Equal(ChangeState.Conflict, newRow.State);
            Assert.Equal([DependencyCheck.BatteryPresent], newRow.DependencyChecks);
            Assert.Equal(0, w.CallCount(AdapterCall.Undo));
            return;
        }

        // Forward disabling service scenarios (Manual -> Disabled)
        var origChecks = mode switch
        {
            "weaken-absent-preserves-persisted" or "union-both-enforced" => new[] { DependencyCheck.BatteryPresent },
            _ => Array.Empty<DependencyCheck>(),
        };
        var newCatalogChecks = mode switch
        {
            "weaken-absent-preserves-persisted" => Array.Empty<DependencyCheck>(),
            "union-both-enforced" => new[] { DependencyCheck.PrintersInstalled },
            "midflight-catalog-strengthening-refuses" => Array.Empty<DependencyCheck>(),
            _ => new[] { DependencyCheck.BatteryPresent },
        };

        var origEntry = EntryFx.Service("BatteryHelperSvc", id: "disable-battery-helper") with { DependencyChecks = origChecks };
        var updatedEntry = origEntry with { DependencyChecks = newCatalogChecks };
        using var signedRig = EntryFx.SignedCatalog(origEntry);
        var world = new FakeSystemAdapter().Put(Svc, "BatteryHelperSvc", "start:Manual", "image:bh1,policy:none");
        var absentProbe = new FakeDependencyProbe()
            .Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent)
            .Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent);

        var initExec = new Executor(j, world, world, new Preflight(new FakeFreeSpace(10L << 30), new FakeBattery()), dependencies: absentProbe);
        _ = initExec.Execute("init", [origEntry], EntryFx.Real(origEntry.Id));
        var origChangeId = Assert.Single(j.Changes("init")).ChangeId;
        Assert.Equal("start:Disabled", world.ValueOf(Ops.Svc("BatteryHelperSvc")));

        // Windows restores service to Manual; newer signed catalog is published.
        world.Put(Svc, "BatteryHelperSvc", "start:Manual", "image:bh1,policy:none");
        Assert.True(signedRig.Publish([updatedEntry]).Swapped);
        var undoSvc = new UndoService(j, world, targets: world, pinnedRootPublicKey: signedRig.RootPublicKey);

        switch (mode)
        {
            case "weaken-absent-preserves-persisted":
            {
                var r = undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: absentProbe, catalogSource: signedRig.Provider), dryRun: false);
                Assert.Equal(ReApplyOutcome.ReApplied, r.Outcome);
                var created = j.Get(r.NewChangeId!)!;
                Assert.Equal([DependencyCheck.BatteryPresent], created.DependencyChecks);
                break;
            }
            case "strengthen-upfront":
            {
                var present = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
                var r = undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: present, catalogSource: signedRig.Provider), dryRun: false);
                Assert.Equal(ReApplyOutcome.DependencyChanged, r.Outcome);
                Assert.Equal("start:Manual", world.ValueOf(Ops.Svc("BatteryHelperSvc")));
                break;
            }
            case "strengthen-boundary":
            {
                var flipping = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
                world.ChangeBefore(AdapterCall.Apply, 2, _ => flipping.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present));
                var r = undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: flipping, catalogSource: signedRig.Provider), dryRun: false);
                Assert.Equal(ReApplyOutcome.DependencyChanged, r.Outcome);
                Assert.Equal("start:Manual", world.ValueOf(Ops.Svc("BatteryHelperSvc")));
                break;
            }
            case "strengthen-absent-persists-new":
            {
                var r = undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: absentProbe, catalogSource: signedRig.Provider), dryRun: false);
                Assert.Equal(ReApplyOutcome.ReApplied, r.Outcome);
                Assert.Equal([DependencyCheck.BatteryPresent], j.Get(r.NewChangeId!)!.DependencyChecks);
                break;
            }
            case "union-both-enforced":
            {
                // Persisted BatteryPresent alone blocks:
                var batPresent = new FakeDependencyProbe()
                    .Set(DependencyCheck.BatteryPresent, DependencyPresence.Present)
                    .Set(DependencyCheck.PrintersInstalled, DependencyPresence.Absent);
                Assert.Equal(ReApplyOutcome.DependencyChanged,
                    undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: batPresent, catalogSource: signedRig.Provider), dryRun: false).Outcome);

                // Current catalog PrintersInstalled alone blocks:
                var prtPresent = new FakeDependencyProbe()
                    .Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent)
                    .Set(DependencyCheck.PrintersInstalled, DependencyPresence.Present);
                Assert.Equal(ReApplyOutcome.DependencyChanged,
                    undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: prtPresent, catalogSource: signedRig.Provider), dryRun: false).Outcome);

                // Both absent succeeds and persists canonical union:
                var r = undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: absentProbe, catalogSource: signedRig.Provider), dryRun: false);
                Assert.Equal(ReApplyOutcome.ReApplied, r.Outcome);
                Assert.Equal([DependencyCheck.BatteryPresent, DependencyCheck.PrintersInstalled], j.Get(r.NewChangeId!)!.DependencyChecks);
                break;
            }
            case "midflight-catalog-strengthening-refuses":
            {
                // After ReApply plans the new row with [], catalog updates to add [BatteryPresent] right before Apply #2!
                var stronger = origEntry with { DependencyChecks = [DependencyCheck.BatteryPresent] };
                world.ChangeBefore(AdapterCall.Apply, 2, _ => Assert.True(signedRig.Publish([stronger]).Swapped));
                var r = undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: absentProbe, catalogSource: signedRig.Provider), dryRun: false);
                Assert.Equal(ReApplyOutcome.DependencyChanged, r.Outcome);
                Assert.Equal("start:Manual", world.ValueOf(Ops.Svc("BatteryHelperSvc")));
                break;
            }
            case "midflight-catalog-weakening-enforces-planned":
            case "midflight-catalog-weakening-absent-allows":
            {
                // Older Verified row has explicitly empty policy []; signed catalog adds BatteryPresent for the new attempt.
                var origRow = j.Get(origChangeId)!;
                Assert.True(origRow.HasPersistedDependencyChecks);
                Assert.Empty(origRow.DependencyChecks!);

                var boundaryProbe = new FakeDependencyProbe().Set(DependencyCheck.BatteryPresent, DependencyPresence.Absent);
                var weaker = origEntry with { DependencyChecks = [] };
                var confirmedPlanned = false;
                world.ChangeBefore(AdapterCall.Apply, 2, _ =>
                {
                    var plannedRow = Assert.Single(j.Changes(), c => c.ChangeId != origChangeId);
                    Assert.Equal([DependencyCheck.BatteryPresent], plannedRow.DependencyChecks);
                    confirmedPlanned = true;
                    Assert.True(signedRig.Publish([weaker]).Swapped);
                    if (mode == "midflight-catalog-weakening-enforces-planned")
                        boundaryProbe.Set(DependencyCheck.BatteryPresent, DependencyPresence.Present);
                });

                var r = undoSvc.ReApply(origChangeId, EntryFx.Checks(world, entry: updatedEntry, dependencies: boundaryProbe, catalogSource: signedRig.Provider), dryRun: false);
                Assert.True(confirmedPlanned);

                if (mode == "midflight-catalog-weakening-enforces-planned")
                {
                    Assert.Equal(ReApplyOutcome.DependencyChanged, r.Outcome);
                    Assert.Equal("start:Manual", world.ValueOf(Ops.Svc("BatteryHelperSvc")));
                    Assert.Equal(ChangeState.Verified, j.Get(origChangeId)!.State);
                    Assert.Equal([DependencyCheck.BatteryPresent], j.Get(r.NewChangeId!)!.DependencyChecks);
                }
                else
                {
                    Assert.Equal(ReApplyOutcome.ReApplied, r.Outcome);
                    Assert.Equal("start:Disabled", world.ValueOf(Ops.Svc("BatteryHelperSvc")));
                    Assert.Equal(ChangeState.Verified, j.Get(r.NewChangeId!)!.State);
                    Assert.Equal([DependencyCheck.BatteryPresent], j.Get(r.NewChangeId!)!.DependencyChecks);
                    Assert.True(boundaryProbe.Asked.Count(c => c == DependencyCheck.BatteryPresent) >= 3);
                }
                break;
            }
        }
    }

    // ---- Test helpers ----

    private sealed class CrashAtKillPoint(KillPoint target) : IKillPoints
    {
        public void Reached(KillPoint point) { if (point == target) throw new SimulatedCrash(point); }
    }

    private sealed class FakeFreeSpace(long free) : IFreeSpaceProbe { public long FreeBytes() => free; }
    private sealed class FakeBattery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }
    private sealed class ScriptedDependencyProbe(Func<DependencyCheck, DependencyPresence> probe) : IDependencyProbe
    {
        public DependencyPresence Probe(DependencyCheck check) => probe(check);
    }
}
