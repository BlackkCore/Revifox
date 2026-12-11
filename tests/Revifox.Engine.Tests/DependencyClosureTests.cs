using Microsoft.Data.Sqlite;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;
using Xunit;

namespace Revifox.Engine.Tests;

/// <summary>
/// Forward transitive dependency closure in OptimizationDecisionEngine,
/// authenticated change_dependencies persistence &amp; tamper detection in ChangeJournal,
/// and reverse A/B/C/D dependency enforcement through actual RequestHandler UndoChange &amp; RevertAll paths.
/// </summary>
public sealed class DependencyClosureTests
{
    internal static readonly DateTimeOffset Now = new(2026, 12, 6, 19, 30, 0, TimeSpan.Zero);
    internal const string Fv = "11-25H2";
    internal static readonly PcProfile ProX64 = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    internal static CatalogEntry MakeEntry(string id, string target, string fv = Fv)
    {
        var apply = new SetRegistryValue { Setting = new EngineTargetId(target), Value = 0 };
        var undo = new SetRegistryValue { Setting = new EngineTargetId(target), Value = 1 };
        return new CatalogEntry
        {
            Id = id, Title = id, Explanation = id, Tier = Tier.NeedsOk, Reversibility = Reversibility.Reversible,
            TargetPublisher = TargetPublisher.Microsoft, OemRole = OemRole.None,
            Compatibility = new Compatibility { FeatureVersions = [fv], Editions = [WindowsEdition.Pro], Architectures = [CpuArchitecture.X64] },
            Validation = [new ValidationRecord { FeatureVersion = fv, Editions = [WindowsEdition.Pro], Status = ValidationStatus.DevPcValidated }],
            DependencyChecks = [], TestedOn = [new TestedBuild { FeatureVersion = fv, Build = 26200 }],
            Operations = [apply, undo], Detect = [apply], Apply = [apply], Verify = [apply], Undo = [undo],
        };
    }

    [Theory]
    [InlineData("Spotify", "hkcu", "Spotify", "me", "me", true)]       // catalog name, then the same Run value by its bound id
    [InlineData("SPOTIFY", "hkcu", "spotify", "me", "me", true)]       // Windows value names are case-insensitive
    [InlineData("Spotify", "hkcu", "Spotify", null, "me", true)]       // an unrecorded account cannot prove they differ
    [InlineData("Spotify", "hkcu", "Spotify", "other", "me", false)]   // two accounts' own values
    [InlineData("Spotify", "hkcu", "Discord", "me", "me", false)]
    public void A_startup_value_reached_by_name_and_by_bound_id_is_one_target(string name, string prefix, string boundName, string? first, string second, bool linked)
    {
        var scope = prefix == "hkcu" ? RunScope.CurrentUser : RunScope.Machine64;
        JournalRow Row(string id, string target, string? account) => new(
            1, id, id, id, 0, OperationCodec.Encode(new DisableStartupEntry { Entry = new EngineTargetId(target), State = EnabledState.Disabled }),
            ChangeState.Verified, null, "", null, null, Reversibility.Reversible, "", "", "", Account: account);

        var edges = new UndoDependencyGraph().EffectiveActiveEdges(
            [Row("older", name, first), Row("newer", StartupTargetToken.BoundTargetId(StartupTargetToken.For(scope, boundName)), second)]);

        Assert.Equal(linked, edges.Any(e => e is { DependentChangeId: "newer", PrerequisiteChangeId: "older" }));
    }

    [Fact]
    public void OptimizationDecisionEngine_transitively_holds_dependents_of_blocked_or_missing_prerequisite_while_preserving_unrelated()
    {
        // A is incompatible with current FV -> blocked; B depends on A; C depends on B; D is unrelated.
        // Not fully reversible, so it keeps the strict path and its 11-23H2 range blocks it on this PC.
        var entryA = MakeEntry("entry-a", "visual-effects.transparency", fv: "11-23H2") with { Reversibility = Reversibility.PartlyReversible };
        var entryB = MakeEntry("entry-b", "visual-effects.animate-windows");
        var entryC = MakeEntry("entry-c", "visual-effects.menu-show-delay-ms");
        var entryD = MakeEntry("entry-d", "shell.tips-and-suggestions");

        var world = new FakeSystemAdapter()
            .SeedRegistry("visual-effects.transparency", 1)
            .SeedRegistry("visual-effects.animate-windows", 1)
            .SeedRegistry("visual-effects.menu-show-delay-ms", 1)
            .SeedRegistry("shell.tips-and-suggestions", 1);

        var idA = "entry-a:visual-effects.transparency";
        var idB = "entry-b:visual-effects.animate-windows";
        var idC = "entry-c:visual-effects.menu-show-delay-ms";
        var idD = "entry-d:shell.tips-and-suggestions";

        var candidates = new[]
        {
            new CandidateInput(entryA, OptimizationDomain.AppearancePreference, "visual-effects.transparency"),
            new CandidateInput(entryB, OptimizationDomain.AppearancePreference, "visual-effects.animate-windows", PrerequisiteCandidateIds: [idA]),
            new CandidateInput(entryC, OptimizationDomain.AppearancePreference, "visual-effects.menu-show-delay-ms", PrerequisiteCandidateIds: [idB]),
            new CandidateInput(entryD, OptimizationDomain.PrivacyPreference, "shell.tips-and-suggestions"),
        };

        var ctx = new CandidateEvaluationContext(
            Fv, ProX64, world, world, Dependencies: null,
            UserIntentPreferences.Default with { AllowAppearanceChanges = true, AllowPrivacyChanges = true },
            Now, RequireExactTupleAdmission: true);

        var selectedAll = new HashSet<string>(StringComparer.Ordinal) { idA, idB, idC, idD };
        var plan = OptimizationDecisionEngine.Evaluate(candidates, ctx, selectedAll);

        // A is blocked by compatibility -> B and C MUST both be transitively held; D stays executable!
        Assert.Contains(idA, plan.HeldConflictCandidateIds);
        Assert.Contains(idB, plan.HeldConflictCandidateIds);
        Assert.Contains(idC, plan.HeldConflictCandidateIds);
        Assert.DoesNotContain(idD, plan.HeldConflictCandidateIds);
        Assert.Equal([idD], plan.OrderedSelectedBatch.Select(d => d.CandidateId).ToArray());

        // Even when A is eligible but unselected while B, C, D are selected -> B and C are transitively held and D survives.
        var entryAOk = MakeEntry("entry-a", "visual-effects.transparency", fv: Fv);
        var candidatesMissingPrereq = new[]
        {
            new CandidateInput(entryAOk, OptimizationDomain.AppearancePreference, "visual-effects.transparency"),
            new CandidateInput(entryB, OptimizationDomain.AppearancePreference, "visual-effects.animate-windows", PrerequisiteCandidateIds: [idA]),
            new CandidateInput(entryC, OptimizationDomain.AppearancePreference, "visual-effects.menu-show-delay-ms", PrerequisiteCandidateIds: [idB]),
            new CandidateInput(entryD, OptimizationDomain.PrivacyPreference, "shell.tips-and-suggestions"),
        };
        var planMissing = OptimizationDecisionEngine.Evaluate(
            candidatesMissingPrereq,
            ctx,
            new HashSet<string>(StringComparer.Ordinal) { idB, idC, idD });
        Assert.Contains(idB, planMissing.HeldConflictCandidateIds);
        Assert.Contains(idC, planMissing.HeldConflictCandidateIds);
        Assert.DoesNotContain(idD, planMissing.HeldConflictCandidateIds);
        Assert.Equal([idD], planMissing.OrderedSelectedBatch.Select(d => d.CandidateId).ToArray());
    }

    [Fact]
    public void ChangeJournal_persists_authenticated_dependencies_and_detects_tampering()
    {
        using var dir = new TempJournalDir();
        var macKey = new byte[32];
        for (var i = 0; i < macKey.Length; i++) macKey[i] = (byte)(0x40 + i);

        var opA = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var opB = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 0 };
        var opC = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.menu-show-delay-ms"), Value = 0 };

        string idA, idB, idC;
        using (var j = ChangeJournal.Open(dir, null, macKey))
        {
            idA = j.Plan("b1", 0, "entry-a", 0, opA, Reversibility.Reversible).ChangeId;
            idB = j.Plan("b1", 1, "entry-b", 0, opB, Reversibility.Reversible).ChangeId;
            idC = j.Plan("b1", 2, "entry-c", 0, opC, Reversibility.Reversible).ChangeId;
            j.RecordDependency(idB, idA, "B depends on A");
            j.RecordDependency(idC, idB, "C depends on B");
        }

        // Reopen with same MAC key -> graph survives intact.
        using (var j = ChangeJournal.Open(dir, null, macKey))
        {
            var graph = j.LoadDependencyGraph();
            Assert.Equal(2, graph.Edges.Count);
            Assert.Contains(graph.Edges, e => e.DependentChangeId == idB && e.PrerequisiteChangeId == idA && e.Reason == "B depends on A");
            Assert.Contains(graph.Edges, e => e.DependentChangeId == idC && e.PrerequisiteChangeId == idB && e.Reason == "C depends on B");
        }

        // Direct SQLite tamper of change_dependencies MUST fail Recheck!
        using (var raw = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(dir, "journal.db"), Mode = SqliteOpenMode.ReadWrite }.ToString()))
        {
            raw.Open();
            using var cmd = raw.CreateCommand();
            cmd.CommandText = "UPDATE change_dependencies SET reason='forged' WHERE dependent_change_id=@dep;";
            cmd.Parameters.AddWithValue("@dep", idB);
            cmd.ExecuteNonQuery();
        }

        using (var tampered = ChangeJournal.Open(dir, null, macKey))
        {
            Assert.False(tampered.Integrity.Ok);
            Assert.Contains("dependency edge", tampered.Integrity.Reason, StringComparison.OrdinalIgnoreCase);
            Assert.Throws<JournalTamperedException>(() => tampered.LoadDependencyGraph());
        }
    }

    [Fact]
    public void RequestHandler_IPC_enforces_persisted_ABCD_dependency_closure_for_UndoChange_and_RevertAll()
    {
        using var dir = new TempJournalDir();
        using var journal = ChangeJournal.Open(dir);

        var entryA = MakeEntry("entry-a", "visual-effects.transparency");
        var entryB = MakeEntry("entry-b", "visual-effects.animate-windows") with { PrerequisiteEntryIds = ["entry-a"] };
        var entryC = MakeEntry("entry-c", "visual-effects.menu-show-delay-ms") with { PrerequisiteEntryIds = ["entry-b"] };
        var entryD = MakeEntry("entry-d", "shell.tips-and-suggestions");

        var catalog = new InMemoryEngineCatalog([entryA, entryB, entryC, entryD]);
        var world = new FakeSystemAdapter()
            .SeedRegistry("visual-effects.transparency", 1)
            .SeedRegistry("visual-effects.animate-windows", 1)
            .SeedRegistry("visual-effects.menu-show-delay-ms", 1)
            .SeedRegistry("shell.tips-and-suggestions", 1);

        var consentCalls = 0;
        var consent = new CallbackConsentGate(plan =>
        {
            consentCalls++;
            return ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow);
        });

        var settings = new EngineIpcSettings
        {
            FeatureVersion = Fv,
            Pc = ProX64,
            DryRun = false,
            ExplicitOptIn = true,
            AllowLiveRecovery = true,
            RequireProtectedConsent = true,
            ReleaseEpoch = 1,
            CatalogEpoch = 1,
            PolicyEpoch = 1,
            ConsentGate = consent,
            ConnectionNonce = "conn-abcd-001",
            RequesterSid = "S-1-5-21-1001",
            RequesterLogonId = "LUID-1001",
            RequesterSessionId = 1,
            TargetAccountSid = "S-1-5-21-1001",
            ElevatedActorSid = "S-1-5-21-1001",
            RequireExactTupleAdmission = false,
        };

        var handler = new RequestHandler(journal, world, world, new PassPreflight(), catalog, settings);
        var ct = TestContext.Current.CancellationToken;

        // 1) Plan then Apply A, B, C, D through IPC RequestHandler.
        var plan = handler.PlanBatch(new ApplyBatchBody
        {
            BatchId = "plan-abcd",
            EntryIds = ["entry-a", "entry-b", "entry-c", "entry-d"],
            ApprovedEntryIds = ["entry-a", "entry-b", "entry-c", "entry-d"],
            Parameters = [],
        }, ct);
        var refused = handler.PlanBatch(new ApplyBatchBody
        {
            BatchId = "plan-with-missing-prerequisite",
            EntryIds = ["entry-c", "entry-d"],
            ApprovedEntryIds = ["entry-c", "entry-d"],
            Parameters = [],
        }, ct);
        Assert.Equal(WireDisposition.Refused, refused.Entries.Single(e => e.EntryId == "entry-c").Disposition);
        Assert.Equal(WireDisposition.Planned, refused.Entries.Single(e => e.EntryId == "entry-d").Disposition);
        Assert.Contains(journal.LoadDependencyGraph().Edges, e => e.DependentChangeId.StartsWith("plan-abcd:", StringComparison.Ordinal));
        var apply = handler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "batch-abcd",
            EntryIds = ["entry-a", "entry-b", "entry-c", "entry-d"],
            ApprovedEntryIds = ["entry-a", "entry-b", "entry-c", "entry-d"],
            Parameters = [],
            PreviewDigests = plan.Entries.Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! }).ToList(),
        }, ct);
        Assert.Equal(4, apply.Entries.Count);
        Assert.All(apply.Entries, e => Assert.Equal(WireDisposition.Executed, e.Disposition));
        Assert.Equal(1, consentCalls);

        var changeA = apply.Entries[0].Changes[0].ChangeId!;
        var changeB = apply.Entries[1].Changes[0].ChangeId!;
        var changeC = apply.Entries[2].Changes[0].ChangeId!;
        var changeD = apply.Entries[3].Changes[0].ChangeId!;

        // Persist dependency chain A -> B -> C (B depends on A, C depends on B); D is unrelated.
        journal.Dispose();
        using var reopened = ChangeJournal.Open(dir);
        Assert.True(reopened.Integrity.Ok);
        Assert.Contains(reopened.LoadDependencyGraph().Edges, e => e.DependentChangeId == changeB && e.PrerequisiteChangeId == changeA);
        Assert.Contains(reopened.LoadDependencyGraph().Edges, e => e.DependentChangeId == changeC && e.PrerequisiteChangeId == changeB);
        handler = new RequestHandler(reopened, world, world, new PassPreflight(), catalog, settings);

        // 2) Standalone IPC UndoChange(A) and UndoChange(B) MUST be blocked BEFORE consuming consent, with zero writes!
        var undoA = handler.UndoChange(new UndoChangeBody { ChangeId = changeA, RestoreAnyway = false }, ct);
        Assert.Equal(WireUndoVerdict.Conflict, undoA.Verdict);
        Assert.False(undoA.WorldChanged);
        Assert.Equal(1, consentCalls); // consent NOT consumed!
        Assert.Equal(Vocabulary.Dword(0), world.Detect(new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 }).Value);

        var undoB = handler.UndoChange(new UndoChangeBody { ChangeId = changeB, RestoreAnyway = false }, ct);
        Assert.Equal(WireUndoVerdict.Conflict, undoB.Verdict);
        Assert.False(undoB.WorldChanged);
        Assert.Equal(1, consentCalls); // consent NOT consumed!
        Assert.Equal(Vocabulary.Dword(0), world.Detect(new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 0 }).Value);

        // 3) Externally modify C (value 42) so C hits Conflict during RevertAll:
        // C must preserve external modification (Conflict), B and A must be skipped (dependent C did not revert),
        // while unrelated D MUST still revert cleanly to 1!
        world.SeedRegistry("visual-effects.menu-show-delay-ms", 42);
        var revert = handler.RevertAll(new RevertAllBody { RequestId = "rev-abcd-1" }, ct);
        Assert.Equal(2, consentCalls); // RevertAll protected consent consumed once

        var itemC = Assert.Single(revert.Items, i => i.ChangeId == changeC);
        var itemB = Assert.Single(revert.Items, i => i.ChangeId == changeB);
        var itemA = Assert.Single(revert.Items, i => i.ChangeId == changeA);
        var itemD = Assert.Single(revert.Items, i => i.ChangeId == changeD);

        Assert.Equal(WireUndoVerdict.Conflict, itemC.Verdict);
        Assert.False(itemC.WorldChanged);
        Assert.Equal(WireUndoVerdict.Conflict, itemB.Verdict);
        Assert.False(itemB.WorldChanged);
        Assert.Equal(WireUndoVerdict.Conflict, itemA.Verdict);
        Assert.False(itemA.WorldChanged);
        Assert.Equal(WireUndoVerdict.Restore, itemD.Verdict);
        Assert.True(itemD.WorldChanged);

        // Verify live world state: C still 42, B still 0, A still 0, D restored to 1!
        Assert.Equal(Vocabulary.Dword(42), world.Detect(new SetRegistryValue { Setting = new EngineTargetId("visual-effects.menu-show-delay-ms"), Value = 0 }).Value);
        Assert.Equal(Vocabulary.Dword(0), world.Detect(new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 0 }).Value);
        Assert.Equal(Vocabulary.Dword(0), world.Detect(new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 }).Value);
        Assert.Equal(Vocabulary.Dword(1), world.Detect(new SetRegistryValue { Setting = new EngineTargetId("shell.tips-and-suggestions"), Value = 0 }).Value);

        // Verify reverse ordering: C was attempted BEFORE B, and B BEFORE A.
        var idxC = revert.Items.ToList().FindIndex(i => i.ChangeId == changeC);
        var idxB = revert.Items.ToList().FindIndex(i => i.ChangeId == changeB);
        var idxA = revert.Items.ToList().FindIndex(i => i.ChangeId == changeA);
        Assert.True(idxC < idxB && idxB < idxA, $"Expected reverse order C({idxC}) < B({idxB}) < A({idxA})");
    }

    [Fact]
    public void RequestHandler_IPC_RevertAll_unmodified_chain_reverts_in_strict_reverse_order_C_B_A()
    {
        using var dir = new TempJournalDir();
        using var journal = ChangeJournal.Open(dir);

        var entryA = MakeEntry("entry-a", "visual-effects.transparency");
        var entryB = MakeEntry("entry-b", "visual-effects.animate-windows") with { PrerequisiteEntryIds = ["entry-a"] };
        var entryC = MakeEntry("entry-c", "visual-effects.menu-show-delay-ms") with { PrerequisiteEntryIds = ["entry-b"] };

        var catalog = new InMemoryEngineCatalog([entryA, entryB, entryC]);
        var world = new FakeSystemAdapter()
            .SeedRegistry("visual-effects.transparency", 1)
            .SeedRegistry("visual-effects.animate-windows", 1)
            .SeedRegistry("visual-effects.menu-show-delay-ms", 1);

        var settings = new EngineIpcSettings
        {
            FeatureVersion = Fv,
            Pc = ProX64,
            DryRun = false,
            ExplicitOptIn = true,
            AllowLiveRecovery = true,
            RequireProtectedConsent = true,
            ReleaseEpoch = 1,
            CatalogEpoch = 1,
            PolicyEpoch = 1,
            ConsentGate = new CallbackConsentGate(plan => ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow)),
            ConnectionNonce = "conn-cba-001",
            RequesterSid = "S-1-5-21-1001",
            RequesterLogonId = "LUID-1001",
            RequesterSessionId = 1,
            TargetAccountSid = "S-1-5-21-1001",
            ElevatedActorSid = "S-1-5-21-1001",
            RequireExactTupleAdmission = false,
        };

        var handler = new RequestHandler(journal, world, world, new PassPreflight(), catalog, settings);
        var ct = TestContext.Current.CancellationToken;

        var plan = handler.PlanBatch(new ApplyBatchBody
        {
            BatchId = "plan-cba",
            EntryIds = ["entry-a", "entry-b", "entry-c"],
            ApprovedEntryIds = ["entry-a", "entry-b", "entry-c"],
            Parameters = [],
        }, ct);
        var apply = handler.ApplyBatch(new ApplyBatchBody
        {
            BatchId = "batch-cba",
            EntryIds = ["entry-a", "entry-b", "entry-c"],
            ApprovedEntryIds = ["entry-a", "entry-b", "entry-c"],
            Parameters = [],
            PreviewDigests = plan.Entries.Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! }).ToList(),
        }, ct);

        var changeA = apply.Entries[0].Changes[0].ChangeId!;
        var changeB = apply.Entries[1].Changes[0].ChangeId!;
        var changeC = apply.Entries[2].Changes[0].ChangeId!;

        journal.Dispose();
        using var reopened = ChangeJournal.Open(dir);
        Assert.True(reopened.Integrity.Ok);
        Assert.Contains(reopened.LoadDependencyGraph().Edges, e => e.DependentChangeId == changeB && e.PrerequisiteChangeId == changeA);
        Assert.Contains(reopened.LoadDependencyGraph().Edges, e => e.DependentChangeId == changeC && e.PrerequisiteChangeId == changeB);
        handler = new RequestHandler(reopened, world, world, new PassPreflight(), catalog, settings);

        var revert = handler.RevertAll(new RevertAllBody { RequestId = "rev-cba-1" }, ct);
        Assert.Equal(3, revert.RestoredCount);
        Assert.Equal([changeC, changeB, changeA], revert.Items.Select(i => i.ChangeId).ToArray());
        Assert.All(revert.Items, i => Assert.Equal(WireUndoVerdict.Restore, i.Verdict));
    }

    internal sealed class TempJournalDir : IEngineDataDirectory, IDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), "revifox-dep-" + Guid.NewGuid().ToString("N"));
        public TempJournalDir() => Directory.CreateDirectory(Root);
        public string GetFilePath(string name) => Path.Combine(Root, name);
        public static implicit operator string(TempJournalDir d) => d.Root;
        public void Dispose() { try { Directory.Delete(Root, recursive: true); } catch { } }
    }

    internal sealed class PassPreflight : IPreflight
    {
        public PreflightResult Check(PreflightRequest request) => new(true, true, true, true, []);
    }

    internal sealed class CallbackConsentGate(Func<AuthorizedPlanV1, ProtectedConsentReceipt> fn) : IProtectedConsentGate
    {
        public ProtectedConsentReceipt RequestProtectedApproval(AuthorizedPlanV1 plan, CancellationToken ct = default) => fn(plan);
    }
}
