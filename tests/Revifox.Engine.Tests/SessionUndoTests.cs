using Microsoft.Data.Sqlite;
using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;
using Xunit;
using static Revifox.Engine.Tests.DependencyClosureTests;

namespace Revifox.Engine.Tests;

/// <summary>Undo of one run: membership the engine records itself, one planner for preview and execution, and everything else left alone.</summary>
public sealed class SessionUndoTests : IDisposable
{
    private const string Me = "S-1-5-21-1001";
    private static readonly Dictionary<string, string> Settings = new()
    {
        ["a"] = "visual-effects.transparency", ["b"] = "visual-effects.animate-windows",
        ["c"] = "visual-effects.menu-show-delay-ms", ["d"] = "shell.tips-and-suggestions",
    };

    private static CatalogEntry Removal()
    {
        var tested = MakeEntry("x", "visual-effects.transparency");
        return EntryFx.Remove() with { Compatibility = tested.Compatibility, Validation = tested.Validation, TestedOn = tested.TestedOn };
    }

    private readonly TempJournalDir _dir = new();
    private readonly ChangeJournal _journal;
    private readonly FakeSystemAdapter _world = new FakeSystemAdapter().SeedPackage("Contoso.Bloat_1a2b", "1.0");
    private readonly InMemoryEngineCatalog _catalog = new([.. Settings.Select(s => MakeEntry(s.Key, s.Value)), Removal()]);
    private readonly List<AuthorizedPlanV1> _asked = [];
    private readonly RequestHandler _handler;
    private Func<AuthorizedPlanV1, ProtectedConsentReceipt> _consent = plan => ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow);
    private int _next;

    public SessionUndoTests()
    {
        _journal = ChangeJournal.Open(_dir);
        foreach (var setting in Settings.Values) _world.SeedRegistry(setting, 1);
        _handler = Handler();
    }

    public void Dispose()
    {
        _journal.Dispose();
        _dir.Dispose();
    }

    private RequestHandler Handler(string requester = Me, IKillPoints? kill = null) => new(_journal, _world, _world, new PassPreflight(), _catalog, new EngineIpcSettings
    {
        FeatureVersion = Fv, Pc = ProX64, DryRun = false, ExplicitOptIn = true, AllowLiveRecovery = true, RequireProtectedConsent = true,
        ReleaseEpoch = 1, CatalogEpoch = 1, PolicyEpoch = 1, ConnectionNonce = "conn-run", RequesterSid = requester, RequesterLogonId = "LUID-1",
        RequesterSessionId = 1, TargetAccountSid = requester, ElevatedActorSid = requester,
        ConsentGate = new CallbackConsentGate(plan => { _asked.Add(plan); return _consent(plan); }),
    }, kill);

    private ApplyBatchReply Apply(RunDeclaration? run, params string[] ids)
    {
        var body = new ApplyBatchBody { BatchId = "batch-" + ++_next, EntryIds = ids, ApprovedEntryIds = ids, Parameters = [] };
        var plan = _handler.PlanBatch(body with { BatchId = "plan-" + _next }, TestContext.Current.CancellationToken);
        return _handler.ApplyBatch(body with
        {
            Run = run,
            PreviewDigests = plan.Entries.Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! }).ToList(),
        }, TestContext.Current.CancellationToken);
    }

    private static RunDeclaration Items(params string[] ids) => new() { Items = ids.Select(id => new RunItem { EntryId = id }).ToList() };
    private static RunDeclaration Named(string runId) => new() { RunId = runId };
    private static string Change(ApplyBatchReply reply, int entry = 0) => reply.Entries[entry].Changes[0].ChangeId!;

    private RevertAllReply Preview(string runId) =>
        _handler.PlanUndoRun(new UndoRunBody { RunId = runId, RequestId = "p" }, TestContext.Current.CancellationToken);

    private RevertAllReply Undo(string runId, string digest, RequestHandler? handler = null) =>
        (handler ?? _handler).UndoRun(new UndoRunBody { RunId = runId, RequestId = "u", PlanDigest = digest }, TestContext.Current.CancellationToken);

    private string Value(string entry) => _world.Detect(new SetRegistryValue { Setting = new EngineTargetId(Settings[entry]), Value = 0 }).Value;
    private void Set(string entry, uint value) => _world.SeedRegistry(Settings[entry], value);
    private static ErrorCode Refusal(Action act) => Assert.Throws<RequestRejectedException>(act).Code;

    [Fact]
    public void Only_what_the_run_changed_is_undone_and_a_later_change_holds_the_older_original()
    {
        var first = Apply(Items("a", "b"), "a");
        var second = Apply(Named(first.RunId!), "b");
        Assert.Equal(first.RunId, second.RunId);
        var outside = Apply(null, "c");
        Assert.Null(outside.RunId);
        Set("a", 1);                       // changed back in Windows, then optimized again later
        var later = Apply(null, "a");
        _asked.Clear();

        var preview = Preview(first.RunId!);
        Assert.True(preview.DryRun);
        Assert.Equal([Change(second), Change(first)], preview.Items.Select(i => i.ChangeId));
        Assert.Equal([WireUndoVerdict.Restore, WireUndoVerdict.Withheld], preview.Items.Select(i => i.Verdict));
        Assert.Empty(_asked);

        var done = Undo(first.RunId!, preview.PlanDigest!);
        var asked = Assert.Single(_asked);
        Assert.Equal(AuthorizedPlanActionKind.UndoRun, asked.ActionKind);
        Assert.Equal([Change(second)], asked.Items.Select(i => i.ItemId));
        Assert.Equal(1, done.RestoredCount);
        Assert.Equal(("dword:0", "dword:1", "dword:0"), (Value("a"), Value("b"), Value("c")));
        Assert.Equal(ChangeState.Verified, _journal.Get(Change(later))!.State);
        Assert.Equal(ChangeState.Verified, _journal.Get(Change(outside))!.State);

        var status = _handler.GetStatus(new GetStatusBody());
        Assert.Equal(first.RunId, status.Changes.Single(c => c.ChangeId == Change(first)).RunId);
        Assert.Null(status.Changes.Single(c => c.ChangeId == Change(later)).RunId);
        Assert.Equal(status.Changes.Count, status.TotalCount);
    }

    [Fact]
    public void A_later_value_the_user_chose_to_keep_still_holds_the_run()
    {
        var run = Apply(Items("a"), "a");
        Set("a", 1);
        var later = Apply(null, "a");
        Set("a", 7);
        _handler.UndoChange(new UndoChangeBody { ChangeId = Change(later), RestoreAnyway = false }, TestContext.Current.CancellationToken);
        _handler.KeepCurrent(new KeepCurrentBody { ChangeId = Change(later) }, TestContext.Current.CancellationToken);
        Assert.Equal(ChangeState.Kept, _journal.Get(Change(later))!.State);
        Set("a", 0);                       // even when the value again looks like the run's own

        var preview = Preview(run.RunId!);
        Assert.Equal(WireUndoVerdict.Withheld, Assert.Single(preview.Items).Verdict);
        Assert.Equal(0, Undo(run.RunId!, preview.PlanDigest!).RestoredCount);
        Assert.Equal("dword:0", Value("a"));
    }

    [Fact]
    public void Another_account_cannot_see_or_undo_the_run()
    {
        var run = Apply(Items("a"), "a");
        var other = Handler("S-1-5-21-2002");

        Assert.Equal(ErrorCode.UnknownTarget, Refusal(() => other.PlanUndoRun(new UndoRunBody { RunId = run.RunId!, RequestId = "p" }, TestContext.Current.CancellationToken)));
        Assert.Equal(ErrorCode.UnknownTarget, Refusal(() => Undo(run.RunId!, new string('0', 64), other)));
        Assert.All(other.GetStatus(new GetStatusBody()).Changes, c => Assert.Null(c.RunId));
        Assert.Equal("dword:0", Value("a"));
    }

    [Fact]
    public void An_outside_edit_is_kept_and_denial_stale_previews_and_replays_write_nothing()
    {
        var run = Apply(Items("a", "b"), "a", "b");
        Set("b", 42);
        var preview = Preview(run.RunId!);
        Assert.Equal(WireUndoVerdict.Conflict, preview.Items.Single(i => i.EntryId == "b").Verdict);

        _consent = plan => ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow) with { Approved = false };
        Assert.Equal(ErrorCode.ConsentDenied, Refusal(() => Undo(run.RunId!, preview.PlanDigest!)));
        Assert.Equal("dword:0", Value("a"));

        // The value changes while the approval is on screen: the plan is decided again and refused.
        _consent = plan => { Set("a", 9); return ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow); };
        Assert.Equal(ErrorCode.PreviewChanged, Refusal(() => Undo(run.RunId!, preview.PlanDigest!)));
        Assert.Equal("dword:9", Value("a"));
        Assert.Equal(ErrorCode.PreviewChanged, Refusal(() => Undo(run.RunId!, preview.PlanDigest!)));

        Set("a", 0);
        _consent = plan => ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow);
        var fresh = Preview(run.RunId!);
        Assert.Equal(1, Undo(run.RunId!, fresh.PlanDigest!).RestoredCount);
        Assert.Equal(("dword:1", "dword:42"), (Value("a"), Value("b")));
        Assert.Equal(ErrorCode.PreviewChanged, Refusal(() => Undo(run.RunId!, fresh.PlanDigest!)));
    }

    [Fact]
    public void A_removal_is_listed_as_not_undoable_and_is_not_in_the_approval()
    {
        var run = Apply(Items("remove-bloat", "a"), "remove-bloat", "a");
        Assert.All(run.Entries, e => Assert.True(e.Disposition == WireDisposition.Executed, e.EntryId + ": " + e.Reason));
        _asked.Clear();
        var preview = Preview(run.RunId!);
        Assert.Equal(WireUndoVerdict.NotReversible, preview.Items.Single(i => i.EntryId == "remove-bloat").Verdict);
        var done = Undo(run.RunId!, preview.PlanDigest!);
        Assert.Equal([run.Entries.Single(e => e.EntryId == "a").Changes[0].ChangeId!], Assert.Single(_asked).Items.Select(i => i.ItemId));
        Assert.Equal((1, false), (done.RestoredCount, done.AllClean));
    }

    [Fact]
    public void A_batch_joins_a_run_only_with_declared_unused_items_on_the_same_open_run()
    {
        var run = Apply(Items("a", "b"), "a").RunId!;
        Assert.Equal(ErrorCode.PreviewChanged, Refusal(() => Apply(Named(run), "c")));     // never declared
        Assert.Equal(ErrorCode.PreviewChanged, Refusal(() => Apply(Named(run), "b")));     // the refusal ended the run
        Assert.Equal(("dword:1", "dword:1"), (Value("b"), Value("c")));

        var second = Apply(Items("c", "d"), "c").RunId!;
        Set("c", 1);
        Assert.Equal(ErrorCode.PreviewChanged, Refusal(() => Apply(Named(second), "c")));  // used once already

        var third = Apply(Items("c", "d"), "c").RunId!;
        Apply(null, "b");                                                                   // a batch outside the run ends it
        Assert.Equal(ErrorCode.PreviewChanged, Refusal(() => Apply(Named(third), "d")));

        Set("c", 1);
        var fourth = Apply(Items("c", "d"), "c").RunId!;
        _handler.ClearConnection();
        Assert.Equal(ErrorCode.PreviewChanged, Refusal(() => Apply(Named(fourth), "d")));
        Assert.Equal("dword:1", Value("d"));
        Assert.DoesNotContain(_journal.Changes(), r => r.EntryId == "d" && r.BatchId.StartsWith("batch-", StringComparison.Ordinal));
    }

    [Fact]
    public void A_denied_batch_records_no_membership()
    {
        _consent = plan => ProtectedConsentReceipt.Approve(plan, DateTimeOffset.UtcNow) with { Approved = false };
        Assert.Equal(ErrorCode.ConsentDenied, Refusal(() => Apply(Items("a"), "a")));
        Assert.Empty(_journal.RunMembers());
        Assert.DoesNotContain(_journal.Changes(), r => r.BatchId.StartsWith("batch-", StringComparison.Ordinal));
    }

    [Fact]
    public void A_crash_during_run_undo_is_recovered_and_a_new_preview_covers_what_is_left()
    {
        var run = Apply(Items("a", "b"), "a", "b");
        var crashing = Handler(kill: new ScriptedKill(p => { if (p.Step == Step.MarkUndoing && p.Phase == Phase.After) throw new SimulatedCrash(p); }));
        var digest = Preview(run.RunId!).PlanDigest!;
        Assert.Throws<SimulatedCrash>(() => Undo(run.RunId!, digest, crashing));

        var preview = Preview(run.RunId!);
        Undo(run.RunId!, preview.PlanDigest!);
        Assert.Equal(("dword:1", "dword:1"), (Value("a"), Value("b")));
    }

    [Fact]
    public void Membership_is_authenticated_and_an_event_less_row_or_an_unknown_table_is_not_tampering()
    {
        _journal.AddRunMember("batch-never-journalled", "run-1", Me);
        void Sql(string text)
        {
            using var raw = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(_dir, "journal.db"), Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
            raw.Open();
            using var cmd = raw.CreateCommand();
            cmd.CommandText = text;
            cmd.ExecuteNonQuery();
        }

        // What an engine that does not know a table does with it: nothing.
        Sql("CREATE TABLE something_newer(x TEXT);");
        using (var reopened = ChangeJournal.Open(_dir)) Assert.True(reopened.Integrity.Ok);

        Sql("UPDATE run_members SET requester='S-1-5-21-2002';");
        using var tampered = ChangeJournal.Open(_dir);
        Assert.False(tampered.Integrity.Ok);
        Assert.Throws<JournalTamperedException>(() => tampered.RunMembers());
    }
}
