using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Engine.Tests;

/// <summary>
/// Discovered Run-key startup items: the UI sends only a token; the engine binds it to the ONE signed NeedsOk template from its own enumeration.
/// Everything runs on the in-memory fake world and a fake enumeration: nothing real is read or written.
/// The placeholder target below is an assumption about the catalog track's reserved template target (any lint-clean id works for these tests).
/// </summary>
public class StartupBindingTests
{
    private const string TemplateId = "disable-discovered-startup-item";
    private const string Placeholder = TemplateTargets.DiscoveredRunPlaceholder;
    private const string EngineSid = "S-1-5-21-1-2-3-1001";
    private const string OtherSid = "S-1-5-21-1-2-3-1002";

    private static CatalogEntry Template() =>
        EntryFx.Startup(TemplateId, Placeholder) with { Tier = Tier.NeedsOk, OemRole = OemRole.UnknownOem, TargetTemplate = TargetTemplate.DiscoveredRunEntry };

    private sealed class Space : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Battery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    /// <summary>One fake machine: the enumeration and the adapter world agree on every item (same fingerprint), as the real adapter does.</summary>
    private sealed class Rig : IDisposable
    {
        public TempDataDirectory Dir { get; } = new();
        public ChangeJournal Journal { get; }
        public FakeSystemAdapter World { get; } = new();
        public FakeStartupEnumerator Items { get; } = new();
        public StartupBindingSource Source { get; }

        public Rig(string callerSid = EngineSid)
        {
            Journal = ChangeJournal.Open(Dir);
            Source = new StartupBindingSource(Items, EngineSid, callerSid);
        }

        public string Token(RunScope scope, string name) => StartupTargetToken.For(scope, name);
        public string TargetId(RunScope scope, string name) => StartupBinder.TargetIdFor(Token(scope, name));

        public Rig Add(RunScope scope, string name, EnabledState? state = EnabledState.Enabled, bool microsoft = false, bool policy = false, string? fingerprint = null)
        {
            Items.Add(scope, name, state, microsoft, policy, fingerprint);
            var item = Items.Enumerate()[^1];
            if (state is { } s) World.Put(OperationKind.DisableStartupEntry, TargetId(scope, name), Vocabulary.Enabled(s), item.Fingerprint);
            if (microsoft) World.MarkMicrosoft(OperationKind.DisableStartupEntry, TargetId(scope, name));
            return this;
        }

        public StartupBindResult Bind(RunScope scope, string name) => StartupBinder.Bind(Template(), Token(scope, name), Source);

        public ExecutionOptions Options(StartupBindResult bound, bool real = false)
        {
            var o = real ? EntryFx.Real(TemplateId) : EntryFx.Dry(TemplateId);
            return o with { BoundStartupFingerprints = new Dictionary<string, string> { [bound.TargetId!] = bound.Fingerprint! } };
        }

        public Executor Executor() => EntryFx.Executor(Journal, World);

        public RequestHandler Handler(StartupBindingSource? source) =>
            new(Journal, World, World, new Preflight(new Space(), new Battery()), new InMemoryEngineCatalog([Template(), EntryFx.Startup()]),
                new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc }, startup: source);

        public void Dispose() { Journal.Dispose(); Dir.Dispose(); }
    }

    private static ApplyBatchBody Batch(string id, string[] entries, string[]? approved = null, params StartupTarget[] targets) =>
        new() { BatchId = id, EntryIds = entries, ApprovedEntryIds = approved ?? [], Parameters = [], StartupTargets = targets.Length == 0 ? null : targets };

    private static ErrorCode Rejected(Action act) => Assert.Throws<RequestRejectedException>(act).Code;

    // ------------------------------------------------------------ enumeration, token round trip, binding

    [Fact]
    public void An_enumerated_item_binds_to_a_concrete_lint_clean_entry_and_plans_through_the_executor()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo Updater");
        var bound = rig.Bind(RunScope.CurrentUser, "Foo Updater");

        Assert.True(bound.Bound);
        Assert.Null(bound.Entry!.TargetTemplate);
        Assert.Equal(rig.TargetId(RunScope.CurrentUser, "Foo Updater"), OperationInfo.TargetOf(Assert.Single(bound.Entry.Apply)));
        Assert.DoesNotContain(bound.Entry.Operations.Concat(bound.Entry.Undo!), o => OperationInfo.TargetOf(o) == Placeholder);

        // Goes through lint -> authorization (the executor re-runs both); the bound id must survive the linter (no dotted reserved prefix).
        var report = rig.Executor().Execute("b1", [bound.Entry], rig.Options(bound));
        var entry = Assert.Single(report.Entries);
        Assert.Equal(EntryDisposition.Planned, entry.Disposition);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Tokens_are_resolved_only_by_comparison_and_the_same_name_in_two_scopes_is_two_items()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo").Add(RunScope.Machine64, "Foo");
        var user = rig.Bind(RunScope.CurrentUser, "Foo");
        var machine = rig.Bind(RunScope.Machine64, "Foo");

        Assert.True(user.Bound && machine.Bound);
        Assert.NotEqual(user.TargetId, machine.TargetId);
        Assert.Equal(rig.Items.Enumerate().First(i => i.Scope == RunScope.Machine64).Fingerprint, machine.Fingerprint);

        Assert.False(rig.Bind(RunScope.Machine32, "Foo").Bound);                                                        // not enumerated
        Assert.False(StartupBinder.Bind(Template(), "hkcu.foo.000000000000", rig.Source).Bound);                         // well formed, unknown
        Assert.False(StartupBinder.Bind(Template(), "C:\\Windows\\evil.exe", rig.Source).Bound);                        // never a path or name
        Assert.False(StartupBinder.Bind(Template(), new string('a', 200), rig.Source).Bound);
    }

    [Fact]
    public void A_token_that_matches_two_enumerated_items_is_refused_as_ambiguous()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo").Add(RunScope.CurrentUser, "Foo");
        var r = rig.Bind(RunScope.CurrentUser, "Foo");
        Assert.False(r.Bound);
        Assert.Contains("ambiguous", r.Reason);
    }

    [Theory]
    [InlineData("SecurityHealthSystray")]       // protected by the deny list (name only; the token slug is cut at 60 characters, so the name is checked too)
    [InlineData("Microsoft Teams Updater")]     // Microsoft/Windows-looking name
    public void Protected_and_microsoft_looking_items_are_never_bound(string name)
    {
        using var rig = new Rig().Add(RunScope.Machine64, name);
        Assert.False(rig.Bind(RunScope.Machine64, name).Bound);
    }

    [Fact]
    public void A_protected_name_hidden_past_the_slug_limit_is_still_refused()
    {
        var name = new string('x', 70) + " Windows Defender helper";
        using var rig = new Rig().Add(RunScope.Machine64, name);
        Assert.DoesNotContain("defender", rig.Token(RunScope.Machine64, name));
        Assert.False(rig.Bind(RunScope.Machine64, name).Bound);
    }

    [Fact]
    public void Microsoft_policy_controlled_and_unreadable_items_are_refused_with_honest_reasons()
    {
        using var rig = new Rig().Add(RunScope.Machine64, "SignedByMs", microsoft: true).Add(RunScope.Machine64, "ManagedByPolicy", policy: true)
            .Add(RunScope.Machine64, "WeirdState", state: null);
        Assert.False(rig.Bind(RunScope.Machine64, "SignedByMs").Bound);
        var policy = rig.Bind(RunScope.Machine64, "ManagedByPolicy");
        Assert.False(policy.Bound);
        Assert.True(policy.DiagnosisOnly);
        Assert.False(rig.Bind(RunScope.Machine64, "WeirdState").Bound);
    }

    [Fact]
    public void An_item_listed_under_a_different_token_than_its_name_is_refused()
    {
        var lying = new LyingEnumerator();
        var source = new StartupBindingSource(lying, EngineSid, EngineSid);
        Assert.False(StartupBinder.Bind(Template(), lying.Token, source).Bound);
    }

    private sealed class LyingEnumerator : IStartupEnumerator
    {
        public string Token { get; } = StartupTargetToken.For(RunScope.Machine64, "Real");
        public IReadOnlyList<DiscoveredStartup> Enumerate() => [new(RunScope.Machine64, "Other", Token, EnabledState.Enabled, false, false, "image:x,policy:none")];
    }

    // ------------------------------------------------------------ HKCU belongs to the engine's account

    [Fact]
    public void An_hkcu_item_is_diagnosis_only_when_the_caller_is_not_the_engine_user_but_hklm_items_still_bind()
    {
        using var rig = new Rig(callerSid: OtherSid).Add(RunScope.CurrentUser, "Foo").Add(RunScope.Machine64, "Bar");
        var hkcu = rig.Bind(RunScope.CurrentUser, "Foo");
        Assert.False(hkcu.Bound);
        Assert.True(hkcu.DiagnosisOnly);
        Assert.True(rig.Bind(RunScope.Machine64, "Bar").Bound);
    }

    [Theory]
    [InlineData("", "")]
    [InlineData(EngineSid, "")]
    [InlineData("", EngineSid)]
    public void An_unknown_sid_never_counts_as_the_same_user(string engine, string caller)
    {
        using var rig = new Rig();
        rig.Items.Add(RunScope.CurrentUser, "Foo");
        var source = new StartupBindingSource(rig.Items, engine, caller);
        Assert.False(StartupBinder.Bind(Template(), rig.Token(RunScope.CurrentUser, "Foo"), source).Bound);
    }

    // ------------------------------------------------------------ unbound templates fail closed

    [Fact]
    public void An_unbound_template_is_refused_by_the_executor_and_never_journalled()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo");
        foreach (var options in new[] { EntryFx.Dry(TemplateId), EntryFx.Real(TemplateId) })
        {
            var report = rig.Executor().Execute("b-" + options.DryRun, [Template()], options);
            var entry = Assert.Single(report.Entries);
            Assert.Equal(EntryDisposition.Refused, entry.Disposition);
            Assert.Contains("unbound target template", entry.Reason);
        }
        Assert.Empty(rig.Journal.Changes(null));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void A_binding_for_the_wrong_kind_of_entry_is_refused_by_the_binder()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo");
        var token = rig.Token(RunScope.CurrentUser, "Foo");
        Assert.False(StartupBinder.Bind(EntryFx.Startup(), token, rig.Source).Bound);                                                                  // not a template
        Assert.False(StartupBinder.Bind(Template() with { Tier = Tier.Safe }, token, rig.Source).Bound);                                               // template must be NeedsOk
        Assert.False(StartupBinder.Bind(Template() with { Apply = [Ops.Startup(Placeholder, EnabledState.Enabled)] }, token, rig.Source).Bound);        // apply must disable
        Assert.False(StartupBinder.Bind(Template() with { Apply = [Ops.Svc()] }, token, rig.Source).Bound);                                            // only DisableStartupEntry
    }

    // ------------------------------------------------------------ fingerprint

    [Fact]
    public void A_changed_fingerprint_between_bind_and_plan_is_refused()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo");
        var bound = rig.Bind(RunScope.CurrentUser, "Foo");
        rig.World.Put(OperationKind.DisableStartupEntry, bound.TargetId!, "enabled:Enabled", "image:replaced,policy:none");

        var entry = Assert.Single(rig.Executor().Execute("b1", [bound.Entry!], rig.Options(bound)).Entries);
        Assert.Equal(EntryDisposition.Refused, entry.Disposition);
        Assert.Contains("changed since it was planned", entry.Reason);
        Assert.Empty(rig.Journal.Changes(null));
    }

    [Fact]
    public void A_fingerprint_that_changes_just_before_apply_is_refused_and_nothing_is_written()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo");
        var bound = rig.Bind(RunScope.CurrentUser, "Foo");
        rig.World.ChangeBefore(AdapterCall.Detect, 2, w => w.Put(OperationKind.DisableStartupEntry, bound.TargetId!, "enabled:Enabled", "image:replaced,policy:none"));

        var report = rig.Executor().Execute("b1", [bound.Entry!], rig.Options(bound, real: true));

        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), rig.World.ValueOf(bound.Entry!.Apply[0]));
        Assert.NotEqual(ChangeState.Verified, Assert.Single(Assert.Single(report.Entries).Changes).State);
    }

    // ------------------------------------------------------------ journal + undo see only the concrete target

    [Fact]
    public void The_journal_stores_the_bound_target_and_undo_restores_it_without_ever_seeing_the_placeholder()
    {
        using var rig = new Rig().Add(RunScope.Machine64, "Foo Updater");
        var bound = rig.Bind(RunScope.Machine64, "Foo Updater");

        var report = rig.Executor().Execute("b1", [bound.Entry!], rig.Options(bound, real: true));
        var change = Assert.Single(Assert.Single(report.Entries).Changes);
        Assert.Equal(ChangeState.Verified, change.State);
        Assert.Equal(Vocabulary.Enabled(EnabledState.Disabled), rig.World.ValueOf(bound.Entry!.Apply[0]));

        var row = Assert.Single(rig.Journal.Changes("b1"));
        Assert.Equal(TemplateId, row.EntryId);
        Assert.Equal(bound.TargetId, OperationInfo.TargetOf(row.Operation));
        Assert.DoesNotContain(Placeholder, row.OperationText + row.TargetText + row.OriginalText);

        var undo = UndoFx.Undo(rig.Journal, rig.World).Undo(row.ChangeId, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Restore, undo.Verdict);
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), rig.World.ValueOf(bound.Entry.Apply[0]));
    }

    [Fact]
    public void An_item_that_is_already_disabled_is_an_honest_no_op()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo", EnabledState.Disabled);
        var bound = rig.Bind(RunScope.CurrentUser, "Foo");
        Assert.True(bound.Bound);

        var change = Assert.Single(Assert.Single(rig.Executor().Execute("b1", [bound.Entry!], rig.Options(bound)).Entries).Changes);
        Assert.Contains("already in the desired state", change.Note);
    }

    // ------------------------------------------------------------ IPC handler

    [Fact]
    public void Undo_of_a_per_user_startup_row_is_refused_unless_the_engine_runs_as_the_launching_user()
    {
        using var rig = new Rig().Add(RunScope.CurrentUser, "Foo").Add(RunScope.Machine64, "Bar");
        foreach (var (scope, name, batch) in new[] { (RunScope.CurrentUser, "Foo", "b1"), (RunScope.Machine64, "Bar", "b2") })
        {
            var bound = rig.Bind(scope, name);
            Assert.Equal(ChangeState.Verified, Assert.Single(Assert.Single(rig.Executor().Execute(batch, [bound.Entry!], rig.Options(bound, real: true)).Entries).Changes).State);
        }
        var hkcuId = Assert.Single(rig.Journal.Changes("b1")).ChangeId;
        var hklmId = Assert.Single(rig.Journal.Changes("b2")).ChangeId;
        var otherUser = new StartupBindingSource(rig.Items, EngineSid, OtherSid);

        Assert.Equal(ErrorCode.UnknownTarget, Rejected(() => rig.Handler(otherUser).UndoChange(new UndoChangeBody { ChangeId = hkcuId, RestoreAnyway = false }, CancellationToken.None)));
        Assert.Equal(ErrorCode.UnknownTarget, Rejected(() => rig.Handler(null).UndoChange(new UndoChangeBody { ChangeId = hkcuId, RestoreAnyway = false }, CancellationToken.None)));
        rig.Handler(otherUser).UndoChange(new UndoChangeBody { ChangeId = hklmId, RestoreAnyway = false }, CancellationToken.None); // HKLM is machine-wide: still allowed
        rig.Handler(rig.Source).UndoChange(new UndoChangeBody { ChangeId = hkcuId, RestoreAnyway = false }, CancellationToken.None);
    }

    [Fact]
    public void Undo_of_a_legacy_startup_row_that_resolves_to_hkcu_is_refused_for_another_user_but_hklm_is_not()
    {
        using var rig = new Rig();
        rig.World.SeedStartup("foo-helper", EnabledState.Enabled);
        Assert.Equal(ChangeState.Verified, Assert.Single(Assert.Single(rig.Executor().Execute("b1", [EntryFx.Startup()], EntryFx.Real("disable-foo-helper-startup")).Entries).Changes).State);
        var changeId = Assert.Single(rig.Journal.Changes("b1")).ChangeId;
        UndoChangeBody Body() => new() { ChangeId = changeId, RestoreAnyway = false };

        var machineOnly = new FakeStartupEnumerator().Add(RunScope.Machine64, "foo-helper");
        rig.Handler(new StartupBindingSource(machineOnly, EngineSid, OtherSid)).UndoChange(Body(), CancellationToken.None);   // HKLM only: allowed (dry run)

        var inHkcu = new FakeStartupEnumerator().Add(RunScope.CurrentUser, "FOO-HELPER");
        Assert.Equal(ErrorCode.UnknownTarget, Rejected(() => rig.Handler(new StartupBindingSource(inHkcu, EngineSid, OtherSid)).UndoChange(Body(), CancellationToken.None)));
        rig.Handler(new StartupBindingSource(inHkcu, EngineSid, EngineSid)).UndoChange(Body(), CancellationToken.None);       // same user: unchanged behaviour
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Undo));
    }

    [Fact]
    public void An_entry_the_executor_did_not_report_fails_closed_as_refused_instead_of_throwing()
    {
        var refused = new Dictionary<string, EntryResult> { ["a"] = new() { EntryId = "a", Disposition = WireDisposition.Refused, Reason = "x", Changes = [] } };
        var reply = new ApplyBatchReply
        {
            BatchId = "b1", DryRun = true, ModeReason = "", Halted = false, HaltReason = null, PreflightIssues = [],
            Entries = [new EntryResult { EntryId = "c", Disposition = WireDisposition.Planned, Reason = "", Changes = [] }],
        };
        var merged = RequestHandler.MergeRefused(["a", "b", "c"], refused, reply);
        Assert.Equal(["a", "b", "c"], merged.Entries.Select(e => e.EntryId));
        Assert.Equal(WireDisposition.Refused, merged.Entries[1].Disposition);
        Assert.Empty(merged.Entries[1].Changes);
        Assert.Equal(WireDisposition.Planned, merged.Entries[2].Disposition);
    }

    [Fact]
    public void The_handler_binds_a_token_and_stays_dry_run_with_no_adapter_write()
    {
        using var rig = new Rig().Add(RunScope.Machine64, "Foo Updater");
        var handler = rig.Handler(rig.Source);
        var token = rig.Token(RunScope.Machine64, "Foo Updater");

        var reply = handler.ApplyBatch(Batch("b1", [TemplateId], [TemplateId], new StartupTarget { EntryId = TemplateId, Token = token }), CancellationToken.None);

        Assert.True(reply.DryRun);
        var entry = Assert.Single(reply.Entries);
        Assert.Equal(WireDisposition.Planned, entry.Disposition);
        Assert.Contains(rig.TargetId(RunScope.Machine64, "Foo Updater"), Assert.Single(entry.Changes).Description);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Undo));
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), rig.World.ValueOf(Ops.Startup(rig.TargetId(RunScope.Machine64, "Foo Updater"))));
        Assert.Equal(rig.TargetId(RunScope.Machine64, "Foo Updater"), OperationInfo.TargetOf(Assert.Single(rig.Journal.Changes("b1")).Operation));
    }

    [Fact]
    public void The_handler_still_needs_the_users_ok_for_a_bound_item()
    {
        using var rig = new Rig().Add(RunScope.Machine64, "Foo");
        var reply = rig.Handler(rig.Source).ApplyBatch(
            Batch("b1", [TemplateId], [], new StartupTarget { EntryId = TemplateId, Token = rig.Token(RunScope.Machine64, "Foo") }), CancellationToken.None);
        Assert.Equal(WireDisposition.Skipped, Assert.Single(reply.Entries).Disposition);
        Assert.Empty(rig.Journal.Changes(null));
    }

    [Fact]
    public void The_handler_reports_an_ineligible_item_as_refused_per_entry_without_echoing_the_token()
    {
        using var rig = new Rig(callerSid: OtherSid).Add(RunScope.CurrentUser, "Foo").Add(RunScope.Machine64, "Ms", microsoft: true);
        rig.World.SeedStartup("foo-helper", EnabledState.Enabled);
        foreach (var (scope, name) in new[] { (RunScope.CurrentUser, "Foo"), (RunScope.Machine64, "Ms") })
        {
            var token = rig.Token(scope, name);
            var reply = rig.Handler(rig.Source).ApplyBatch(
                Batch("b-" + scope, [TemplateId, "disable-foo-helper-startup"], [TemplateId], new StartupTarget { EntryId = TemplateId, Token = token }), CancellationToken.None);
            var refused = reply.Entries.Single(e => e.EntryId == TemplateId);
            Assert.Equal(WireDisposition.Refused, refused.Disposition);
            Assert.DoesNotContain(token, refused.Reason);
            Assert.DoesNotContain(name, refused.Reason);
            Assert.Empty(refused.Changes);
        }
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void The_handler_rejects_a_template_without_a_token_a_missing_binding_source_and_a_token_for_an_ordinary_entry()
    {
        using var rig = new Rig().Add(RunScope.Machine64, "Foo");
        var token = rig.Token(RunScope.Machine64, "Foo");
        var target = new StartupTarget { EntryId = TemplateId, Token = token };

        Assert.Equal(ErrorCode.UnknownTarget, Rejected(() => rig.Handler(rig.Source).ApplyBatch(Batch("b1", [TemplateId], [TemplateId]), CancellationToken.None)));
        Assert.Equal(ErrorCode.UnknownTarget, Rejected(() => rig.Handler(null).ApplyBatch(Batch("b2", [TemplateId], [TemplateId], target), CancellationToken.None)));
        Assert.Equal(ErrorCode.InvalidParameter, Rejected(() => rig.Handler(rig.Source).ApplyBatch(
            Batch("b3", ["disable-foo-helper-startup"], [], new StartupTarget { EntryId = "disable-foo-helper-startup", Token = token }), CancellationToken.None)));
        Assert.Empty(rig.Journal.Changes(null));
    }
}
