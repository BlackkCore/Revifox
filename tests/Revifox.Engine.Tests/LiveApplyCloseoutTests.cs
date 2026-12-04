using Revifox.Catalog;
using Revifox.Engine.Ipc;
using Revifox.Ipc.Contracts;
using Revifox.Ipc.Server;

namespace Revifox.Engine.Tests;

/// <summary>
/// Live-apply closeout, engine side: (1) the opt-in is re-checked per request and switching it OFF stops further writes on an open session;
/// (2) a live ApplyBatch must carry, for every entry, the digest the engine produced in the preview, or nothing in the batch runs. Fake adapter only.
/// </summary>
public sealed class LiveApplyCloseoutTests
{
    private sealed class Space : IFreeSpaceProbe { public long FreeBytes() => 10L << 30; }
    private sealed class Battery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    private static readonly CancellationToken Ct = CancellationToken.None;
    private const string Startup = "disable-foo-helper-startup";

    private static CatalogEntry Power(string id = "set-display-timeout") =>
        EntryFx.Startup(id, "x") with
        {
            Tier = Tier.Safe,
            Operations = [Ops.Power(v: 300), Ops.Power(v: 600)],
            Detect = [Ops.Power(v: 300)],
            Apply = [Ops.Power(v: 300)],
            Verify = [Ops.Power(v: 300)],
            Undo = [Ops.Power(v: 600)],
        };

    private sealed class Rig : IDisposable
    {
        public TempDataDirectory Dir { get; } = new();
        public ChangeJournal Journal { get; }
        public FakeSystemAdapter World { get; } = new FakeSystemAdapter().SeedStartup("foo-helper", EnabledState.Enabled).SeedPower(PowerSettingKey.DisplayTimeoutSeconds, PowerSource.Dc, 600);
        public bool OptIn { get; set; } = true;
        public RequestHandler Handler { get; }

        public Rig(bool startedLive = true, IEnumerable<CatalogEntry>? entries = null)
        {
            Journal = ChangeJournal.Open(Dir);
            Handler = NewHandler(entries ?? [EntryFx.Startup(), Power()], startedLive);
        }

        /// <summary>A second handler over the same journal and world (what a reconnect to a host that loaded another catalog looks like).</summary>
        public RequestHandler NewHandler(IEnumerable<CatalogEntry> entries, bool startedLive = true) => NewHandler(new InMemoryEngineCatalog(entries), startedLive);

        public RequestHandler NewHandler(IEngineCatalog catalog, bool startedLive = true) =>
            new(Journal, World, World, new Preflight(new Space(), new Battery()), catalog,
                new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = !startedLive, ExplicitOptIn = startedLive, OptInStillOn = () => OptIn });

        public void Dispose() { Journal.Dispose(); Dir.Dispose(); }
    }

    private static ApplyBatchBody Batch(string id, string[] entries, params ParameterValue[] parameters) =>
        new() { BatchId = id, EntryIds = entries, ApprovedEntryIds = [], Parameters = parameters };

    private static ApplyBatchBody WithDigests(ApplyBatchBody body, ApplyBatchReply plan) =>
        body with { PreviewDigests = [.. plan.Entries.Select(e => new EntryDigest { EntryId = e.EntryId, Digest = e.Digest! })] };

    private static ErrorCode Rejected(Action act) => Assert.Throws<RequestRejectedException>(act).Code;

    // ------------------------------------------------------------ opt-in OFF on an existing connection

    [Fact]
    public void Opt_in_switched_off_between_plan_and_apply_writes_nothing_and_status_reports_dry_run()
    {
        using var rig = new Rig();
        Assert.False(rig.Handler.GetStatus(new GetStatusBody()).DryRun);
        var plan = rig.Handler.PlanBatch(Batch("p1", [Startup]), Ct);

        rig.OptIn = false;   // the admin flag file was removed while the confirmation was open
        Assert.True(rig.Handler.GetStatus(new GetStatusBody()).DryRun);
        var reply = rig.Handler.ApplyBatch(WithDigests(Batch("a1", [Startup]), plan), Ct);

        Assert.True(reply.DryRun);
        Assert.Equal(WireDisposition.Planned, Assert.Single(reply.Entries).Disposition);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        Assert.Equal(Vocabulary.Enabled(EnabledState.Enabled), rig.World.ValueOf(Ops.Startup()));
    }

    [Fact]
    public void Opt_in_switched_off_makes_undo_an_assessment_only()
    {
        using var rig = new Rig();
        var applied = rig.Handler.ApplyBatch(rig.Handler.Previewed(Batch("a1", [Startup])), Ct);
        Assert.False(applied.DryRun);
        Assert.Equal(Vocabulary.Enabled(EnabledState.Disabled), rig.World.ValueOf(Ops.Startup()));

        rig.OptIn = false;
        var undo = rig.Handler.UndoChange(new UndoChangeBody { ChangeId = "a1:0", RestoreAnyway = false }, Ct);
        Assert.True(undo.DryRun);
        Assert.False(undo.WorldChanged);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Undo));
        Assert.Equal(Vocabulary.Enabled(EnabledState.Disabled), rig.World.ValueOf(Ops.Startup()));
    }

    [Fact]
    public void A_failing_opt_in_read_counts_as_off_and_switching_on_mid_session_never_makes_it_live()
    {
        using var rig = new Rig();
        var throwing = new RequestHandler(rig.Journal, rig.World, rig.World, new Preflight(new Space(), new Battery()), new InMemoryEngineCatalog([EntryFx.Startup()]),
            new EngineIpcSettings { FeatureVersion = EntryFx.Fv, Pc = EntryFx.Pc, DryRun = false, ExplicitOptIn = true, OptInStillOn = () => throw new UnauthorizedAccessException() });
        Assert.True(throwing.GetStatus(new GetStatusBody()).DryRun);
        Assert.True(throwing.ApplyBatch(throwing.Previewed(Batch("a1", [Startup])), Ct).DryRun);

        using var dry = new Rig(startedLive: false);   // the flag is on now, but the session started dry-run
        Assert.True(dry.Handler.GetStatus(new GetStatusBody()).DryRun);
        Assert.True(dry.Handler.ApplyBatch(dry.Handler.Previewed(Batch("a2", [Startup])), Ct).DryRun);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply) + dry.World.CallCount(AdapterCall.Apply));
    }

    // ------------------------------------------------------------ apply is bound to the approved preview

    [Fact]
    public void A_matching_digest_executes_and_every_reply_carries_the_digest()
    {
        using var rig = new Rig();
        var plan = rig.Handler.PlanBatch(Batch("p1", [Startup, "set-display-timeout"]), Ct);
        Assert.All(plan.Entries, e => Assert.True(RequestValidator.IsDigest(e.Digest)));
        // Neither the batch id nor the approvals are inputs: the same preview under another id gives the same digests.
        var again = rig.Handler.PlanBatch(Batch("p2", [Startup, "set-display-timeout"]) with { ApprovedEntryIds = [Startup] }, Ct);
        Assert.Equal(plan.Entries.Select(e => e.Digest), again.Entries.Select(e => e.Digest));

        var reply = rig.Handler.ApplyBatch(WithDigests(Batch("a1", [Startup, "set-display-timeout"]), plan), Ct);
        Assert.False(reply.DryRun);
        Assert.All(reply.Entries, e => Assert.Equal(WireDisposition.Executed, e.Disposition));
        Assert.Equal(plan.Entries.Select(e => e.Digest), reply.Entries.Select(e => e.Digest));   // computed before anything ran
        Assert.Equal(2, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void A_state_change_after_the_preview_refuses_the_whole_batch_before_anything_is_journalled()
    {
        using var rig = new Rig();
        var plan = rig.Handler.PlanBatch(Batch("p1", [Startup, "set-display-timeout"]), Ct);
        rig.World.Put(OperationKind.SetPowerSetting, "DisplayTimeoutSeconds.Dc", Vocabulary.Dword(900));   // something else changed the timeout meanwhile

        Assert.Equal(ErrorCode.PreviewChanged, Rejected(() => rig.Handler.ApplyBatch(WithDigests(Batch("a1", [Startup, "set-display-timeout"]), plan), Ct)));
        Assert.Empty(rig.Journal.Changes("a1"));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));   // not even the unchanged startup entry
    }

    [Fact]
    public void A_changed_catalog_entry_refuses_the_apply()
    {
        using var rig = new Rig();
        var plan = rig.Handler.PlanBatch(Batch("p1", [Startup]), Ct);
        var newer = rig.NewHandler([EntryFx.Startup() with { Explanation = "A reworded but otherwise identical entry." }, Power()]);

        Assert.Equal(ErrorCode.PreviewChanged, Rejected(() => newer.ApplyBatch(WithDigests(Batch("a1", [Startup]), plan), Ct)));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void A_new_signed_catalog_version_requires_another_preview_even_with_identical_entries()
    {
        using var rig = new Rig();
        var catalog = new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 1, Entries = [EntryFx.Startup()] };
        var first = rig.NewHandler(new InMemoryEngineCatalog(catalog));
        var plan = first.PlanBatch(Batch("p1", [Startup]), Ct);
        var second = rig.NewHandler(new InMemoryEngineCatalog(catalog with { Version = 2 }));
        Assert.Equal(ErrorCode.PreviewChanged, Rejected(() => second.ApplyBatch(WithDigests(Batch("a1", [Startup]), plan), Ct)));
        Assert.Empty(rig.Journal.Changes("a1"));
    }

    [Fact]
    public void A_target_changed_during_execution_cannot_be_written_from_an_unapproved_original()
    {
        using var rig = new Rig();
        var body = rig.Handler.Previewed(Batch("a1", ["set-display-timeout"]));
        // The first read at apply validates the batch. The journal's next read observes concurrent drift.
        rig.World.ChangeBefore(AdapterCall.Detect, rig.World.CallCount(AdapterCall.Detect) + 2,
            world => world.Put(OperationKind.SetPowerSetting, "DisplayTimeoutSeconds.Dc", Vocabulary.Dword(420)));
        rig.Handler.ApplyBatch(body, Ct);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
        Assert.Equal(Vocabulary.Dword(420), rig.World.ValueOf(Ops.Power()));
    }

    [Theory]
    [InlineData(300u)] // an explicit override also needs a preview, even when it equals the catalog default
    [InlineData(900u)]
    public void A_changed_typed_parameter_refuses_the_apply(uint value)
    {
        using var rig = new Rig();
        var plan = rig.Handler.PlanBatch(Batch("p1", ["set-display-timeout"]), Ct);
        var changed = WithDigests(Batch("a1", ["set-display-timeout"], new ParameterValue { EntryId = "set-display-timeout", OpIndex = 0, Value = value }), plan);

        Assert.Equal(ErrorCode.PreviewChanged, Rejected(() => rig.Handler.ApplyBatch(changed, Ct)));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void A_missing_or_foreign_digest_in_a_live_session_refuses_and_dry_run_ignores_digests()
    {
        using var rig = new Rig();
        var plan = rig.Handler.PlanBatch(Batch("p1", [Startup, "set-display-timeout"]), Ct);
        Assert.Equal(ErrorCode.PreviewChanged, Rejected(() => rig.Handler.ApplyBatch(Batch("a1", [Startup]), Ct)));   // none at all
        var oneMissing = Batch("a2", [Startup, "set-display-timeout"]) with { PreviewDigests = [new EntryDigest { EntryId = Startup, Digest = plan.Entries[0].Digest! }] };
        Assert.Equal(ErrorCode.PreviewChanged, Rejected(() => rig.Handler.ApplyBatch(oneMissing, Ct)));
        var swapped = Batch("a3", [Startup]) with { PreviewDigests = [new EntryDigest { EntryId = Startup, Digest = plan.Entries[1].Digest! }] };
        Assert.Equal(ErrorCode.PreviewChanged, Rejected(() => rig.Handler.ApplyBatch(swapped, Ct)));
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));

        rig.OptIn = false;   // dry-run: digests are not enforced, nothing executes either way
        var dry = rig.Handler.ApplyBatch(Batch("a4", [Startup]) with { PreviewDigests = [new EntryDigest { EntryId = Startup, Digest = new string('0', 64) }] }, Ct);
        Assert.True(dry.DryRun);
        Assert.Equal(0, rig.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Safe_fix_plans_carry_the_same_digests_as_a_PlanBatch_of_those_entries()
    {
        using var rig = new Rig(entries: [EntryFx.Startup()]);
        var safe = rig.Handler.PlanSafeFixes(new PlanSafeFixesBody { BatchId = "s1", ActionableMetrics = [WireMetricKind.Boot] }, Ct);
        var entry = Assert.Single(safe.Plan!.Entries);
        var plan = rig.Handler.PlanBatch(Batch("p1", [entry.EntryId]), Ct);
        Assert.Equal(Assert.Single(plan.Entries).Digest, entry.Digest);
    }
}
