using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.Timeline;
using Revifox.Engine;
using Revifox.Ipc.Contracts;

namespace Revifox.App.Tests.Engine;

/// <summary>: the app talks to the engine only through the approved pipe protocol, dry-run only; tests use the engine's real handler as the fake host.</summary>
public sealed class EngineClientTests
{
    private static readonly CancellationToken Ct = CancellationToken.None;

    [Fact]
    public async Task Plan_goes_through_the_real_protocol_and_handler_and_changes_nothing()
    {
        using var host = new FakeEngineHost();
        using var client = host.NewClient();
        var plan = await client.PlanAsync("b-1", [FakeEngineHost.StartupEntry], [FakeEngineHost.StartupEntry], Ct);

        Assert.True(plan.DryRun);
        var entry = Assert.Single(plan.Entries);
        Assert.Equal(WireDisposition.Planned, entry.Disposition);
        Assert.Equal(EngineConnection.Connected, client.Connection);
        // The real handler ran in dry-run: the fake world was never written.
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
        Assert.Equal(Revifox.Engine.Vocabulary.Enabled(Revifox.Catalog.EnabledState.Enabled), host.World.ValueOf(new Revifox.Catalog.DisableStartupEntry { Entry = new Revifox.Catalog.EngineTargetId("foo-sync"), State = Revifox.Catalog.EnabledState.Disabled }));
    }

    [Fact]
    public async Task A_not_ticked_entry_is_refused_by_the_engine_not_planned()
    {
        using var host = new FakeEngineHost();
        using var client = host.NewClient();
        var plan = await client.PlanAsync("b-2", [FakeEngineHost.StartupEntry], [], Ct);
        Assert.NotEqual(WireDisposition.Planned, Assert.Single(plan.Entries).Disposition);
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public async Task A_plan_on_a_live_engine_is_a_PlanBatch_and_changes_nothing()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        var plan = await client.PlanAsync("b-3", [FakeEngineHost.StartupEntry], [FakeEngineHost.StartupEntry], Ct);
        Assert.True(plan.DryRun);
        Assert.Equal(WireDisposition.Planned, Assert.Single(plan.Entries).Disposition);
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
        Assert.Contains("PlanBatch", host.Requests);
        Assert.DoesNotContain("ApplyBatch", host.Requests);
    }

    [Fact]
    public async Task Apply_is_refused_before_anything_is_sent_when_the_engine_is_in_preview_mode()
    {
        using var host = new FakeEngineHost(); // dry-run
        using var client = host.NewClient();
        await Assert.ThrowsAsync<EngineNotLiveException>(() => client.ApplyAsync("a-1", [], [FakeEngineHost.StartupEntry], [], Ct));
        Assert.All(host.Requests, r => Assert.Equal("GetStatus", r));
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public async Task Apply_on_a_live_engine_sends_one_ApplyBatch_with_a_fresh_id_and_undo_restores_by_journalled_id()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        var plan = await client.PlanAsync("p-1", [FakeEngineHost.StartupEntry], [FakeEngineHost.StartupEntry], Ct); // a plan uses up its id
        var result = await client.ApplyAsync("a-2", [new EntryDigest { EntryId = FakeEngineHost.StartupEntry, Digest = Assert.Single(plan.Entries).Digest! }], [FakeEngineHost.StartupEntry], [], Ct);
        Assert.False(result.DryRun);
        var change = Assert.Single(Assert.Single(result.Entries).Changes);
        Assert.Equal(1, host.World.CallCount(AdapterCall.Apply));
        Assert.Single(host.Requests, r => r == "ApplyBatch");

        var undo = await client.UndoChangeAsync(change.ChangeId!, Ct);
        Assert.Equal(1, host.World.CallCount(AdapterCall.Undo));
        Assert.Contains("UndoChange", host.Requests);
        Assert.NotNull(undo);
    }

    [Fact]
    public async Task A_startup_preview_on_a_live_engine_only_ever_sends_PlanBatch()
    {
        var token = Revifox.Core.StartupTargetToken.For(Revifox.Core.RunScope.Machine64, "Foo Updater");
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        _ = await Record.ExceptionAsync(() => client.PlanStartupAsync("b-7", [new StartupSelection("disable-discovered-startup-item", token)], Ct)); // this fake engine has no startup binding: rejected, never executed
        Assert.DoesNotContain("ApplyBatch", host.Requests);
        Assert.All(host.Requests, r => Assert.Contains(r, new[] { "GetStatus", "PlanBatch" }));
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    private sealed class StartupStub : Revifox.Ipc.Server.IRequestHandler
    {
        public List<ApplyBatchBody> Bodies { get; } = [];
        public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct) => throw new NotSupportedException("a preview must never reach ApplyBatch");
        public ApplyBatchReply PlanBatch(ApplyBatchBody body, CancellationToken ct)
        {
            lock (Bodies) Bodies.Add(body);
            return new() { BatchId = body.BatchId, DryRun = true, ModeReason = "dry", PreflightIssues = [], Halted = false,
                Entries = [new EntryResult { EntryId = body.EntryIds[0], Disposition = WireDisposition.Planned, Reason = body.StartupTargets?[0].Token ?? body.GpuTargets![0].Path, Changes = [] }] };
        }
        public StatusReply GetStatus(GetStatusBody body) => new() { ProtocolVersion = IpcLimits.ProtocolVersion, DryRun = true, Changes = [], Truncated = false };
        public UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct) => throw new NotSupportedException();
        public CancelReply Cancel(CancelBody body) => throw new NotSupportedException();
        public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct) => throw new NotSupportedException();
    }

    private sealed class GatedStatusStub : Revifox.Ipc.Server.IRequestHandler
    {
        public ManualResetEventSlim Entered { get; } = new(false);
        public ManualResetEventSlim Release { get; } = new(false);
        public bool Block { get; set; }
        public ApplyBatchReply ApplyBatch(ApplyBatchBody body, CancellationToken ct) => throw new NotSupportedException();
        public ApplyBatchReply PlanBatch(ApplyBatchBody body, CancellationToken ct) => throw new NotSupportedException();
        public StatusReply GetStatus(GetStatusBody body)
        {
            if (Block) { Entered.Set(); Release.Wait(); }
            return new() { ProtocolVersion = IpcLimits.ProtocolVersion, DryRun = true, Changes = [], Truncated = false };
        }
        public UndoChangeReply UndoChange(UndoChangeBody body, CancellationToken ct) => throw new NotSupportedException();
        public CancelReply Cancel(CancelBody body) => throw new NotSupportedException();
        public PlanSafeFixesReply PlanSafeFixes(PlanSafeFixesBody body, CancellationToken ct) => throw new NotSupportedException();
    }

    [Fact]
    public async Task A_language_change_ends_an_idle_session_so_the_next_request_starts_a_host_in_the_new_language()
    {
        var stub = new GatedStatusStub();
        using var stop = new CancellationTokenSource();
        var connects = 0;
        using var client = new IpcEngineClient(connectCt =>
        {
            connects++;
            var (server, end) = MemoryEnd.Pair();
            _ = Revifox.Ipc.Server.IpcSession.RunAsync(server, stub, null, stop.Token);
            return Task.FromResult<Stream>(end);
        });
        await client.GetStatusAsync(Ct);
        await client.GetStatusAsync(Ct);
        Assert.Equal(1, connects);   // one session is reused...
        client.RetireIdleSession();
        await client.GetStatusAsync(Ct);
        Assert.Equal(2, connects);   // ...until the language changes
        stop.Cancel();
    }

    [Fact]
    public async Task A_language_change_never_cuts_a_request_in_flight_and_retires_the_session_when_it_ends()
    {
        var stub = new GatedStatusStub { Block = true };
        using var stop = new CancellationTokenSource();
        var connects = 0;
        using var client = new IpcEngineClient(connectCt =>
        {
            connects++;
            var (server, end) = MemoryEnd.Pair();
            _ = Revifox.Ipc.Server.IpcSession.RunAsync(server, stub, null, stop.Token);
            return Task.FromResult<Stream>(end);
        });
        var running = client.GetStatusAsync(Ct);
        stub.Entered.Wait(Ct);
        client.RetireIdleSession();                  // a consent screen could be open: this must wait
        Assert.False(running.IsCompleted);
        stub.Block = false;
        stub.Release.Set();
        await running;                               // the in-flight request finished normally
        await client.GetStatusAsync(Ct);
        Assert.Equal(2, connects);                   // and only then was the session retired
        stop.Cancel();
    }

    [Fact]
    public async Task A_startup_preview_of_several_items_sends_one_valid_batch_per_item_and_answers_in_order()
    {
        var stub = new StartupStub();
        using var stop = new CancellationTokenSource();
        using var client = new IpcEngineClient(connectCt =>
        {
            var (server, end) = MemoryEnd.Pair();
            _ = Revifox.Ipc.Server.IpcSession.RunAsync(server, stub, null, stop.Token);
            return Task.FromResult<Stream>(end);
        });
        var a = Revifox.Core.StartupTargetToken.For(Revifox.Core.RunScope.Machine64, "Foo Updater");
        var b = Revifox.Core.StartupTargetToken.For(Revifox.Core.RunScope.CurrentUser, "Bar Helper");

        var plan = await client.PlanStartupAsync("ui-1", [new StartupSelection("disable-discovered-startup-item", a), new StartupSelection("disable-discovered-startup-item", b)], Ct);
        stop.Cancel();

        Assert.Equal(2, stub.Bodies.Count);
        Assert.All(stub.Bodies, x => { Assert.Null(RequestValidator.ValidateApply(x)); Assert.Single(x.StartupTargets!); });
        Assert.Equal(2, stub.Bodies.Select(x => x.BatchId).Distinct().Count());
        Assert.Equal([a, b], plan.Entries.Select(e => e.Reason));
    }

    [Fact]
    public async Task A_chosen_game_is_previewed_as_a_gpu_target_and_never_as_a_startup_token()
    {
        var stub = new StartupStub();
        using var stop = new CancellationTokenSource();
        using var client = new IpcEngineClient(connectCt =>
        {
            var (server, end) = MemoryEnd.Pair();
            _ = Revifox.Ipc.Server.IpcSession.RunAsync(server, stub, null, stop.Token);
            return Task.FromResult<Stream>(end);
        });
        const string path = @"C:\Games\Lab Game\labgame.exe";

        _ = await Record.ExceptionAsync(() => client.PlanStartupAsync("ui-g", [StartupSelection.ForGame("run-selected-game-on-high-performance-gpu", path)], Ct));
        stop.Cancel();

        var body = Assert.Single(stub.Bodies);
        Assert.Null(RequestValidator.ValidateApply(body));
        Assert.Null(body.StartupTargets);
        Assert.Equal(path, Assert.Single(body.GpuTargets!).Path);
        Assert.Equal(StartupSelection.ForGame("x", path).Token, StartupSelection.ForGame("x", path.ToLowerInvariant()).Token); // one stable key per file, however it is cased
    }

    [Fact]
    public async Task Unknown_entry_ids_are_rejected_with_the_engines_closed_code()
    {
        using var host = new FakeEngineHost();
        using var client = host.NewClient();
        var ex = await Assert.ThrowsAsync<EngineUnavailableException>(() => client.PlanAsync("b-4", ["no-such-entry"], ["no-such-entry"], Ct));
        Assert.Equal(ErrorCode.UnknownEntry, ex.Code);
        // A malformed id is stopped before it is even sent over the wire (the protocol validator): path-like text cannot be sent.
        var bad = await Assert.ThrowsAsync<EngineUnavailableException>(() => client.PlanAsync("b-5", [@"C:\Windows\system32\cmd.exe"], [], Ct));
        Assert.NotNull(bad);
    }

    [Fact]
    public async Task A_refused_request_may_close_the_session_and_the_next_call_reconnects()
    {
        using var host = new FakeEngineHost();
        using var client = host.NewClient();
        await Assert.ThrowsAsync<EngineUnavailableException>(() => client.PlanAsync("b-6", ["no-such-entry"], ["no-such-entry"], Ct));
        var status = await client.GetStatusAsync(Ct);
        Assert.True(status.DryRun);
        Assert.True(host.Connections >= 1);
    }

    [Fact]
    public async Task The_changes_screen_offers_undo_only_when_the_engine_itself_reports_live()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        // Preview-mode engine: read-only, and driving the view model directly still sends no undo request.
        using (var previewHost = new FakeEngineHost())
        using (var previewClient = previewHost.NewClient())
        {
            var preview = new ChangesViewModel(new AppServices(new AppSettings(), new LiveLikeData(), previewClient));
            await preview.LoadAsync();
            Assert.True(preview.ReadOnly);
            Assert.False(preview.Live);
            await preview.UndoAsync("00000000000000000000000000000000", restoreAnyway: false);
            await preview.UndoAsync("00000000000000000000000000000000", restoreAnyway: true);
            Assert.All(previewHost.Requests, r => Assert.Equal("GetStatus", r));
        }

        // Live engine with a real journal row: undo is offered and goes through UndoChange by the journalled id.
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        var body = new ApplyBatchBody { BatchId = "seed", EntryIds = [FakeEngineHost.StartupEntry], ApprovedEntryIds = [FakeEngineHost.StartupEntry], Parameters = [] };
        var seedPlan = host.Handler.PlanBatch(body with { BatchId = "seed-plan" }, Ct).Entries.Single();
        var seeded = host.Handler.ApplyBatch(body with { PreviewDigests = [new EntryDigest { EntryId = seedPlan.EntryId, Digest = seedPlan.Digest! }] }, Ct);
        Assert.True(host.Handler.GetStatus(new GetStatusBody()).Changes.Count > 0, "seed failed: " + string.Join(";", seeded.Entries.Select(e => e.Disposition + " " + e.Reason)) + " " + seeded.ModeReason);
        using var client = host.NewClient();
        var vm = new ChangesViewModel(new AppServices(new AppSettings(), new LiveLikeData(), client));
        await vm.LoadAsync();
        var row = Assert.Single(vm.Rows, row => row.CanUndo);
        Assert.True(vm.Live);
        Assert.False(vm.ReadOnly);
        Assert.True(row.ShowUndo);
        Assert.True(row.CanUndo);

        await vm.UndoAsync(row.ChangeId, restoreAnyway: false);
        Assert.Contains("UndoChange", host.Requests);
        Assert.DoesNotContain("ApplyBatch", host.Requests);
        Assert.Equal(1, host.World.CallCount(AdapterCall.Undo));
    }

    [Fact]
    public async Task After_a_restart_opening_Changes_starts_nothing_and_Try_again_starts_the_engine_and_offers_undo()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        var body = new ApplyBatchBody { BatchId = "seed", EntryIds = [FakeEngineHost.StartupEntry], ApprovedEntryIds = [FakeEngineHost.StartupEntry], Parameters = [] };
        var seedPlan = host.Handler.PlanBatch(body with { BatchId = "seed-plan" }, Ct).Entries.Single();
        host.Handler.ApplyBatch(body with { PreviewDigests = [new EntryDigest { EntryId = seedPlan.EntryId, Digest = seedPlan.Digest! }] }, Ct);

        // The engine is not running until something with the right to start it does so.
        var (running, starts) = (false, 0);
        using var client = new IpcEngineClient(
            connectPassive: ct => running ? host.Connect(ct) : throw new IOException("no pipe"),
            connectForPreview: ct => { starts++; running = true; return host.Connect(ct); });
        var vm = new ChangesViewModel(new AppServices(new AppSettings(), new LiveLikeData(), client));

        await vm.LoadAsync();
        Assert.True(vm.Unavailable);
        Assert.Equal(0, starts);

        vm.RetryCommand.Execute(null);
        for (var i = 0; i < 200 && vm.Unavailable; i++) await Task.Delay(25, Ct);

        Assert.Equal(1, starts);
        Assert.False(vm.Unavailable);
        Assert.Single(vm.Rows, row => row.CanUndo);
    }

    [Fact]
    public void Apply_and_undo_have_exactly_one_path_each_and_every_plan_is_a_PlanBatch()
    {
        // The only members that can change this PC; both refuse unless the engine itself reports live.
        Assert.NotNull(typeof(IEngineClient).GetMethod("ApplyAsync"));
        Assert.NotNull(typeof(IEngineClient).GetMethod("UndoChangeAsync"));
        Assert.Null(typeof(IEngineClient).GetMethod("UndoAsync"));
        Assert.False(typeof(IUndoDemo).IsAssignableFrom(typeof(IpcEngineClient)));
        Assert.True(typeof(IUndoDemo).IsAssignableFrom(typeof(SimulatedEngineClient))); // fixtures only
        var root = AppContext.BaseDirectory;
        while (root is not null && !File.Exists(Path.Combine(root, "Revifox.sln"))) root = Path.GetDirectoryName(root);
        Assert.NotNull(root);
        var sources = Directory.EnumerateFiles(Path.Combine(root!, "src", "Revifox.App"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)).ToDictionary(f => f, File.ReadAllText);
        var engineClient = Assert.Single(sources, kv => Path.GetFileName(kv.Key) == "EngineClient.cs").Value;
        var all = string.Concat(sources.Values);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(all, @"\.ApplyBatchAsync\("));   // IpcEngineClient.ApplyAsync only
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(all, @"new UndoChangeBody"));    // IpcEngineClient.UndoChangeAsync only
        Assert.Contains("PlanBatchAsync(", engineClient);
        // The App never persists the opt-in as an authority: the engine's admin-only flag and its reported mode are the only truth.
        Assert.DoesNotContain(sources, kv => kv.Value.Contains("apply-optin.json", StringComparison.Ordinal));
    }

    [Fact]
    public async Task No_engine_at_all_is_reported_as_unavailable_never_as_empty_success()
    {
        using var client = new IpcEngineClient(_ => throw new IOException("no pipe"));
        await Assert.ThrowsAsync<EngineUnavailableException>(() => client.GetStatusAsync(Ct));
        Assert.Equal(EngineConnection.Unavailable, client.Connection);
    }

    private sealed class LiveLikeData : IAppData
    {
        private readonly FixtureAppData _f = new(FixtureScenario.Healthy);
        public DataSource Source => DataSource.Live;
        public HomeModel LoadHome() => _f.LoadHome();
        public Task<ScanOutcome> ScanAsync(IProgress<string>? p, CancellationToken ct) => _f.ScanAsync(p, ct);
        public FindingsModel LoadFindings() => _f.LoadFindings();
        public bool SetKeptAsIs(string id, bool kept) => false;
        public ReviewModel LoadReview() => new([], CatalogAvailable: false);
        public ResultsModel LoadResults() => new([], NothingAppliedYet: true);
        public TimelineScreen LoadTimeline() => _f.LoadTimeline();
        public Task<LiveModel> RunLiveAsync(CancellationToken ct) => _f.RunLiveAsync(ct);
        public SettingsFacts LoadSettingsFacts() => _f.LoadSettingsFacts();
    }

    private sealed class Only(IAppData inner, IReadOnlyList<FixOption> options) : IAppData
    {
        public DataSource Source => inner.Source;
        public HomeModel LoadHome() => inner.LoadHome();
        public Task<ScanOutcome> ScanAsync(IProgress<string>? p, CancellationToken ct) => inner.ScanAsync(p, ct);
        public FindingsModel LoadFindings() => inner.LoadFindings();
        public bool SetKeptAsIs(string id, bool kept) => inner.SetKeptAsIs(id, kept);
        public ReviewModel LoadReview() => new(options, true);
        public ResultsModel LoadResults() => inner.LoadResults();
        public TimelineScreen LoadTimeline() => inner.LoadTimeline();
        public Task<LiveModel> RunLiveAsync(CancellationToken ct) => inner.RunLiveAsync(ct);
        public SettingsFacts LoadSettingsFacts() => inner.LoadSettingsFacts();
    }

    private static ReviewViewModel ReviewOn(IEngineClient engine)
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        var data = new Only(new FixtureAppData(FixtureScenario.OneFinding, (_, _) => Task.CompletedTask),
        [
            new FixOption(FakeEngineHost.StartupEntry, "Turn off Foo Sync at startup", "stops it starting", ReversibilityClass.Reversible, ActionTier.NeedsOk),
            new FixOption(FakeEngineHost.RemoveEntry, "Remove Foo Old Tool", "uninstalls it", ReversibilityClass.NotReversible, ActionTier.NeedsOk),
        ]);
        var vm = new ReviewViewModel(new AppServices(new AppSettings(), data, engine));
        vm.Refresh();
        return vm;
    }

    [Fact]
    public async Task Review_screen_previews_only_ticked_items_and_labels_what_the_engine_said()
    {
        using var host = new FakeEngineHost();
        using var client = host.NewClient();
        var vm = ReviewOn(client);

        Assert.False(vm.PlanCommand.CanExecute(null)); // nothing ticked: a tick is the user's explicit OK
        Assert.All(vm.Items, i => Assert.False(i.IsChecked));
        vm.Items[0].IsChecked = true;
        Assert.True(vm.PlanCommand.CanExecute(null));
        await vm.PlanAsync();

        Assert.True(vm.HasPlan);
        var line = Assert.Single(vm.Plan);
        Assert.Equal("Turn off Foo Sync at startup", line.Title);
        Assert.Contains("Planned", line.Disposition);
        Assert.NotEmpty(line.Changes);
        Assert.Equal(BannerKind.Positive, vm.Banner!.Kind);
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public async Task Review_screen_says_so_when_the_engine_is_missing_and_still_only_plans_when_it_is_live()
    {
        var gone = new IpcEngineClient(_ => throw new IOException("no pipe"));
        var vm = ReviewOn(gone);
        vm.Items[0].IsChecked = true;
        await vm.PlanAsync();
        Assert.False(vm.HasPlan);
        Assert.Equal(BannerKind.Caution, vm.Banner!.Kind);
        Assert.Contains("not running", vm.Banner.Message);

        using var host = new FakeEngineHost(dryRun: false);
        using var client = host.NewClient();
        var vm2 = ReviewOn(client);
        vm2.Items[0].IsChecked = true;
        await vm2.PlanAsync();
        Assert.True(vm2.HasPlan);   // a plan works on a live engine (PlanBatch) and changes nothing
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
        Assert.DoesNotContain("ApplyBatch", host.Requests);
    }

    [Fact]
    public async Task Changes_screen_with_a_real_empty_journal_says_nothing_was_changed()
    {
        using var host = new FakeEngineHost();
        using var client = host.NewClient();
        var vm = new ChangesViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), client));
        await vm.LoadAsync();
        Assert.False(vm.Unavailable);
        Assert.True(vm.Loaded);
        Assert.Empty(vm.Rows);
    }

    [Fact]
    public async Task Changes_screen_without_an_engine_is_unavailable_not_empty()
    {
        var vm = new ChangesViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), new IpcEngineClient(_ => throw new IOException("no pipe"))));
        await vm.LoadAsync();
        Assert.True(vm.Unavailable);
        Assert.Empty(vm.Rows);
    }

    // ---- Safe Fix flow wired end-to-end through App UI + IPC + Engine SafeFixPlanner

    [Fact]
    public async Task Safe_fix_ui_entry_point_plans_only_eligible_Safe_fixes_over_real_IPC_in_dry_run()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        using var host = new FakeEngineHost(dryRun: true, validated: false);
        using var client = host.NewClient();
        var data = new FixtureAppData(FixtureScenario.OneFinding, (_, _) => Task.CompletedTask);
        var vm = new ReviewViewModel(new AppServices(new AppSettings(), data, client));
        vm.Refresh();

        Assert.True(vm.PlanSafeFixesCommand.CanExecute(null));
        await vm.PlanSafeFixesAsync();

        Assert.True(vm.HasPlan);
        var line = Assert.Single(vm.Plan);
        Assert.Equal("Turn off Foo Helper at startup", line.Title);
        Assert.Contains("Planned", line.Disposition);
        Assert.Equal(BannerKind.Positive, vm.Banner!.Kind);
        Assert.Contains("PlanSafeFixes", host.Requests);
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public async Task Safe_fix_ui_entry_point_enforces_Healthy_PC_rule_and_Managed_PC_gating_over_real_IPC()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");

        // Healthy PC -> 0 Safe fixes, Healthy-PC banner, zero applies.
        using (var healthyHost = new FakeEngineHost(dryRun: true))
        using (var client = healthyHost.NewClient())
        {
            var vm = new ReviewViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), client));
            vm.Refresh();
            await vm.PlanSafeFixesAsync();

            Assert.False(vm.HasPlan);
            Assert.Empty(vm.Plan);
            Assert.Equal(BannerKind.Positive, vm.Banner!.Kind);
            Assert.Contains("healthy", vm.Banner.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, healthyHost.World.CallCount(AdapterCall.Apply));
        }

        // Managed PC -> Managed banner, 0 Safe fixes even with actionable finding, zero applies.
        using (var managedHost = new FakeEngineHost(dryRun: true, managedState: Revifox.Core.ManagedPcState.Managed))
        using (var client = managedHost.NewClient())
        {
            var vm = new ReviewViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.OneFinding), client));
            vm.Refresh();
            await vm.PlanSafeFixesAsync();

            Assert.False(vm.HasPlan);
            Assert.Empty(vm.Plan);
            Assert.Equal(BannerKind.Caution, vm.Banner!.Kind);
            Assert.Contains("managed", vm.Banner.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, managedHost.World.CallCount(AdapterCall.Apply));
        }
    }

    [Fact]
    public async Task Safe_fix_flow_preserves_dry_run_explicit_opt_in_and_DevPcValidated_gates()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");

        // 1. On a live engine the Safe-fix preview is still a preview (PlanSafeFixes is always dry-run): nothing is applied and no ApplyBatch is sent.
        using (var liveHost = new FakeEngineHost(dryRun: false, validated: true))
        using (var client = liveHost.NewClient())
        {
            var vm = new ReviewViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.OneFinding), client));
            vm.Refresh();
            await vm.PlanSafeFixesAsync();

            Assert.DoesNotContain("ApplyBatch", liveHost.Requests);
            Assert.Equal(0, liveHost.World.CallCount(AdapterCall.Apply));
        }

        // 2. PlanSafeFixes server handler ALWAYS enforces preview-only even when engine is configured for live execution
        // (DryRun=false, ExplicitOptIn=true) AND the Safe entry is already DevPcValidated -> zero adapter writes!
        using (var validatedLiveHost = new FakeEngineHost(dryRun: false, validated: true, explicitOptIn: true))
        {
            var reply = validatedLiveHost.Handler.PlanSafeFixes(
                new PlanSafeFixesBody { BatchId = "safe-preview-only-live", ActionableMetrics = [WireMetricKind.Boot] }, Ct);
            Assert.True(reply.DryRun);
            Assert.NotNull(reply.Plan);
            Assert.True(reply.Plan!.DryRun);
            var entry = Assert.Single(reply.Plan.Entries);
            Assert.Equal(FakeEngineHost.SafeStartupEntry, entry.EntryId);
            Assert.Equal(WireDisposition.Planned, entry.Disposition);
            Assert.Equal(0, validatedLiveHost.World.CallCount(AdapterCall.Apply));
            Assert.Equal(
                Revifox.Engine.Vocabulary.Enabled(Revifox.Catalog.EnabledState.Enabled),
                validatedLiveHost.World.ValueOf(new Revifox.Catalog.DisableStartupEntry { Entry = new Revifox.Catalog.EngineTargetId("foo-helper"), State = Revifox.Catalog.EnabledState.Disabled }));
        }

        // 3. Engine handler still enforces DevPcValidated on ApplyBatch even with DryRun=false & ExplicitOptIn=true.
        using (var unvalidatedLiveHost = new FakeEngineHost(dryRun: false, validated: false, explicitOptIn: true))
        {
            var body = new ApplyBatchBody { BatchId = "safe-gate-1", EntryIds = [FakeEngineHost.SafeStartupEntry], ApprovedEntryIds = [], Parameters = [] };
            var preview = unvalidatedLiveHost.Handler.PlanBatch(body with { BatchId = "safe-plan" }, Ct).Entries.Single();
            var batch = unvalidatedLiveHost.Handler.ApplyBatch(body with { PreviewDigests = [new EntryDigest { EntryId = preview.EntryId, Digest = preview.Digest! }] }, Ct);
            var entry = Assert.Single(batch.Entries);
            Assert.Equal(WireDisposition.Refused, entry.Disposition);
            Assert.Equal(0, unvalidatedLiveHost.World.CallCount(AdapterCall.Apply));
        }

        // 4. Engine handler stays in dry-run if DryRun=false without ExplicitOptIn=true.
        using (var noOptInHost = new FakeEngineHost(dryRun: false, validated: true, explicitOptIn: false))
        {
            var reply = noOptInHost.Handler.PlanSafeFixes(
                new PlanSafeFixesBody { BatchId = "safe-gate-2", ActionableMetrics = [WireMetricKind.Boot] }, Ct);
            Assert.True(reply.DryRun);
            Assert.Equal(0, noOptInHost.World.CallCount(AdapterCall.Apply));
        }

        // 4. Fixture stand-in host works through the same ReviewViewModel entry point for both scenarios.
        var simHealthy = new ReviewViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), FixtureEngine.Create(false)));
        simHealthy.Refresh();
        await simHealthy.PlanSafeFixesAsync();
        Assert.False(simHealthy.HasPlan);
        Assert.Equal(BannerKind.Positive, simHealthy.Banner!.Kind);

        var simFinding = new ReviewViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.OneFinding), FixtureEngine.Create(false)));
        simFinding.Refresh();
        await simFinding.PlanSafeFixesAsync();
        Assert.True(simFinding.HasPlan);
        Assert.Single(simFinding.Plan);
        Assert.Equal(BannerKind.Info, simFinding.Banner!.Kind);
    }

    // ---- pipe connection and server identity

    [Fact]
    public async Task The_server_check_accepts_a_same_user_same_session_process_and_a_refusal_closes_the_pipe()
    {
        var name = "revifox-test-" + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept = server.WaitForConnectionAsync(TestContext.Current.CancellationToken);
        using var stream = await EnginePipe.ConnectAsync(name, TimeSpan.FromSeconds(5), new SameUserSameSessionCheck(), Ct);
        await accept;
        Assert.True(stream.CanWrite);
        server.Disconnect();

        using var server2 = new NamedPipeServerStream(name + "b", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        _ = server2.WaitForConnectionAsync(TestContext.Current.CancellationToken);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => EnginePipe.ConnectAsync(name + "b", TimeSpan.FromSeconds(5), new Refuse(), Ct));
    }

    private sealed class Refuse : IServerIdentityCheck { public bool IsExpectedServer(NamedPipeClientStream connected) => false; }

    [Fact]
    public async Task Connecting_to_a_pipe_nobody_serves_times_out_instead_of_hanging()
    {
        await Assert.ThrowsAsync<TimeoutException>(() => EnginePipe.ConnectAsync("revifox-nobody-" + Guid.NewGuid().ToString("N"), TimeSpan.FromMilliseconds(300), new SameUserSameSessionCheck(), Ct));
    }

    [Fact]
    public void Session_pipe_names_are_unpredictable_and_distinct_per_launch()
    {
        var def = EnginePipe.DefaultName();
        Assert.StartsWith("Revifox.Engine.", def);
        var a = EnginePipe.GenerateSessionPipeName();
        var b = EnginePipe.GenerateSessionPipeName();
        Assert.StartsWith("Revifox.Engine.", a);
        Assert.StartsWith("Revifox.Engine.", b);
        Assert.NotEqual(a, b);
        Assert.NotEqual(def, a);
    }
}
