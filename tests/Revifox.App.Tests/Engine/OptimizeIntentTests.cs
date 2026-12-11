using Revifox.App.Data;
using Revifox.App.Presenters;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Ipc.Contracts;

namespace Revifox.App.Tests.Engine;

/// <summary>Sample data whose offered changes and discovered startup items a test sets itself.</summary>
internal sealed class StubAppData : IAppData
{
    private readonly FixtureAppData _inner = new(FixtureScenario.Healthy, (_, _) => Task.CompletedTask);
    public StartupModel Startup { get; set; } = new([], NoScanYet: false);
    public ReviewModel Review { get; set; } = new([Option("a"), Option("b")], true, "startup-template");
    public Revifox.Core.SoftwareInventoryAttributionReport Software { get; set; } = new FixtureAppData(FixtureScenario.Healthy, (_, _) => Task.CompletedTask).LoadSoftwareAttribution();
    public WinGetModel WinGet { get; set; } = new([], WinGetStatus.NotChecked);
    public Revifox.Core.SoftwareInventoryAttributionReport LoadSoftwareAttribution() => Software;
    public WinGetModel LoadWinGet() => WinGet;
    public DataSource Source => _inner.Source;
    public HomeModel LoadHome() => _inner.LoadHome();
    public Task<ScanOutcome> ScanAsync(IProgress<string>? p, CancellationToken ct) => _inner.ScanAsync(p, ct);
    public FindingsModel LoadFindings() => _inner.LoadFindings();
    public bool SetKeptAsIs(string id, bool kept) => _inner.SetKeptAsIs(id, kept);
    public ReviewModel LoadReview() => Review;
    public ResultsModel LoadResults() => _inner.LoadResults();
    public TimelineScreen LoadTimeline() => _inner.LoadTimeline();
    public Task<LiveModel> RunLiveAsync(CancellationToken ct) => _inner.RunLiveAsync(ct);
    public SettingsFacts LoadSettingsFacts() => _inner.LoadSettingsFacts();
    public StartupModel LoadStartup() => Startup;
    private static FixOption Option(string id) => new(id, "Change " + id, "body " + id, ReversibilityClass.Reversible, ActionTier.NeedsOk);
}

/// <summary>
/// P8-I02 and P8-I03: what happens when the selection or protection moves while Optimize is waiting for the engine, and when one press
/// is several transactions with different outcomes. The engine here is scripted so each wait can be held open exactly.
/// </summary>
public sealed class OptimizeIntentTests
{
    private const string Token = "hkcu.foo.0123456789ab";
    private static readonly StartupSelection Discovered = new("startup-template", Token);

    private sealed class Engine : IEngineClient
    {
        public TaskCompletionSource? PlanGate;
        /// <summary>Runs inside the n-th ApplyBatch (1-based), before it answers.</summary>
        public Action<int>? DuringApply;
        public string Target = "Off";
        public List<string> Sent { get; } = [];
        /// <summary>What the engine journalled for each applied operation.</summary>
        public WireChangeState[] States = [WireChangeState.Verified];
        public EngineConnection Connection => EngineConnection.Connected;
        public IReadOnlyList<ChangeRecord> Changes = [];
        public List<RunDeclaration?> Runs { get; } = [];
        public List<string> RunUndos { get; } = [];
        public List<StartupSelection?> Selections { get; } = [];
        public RevertAllOutcome RunPlan = new(true, false, 0, 0, 0, 0, []);
        public Task<EngineStatus> GetStatusAsync(CancellationToken ct) => Task.FromResult(new EngineStatus(false, Changes, false));
        public Task<RevertAllOutcome> PlanUndoRunAsync(string runId, string requestId, CancellationToken ct) => Task.FromResult(RunPlan);
        public Task<RevertAllOutcome> UndoRunAsync(string runId, string requestId, string planDigest, CancellationToken ct)
        {
            RunUndos.Add(runId + " " + planDigest);
            return Task.FromResult(RunPlan with { DryRun = false });
        }

        private PlanEntry Planned(string id) => new(id, WireDisposition.Planned, "", [new PlanChange("setting " + id, "On", Target, "")], WireTier.NeedsOk, WireReversibility.Reversible, new string('a', 64));

        public async Task<PlanResult> PlanAsync(string batchId, IReadOnlyList<string> entryIds, IReadOnlyList<string> approvedEntryIds, CancellationToken ct)
        {
            if (PlanGate is { } gate) await gate.Task;
            return new PlanResult(true, "", [.. entryIds.Select(Planned)], [], false, null);
        }

        public Task<PlanResult> PlanStartupAsync(string batchId, IReadOnlyList<StartupSelection> selection, CancellationToken ct) =>
            Task.FromResult(new PlanResult(true, "", [.. selection.Select(s => Planned(s.EntryId) with { Startup = s })], [], false, null));

        public Task<SafeFixPlanResult> PlanSafeFixesAsync(string batchId, IReadOnlyList<WireMetricKind> actionableMetrics, CancellationToken ct) => throw new NotSupportedException();

        public Task<PlanResult> ApplyAsync(string batchId, IReadOnlyList<EntryDigest> previewDigests, IReadOnlyList<string> approvedEntryIds, IReadOnlyList<string> acceptedWarningEntryIds, CancellationToken ct, StartupSelection? startup = null, RunDeclaration? run = null)
        {
            Runs.Add(run);
            Selections.Add(startup);
            Sent.Add(startup is null ? string.Join(",", previewDigests.Select(d => d.EntryId)) : "startup:" + startup.Token);
            DuringApply?.Invoke(Sent.Count);
            return Task.FromResult(new PlanResult(false, "", [.. previewDigests.Select(d => new PlanEntry(d.EntryId, WireDisposition.Executed, "", [.. States.Select(x => new PlanChange("setting " + d.EntryId, "On", Target, "", null, x))]))], [], false, null) { RunId = "run-1" });
        }

        public void Dispose() { }
    }

    private readonly StubAppData _data = new();
    private readonly Engine _engine = new();
    private AppServices _services = null!;

    private HomeViewModel Home(bool discovered = false)
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        _services = new AppServices(new AppSettings(), _data, _engine);
        _services.PendingReview = new ReviewHandoff(["a"], discovered ? [new StartupPick("Foo", Discovered)] : []);
        var home = new HomeViewModel(_services);
        home.Refresh();
        return home;
    }

    private static HomeStartupCandidateModel Row(HomeViewModel home, string entryId) => home.Picked.Single(c => c.CatalogEntryId == entryId);

    private void Protect(string? entryId = null, string? token = null) => _services.Settings.Optimization = _services.Settings.Optimization with
    {
        ProtectedEntryIds = [.. entryId is null ? Array.Empty<string>() : [entryId]],
        ProtectedTargetRefs = [.. token is null ? Array.Empty<string>() : [token]],
    };

    /// <summary>Starts Optimize, holds the preflight, runs <paramref name="meanwhile"/>, then lets the engine answer.</summary>
    private async Task DuringPreflight(HomeViewModel home, Action meanwhile)
    {
        _engine.PlanGate = new TaskCompletionSource();
        var run = home.OptimizeSelectedAsync();
        Assert.False(run.IsCompleted);
        meanwhile();
        _engine.PlanGate.SetResult();
        await run;
    }

    private void AssertDropped(HomeViewModel home)
    {
        Assert.Empty(_engine.Sent);
        Assert.False(home.Optimizer.HasConfirm);
        Assert.False(home.Optimizer.HasPlan);
        Assert.Equal(Strings.Get("PlanSuperseded"), home.Optimizer.Banner!.Message);
    }

    [Fact]
    public async Task Swapping_one_tick_for_another_during_preflight_sends_nothing()
    {
        var home = Home();
        _services.PendingReview = new ReviewHandoff(["b"], [], PreTick: false);
        home.Refresh();
        await DuringPreflight(home, () => { Row(home, "a").IsChecked = false; Row(home, "b").IsChecked = true; });
        AssertDropped(home);
        Assert.True(Row(home, "b").IsChecked);
    }

    [Fact]
    public async Task Unticking_during_preflight_sends_nothing_and_keeps_the_other_ticks()
    {
        var home = Home(discovered: true);
        await DuringPreflight(home, () => Row(home, "a").IsChecked = false);
        AssertDropped(home);
        Assert.Equal(1, home.SelectedCount);
    }

    [Fact]
    public async Task Protecting_during_preflight_sends_nothing_even_without_a_visit_to_Home()
    {
        var home = Home();
        await DuringPreflight(home, () => Protect(entryId: "a"));
        AssertDropped(home);
    }

    [Fact]
    public async Task A_reload_that_drops_a_discovered_registration_during_preflight_sends_nothing()
    {
        _data.Startup = new([new StartupRow("1", "Bar", null, StartupSource.RunKeyUser, true, null, null, StartupEligibility.EligibleRunEntry, Recommended: true)], false, "startup-template");
        var home = Home();
        Assert.Equal(2, home.SelectedCount);
        await DuringPreflight(home, () => { _data.Startup = new([], false); home.Refresh(); });
        AssertDropped(home);
    }

    [Fact]
    public async Task A_window_replaced_during_preflight_sends_nothing()
    {
        var home = Home();
        await DuringPreflight(home, home.Dispose); // a language switch retires the window this way
        Assert.Empty(_engine.Sent);
        Assert.False(home.Optimizer.HasConfirm);
    }

    [Theory]
    [InlineData(WireChangeState.Reverted, WireChangeState.NotApplied, "Outcome_NotMade")]
    [InlineData(WireChangeState.Verified, WireChangeState.Conflict, "Outcome_Unknown")]
    [InlineData(WireChangeState.Verified, WireChangeState.NotApplied, "Outcome_Partial")]
    public async Task An_attempted_entry_that_did_not_complete_is_not_counted_as_made(WireChangeState first, WireChangeState second, string label)
    {
        var home = Home(discovered: true);
        _engine.States = [first, second];
        await home.OptimizeSelectedAsync();
        Assert.Equal(["a"], _engine.Sent); // stops: the next transaction waits for the user
        Assert.Contains(home.Optimizer.Plan, l => l.Disposition == Strings.Get(label));
        Assert.Contains(home.Picked, c => c.CatalogEntryId == "a");
        Assert.DoesNotContain(Strings.Get("ApplyDone"), home.Optimizer.Banner!.Message);
    }

    [Fact]
    public async Task A_confirmation_shown_before_protection_changed_cannot_be_applied()
    {
        _engine.Target = "Off";
        var home = Home();
        home.Optimizer.Refresh();
        home.Optimizer.Items.Single(i => i.Id == "a").IsChecked = true;
        await home.Optimizer.PlanAsync();
        Assert.Single(home.Optimizer.ConfirmItems).IsChecked = true;
        Protect(entryId: "b");
        await home.Optimizer.ApplyAsync();
        Assert.Empty(_engine.Sent);
        Assert.False(home.Optimizer.HasConfirm);
    }

    [Theory]
    [InlineData("protect")]
    [InlineData("untick")]
    [InlineData("stop")]
    public async Task A_change_during_the_first_transaction_keeps_the_second_from_being_sent(string how)
    {
        var home = Home(discovered: true);
        _engine.DuringApply = _ =>
        {
            if (how == "protect") Protect(token: Token);
            else if (how == "untick") home.Picked.Single(c => c.Selection is not null).IsChecked = false;
            else home.Optimizer.StopCommand.Execute(null);
        };
        await home.OptimizeSelectedAsync();
        Assert.Equal(["a"], _engine.Sent);
        Assert.True(home.Optimizer.HasApplied);
        Assert.DoesNotContain(home.Picked, c => c.CatalogEntryId == "a");
        Assert.StartsWith(Fmt.S("ApplySomeDoneFormat", 1, 2), home.Optimizer.Banner!.Message);
        Assert.Equal(how == "stop" ? 1 : 0, home.Optimizer.ConfirmItems.Count);
    }

    [Fact]
    public async Task An_expired_protected_confirmation_is_reported_as_expired_not_as_declined_or_failed()
    {
        var home = Home(discovered: true);
        _engine.DuringApply = n => { if (n == 2) throw new EngineUnavailableException(ErrorCode.ConsentExpired, "timed out"); };
        await home.OptimizeSelectedAsync();

        Assert.Equal(Fmt.S("ApplySomeDoneFormat", 1, 2) + " " + Strings.Get("ApplyRest_Expired"), home.Optimizer.Banner!.Message);
        Assert.NotEqual(Strings.Get("ApplyRest_Denied"), Strings.Get("ApplyRest_Expired"));
        Assert.NotEqual(Strings.Get("ApplyRest_Unavailable"), Strings.Get("ApplyRest_Expired"));
        Assert.Equal(1, home.SelectedCount);
    }

    [Fact]
    public async Task A_consent_screen_failure_is_reported_as_a_failure_not_a_decline()
    {
        var home = Home(discovered: true);
        _engine.DuringApply = n => { if (n == 2) throw new EngineUnavailableException(ErrorCode.ConsentUnavailable, "no screen"); };
        await home.OptimizeSelectedAsync();

        Assert.Equal(Fmt.S("ApplySomeDoneFormat", 1, 2) + " " + Strings.Get("ApplyRest_Unavailable"), home.Optimizer.Banner!.Message);
        Assert.NotEqual(Strings.Get("ApplyRest_Denied"), Strings.Get("ApplyRest_Unavailable"));
        Assert.Equal(1, home.SelectedCount);
    }

    [Fact]
    public async Task A_denial_after_a_success_reports_both_and_a_retry_sends_only_the_rest()
    {
        var home = Home(discovered: true);
        _engine.DuringApply = n => { if (n == 2) throw new EngineUnavailableException(ErrorCode.ConsentDenied, "declined"); };
        await home.OptimizeSelectedAsync();

        Assert.Equal(Fmt.S("ApplySomeDoneFormat", 1, 2) + " " + Strings.Get("ApplyRest_Denied"), home.Optimizer.Banner!.Message);
        Assert.Equal([Strings.Get("Disposition_Executed"), Strings.Get("Outcome_Declined")], home.Optimizer.Plan.Select(l => l.Disposition));
        Assert.Equal(1, home.SelectedCount);
        Assert.Equal("startup:" + Token, Assert.Single(home.Optimizer.ConfirmItems).Id);

        _engine.DuringApply = null;
        _engine.Sent.Clear();
        await home.OptimizeSelectedAsync();
        Assert.Equal(["startup:" + Token], _engine.Sent);
        Assert.Equal(0, home.SelectedCount);
    }

    [Fact]
    public async Task A_dropped_engine_never_claims_the_unanswered_step_left_things_unchanged()
    {
        var home = Home(discovered: true);
        _engine.DuringApply = n => { if (n == 2) throw new EngineUnavailableException(null, "pipe closed"); };
        await home.OptimizeSelectedAsync();
        Assert.Equal(Fmt.S("ApplySomeDoneFormat", 1, 2) + " " + Strings.Get("ApplyRest_Unknown"), home.Optimizer.Banner!.Message);
        Assert.Equal(Strings.Get("Outcome_Unknown"), home.Optimizer.Plan[^1].Disposition);
        Assert.False(home.Optimizer.HasConfirm);
    }

    [Fact]
    public async Task A_changed_plan_shows_what_differs_and_ticks_nothing_for_the_user()
    {
        var home = Home(discovered: true);
        _engine.DuringApply = n =>
        {
            if (n != 2) return;
            _engine.Target = "Delayed";
            throw new EngineUnavailableException(ErrorCode.PreviewChanged, "drift");
        };
        await home.OptimizeSelectedAsync();

        Assert.False(Assert.Single(home.Optimizer.ConfirmItems).IsChecked);
        Assert.Equal(2, _engine.Sent.Count);
        Assert.Contains(home.Optimizer.Plan.SelectMany(l => l.Changes), c => c.StartsWith(Strings.Get("PlanWasFormat").Replace("{0}", ""), StringComparison.Ordinal) && c.Contains("Off"));
        Assert.StartsWith(Fmt.S("ApplySomeDoneFormat", 1, 2), home.Optimizer.Banner!.Message);
    }

    [Fact]
    public async Task A_chosen_game_goes_through_Home_as_a_game_not_as_a_startup_item()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        const string path = @"C:\Games\Lab Game\labgame.exe";
        _services = new AppServices(new AppSettings(), _data, _engine);
        _services.PendingReview = new ReviewHandoff([], [new StartupPick("Run a game: labgame.exe", StartupSelection.ForGame("run-selected-game-on-high-performance-gpu", path))]);
        var home = new HomeViewModel(_services);
        home.Refresh();

        var row = Assert.Single(home.Picked);
        Assert.DoesNotContain("startup", row.Name + row.Reason + row.TradeOff + row.StatusTag, StringComparison.OrdinalIgnoreCase);
        await home.OptimizeSelectedAsync();

        Assert.Equal(path, Assert.Single(_engine.Selections)!.GamePath);
        var item = Assert.Single(_engine.Runs[0]!.Items!);
        Assert.Equal((path, (string?)null), (item.Path, item.Token));
        Assert.Null(RequestValidator.ValidateApply(new ApplyBatchBody { BatchId = "b", EntryIds = [item.EntryId], ApprovedEntryIds = [item.EntryId], Parameters = [], GpuTargets = [new GpuTarget { EntryId = item.EntryId, Path = path }], Run = _engine.Runs[0] }));
    }

    [Fact]
    public async Task One_press_declares_one_run_and_offers_to_undo_it()
    {
        var home = Home(discovered: true);
        var went = "";
        _services.Navigate = page => went = page;
        await home.OptimizeSelectedAsync();

        Assert.Equal([("a", (string?)null), ("startup-template", Token)], _engine.Runs[0]!.Items!.Select(i => (i.EntryId, i.Token)));
        Assert.Equal("run-1", _engine.Runs[1]!.RunId);
        Assert.Null(_engine.Runs[1]!.Items);
        Assert.True(home.Optimizer.CanUndoRun);
        home.Optimizer.UndoRunCommand.Execute(null);
        Assert.Equal(("run-1", "changes"), (_services.PendingRunUndo, went));
    }

    [Fact]
    public async Task Undoing_a_run_lists_what_is_left_alone_and_sends_the_previewed_digest()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        _engine.Changes =
        [
            new("c1", "a", WireChangeState.Verified, "", RunId: "run-1"),
            new("c2", "b", WireChangeState.Verified, "", RunId: "run-1"),
            new("c3", "a", WireChangeState.Verified, ""),
        ];
        static RevertAllEntryOutcome Item(string id, WireUndoVerdict verdict) => new(id, "a", verdict, false, WireChangeState.Verified, "", "");
        _engine.RunPlan = new(true, false, 1, 0, 1, 0, [Item("c1", WireUndoVerdict.Withheld), Item("c2", WireUndoVerdict.Restore)]) { PlanDigest = "digest" };
        _services = new AppServices(new AppSettings(), _data, _engine) { PendingRunUndo = "run-1" };
        var changes = new ChangesViewModel(_services);
        await changes.LoadAsync();

        Assert.Null(_services.PendingRunUndo);
        Assert.Equal(["c2"], changes.Rows.Where(r => r.CanUndoRun).Select(r => r.ChangeId)); // the run's newest row only
        Assert.True(changes.RunUndo.Shown);
        Assert.Equal([Strings.Get("RunGroup_Restore"), Strings.Get("RunGroup_Held")], changes.RunUndo.RevertItems.Select(i => i.Verdict));
        Assert.Empty(_engine.RunUndos);

        changes.RunUndo.ConfirmRevertAll = true;
        await changes.RunUndo.ExecuteRevertAllAsync();
        Assert.Equal(["run-1 digest"], _engine.RunUndos);
    }

    [Fact]
    public void A_protected_registration_is_never_offered_whether_found_or_handed_over()
    {
        _data.Startup = new([new StartupRow("1", "Bar", null, StartupSource.RunKeyUser, true, null, null, StartupEligibility.EligibleRunEntry, Recommended: true,
            Selection: new StartupSelection("startup-template", StartupTargetToken.For(RunScope.CurrentUser, "Bar")))], false, "startup-template");
        var home = Home();
        Protect(token: StartupTargetToken.For(RunScope.CurrentUser, "Bar"));
        _services.PendingReview = new ReviewHandoff([], [new StartupPick("Bar", _data.Startup.Rows[0].Selection!)]);
        home.Refresh();
        Assert.Empty(home.StartupCandidates);
        Assert.DoesNotContain(home.Picked, c => c.Selection is not null);
    }
}
