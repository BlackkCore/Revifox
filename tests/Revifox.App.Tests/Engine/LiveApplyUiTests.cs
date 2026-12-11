using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.Timeline;
using Revifox.Engine;
using Revifox.Ipc.Contracts;

namespace Revifox.App.Tests.Engine;

/// <summary>The app-side live path against the engine's REAL handler over the FAKE adapter: confirm step, one apply, opt-in toggle. Nothing real is touched.</summary>
public sealed class LiveApplyUiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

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

    private static ReviewViewModel ReviewOn(IEngineClient engine, Action<AppServices>? capture = null, string entryId = FakeEngineHost.StartupEntry)
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        var data = new Only(new FixtureAppData(FixtureScenario.OneFinding, (_, _) => Task.CompletedTask),
        [
            new FixOption(entryId, "Turn off Foo Sync at startup", "stops it starting", ReversibilityClass.Reversible, ActionTier.NeedsOk),
        ]);
        var services = new AppServices(new AppSettings(), data, engine, optInVerb: new FakeVerb(ElevatedVerbOutcome.Succeeded));
        capture?.Invoke(services);
        var vm = new ReviewViewModel(services);
        vm.Refresh();
        return vm;
    }

    [Fact]
    public async Task On_a_live_engine_a_plan_offers_a_confirm_step_and_only_the_ticked_NeedsOk_row_is_applied_under_a_fresh_id()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        var vm = ReviewOn(client);
        vm.Items[0].IsChecked = true;
        await vm.PlanAsync();

        Assert.True(vm.EngineLive);
        var row = Assert.Single(vm.ConfirmItems);
        Assert.False(row.IsChecked);                    // the engine said NeedsOk: the user must tick it here again
        Assert.False(vm.ApplyCommand.CanExecute(null));
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));

        row.IsChecked = true;
        Assert.True(vm.ApplyCommand.CanExecute(null));
        await vm.ApplyAsync();

        Assert.Equal(1, host.World.CallCount(AdapterCall.Apply));
        Assert.Single(host.Requests, r => r == "ApplyBatch");
    }

    [Fact]
    public async Task On_an_untested_Windows_the_row_warns_and_apply_needs_the_acceptance_box()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true, featureVersion: "11-25H2"); // proven on 26H2 only
        using var client = host.NewClient();
        var vm = ReviewOn(client, entryId: FakeEngineHost.ServiceEntry);
        vm.Items[0].IsChecked = true;
        await vm.PlanAsync();

        var row = Assert.Single(vm.ConfirmItems);
        Assert.False(row.IsChecked);
        Assert.Contains("Not tested on your Windows version or edition", row.Description);
        Assert.False(vm.NeedsAcceptance);

        row.IsChecked = true;
        Assert.True(vm.NeedsAcceptance);
        Assert.Contains("Not tested on your Windows version or edition", vm.WarningText);
        Assert.False(vm.ApplyCommand.CanExecute(null));
        await vm.ApplyAsync();
        Assert.DoesNotContain("ApplyBatch", host.Requests);

        vm.WarningAccepted = true;
        Assert.True(vm.ApplyCommand.CanExecute(null));
        row.IsChecked = false;
        row.IsChecked = true;
        Assert.False(vm.WarningAccepted);            // a changed selection withdraws the acceptance

        vm.WarningAccepted = true;
        await vm.ApplyAsync();
        Assert.Equal(1, host.World.CallCount(AdapterCall.Apply));
        Assert.False(vm.WarningAccepted);
    }

    [Fact]
    public async Task The_engine_itself_refuses_an_untested_fix_that_was_not_accepted()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true, featureVersion: "11-25H2");
        using var client = host.NewClient();
        var plan = await client.PlanAsync("p1", [FakeEngineHost.ServiceEntry], [FakeEngineHost.ServiceEntry], Ct);
        var entry = Assert.Single(plan.Entries);
        Assert.True(entry.Untested);
        Assert.False(entry.OutOfSupport);

        var reply = await client.ApplyAsync("a1", [new EntryDigest { EntryId = entry.EntryId, Digest = entry.Digest! }], [entry.EntryId], [], Ct);
        Assert.Equal(WireDisposition.Skipped, Assert.Single(reply.Entries).Disposition);
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public async Task An_accepted_untested_change_is_undone_through_the_engine_protocol()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true, featureVersion: "11-25H2");
        using var client = host.NewClient();
        var op = new Revifox.Catalog.SetServiceStartType { Service = new Revifox.Catalog.EngineTargetId("foo-svc"), StartType = Revifox.Catalog.ServiceStartType.Disabled };
        var plan = await client.PlanAsync("p1", [FakeEngineHost.ServiceEntry], [FakeEngineHost.ServiceEntry], Ct);
        var planned = Assert.Single(plan.Entries);

        var applied = await client.ApplyAsync("a1", [new EntryDigest { EntryId = planned.EntryId, Digest = planned.Digest! }], [planned.EntryId], [planned.EntryId], Ct);
        var entry = Assert.Single(applied.Entries);
        Assert.Equal(WireDisposition.Executed, entry.Disposition);
        Assert.Equal("start:Disabled", host.World.ValueOf(op));

        var undo = await client.UndoChangeAsync(Assert.Single(entry.Changes).ChangeId!, Ct);
        Assert.Equal(WireUndoVerdict.Restore, undo.Verdict);
        Assert.True(undo.WorldChanged);
        Assert.Equal("start:Manual", host.World.ValueOf(op));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Gpu_scheduling_is_previewed_but_never_offered_and_a_forced_apply_changes_nothing(bool recordedForThisPc)
    {
        using var host = new FakeEngineHost(dryRun: false, validated: recordedForThisPc);
        using var client = host.NewClient();
        var vm = ReviewOn(client, entryId: FakeEngineHost.GpuEntry);
        vm.Items[0].IsChecked = true;
        await vm.PlanAsync();

        Assert.True(vm.HasPlan);
        Assert.Empty(vm.ConfirmItems);

        var planned = Assert.Single((await client.PlanAsync("p1", [FakeEngineHost.GpuEntry], [FakeEngineHost.GpuEntry], Ct)).Entries);
        Assert.Equal(WireDisposition.Planned, planned.Disposition);
        Assert.Null(planned.Digest);

        var forced = new EntryDigest { EntryId = FakeEngineHost.GpuEntry, Digest = new string('0', 64) };
        await Assert.ThrowsAsync<EngineUnavailableException>(() => client.ApplyAsync("a1", [forced], [FakeEngineHost.GpuEntry], [FakeEngineHost.GpuEntry], Ct));
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public async Task On_a_tested_Windows_there_is_no_acceptance_box()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        var vm = ReviewOn(client);
        vm.Items[0].IsChecked = true;
        await vm.PlanAsync();
        Assert.Single(vm.ConfirmItems).IsChecked = true;
        Assert.False(vm.NeedsAcceptance);
        Assert.True(vm.ApplyCommand.CanExecute(null));
    }

    [Fact]
    public async Task On_a_preview_engine_there_is_no_confirm_step_and_apply_sends_nothing()
    {
        using var host = new FakeEngineHost();
        using var client = host.NewClient();
        var vm = ReviewOn(client);
        vm.Items[0].IsChecked = true;
        await vm.PlanAsync();

        Assert.False(vm.EngineLive);
        Assert.False(vm.HasConfirm);
        await vm.ApplyAsync();
        Assert.DoesNotContain("ApplyBatch", host.Requests);
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public async Task Turning_off_in_settings_clears_an_open_checked_confirmation()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        AppServices services = null!;
        var review = ReviewOn(client, s => services = s);
        review.Items[0].IsChecked = true;
        await review.PlanAsync();
        Assert.Single(review.ConfirmItems).IsChecked = true;

        await new SettingsViewModel(services).SetApplyOptInAsync(false);
        Assert.False(review.HasConfirm);
        Assert.False(review.ApplyCommand.CanExecute(null));
        await review.ApplyAsync();
        Assert.DoesNotContain("ApplyBatch", host.Requests);
    }

    [Fact]
    public async Task Drift_after_confirmation_requires_a_new_preview()
    {
        using var host = new FakeEngineHost(dryRun: false, validated: true);
        using var client = host.NewClient();
        var vm = ReviewOn(client);
        vm.Items[0].IsChecked = true;
        await vm.PlanAsync();
        Assert.Single(vm.ConfirmItems).IsChecked = true;
        host.World.Put(Revifox.Catalog.OperationKind.DisableStartupEntry, "foo-sync", Vocabulary.Enabled(Revifox.Catalog.EnabledState.Disabled));
        await vm.ApplyAsync();
        // The changed plan is previewed again with its difference, and nothing is ticked for the user.
        Assert.False(Assert.Single(vm.ConfirmItems).IsChecked);
        Assert.False(vm.ApplyCommand.CanExecute(null));
        Assert.Contains(vm.Plan.SelectMany(l => l.Changes), c => c.StartsWith(Revifox.App.Resources.Strings.Get("PlanWasFormat").Replace("{0}", ""), StringComparison.Ordinal));
        Assert.Equal(Revifox.App.Resources.Strings.Get("ApplyPreviewChanged"), vm.Banner?.Message);
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
    }

    private sealed class FakeVerb(ElevatedVerbOutcome outcome) : IElevatedHostVerb
    {
        public List<bool> Calls { get; } = [];
        public Task<ElevatedVerbOutcome> SetApplyOptInAsync(bool on, CancellationToken ct) { Calls.Add(on); return Task.FromResult(outcome); }
    }

    [Fact]
    public async Task The_opt_in_toggle_runs_the_elevated_verb_and_trusts_only_the_engines_reported_mode()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        using var host = new FakeEngineHost(); // still preview even after the verb "succeeds" (unverified catalog, say)
        using var client = host.NewClient();
        var verb = new FakeVerb(ElevatedVerbOutcome.Succeeded);
        var settings = new AppSettings();
        var vm = new SettingsViewModel(new AppServices(settings, new FixtureAppData(FixtureScenario.Healthy), client, optInVerb: verb));

        Assert.True(vm.ApplyOptInAvailable);
        Assert.False(vm.ApplyOptInOn);
        await vm.SetApplyOptInAsync(true);

        Assert.Equal([true], verb.Calls);
        // The box shows the request, but the screen states what the ENGINE reports (still preview) and says why they differ.
        Assert.Equal(Revifox.App.Resources.Strings.Get("ApplyOptInMode_DryRun"), vm.ApplyModeLine);
        Assert.Equal(Revifox.App.Resources.Strings.Get("ApplyOptInStillPreview"), vm.ApplyOptInNote);
        Assert.Equal(0, host.World.CallCount(AdapterCall.Apply));
        Assert.DoesNotContain("ApplyBatch", host.Requests);
    }

    [Theory]
    [InlineData(true, "ModeOff")]
    [InlineData(false, "ModeLive")]
    public async Task The_status_indicator_says_what_the_connected_engine_reported(bool dryRun, string badge)
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        using var host = new FakeEngineHost(dryRun);
        using var client = host.NewClient();
        using var shell = new ShellViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), client));
        var changed = 0;
        shell.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(shell.ModeBadgeTitle)) changed++; };

        await client.StartAndGetStatusAsync(CancellationToken.None);

        Assert.Equal(Revifox.App.Resources.Strings.Get(badge + "Title"), shell.ModeBadgeTitle);
        Assert.Equal(Revifox.App.Resources.Strings.Get(badge + "Body"), shell.ModeBadgeBody);
        Assert.True(changed > 0);
        client.RetireIdleSession(); // no session: the indicator stops claiming anything about the engine
        Assert.Null(client.ChangesAllowed);
    }

    [Fact]
    public void Portable_quarantine_refusal_is_about_quarantine_not_the_whole_app()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        var host = new ShellHost(new ShellOptions(Fixture: null, Language: "en", Theme: ThemeChoice.Light, Mode: UiMode.Simple, Screen: "home"),
            databasePath: "unused.db", data: new FixtureAppData(FixtureScenario.OneFinding, (_, _) => Task.CompletedTask), runtimeMode: Revifox.Core.RuntimeMode.Portable);

        Assert.Equal(Revifox.App.Resources.Strings.Get("QuarantinePortable"), host.CreateRuntimeServices().Quarantine.DiagnosisOnlyRefusalMessage);
    }

    [Fact]
    public void Engine_outcomes_are_shown_in_Persian_with_values_kept_verbatim()
    {
        var before = System.Globalization.CultureInfo.CurrentUICulture;
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("fa-IR");
        try
        {
            foreach (var (key, template) in Revifox.Core.EngineText.All)
                Assert.Matches("[؀-ۿ]", Revifox.App.Resources.Strings.Get("Engine_" + key));
            var preview = Revifox.App.Presenters.Fmt.EngineDetail("dry-run: would set setting 'visual-effects.transparency' to dword:0");
            var restored = Revifox.App.Presenters.Fmt.EngineDetail("restored the original dword:1.");
            foreach (var english in new[] { "would", "setting '", "restored" }) Assert.DoesNotContain(english, preview + restored, StringComparison.Ordinal);
            Assert.Contains("پیش‌نمایش", preview, StringComparison.Ordinal);
            Assert.Contains("dword", restored, StringComparison.Ordinal);
        }
        finally { System.Globalization.CultureInfo.CurrentUICulture = before; }
    }

    [Fact]
    public void English_outcome_resources_are_the_engines_own_wording()
    {
        var before = System.Globalization.CultureInfo.CurrentUICulture;
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        try { foreach (var (key, template) in Revifox.Core.EngineText.All) Assert.Equal(template.Trim(), Revifox.App.Resources.Strings.Get("Engine_" + key).Trim()); }
        finally { System.Globalization.CultureInfo.CurrentUICulture = before; }
    }

    [Fact]
    public async Task A_cancelled_UAC_prompt_changes_nothing_and_without_a_verb_the_toggle_is_unavailable()
    {
        using var host = new FakeEngineHost();
        using var client = host.NewClient();
        var verb = new FakeVerb(ElevatedVerbOutcome.Cancelled);
        var vm = new SettingsViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), client, optInVerb: verb));
        await vm.SetApplyOptInAsync(true);
        Assert.False(vm.ApplyOptInOn);

        var portable = new SettingsViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), client));
        Assert.False(portable.ApplyOptInAvailable);
        Assert.False(portable.ApplyOptInEnabled);
    }

    [Theory]
    [InlineData(Revifox.Core.RuntimeMode.Installed)]
    [InlineData(Revifox.Core.RuntimeMode.Portable)]
    public async Task Private_diagnosis_only_mode_disables_engine_optin_and_quarantine_and_labels_all_screens(Revifox.Core.RuntimeMode mode)
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        var host = new ShellHost(
            new ShellOptions(Fixture: null, Language: "en", Theme: ThemeChoice.Light, Mode: UiMode.Simple, Screen: "home"),
            databasePath: "unused.db",
            data: new FixtureAppData(FixtureScenario.OneFinding, (_, _) => Task.CompletedTask),
            runtimeMode: mode,
            diagnosisOnly: true);

        Assert.True(host.DiagnosisOnly);
        Assert.True(host.QuarantineService.IsDiagnosisOnlyBlocked);

        var services = host.CreateRuntimeServices();
        Assert.True(services.DiagnosisOnly);
        Assert.IsType<PrivateDiagnosisOnlyEngineClient>(services.Engine);
        Assert.Null(services.OptInVerb);

        using var shell = new ShellViewModel(services);
        Assert.Equal(Revifox.App.Resources.Strings.Get("DiagnosisOnlyTitle"), shell.ModeBadgeTitle);
        Assert.Equal(Revifox.App.Resources.Strings.Get("DiagnosisOnlyBody"), shell.ModeBadgeBody);

        var settings = new SettingsViewModel(services);
        settings.Refresh();
        Assert.False(settings.ApplyOptInAvailable);
        Assert.False(settings.ApplyOptInEnabled);
        Assert.Equal(Revifox.App.Resources.Strings.Get("ApplyOptInDiagnosisOnly"), settings.ApplyOptInNote);
        Assert.Equal(Revifox.App.Resources.Strings.Get("Engine_DiagnosisOnly"), settings.EngineLine);

        var review = new ReviewViewModel(services);
        review.Refresh();
        Assert.Equal(Revifox.App.Resources.Strings.Get("ReviewDiagnosisOnlyNote"), review.ModeNote);
        Assert.Equal(Revifox.App.Resources.Strings.Get("Engine_DiagnosisOnly"), review.EngineLabel);
        Assert.False(review.PlanCommand.CanExecute(null));
        Assert.False(review.PlanSafeFixesCommand.CanExecute(null));
        Assert.False(review.ApplyCommand.CanExecute(null));

        var changes = new ChangesViewModel(services);
        await changes.LoadAsync();
        Assert.Equal(Revifox.App.Resources.Strings.Get("Engine_DiagnosisOnly"), changes.EngineLabel);
        Assert.False(changes.Unavailable);
        Assert.False(changes.ShowEngineUnavailable);
        Assert.False(changes.PortableDiagnosisOnly);
        Assert.False(changes.ReadOnly);
        Assert.False(changes.Live);
        Assert.Equal(Revifox.App.Resources.Strings.Get("ChangesDiagnosisOnlyBanner"), changes.Banner?.Message);
        Assert.Equal(Revifox.App.Resources.Strings.Get("QuarantineDiagnosisOnly"), changes.QuarantineBanner?.Message);
        Assert.False(changes.ChooseQuarantineFileCommand.CanExecute(null));
    }
}
