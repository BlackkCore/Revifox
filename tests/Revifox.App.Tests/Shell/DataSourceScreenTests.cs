using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Ipc.Contracts;
using Revifox.App.Timeline;

namespace Revifox.App.Tests.Shell;

/// <summary>screens (Startup, profiles, pending results, attribution, configuration file, WinGet list): honest on the defaults a live source returns, and driven only through IAppData.</summary>
public sealed class DataSourceScreenTests
{
    /// <summary>A "live" source that has not got the readers yet: it implements only the original members, so every new member answers with the interface default.</summary>
    private sealed class DefaultsData : IAppData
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

    /// <summary>A source with chosen answers (everything else is the healthy fixture); the spy list records which members the screens read.</summary>
    private sealed class CustomData : IAppData
    {
        private readonly FixtureAppData _f = new(FixtureScenario.Healthy);
        public readonly List<string> Calls = [];
        public StartupModel Startup = new([], NoScanYet: true);
        public ProfilesModel Profiles = new([], CatalogAvailable: false);
        public AttributionModel Attribution = new([], NoData: true);
        public WinGetModel WinGet = new([], WinGetStatus.NotChecked);
        public ReviewModel Review = new([], CatalogAvailable: false);
        public ResultsModel Results = new([], NothingAppliedYet: true);
        public DataSource Source => DataSource.Live;
        public HomeModel LoadHome() => _f.LoadHome();
        public Task<ScanOutcome> ScanAsync(IProgress<string>? p, CancellationToken ct) => _f.ScanAsync(p, ct);
        public FindingsModel LoadFindings() => _f.LoadFindings();
        public bool SetKeptAsIs(string id, bool kept) => false;
        public ReviewModel LoadReview() { Calls.Add(nameof(LoadReview)); return Review; }
        public ResultsModel LoadResults() { Calls.Add(nameof(LoadResults)); return Results; }
        public TimelineScreen LoadTimeline() => _f.LoadTimeline();
        public Task<LiveModel> RunLiveAsync(CancellationToken ct) => _f.RunLiveAsync(ct);
        public SettingsFacts LoadSettingsFacts() => _f.LoadSettingsFacts();
        public StartupModel LoadStartup() { Calls.Add(nameof(LoadStartup)); return Startup; }
        public ProfilesModel LoadProfiles() { Calls.Add(nameof(LoadProfiles)); return Profiles; }
        public AttributionModel LoadAttribution() { Calls.Add(nameof(LoadAttribution)); return Attribution; }
        public WinGetModel LoadWinGet() { Calls.Add(nameof(LoadWinGet)); return WinGet; }
        public Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct) { Calls.Add(nameof(RefreshWinGetAsync)); return Task.FromResult(WinGet); }
    }

    /// <summary>An engine that fails the test on any use: screens that only show data must never reach it.</summary>
    private sealed class ForbiddenEngine : IEngineClient
    {
        public EngineConnection Connection => EngineConnection.Unavailable;
        public Task<EngineStatus> GetStatusAsync(CancellationToken ct) => throw new InvalidOperationException("the engine was used");
        public Task<PlanResult> PlanAsync(string batchId, IReadOnlyList<string> entryIds, IReadOnlyList<string> approvedEntryIds, CancellationToken ct) => throw new InvalidOperationException("the engine was used");
        public Task<SafeFixPlanResult> PlanSafeFixesAsync(string batchId, IReadOnlyList<WireMetricKind> actionableMetrics, CancellationToken ct) => throw new InvalidOperationException("the engine was used");
        public void Dispose() { }
    }

    /// <summary>Records what a startup preview request carries.</summary>
    private sealed class RecordingEngine(IEngineClient inner) : IEngineClient
    {
        public readonly List<StartupSelection> Startup = [];
        public readonly List<string> EntryIds = [];
        public EngineConnection Connection => inner.Connection;
        public Task<EngineStatus> GetStatusAsync(CancellationToken ct) => inner.GetStatusAsync(ct);
        public Task<PlanResult> PlanAsync(string batchId, IReadOnlyList<string> entryIds, IReadOnlyList<string> approvedEntryIds, CancellationToken ct) { EntryIds.AddRange(entryIds); return inner.PlanAsync(batchId, entryIds, approvedEntryIds, ct); }
        public Task<SafeFixPlanResult> PlanSafeFixesAsync(string batchId, IReadOnlyList<WireMetricKind> actionableMetrics, CancellationToken ct) => inner.PlanSafeFixesAsync(batchId, actionableMetrics, ct);
        public Task<PlanResult> PlanStartupAsync(string batchId, IReadOnlyList<StartupSelection> selection, CancellationToken ct) { Startup.AddRange(selection); return inner.PlanStartupAsync(batchId, selection, ct); }
        public void Dispose() { }
    }

    private static AppServices Services(IAppData data, IEngineClient? engine = null, IConfigFiles? files = null, UiMode mode = UiMode.Simple, CultureInfo? culture = null)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = culture ?? ShellFx.En;
        return new AppServices(new AppSettings { Mode = mode }, data, engine ?? Revifox.App.Engine.FixtureEngine.Create(true), configFiles: files);
    }

    private static AppServices Fixture(UiMode mode = UiMode.Simple, CultureInfo? culture = null, FixtureScenario scenario = FixtureScenario.OneFinding, IEngineClient? engine = null) =>
        Services(new FixtureAppData(scenario, (_, _) => Task.CompletedTask), engine ?? Revifox.App.Engine.FixtureEngine.Create(scenario == FixtureScenario.OneFinding), new FixtureConfigFiles(), mode, culture);

    private static StartupRow Row(string name, StartupSource source, StartupEligibility e, double? cost = null, string? catalog = null, bool? on = true) =>
        new(StartupItem.MakeId(source, name), name, "Example Publisher", source, on, cost, catalog, e);

    // ------------------------------------------------------------------ startup

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public void Startup_rows_say_what_can_be_previewed_and_why_the_rest_cannot(string culture)
    {
        var vm = new StartupViewModel(Fixture(culture: CultureInfo.GetCultureInfo(culture)));
        vm.Refresh();
        Assert.False(vm.NoScanYet);
        Assert.Equal(7, vm.Rows.Count);
        var discovered = vm.Rows.Single(r => r.PlainName == "Example Cloud Drive");
        Assert.True(discovered.CanPick);
        Assert.Equal(new StartupSelection(FixtureAppData.FixtureStartupTemplate, StartupTargetToken.For(RunScope.Machine64, "Example Cloud Drive")), discovered.Selection);
        Assert.Null(discovered.CatalogEntryId);
        var known = vm.Rows.Single(r => r.PlainName == "Example Sync Helper");
        Assert.Equal("fixture-startup-helper", known.CatalogEntryId); // a known program uses its catalog entry, not a token
        Assert.Null(known.Selection);
        foreach (var name in new[] { "Example Tray Tool", "Windows Security notification", "Example Old Launcher", "Example Sync Service" })
        {
            var row = vm.Rows.Single(r => r.PlainName == name);
            Assert.False(row.CanPick, name);
            Assert.False(string.IsNullOrWhiteSpace(row.Reason), name); // every row that cannot be changed says why
            Assert.Null(row.Selection);
        }
        Assert.All(vm.Rows, r => { Assert.DoesNotContain("{", r.Meta + r.CostText + r.Reason); Assert.False(string.IsNullOrWhiteSpace(r.CheckName)); });
    }

    [Fact]
    public void A_missing_startup_cost_is_shown_as_not_measured_and_never_as_zero()
    {
        var data = new CustomData
        {
            Startup = new([Row("Example A", StartupSource.RunKeyUser, StartupEligibility.EligibleRunEntry, cost: null), Row("Example B", StartupSource.RunKeyUser, StartupEligibility.EligibleRunEntry, cost: 0),
                Row("Example C", StartupSource.RunKeyUser, StartupEligibility.EligibleRunEntry, cost: 2.4)], NoScanYet: false, TemplateEntryId: "tpl"),
        };
        var vm = new StartupViewModel(Services(data));
        vm.Refresh();
        Assert.All(vm.Rows.Take(2), r => { Assert.Equal(Strings.Get("ChipNotMeasured"), r.Cost.Text); Assert.Equal(Strings.Get("StartupCostNotMeasured"), r.CostText); Assert.False(r.IsMeasured); });
        Assert.DoesNotContain(vm.Rows, r => r.CostText.Contains(" 0 s"));
        var measured = vm.Rows[2];
        Assert.True(measured.IsMeasured);
        Assert.Equal(Strings.Get("ChipMeasured"), measured.Cost.Text);
        Assert.Contains("2.4", measured.CostText);
    }

    [Fact]
    public void Startup_on_a_source_with_no_reader_is_the_honest_empty_state_and_reads_only_the_startup_member()
    {
        var data = new CustomData();
        var vm = new StartupViewModel(Services(data, new ForbiddenEngine()));
        vm.Refresh();
        Assert.True(vm.NoScanYet);
        Assert.Empty(vm.Rows);
        Assert.False(vm.HasRows);
        Assert.False(vm.Empty);
        Assert.False(vm.PreviewCommand.CanExecute(null));
        Assert.Equal([nameof(IAppData.LoadStartup)], data.Calls);
        // and with the interface defaults themselves (a source that never heard of)
        var defaults = new StartupViewModel(Services(new DefaultsData(), new ForbiddenEngine()));
        defaults.Refresh();
        Assert.True(defaults.NoScanYet);
        data.Startup = new([], NoScanYet: false);
        vm.Refresh();
        Assert.True(vm.Empty);
    }

    [Fact]
    public void A_discovered_run_item_cannot_be_ticked_when_the_catalog_has_no_template_for_it()
    {
        var data = new CustomData { Startup = new([Row("Example A", StartupSource.RunKeyUser, StartupEligibility.EligibleRunEntry)], NoScanYet: false, TemplateEntryId: null) };
        var vm = new StartupViewModel(Services(data));
        vm.Refresh();
        var row = vm.Rows.Single();
        Assert.False(row.CanPick);
        Assert.Equal(Strings.Get("StartupReason_NoTemplate"), row.Reason);
        row.IsChecked = true;
        Assert.False(row.IsChecked);
        Assert.False(vm.PreviewCommand.CanExecute(null));
    }

    [Fact]
    public void Startup_lists_grow_by_pages_so_a_long_list_stays_light()
    {
        var rows = Enumerable.Range(0, 120).Select(i => Row("Example " + i, StartupSource.RunKeyUser, StartupEligibility.ExplainedOnly)).ToList();
        var vm = new StartupViewModel(Services(new CustomData { Startup = new(rows, NoScanYet: false) }));
        vm.Refresh();
        Assert.Equal(StartupViewModel.PageSize, vm.Rows.Count);
        Assert.True(vm.CanShowMore);
        vm.ShowMoreCommand.Execute(null);
        Assert.Equal(2 * StartupViewModel.PageSize, vm.Rows.Count);
        Assert.Contains("100", vm.ShownText);
    }

    [Fact]
    public async Task Ticked_startup_items_reach_review_unticked_nothing_else_and_only_ids_and_tokens_reach_the_engine_client()
    {
        var engine = new RecordingEngine(Revifox.App.Engine.FixtureEngine.Create(true));
        var services = Fixture(engine: engine);
        var startup = new StartupViewModel(services);
        startup.Refresh();
        var shell = new ShellViewModel(services, "startup");
        string? navigated = null;
        services.Navigate = key => navigated = key;
        startup.Rows.Single(r => r.PlainName == "Example Cloud Drive").IsChecked = true;
        startup.Rows.Single(r => r.PlainName == "Example Sync Helper").IsChecked = true;
        Assert.True(startup.PreviewCommand.CanExecute(null));
        startup.Preview();
        Assert.Equal("home", navigated);
        var handoff = services.PendingReview!;
        Assert.Equal(["fixture-startup-helper"], handoff.EntryIds);
        Assert.Equal(["Example Cloud Drive"], handoff.Startup.Select(p => p.Title));

        var review = new ReviewViewModel(services);
        review.Refresh();
        Assert.Null(services.PendingReview); // handed over once
        Assert.Equal(4, review.Items.Count); // the three fixture fixes plus the discovered item
        Assert.Contains(review.Items, i => i.Title == "Turn off Example Cloud Drive at startup");
        Assert.Equal(["fixture-startup-helper", "startup:" + handoff.Startup[0].Selection.Token], review.Items.Where(i => i.IsChecked).Select(i => i.Id).OrderBy(x => x));
        await review.PlanAsync();
        Assert.True(review.HasPlan);
        Assert.Equal(2, review.Plan.Count);
        Assert.Equal(["fixture-startup-helper"], engine.EntryIds);
        var sent = Assert.Single(engine.Startup);
        Assert.Equal(new StartupSelection(FixtureAppData.FixtureStartupTemplate, StartupTargetToken.For(RunScope.Machine64, "Example Cloud Drive")), sent);
        Assert.Matches("^[a-z0-9._-]+$", sent.Token);

        // A later visit (or a Simple/Advanced flip) ticks nothing: a tick is the user's explicit OK, once.
        review.Refresh();
        Assert.DoesNotContain(review.Items, i => i.IsChecked);
        Assert.Equal(3, review.Items.Count);
        shell.Dispose();
    }

    [Fact]
    public void The_startup_request_carries_exactly_an_entry_id_and_a_token()
    {
        var members = typeof(StartupSelection).GetProperties().Where(p => p.DeclaringType == typeof(StartupSelection)).ToList();
        // GamePath is set only for a file the user picked for a graphics-card entry (an untrusted choice the engine host opens and decides on itself); a startup item never carries it.
        Assert.Equal(["EntryId", "GamePath", "Token"], members.Select(p => p.Name).OrderBy(x => x));
        Assert.All(members, p => Assert.Equal(typeof(string), p.PropertyType));
        Assert.Null(new StartupSelection("tpl", StartupTargetToken.For(RunScope.Machine64, "Example Cloud Drive")).GamePath);
        Assert.Equal(2, typeof(StartupPick).GetProperties().Length); // the title stays in the screen next to the selection
    }

    [Fact]
    public async Task A_real_client_that_cannot_send_a_startup_token_says_so_and_changes_nothing()
    {
        var services = Fixture(engine: new PortableDiagnosisOnlyEngineClient());
        services.PendingReview = new ReviewHandoff([], [new StartupPick("Example Cloud Drive", new StartupSelection("tpl", StartupTargetToken.For(RunScope.Machine64, "Example Cloud Drive")))]);
        var review = new ReviewViewModel(services);
        review.Refresh();
        await review.PlanAsync();
        Assert.False(review.HasPlan);
        Assert.Equal(Strings.Get("StartupPreviewUnavailable"), review.Banner!.Message);
        Assert.False(review.Busy);
    }

    // ------------------------------------------------------------------ profiles

    [Fact]
    public void Choosing_a_profile_ticks_its_fixes_in_review_once_and_never_runs_anything()
    {
        var services = Fixture();
        string? navigated = null;
        services.Navigate = key => navigated = key;
        var home = new HomeViewModel(services);
        home.Refresh();
        Assert.Equal(["Gaming", "Laptop battery", "Work"], home.Profiles.Select(p => p.Title));
        Assert.All(home.Profiles, p => Assert.Contains(p.Title, p.ButtonName));
        var battery = home.Profiles[1];
        battery.ReviewCommand.Execute(null);
        Assert.Null(navigated); // the changes appear on Home itself
        Assert.Null(services.PendingReview);
        // The profile also holds fixture-delete-leftovers (not reversible): it is listed but left for the user to tick by hand.
        IEnumerable<HomeStartupCandidateModel> Listed() => home.StartupCandidates.Concat(home.Picked);
        Assert.True(Listed().Single(c => c.CatalogEntryId == "fixture-startup-helper").IsChecked);
        Assert.False(Listed().Single(c => c.CatalogEntryId == "fixture-delete-leftovers").IsChecked);
        Assert.False(home.Optimizer.HasPlan);
    }

    [Fact]
    public async Task Profiles_are_empty_without_a_catalog_and_unknown_ids_are_reported_not_dropped_silently()
    {
        var profiles = new ProfilesModel([new ProfileOption("p", "Example profile", "Body", ["a", "gone-1", "gone-2"])], CatalogAvailable: false);
        var data = new CustomData { Profiles = profiles, Review = new([new FixOption("a", "Fix A", "Body", ReversibilityClass.Reversible, ActionTier.NeedsOk)], true) };
        var home = new HomeViewModel(Services(data));
        await home.RefreshAsync();
        Assert.Empty(home.Profiles);
        Assert.False(home.HasProfiles);
        data.Profiles = profiles with { CatalogAvailable = true };
        var services = Services(data);
        var home2 = new HomeViewModel(services);
        await home2.RefreshAsync();
        home2.Profiles[0].ReviewCommand.Execute(null);
        Assert.Equal(["a"], home2.Picked.Where(i => i.IsChecked).Select(i => i.CatalogEntryId));
        Assert.Contains("2", home2.Banner!.Message); // two ids are not offered here
    }

    [Fact]
    public void Review_labels_each_fix_with_whether_it_can_be_made_on_this_PC_and_counts_them()
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        var data = new CustomData
        {
            Review = new([
                new FixOption("a", "Fix A", "Body A", ReversibilityClass.Reversible, ActionTier.Safe, Availability: Revifox.CatalogView.AvailabilityKind.Available),
                new FixOption("b", "Fix B", "Body B", ReversibilityClass.Reversible, ActionTier.Safe, Availability: Revifox.CatalogView.AvailabilityKind.NotTestedHere)], true),
        };
        var review = new ReviewViewModel(Services(data));
        review.Refresh();
        Assert.Contains(Strings.Get("Availability_Available"), review.Items.Single(i => i.Id == "a").Description);
        Assert.Contains(Strings.Get("Availability_NotTestedHere"), review.Items.Single(i => i.Id == "b").Description);
        Assert.Contains("1 of 2", review.ChecklistIntro);
    }

    // ------------------------------------------------------------------ results and attribution

    [Fact]
    public void Results_show_real_changes_that_are_still_collecting_restarts_and_nothing_applied_stays_the_default()
    {
        var fixture = new ResultsViewModel(Fixture());
        fixture.Refresh();
        var pending = Assert.Single(fixture.Pending);
        Assert.Contains("2", pending.Progress);
        Assert.Contains("5", pending.Progress);
        Assert.Equal(40, pending.Percent);
        Assert.False(fixture.NothingApplied);

        var live = new ResultsViewModel(Services(new DefaultsData()));
        live.Refresh();
        Assert.Empty(live.Pending);
        Assert.True(live.NothingApplied);

        var only = new CustomData { Results = new([], NothingAppliedYet: true, [new PendingResult("x", "Example change", DateTimeOffset.UtcNow, 0, 5)]) };
        var one = new ResultsViewModel(Services(only));
        one.Refresh();
        Assert.False(one.NothingApplied); // a real applied change exists: it is waiting, not absent
        Assert.Equal(0, one.Pending[0].Percent);
        Assert.Empty(one.Others);
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public void Attribution_lines_use_confirmed_only_for_measured_evidence_and_say_so_when_there_is_no_data(string culture)
    {
        var c = CultureInfo.GetCultureInfo(culture);
        var findings = new FindingsViewModel(Fixture(culture: c));
        findings.Refresh();
        var rows = findings.Attribution.Rows;
        Assert.Equal(2, rows.Count);
        Assert.Null(findings.Attribution.Message);
        Assert.Equal(Strings.Get("ChipCauseSuspected"), rows[0].Cause.Text); // Estimated
        Assert.Equal(Strings.Get("ChipCauseConfirmed"), rows[1].Cause.Text); // Measured
        Assert.All(rows, r => { Assert.DoesNotContain("{", r.Sentence); Assert.Contains("KB5000001", rows[0].Sentence); Assert.False(string.IsNullOrWhiteSpace(r.AutomationName)); });

        var none = new FindingsViewModel(Services(new DefaultsData(), culture: c));
        none.Refresh();
        Assert.Empty(none.Attribution.Rows);
        Assert.Equal(Strings.Get("AttrNoData"), none.Attribution.Message);
        var nothing = new ResultsViewModel(Services(new CustomData { Attribution = new([], NoData: false) }, culture: c));
        nothing.Refresh();
        Assert.Equal(Strings.Get("AttrNone"), nothing.Attribution.Message);
    }

    [Fact]
    public void An_attribution_is_never_worded_stronger_than_its_evidence()
    {
        var model = new AttributionModel([.. Enum.GetValues<EvidenceBasis>().Select(b => new AttributionLine(DateTimeOffset.UtcNow, AttributionCause.Other, "Example thing", "unknown-metric", b))], NoData: false);
        var rows = AttributionPresenter.Build(model).Rows;
        Assert.Equal(1, rows.Count(r => r.Cause.Text == Strings.Get("ChipCauseConfirmed")));
        Assert.Equal(2, rows.Count(r => r.Cause.Text == Strings.Get("ChipCauseSuspected")));
        Assert.All(rows, r => Assert.Contains(Strings.Get("AttrMetricOther"), r.Sentence));
    }

    // ------------------------------------------------------------------ settings: configuration and WinGet

    [Fact]
    public async Task Configuration_export_writes_only_ids_and_import_keeps_only_plain_ids_the_review_list_offers()
    {
        var services = Fixture();
        var settings = new SettingsViewModel(services);
        string? saved = null;
        settings.SaveText = text => { saved = text; return true; };
        await settings.ExportAsync();
        var exported = JsonSerializer.Deserialize<ConfigDocument>(saved!)!;
        Assert.Equal(["fixture-remove-old-tool", "fixture-startup-helper"], exported.EntryIds.OrderBy(x => x)); // the fixture journal's Verified and Applied changes
        Assert.DoesNotContain(@":\", saved);

        var file = JsonSerializer.Serialize(new ConfigDocument(1, null, ["fixture-startup-helper", "fixture-startup-helper", @"..\evil", "C:\\Windows\\cmd.exe", "unknown-entry", new string('a', 500), "", "bad id"], null, ["Example.App"]));
        settings.OpenText = () => file;
        settings.Import();
        Assert.Equal(Strings.Get("ConfigRead"), settings.ConfigStatus);
        Assert.True(settings.ImportReviewCommand.CanExecute(null));
        Assert.Contains("1", settings.ConfigSummary);
        string? navigated = null;
        services.Navigate = k => navigated = k;
        settings.ImportReviewCommand.Execute(null);
        Assert.Equal("home", navigated);
        Assert.Equal(["fixture-startup-helper"], services.PendingReview!.EntryIds);
        var review = new ReviewViewModel(services);
        review.Refresh();
        Assert.DoesNotContain(review.Items, i => i.IsChecked); // an imported file is never the user's OK: even a reversible entry is ticked by hand

        settings.OpenText = () => new string('x', SettingsViewModel.MaxConfigChars + 1);
        settings.Import();
        Assert.Equal(Strings.Get("ConfigRefused"), settings.ConfigStatus);
        Assert.False(settings.ImportReviewCommand.CanExecute(null));
        settings.OpenText = () => "{ not json";
        settings.Import();
        Assert.Equal(Strings.Get("ConfigRefused"), settings.ConfigStatus);
        settings.OpenText = () => null; // cancelled: nothing changes
        settings.Import();
        Assert.Equal(Strings.Get("ConfigRefused"), settings.ConfigStatus);
    }

    [Fact]
    public async Task Without_a_configuration_codec_both_buttons_are_off_and_the_screen_says_so()
    {
        var settings = new SettingsViewModel(Services(new DefaultsData(), new ForbiddenEngine()));
        settings.Refresh();
        Assert.False(settings.ConfigAvailable);
        Assert.False(settings.ExportCommand.CanExecute(null));
        Assert.False(settings.ImportCommand.CanExecute(null));
        Assert.Equal(Strings.Get("ConfigUnavailable"), settings.ConfigNote);
        string? saved = null;
        settings.SaveText = t => { saved = t; return true; };
        await settings.ExportAsync();
        Assert.Null(saved);
    }

    [Theory]
    [InlineData(WinGetStatus.NotInstalled)]
    [InlineData(WinGetStatus.Failed)]
    [InlineData(WinGetStatus.NotChecked)]
    public async Task WinGet_states_have_plain_words_and_never_show_a_list(WinGetStatus status)
    {
        var data = new CustomData { WinGet = new([new WinGetApp("Example.App", "Example App", "1.0", "1.1")], status) };
        var updates = new AppUpdatesViewModel(Services(data, new ForbiddenEngine()));
        updates.Refresh();
        Assert.Equal(Strings.Get("WinGetState_" + status), updates.Text);
        Assert.Empty(updates.Rows);
        await updates.CheckNowAsync();
        Assert.Contains(nameof(IAppData.RefreshWinGetAsync), data.Calls);
        Assert.Equal(Strings.Get(status == WinGetStatus.NotChecked ? "WinGetState_NotCheckedAfterTry" : "WinGetState_" + status), updates.Text);
        Assert.True(updates.CheckNowCommand.CanExecute(null));
        Assert.False(updates.Busy);
    }

    [Fact]
    public async Task The_winget_list_shows_apps_with_updates_first_and_pages_a_long_list()
    {
        var apps = Enumerable.Range(0, 40).Select(i => new WinGetApp("Example." + i, "Example " + i, "1." + i, i == 30 ? "2.0" : null)).ToList();
        var updates = new AppUpdatesViewModel(Services(new CustomData { WinGet = new(apps, WinGetStatus.Ok) }));
        updates.Refresh();
        await updates.CheckNowAsync();
        Assert.Equal(AppUpdatesViewModel.PageSize, updates.Rows.Count);
        Assert.True(updates.Rows[0].HasUpdate);
        Assert.Contains("Example 30", updates.Rows[0].Name);
        Assert.Contains("40", updates.Text);
        Assert.True(updates.CanShowMore);
        updates.ShowMoreCommand.Execute(null);
        Assert.Equal(40, updates.Rows.Count);
        Assert.False(updates.CanShowMore);
    }

    [Fact]
    public async Task A_failed_winget_read_becomes_the_failed_state()
    {
        var updates = new AppUpdatesViewModel(Services(new ThrowingWinGet()));
        await updates.CheckNowAsync();
        Assert.Equal(Strings.Get("WinGetState_Failed"), updates.Text);
        Assert.False(updates.Busy);
    }

    [Fact]
    public async Task A_search_that_fails_says_so_and_shows_no_results()
    {
        var find = new FindAppsViewModel(new AppServices(new AppSettings(), new ThrowingWinGet(), FixtureEngine.Create(false))) { Query = "photo" };
        await find.SearchAsync();
        Assert.Equal(Strings.Get("FindState_Failed"), find.Status);
        Assert.False(find.Busy);
        Assert.Empty(find.Results);
    }

    private sealed class ThrowingWinGet : IAppData
    {
        private readonly DefaultsData _d = new();
        public DataSource Source => DataSource.Live;
        public HomeModel LoadHome() => _d.LoadHome();
        public Task<ScanOutcome> ScanAsync(IProgress<string>? p, CancellationToken ct) => _d.ScanAsync(p, ct);
        public FindingsModel LoadFindings() => _d.LoadFindings();
        public bool SetKeptAsIs(string id, bool kept) => false;
        public ReviewModel LoadReview() => _d.LoadReview();
        public ResultsModel LoadResults() => _d.LoadResults();
        public TimelineScreen LoadTimeline() => _d.LoadTimeline();
        public Task<LiveModel> RunLiveAsync(CancellationToken ct) => _d.RunLiveAsync(ct);
        public SettingsFacts LoadSettingsFacts() => _d.LoadSettingsFacts();
        public Task<WinGetModel> RefreshWinGetAsync(CancellationToken ct) => throw new InvalidOperationException("winget exploded");
        public Task<Revifox.WinGet.WinGetSearchResult> SearchWinGetAsync(string query, string sourceName = "winget", CancellationToken ct = default) => throw new InvalidOperationException("winget exploded");
    }

    // ------------------------------------------------------------------ views

    [Fact]
    public void The_new_screens_read_only_through_IAppData_and_the_data_screens_never_touch_the_engine()
    {
        var data = new CustomData { Startup = new([Row("Example A", StartupSource.RunKeyUser, StartupEligibility.ExplainedOnly)], false), WinGet = new([], WinGetStatus.NotChecked) };
        var services = Services(data, new ForbiddenEngine());
        foreach (ScreenViewModel vm in new ScreenViewModel[] { new StartupViewModel(services), new HomeViewModel(services), new FindingsViewModel(services), new ResultsViewModel(services), new SettingsViewModel(services), new AppUpdatesViewModel(services) })
        {
            vm.Refresh();
            vm.Dispose();
        }
        // Screens read on a worker thread: on a loaded machine the last read can start after Refresh has returned.
        SpinWait.SpinUntil(() => data.Calls.Contains(nameof(IAppData.LoadProfiles)), TimeSpan.FromSeconds(10));
        Assert.Contains(nameof(IAppData.LoadStartup), data.Calls);
        Assert.Contains(nameof(IAppData.LoadProfiles), data.Calls);
        Assert.Contains(nameof(IAppData.LoadAttribution), data.Calls);
        Assert.Contains(nameof(IAppData.LoadWinGet), data.Calls);
    }

    [Fact]
    public void The_startup_view_is_built_only_when_it_is_shown_and_every_new_control_is_named_in_both_languages()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var culture in new[] { ShellFx.En, ShellFx.Fa })
            {
                var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, culture, ThemeVariant.Light, UiMode.Advanced);
                var root = ShellFx.Layout(window, 1180, 900);
                Assert.Empty(ShellFx.Descendants(root).OfType<StartupView>()); // lazy: Home is showing
                window.Model.Go("startup");
                root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
                Assert.Single(ShellFx.Descendants(root).OfType<StartupView>());
                var boxes = ShellFx.Descendants(root).OfType<System.Windows.Controls.CheckBox>().Where(ShellFx.Visible).ToList();
                Assert.Equal(3, boxes.Count); // one per changeable item
                Assert.All(boxes, b => Assert.False(string.IsNullOrWhiteSpace(System.Windows.Automation.AutomationProperties.GetName(b))));
                Assert.Equal(boxes.Count, boxes.Select(b => System.Windows.Automation.AutomationProperties.GetName(b)).Distinct().Count());

                var names = new List<string>();
                foreach (var key in new[] { "installed", "find", "updates" })
                {
                    window.Model.Go(key);
                    root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
                    names.AddRange(ShellFx.Descendants(root).OfType<Wpf.Ui.Controls.Button>().Where(ShellFx.Visible).Select(b => (b.Content as string) ?? ""));
                }
                Assert.DoesNotContain(names, n => Regex.IsMatch(n, "install|upgrade|نصب", RegexOptions.IgnoreCase)); // Apps is read-only: no install, update or uninstall button
                Assert.Contains(Strings.Get("ButtonWinGetCheck"), names);
            }
        });
    }

    [Fact]
    public void Home_shows_the_profile_cards_and_the_library_shows_category_headings_in_the_window()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Dark, UiMode.Simple);
            var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
            Assert.Contains(Strings.Get("ProfilesHeading"), ShellFx.Texts(root));
            window.Model.Go("library");
            root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
            var texts = ShellFx.Texts(root);
            Assert.Contains(Strings.Get("LibraryCategory_Performance") + ": " + Strings.Get("LibrarySub_Startup"), texts);
            Assert.Contains(Strings.Get("LibraryCategory_Repair") + ": " + Strings.Get("LibrarySub_Cleanup"), texts);
        });
    }
}
