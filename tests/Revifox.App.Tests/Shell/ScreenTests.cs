using System.Globalization;
using System.IO;
using System.Windows.Input;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Presenters;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Core;
using Revifox.Ipc.Contracts;

namespace Revifox.App.Tests.Shell;

/// <summary>Behaviour of the eight screens' view models on fixture data (no window needed): states, labels, commands, and the report privacy allow-list.</summary>
public sealed class ScreenTests
{
    private static AppServices Services(FixtureScenario scenario, CultureInfo? culture = null, UiMode mode = UiMode.Simple, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = culture ?? ShellFx.En;
        return new AppServices(new AppSettings { Mode = mode }, new FixtureAppData(scenario, delay ?? ((_, _) => Task.CompletedTask)), Revifox.App.Engine.FixtureEngine.Create(scenario == FixtureScenario.OneFinding));
    }

    // ---------------------------------------------------------------- shell

    [Fact]
    public void The_shell_lists_the_seven_destinations_and_every_page_key_resolves()
    {
        var shell = new ShellViewModel(Services(FixtureScenario.OneFinding));
        Assert.Equal(ShellFx.Destinations, shell.Screens.Select(s => s.Key));
        Assert.Equal(ShellFx.ScreenKeys, shell.AllScreens.Select(s => s.Key));
        Assert.Equal("home", shell.CurrentKey);
        foreach (var key in ShellFx.ScreenKeys) { shell.NavigateCommand.Execute(key); Assert.Equal(key, shell.CurrentKey); }
        shell.Go("does-not-exist");
        Assert.Equal(ShellFx.ScreenKeys[^1], shell.CurrentKey);
        Assert.All(shell.AllScreens, s => Assert.False(string.IsNullOrWhiteSpace(s.Title)));
    }

    // The map in no pre-1.1 screen key may stop leading to its page.
    [Theory]
    [InlineData("home", "home")]
    [InlineData("findings", "diagnostics")]
    [InlineData("timeline", "diagnostics")]
    [InlineData("live", "diagnostics")]
    [InlineData("startup", "diagnostics")]
    [InlineData("changes", "history")]
    [InlineData("results", "history")]
    [InlineData("settings", "settings")]
    public void Every_old_screen_key_leads_to_its_new_destination(string old, string destination)
    {
        var shell = new ShellViewModel(Services(FixtureScenario.OneFinding), old);
        Assert.Equal(destination, shell.Current.Key);
        Assert.Equal(old, shell.CurrentKey);
        shell.Go("library");
        shell.Go(old);
        Assert.Equal(destination, shell.Current.Key);
        Assert.Equal(old, shell.CurrentKey);
    }

    [Fact]
    public void The_old_review_page_now_leads_to_Home_where_preview_and_confirmation_happen()
    {
        var shell = new ShellViewModel(Services(FixtureScenario.OneFinding), "review");
        Assert.Equal("home", shell.CurrentKey);
        shell.Go("library");
        shell.Go("review");
        Assert.Equal("home", shell.CurrentKey);
    }

    [Fact]
    public void Simple_and_Advanced_share_one_toggle_and_change_what_the_screens_show()
    {
        var services = Services(FixtureScenario.OneFinding);
        var shell = new ShellViewModel(services, "findings");
        var findings = shell.AllScreens.OfType<FindingsViewModel>().Single();
        findings.Refresh();
        Assert.All(findings.Groups.SelectMany(g => g.Cards), c => Assert.Null(c.View.Facts));
        shell.IsAdvancedMode = true;
        Assert.True(findings.IsAdvanced);
        Assert.All(findings.Groups.SelectMany(g => g.Cards), c => Assert.NotEmpty(c.View.Facts!));
    }

    [Fact]
    public void Ctrl_1_to_7_are_bound_to_the_seven_destinations()
    {
        // The key bindings live in the window XAML; check them against the model's keys without showing a window.
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.Healthy, ShellFx.En, ThemeVariant.Light);
            var bindings = window.InputBindings.OfType<KeyBinding>().ToList();
            Assert.Equal(7, bindings.Count);
            for (var i = 0; i < 7; i++)
            {
                Assert.Equal(Key.D1 + i, bindings[i].Key);
                Assert.Equal(ModifierKeys.Control, bindings[i].Modifiers);
                Assert.Equal(ShellFx.Destinations[i], bindings[i].CommandParameter);
            }
        });
    }

    // ---------------------------------------------------------------- home / scan

    [Fact]
    public void Overview_names_all_six_areas_in_words_and_gives_every_missing_one_a_reason()
    {
        var overview = new OverviewViewModel(Services(FixtureScenario.OneFinding));
        overview.Refresh();
        Assert.True(overview.HasScore);
        Assert.Equal(6, overview.PartRows.Count);
        Assert.Single(overview.PartRows, r => r.Kind == PartStatus.NotMeasured);
        Assert.All(overview.PartRows, r => Assert.DoesNotMatch(@"\d", r.Status)); // a word, never a number
        Assert.Contains(overview.PartRows, r => r.Kind == PartStatus.NeedsLook); // an area a finding names
        Assert.Contains(overview.PartRows, r => r.Kind == PartStatus.Measured);  // no finding, so no verdict
        Assert.Equal("55", overview.MemoryCard!.Value);                          // the measured value, not a rating
        var gap = Assert.Single(overview.Gaps);
        Assert.False(string.IsNullOrWhiteSpace(gap.Reason));
        Assert.DoesNotContain("{", gap.Reason); // no unfilled format placeholder ever reaches the screen
        Assert.Contains("5", overview.BasisShort); // 5 of 6 measured
    }

    [Fact]
    public async Task Scan_reports_progress_a_result_banner_and_never_leaves_the_button_stuck()
    {
        var home = new HomeViewModel(Services(FixtureScenario.OneFinding));
        home.Refresh();
        Assert.True(home.ScanCommand.CanExecute(null));
        var task = home.ScanAsync();
        await task;
        Assert.False(home.IsScanning);
        Assert.True(home.ScanCommand.CanExecute(null));
        // The scan panel states the result and lists the one measurement it could not make.
        Assert.Equal(ScanState.Findings, home.State);
        Assert.Equal(Strings.Get("ScoreStability"), Assert.Single(home.NotMeasured).Label);
    }

    [Fact]
    public async Task A_scan_can_be_cancelled_and_says_nothing_was_changed()
    {
        var gate = new TaskCompletionSource();
        var services = Services(FixtureScenario.OneFinding, delay: async (_, ct) => { gate.TrySetResult(); await Task.Delay(Timeout.Infinite, ct); });
        var home = new HomeViewModel(services);
        home.Refresh();
        var run = home.ScanAsync();
        await gate.Task;
        Assert.True(home.IsScanning);
        Assert.False(home.ScanCommand.CanExecute(null));
        home.CancelCommand.Execute(null);
        await run;
        Assert.False(home.IsScanning);
        Assert.Equal(ScanState.Cancelled, home.State);
        Assert.Equal(Strings.Get("ScanCancelledTitle"), home.ScanTitle);
    }

    // ---------------------------------------------------------------- findings

    [Fact]
    public void Findings_group_by_what_can_be_done_and_keep_as_is_is_reversible()
    {
        var f = new FindingsViewModel(Services(FixtureScenario.OneFinding));
        f.Refresh();
        Assert.Contains(f.Groups, g => g.Title == Strings.Get("GroupFixable"));
        var fixable = f.Groups.First(g => g.Title == Strings.Get("GroupFixable")).Cards;
        Assert.All(fixable, c => Assert.True(c.CanReview));
        var first = f.Groups.SelectMany(g => g.Cards).First();
        f.Keep(first.Id, true);
        Assert.DoesNotContain(f.Groups.SelectMany(g => g.Cards), c => c.Id == first.Id);
        Assert.Contains(f.Kept, c => c.Id == first.Id && c.IsKept);
        f.Keep(first.Id, false);
        Assert.Contains(f.Groups.SelectMany(g => g.Cards), c => c.Id == first.Id);
        Assert.Empty(f.Kept);
    }

    [Fact]
    public void A_healthy_pc_gets_the_healthy_statement_and_no_recommendation()
    {
        var f = new FindingsViewModel(Services(FixtureScenario.Healthy));
        f.Refresh();
        Assert.True(f.AllClear);
        Assert.Empty(f.Groups);
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public void Every_finding_id_the_engine_can_produce_has_words_in_the_current_language(string culture)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(culture);
        string[] ids = ["startup.count.high", "apps.count.high", "storage.freespace.low", "storage.latency.high", "memory.pressure.elevated", "memory.pressure.high", "boot.slow",
            "hardware.hdd.system-drive", "hardware.ram.low", "hardware.thermal", "hardware.gpu.vram", "hardware.gpu.engine", "hardware.battery.wear", "hardware.drive.wear",
            "timeline.step.change", "managed.pc", "datagap.startup.count", "datagap.storage.space", "datagap.memory.pressure", "datagap.boot"];
        foreach (var id in ids)
        {
            Assert.True(FindingPresenter.IsKnown(id), $"no title for finding id '{id}'");
            var f = new Finding(id, FindingKind.StartupLoad, FindingSeverity.Notice, EvidenceBasis.Measured, [], [], null, FindingActionability.DiagnosisOnly, null, false);
            var t = FindingPresenter.For(f);
            Assert.False(string.IsNullOrWhiteSpace(t.Title));
            Assert.DoesNotContain("{", t.Body); // unfilled placeholders would show raw braces
        }
    }

    // ---------------------------------------------------------------- results and report privacy

    private static readonly string[] FakeNames = ["Example Sync Helper", "Example Old Tool", "Example Photo Editor", "Example Video Encoder", "Example Audio Driver"];

    [Fact]
    public void The_share_report_never_contains_identity_or_app_names_unless_the_user_ticks_that_very_name()
    {
        foreach (var scenario in new[] { FixtureScenario.OneFinding, FixtureScenario.Healthy })
            foreach (var culture in new[] { ShellFx.En, ShellFx.Fa })
            {
                var services = Services(scenario, culture);
                var home = services.Data.LoadHome();
                var rows = services.Data.LoadResults().Rows;
                // The input deliberately offers a program name AND is built on a PC with a real machine and user name around it.
                var input = new ReportInput(home.LastScanUtc, home.Metrics, rows, ["Example Photo Editor 4.2"]);
                for (var mask = 0; mask < 8; mask++)
                {
                    var o = new ReportOptions((mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0 ? ["Example Photo Editor 4.2"] : []);
                    var text = ShareReport.Build(input, o);
                    foreach (var forbidden in new[] { Environment.MachineName, Environment.UserName }.Where(x => x.Length >= 4))
                        Assert.DoesNotContain(forbidden, text, StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain(@":\", text);
                    Assert.DoesNotContain("@", text);
                    foreach (var name in FakeNames)
                        if (!(o.SelectedNames!.Count > 0 && name == "Example Photo Editor"))
                            Assert.DoesNotContain(name, text);
                    if (o.SelectedNames!.Count > 0) Assert.Contains("Example Photo Editor 4.2", text);
                    Assert.Contains(Strings.Get(o.SelectedNames!.Count > 0 ? "ReportFooterWithNames" : "ReportFooterNoNames"), text);
                }
            }
    }

    [Fact]
    public void Selecting_one_of_two_names_exports_only_that_name_and_ticking_nothing_exports_none()
    {
        var services = Services(FixtureScenario.OneFinding);
        var home = services.Data.LoadHome();
        var input = new ReportInput(home.LastScanUtc, home.Metrics, [], ["Example Photo Editor 4.2", "Example Video Encoder 9"]);

        var one = ShareReport.Build(input, new ReportOptions(SelectedNames: ["Example Video Encoder 9"]));
        Assert.Contains("Example Video Encoder 9", one);
        Assert.DoesNotContain("Example Photo Editor", one);
        Assert.Contains(Strings.Get("ReportFooterWithNames"), one);

        var none = ShareReport.Build(input, new ReportOptions());
        Assert.DoesNotContain("Photo Editor", none);
        Assert.DoesNotContain("Video Encoder", none);
        Assert.Contains(Strings.Get("ReportFooterNoNames"), none);

        // A name that was never offered cannot be smuggled in through the selection.
        var foreign = ShareReport.Build(input, new ReportOptions(SelectedNames: ["Example Secret Tool"]));
        Assert.DoesNotContain("Secret Tool", foreign);
    }

    [Fact]
    public void The_results_screen_lists_each_suspected_name_unticked_and_the_preview_follows_the_ticks()
    {
        var results = new ResultsViewModel(Services(FixtureScenario.OneFinding));
        results.Refresh();
        Assert.NotEmpty(results.NameChoices);
        Assert.All(results.NameChoices, c => { Assert.False(c.IsSelected); Assert.DoesNotContain(c.Name, results.ReportText); });
        var first = results.NameChoices[0];
        first.IsSelected = true;
        Assert.Contains(first.Name, results.ReportText);
        foreach (var other in results.NameChoices.Skip(1)) Assert.DoesNotContain(other.Name, results.ReportText);
        results.Refresh(); // e.g. a Simple/Advanced switch: the user's tick is kept, nothing else becomes ticked
        Assert.Equal([first.Name], results.NameChoices.Where(c => c.IsSelected).Select(c => c.Name));
        first.IsSelected = false;
        Assert.DoesNotContain(first.Name, results.ReportText);
    }

    [Fact]
    public void The_report_labels_measured_estimated_and_counted_values_and_gives_the_scan_date_only()
    {
        var services = Services(FixtureScenario.OneFinding);
        var home = services.Data.LoadHome();
        var text = ShareReport.Build(new ReportInput(home.LastScanUtc, home.Metrics, services.Data.LoadResults().Rows, []), new ReportOptions());
        Assert.Contains("[" + Strings.Get("ChipMeasured") + "]", text);
        Assert.Contains("[" + Strings.Get("ChipCounted") + "]", text);
        Assert.DoesNotContain(":", string.Join("", text.Split('\n').First(l => l.StartsWith(Strings.Get("ReportDateFormat")[..4])).Skip(Strings.Get("ReportDateFormat").Length - 4))); // no clock time
    }

    [Fact]
    public void No_uncalibrated_score_reaches_the_report_or_the_startup_finding()
    {
        var results = new ResultsViewModel(Services(FixtureScenario.OneFinding));
        results.Refresh();
        Assert.DoesNotContain("out of 100", results.ReportText);
        Assert.DoesNotContain("score", results.ReportText, StringComparison.OrdinalIgnoreCase);
        foreach (var culture in new[] { ShellFx.En, ShellFx.Fa })
        {
            System.Globalization.CultureInfo.CurrentUICulture = culture;
            Assert.DoesNotContain("{1}", Strings.Get("FT_boot_slow_B"));
        }
    }

    [Fact]
    public void A_report_made_from_fixture_data_says_so_in_its_first_line_and_a_real_one_does_not()
    {
        foreach (var culture in new[] { ShellFx.En, ShellFx.Fa })
        {
            var results = new ResultsViewModel(Services(FixtureScenario.OneFinding, culture));
            results.Refresh();
            Assert.StartsWith(Strings.Get("ReportIllustrative"), results.ReportText);
        }
        var home = new FixtureAppData(FixtureScenario.OneFinding).LoadHome();
        var real = ShareReport.Build(new ReportInput(home.LastScanUtc, home.Metrics, [], [], Illustrative: false), new ReportOptions());
        Assert.DoesNotContain(Strings.Get("ReportIllustrative"), real);
    }

    [Fact]
    public void Results_put_a_regression_first_with_a_batch_undo_and_never_overstate_a_preliminary_result()
    {
        var results = new ResultsViewModel(Services(FixtureScenario.OneFinding));
        results.Refresh();
        Assert.True(results.HasRegression);
        Assert.Equal(Strings.Get("ChipRegressed"), results.Regressions[0].Outcome.Text);
        Assert.True(results.OpenHistoryCommand.CanExecute(null));
        // The startup-items comparison has too little data on one side: it must say Preliminary / limited, not Confirmed.
        var startup = results.Others.Single(c => c.Metric == Strings.Get("TileStartup"));
        Assert.NotEqual(Strings.Get("ChipConfirmed"), startup.Confidence.Text);

        var empty = new ResultsViewModel(Services(FixtureScenario.Healthy));
        empty.Refresh();
        Assert.True(empty.NothingApplied);
        Assert.Empty(empty.Others);
    }

    // ---------------------------------------------------------------- live, changes, settings

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public async Task Live_check_labels_every_statement_as_measured_or_estimated_and_lists_what_it_could_not_measure(string culture)
    {
        var live = new LiveViewModel(Services(FixtureScenario.OneFinding, CultureInfo.GetCultureInfo(culture)));
        await live.RunAsync();
        Assert.True(live.HasResult);
        Assert.Contains(live.Statements, s => s.Evidence.Text == Strings.Get("ChipEstimated"));
        Assert.Contains(live.Statements, s => s.Evidence.Text == Strings.Get("ChipMeasured"));
        Assert.All(live.Statements, s => { Assert.DoesNotContain("{", s.Text); Assert.False(string.IsNullOrWhiteSpace(s.Text)); });
        Assert.NotEmpty(live.NotMeasured);
        Assert.False(live.Running);
        if (culture == "fa-IR") Assert.DoesNotContain(live.Statements, s => s.Text.StartsWith("Disk at")); // the Persian sentence, not the English fallback
    }

    [Fact]
    public async Task Live_check_hides_not_measured_yet_when_no_measurements_are_missing_and_shows_it_otherwise()
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx.En;
        IReadOnlyList<string> missing = [];
        var data = new CustomLiveData(() => new LiveModel(
            new LiveExplanation([new LiveStatement("live.healthy", EvidenceBasis.Measured, EvidenceLabel.Confirmed, FindingSeverity.Info, "Nothing unusual.")], missing),
            DateTimeOffset.UtcNow, TimeSpan.FromSeconds(10), Simulated: false));
        var liveComplete = new LiveViewModel(new AppServices(new AppSettings(), data, new Revifox.App.Engine.IpcEngineClient(_ => throw new IOException("no engine"))));

        await liveComplete.RunAsync();
        Assert.True(liveComplete.HasResult);
        Assert.Empty(liveComplete.NotMeasured);
        Assert.False(liveComplete.HasNotMeasured);

        WpfHost.Invoke(() =>
        {
            DesignTheme.Install(ThemeVariant.Light);
            ScreenResources.Install();
            var window = new System.Windows.Window { Content = new LiveView { DataContext = liveComplete } };
            var texts = ShellFx.Texts(ShellFx.Layout(window, 960, 700));
            Assert.DoesNotContain(texts, t => t == Strings.Get("SectionGaps"));
        });

        missing = ["processes"];
        var livePartial = new LiveViewModel(new AppServices(new AppSettings(), data, new Revifox.App.Engine.IpcEngineClient(_ => throw new IOException("no engine"))));
        await livePartial.RunAsync();
        Assert.True(livePartial.HasNotMeasured);

        WpfHost.Invoke(() =>
        {
            DesignTheme.Install(ThemeVariant.Light);
            ScreenResources.Install();
            var window = new System.Windows.Window { Content = new LiveView { DataContext = livePartial } };
            var texts = ShellFx.Texts(ShellFx.Layout(window, 960, 700));
            Assert.Contains(texts, t => t == Strings.Get("SectionGaps"));
        });
    }

    private sealed class CustomLiveData(Func<LiveModel> runLive) : IAppData
    {
        private readonly FixtureAppData _inner = new(FixtureScenario.Healthy);
        public DataSource Source => DataSource.Live;
        public HomeModel LoadHome() => _inner.LoadHome();
        public Task<ScanOutcome> ScanAsync(IProgress<string>? progress, CancellationToken ct) => _inner.ScanAsync(progress, ct);
        public FindingsModel LoadFindings() => _inner.LoadFindings();
        public bool SetKeptAsIs(string findingId, bool kept) => false;
        public ReviewModel LoadReview() => _inner.LoadReview();
        public ResultsModel LoadResults() => _inner.LoadResults();
        public Revifox.App.Timeline.TimelineScreen LoadTimeline() => _inner.LoadTimeline();
        public Task<LiveModel> RunLiveAsync(CancellationToken ct) => Task.FromResult(runLive());
        public SettingsFacts LoadSettingsFacts() => _inner.LoadSettingsFacts();
    }

    [Fact]
    public async Task Changes_and_undo_follow_spec_19_conflict_keeps_the_current_value_and_restore_anyway_is_advanced_only()
    {
        foreach (var advanced in new[] { false, true })
        {
            var changes = new ChangesViewModel(Services(FixtureScenario.OneFinding, mode: advanced ? UiMode.Advanced : UiMode.Simple));
            await changes.LoadAsync();
            Assert.Equal(2, changes.Rows.Count);
            var ok = changes.Rows[0];
            await changes.UndoAsync(ok.ChangeId, false);
            Assert.Equal(BannerKind.Positive, changes.Banner!.Kind);
            var conflicting = changes.Rows[1];
            await changes.UndoAsync(conflicting.ChangeId, false);
            Assert.True(changes.HasConflict);
            Assert.Equal(advanced, changes.Conflict!.CanRestoreAnyway);
            Assert.Equal(advanced, changes.RestoreAnywayCommand.CanExecute(null));
            // Default is to keep the current value.
            changes.KeepCurrentCommand.Execute(null);
            Assert.False(changes.HasConflict);
        }
    }

    [Fact]
    public async Task An_interrupted_batch_is_explained_in_plain_words()
    {
        var engine = new Revifox.App.Engine.SimulatedEngineClient([], [new Revifox.App.Engine.ChangeRecord("b:0", "x", WireChangeState.Applying, "")], new Dictionary<string, Revifox.App.Engine.UndoOutcome>());
        var vm = new ChangesViewModel(new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy), engine));
        await vm.LoadAsync();
        Assert.Equal(Strings.Get("InterruptedBatch"), vm.Banner!.Message);
    }

    [Fact]
    public void Settings_are_saved_as_plain_preferences_and_a_broken_file_falls_back_to_defaults()
    {
        var path = Path.Combine(Path.GetTempPath(), "revifox-settings-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new SettingsStore(path);
            Assert.Equal(UiMode.Simple, store.Load().Mode); // missing file
            Assert.True(store.Save(new AppSettings { Mode = UiMode.Advanced, Theme = ThemeChoice.Dark, Language = "fa" }));
            var loaded = store.Load();
            Assert.Equal((UiMode.Advanced, ThemeChoice.Dark, "fa"), (loaded.Mode, loaded.Theme, loaded.Language));
            Assert.True(loaded.Culture.TextInfo.IsRightToLeft);
            var text = File.ReadAllText(path);
            Assert.DoesNotContain(Environment.UserName, text, StringComparison.OrdinalIgnoreCase);
            File.WriteAllText(path, "{ not json");
            Assert.Equal(UiMode.Simple, store.Load().Mode);
            Assert.Equal("en", new AppSettings { Language = "de" }.Language); // unknown languages normalise to English
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Settings_facts_say_the_fix_list_is_included_not_that_none_is_installed()
    {
        // The database does not exist: only the catalog that ships beside the app (here the repository's) is looked at.
        var missing = Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N") + ".db");
        Assert.Equal("CatalogIncluded", new LiveAppData(missing).LoadSettingsFacts().CatalogStatusKey);
    }

    [Fact]
    public void Settings_screen_states_telemetry_is_off_and_History_exposes_revert_all_when_not_diagnosis_only()
    {
        var settings = new SettingsViewModel(Services(FixtureScenario.OneFinding, mode: UiMode.Advanced));
        settings.Refresh();
        Assert.True(new ChangesViewModel(Services(FixtureScenario.OneFinding)).Revert.CanRevertAll);
        Assert.NotEmpty(settings.Facts);
        Assert.NotEmpty(settings.Trust);
        settings.LangFa = true;
        Assert.Equal("fa", settings.Settings.Language);
        settings.ThemeDark = true;
        Assert.Equal(ThemeChoice.Dark, settings.Settings.Theme);
    }
}
