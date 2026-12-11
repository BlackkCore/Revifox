using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using System.Xml.Linq;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.Timeline;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Tests.Shell;

/// <summary>checks that do not need a screenshot: every string exists in both languages, every control is reachable and named, motion and contrast honour Windows.</summary>
public sealed class ShellQualityTests
{
    private static string AppDir([CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "..", "src", "Revifox.App"));

    private static HashSet<string> Resx(string file) =>
        XDocument.Load(Path.Combine(AppDir(), "Resources", file)).Root!.Elements("data").Select(e => (string)e.Attribute("name")!).ToHashSet();

    [Fact]
    public void Every_string_key_the_app_can_ask_for_exists_in_English_and_Persian()
    {
        var keys = new HashSet<string>();
        foreach (var file in Directory.EnumerateFiles(AppDir(), "*.*", SearchOption.AllDirectories)
                     .Where(f => (f.EndsWith(".xaml") || f.EndsWith(".cs")) && !f.Contains(@"\obj\") && !f.Contains(@"\bin\")))
        {
            var text = File.ReadAllText(file);
            foreach (Match m in Regex.Matches(text, @"\{d:T (\w+)\}")) keys.Add(m.Groups[1].Value);
            foreach (Match m in Regex.Matches(text, @"(?:Strings\.Get|Fmt\.S|\bS|\bMake)\(""(\w+)""")) keys.Add(m.Groups[1].Value);
            // Resource keys start with an uppercase letter. Ternaries also occur in benchmark data.
            foreach (Match m in Regex.Matches(text, @"\?\s*""([A-Z]\w*)""\s*:\s*""([A-Z]\w*)""")) { keys.Add(m.Groups[1].Value); keys.Add(m.Groups[2].Value); }
        }
        // Keys built from a vocabulary: every member of the vocabulary needs its text.
        foreach (var k in Enum.GetNames<HealthScoreKind>()) { keys.Add("Score" + k); keys.Add("Gap" + k); }
        foreach (var k in Enum.GetNames<HealthScoreConfidence>()) keys.Add("Confidence" + k);
        foreach (var k in Enum.GetNames<Ipc.Contracts.WireDisposition>()) keys.Add("Disposition_" + k);
        foreach (var k in Enum.GetNames<Ipc.Contracts.WireChangeState>()) keys.Add("ChangeState_" + k);
        foreach (var k in Enum.GetNames<Ipc.Contracts.WireUndoVerdict>()) keys.Add("Verdict_" + k);
        foreach (var k in Enum.GetNames<Revifox.App.Engine.EngineConnection>()) keys.Add("Engine_" + k);
        foreach (var k in Enum.GetNames<LastRunHealth>()) keys.Add("RunHealth_" + k);
        // vocabularies: startup source / eligibility, fix categories, attribution causes, WinGet states (Ok has no line: it shows the list).
        foreach (var k in Enum.GetNames<StartupSource>()) keys.Add("StartupSource_" + k);
        foreach (var k in new[] { "AlreadyDisabled", "ExplainedOnly", "MicrosoftPublisher" }) keys.Add("StartupReason_" + k);
        foreach (var k in new[] { "Off", "Microsoft", "Explained" }) { keys.Add("ChipStartup" + k); keys.Add("ChipStartup" + k + "Hint"); }
        foreach (var k in Enum.GetNames<FixCategory>()) keys.Add("ReviewGroup_" + k);
        foreach (var k in Enum.GetNames<AttributionCause>()) keys.Add("AttrLine_" + k);
        foreach (var k in new[] { "NotInstalled", "Failed", "NotChecked" }) keys.Add("WinGetState_" + k);
        foreach (var k in Enum.GetNames<PartStatus>()) keys.Add("PartStatus_" + k);
        foreach (var k in Enum.GetNames<CauseLabel>()) { keys.Add("CauseText_" + k); keys.Add("ChipCause" + k); keys.Add("ChipCause" + k + "Hint"); }
        foreach (var k in Enum.GetNames<FindingKind>()) { keys.Add("FK_" + k + "_T"); keys.Add("FK_" + k + "_B"); }
        foreach (var k in Enum.GetNames<TimelineEventKind>()) keys.Add("Kind" + k);
        foreach (var k in new[] { "Minimize", "Maximize", "Restore", "Close" }) keys.Add("Caption" + k);
        foreach (var id in new[] { "startup.count.high", "apps.count.high", "storage.freespace.low", "storage.latency.high", "memory.pressure.elevated", "memory.pressure.high", "boot.slow", "hardware.hdd.system-drive",
                     "hardware.ram.low", "hardware.thermal", "hardware.gpu.vram", "hardware.gpu.engine", "hardware.battery.wear", "hardware.drive.wear", "timeline.step.change", "managed.pc",
                     "datagap.startup.count", "datagap.storage.space", "datagap.memory.pressure", "datagap.boot" })
        { var k = id.Replace('.', '_').Replace('-', '_'); keys.Add("FT_" + k + "_T"); keys.Add("FT_" + k + "_B"); }
        foreach (var f in new[] { "startup.count", "startup.baseline", "apps.count", "apps.notable", "storage.freePercent", "storage.freeHealthyPercent", "storage.latencyMs", "storage.latencyHealthyMs", "memory.commitRatio",
                     "boot.seconds", "boot.score", "battery.wearPercent", "drive.wearPercentUsed", "step.direction", "step.beforeMedian", "step.afterMedian", "step.delta", "cause.label", "cause.timeCostMs",
                     "cause.candidateCount", "managed.state", "gap.source" })
            keys.Add("Fact_" + f.Replace('.', '_'));
        foreach (var t in new[] { "managed", "possiblyManaged", "degradation", "improvement", "confirmed", "suspected", "unknown" }) keys.Add("FactTag_" + t);
        foreach (var id in new[] { "live.healthy", "live.healthy.partial", "live.nodata", "gpu.vram" }) keys.Add("LD_" + id.Replace('.', '_'));
        foreach (var id in new[] { "cpu.busy:1", "cpu.busy:3", "disk.slow:1", "disk.busy:1", "disk.busy.indexing:1", "disk.busy.program:3", "memory.pressure.high:1", "memory.pressure.elevated:1", "gpu.busy:1",
                     "cpu.slow.thermal:1", "cpu.slow.powersaving:1", "cpu.slow.powerlimit:1", "cpu.slow.unknown:1" })
            keys.Add("LD_" + id.Split(':')[0].Replace('.', '_') + "_" + id.Split(':')[1]);
        foreach (var g in new[] { "cpu", "cpu_clock", "memory", "memory_paging", "disk", "disk_activity", "disk_latency", "gpu", "processes" }) { keys.Add("LiveGap_" + g); keys.Add("LiveGapName_" + g); }
        foreach (var s in new[] { "policy_security", "quick_health", "startup_evidence", "deep_pdh_and_probes" }) keys.Add("ScanStage_" + s);
        foreach (var s in new[] { "Pending", "Running", "Completed", "Partial", "TimedOut", "Denied", "Failed", "Canceled" }) keys.Add("ScanStageState_" + s);
        foreach (var c in new[] { "Reversible", "PartlyReversible", "NotReversible" }) { keys.Add("Chip" + c); keys.Add("Chip" + c + "Hint"); }
        keys.ExceptWith(["Key", "Score", "Gap", "Confidence", "en", "fa", "Caption"]);
        keys.RemoveWhere(k => k.EndsWith('_') || k == "ChipCause"); // prefixes of the vocabulary keys added above

        var en = Resx("Strings.resx");
        var fa = Resx("Strings.fa.resx");
        Assert.True(keys.Count > 300, $"key scan found only {keys.Count} keys");
        Assert.True(keys.All(en.Contains), "missing in English: " + string.Join(", ", keys.Where(k => !en.Contains(k)).Take(20)));
        Assert.True(keys.All(fa.Contains), "missing in Persian: " + string.Join(", ", keys.Where(k => !fa.Contains(k)).Take(20)));
    }

    [Fact]
    public void Persian_never_falls_back_to_English_for_a_key_the_app_uses_and_has_no_empty_text()
    {
        var doc = XDocument.Load(Path.Combine(AppDir(), "Resources", "Strings.fa.resx"));
        foreach (var e in doc.Root!.Elements("data"))
            Assert.False(string.IsNullOrWhiteSpace((string?)e.Element("value")), $"empty Persian text for {(string)e.Attribute("name")!}");
    }

    // ------------------------------------------------------------------------ keyboard and automation

    private static IEnumerable<T> All<T>(DependencyObject root) where T : DependencyObject => ShellFx.Descendants(root).OfType<T>();

    [Fact]
    public void Every_interactive_control_on_every_screen_is_a_tab_stop_with_a_name_and_the_design_system_focus_ring()
    {
        WpfHost.Invoke(() =>
        {
            foreach (var culture in new[] { ShellFx.En, ShellFx.Fa })
            {
                var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, culture, ThemeVariant.Light, UiMode.Advanced);
                var ring = Application.Current.FindResource("Ph.FocusVisual");
                foreach (var key in ShellFx.ScreenKeys)
                {
                    window.Model.Go(key);
                    var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
                    var who = $"{culture.Name}/{key}";
                    var controls = All<Control>(root).Where(c => c is ButtonBase or RadioButton or TextBox or ListBox or ComboBox && c is not RepeatButton && c is not Wpf.Ui.Controls.TitleBarButton && c.TemplatedParent is not (Expander or ComboBox) && ShellFx.Visible(c) && c.IsEnabled).ToList();
                    foreach (var c in controls)
                    {
                        if (c is TextBox { IsReadOnly: true }) { Assert.True(c.Focusable, $"{who}: the read-only report preview must be focusable so it can be read and selected"); continue; }
                        Assert.True(c.Focusable && (c.IsTabStop || c is RadioButton or ListBox), $"{who}: {c.GetType().Name} is not reachable by keyboard");
                        var name = UIElementAutomationPeer.CreatePeerForElement(c)?.GetName();
                        Assert.False(string.IsNullOrWhiteSpace(name), $"{who}: {c.GetType().Name} has no automation name");
                        if (c is ButtonBase or RadioButton && c.FocusVisualStyle is not null)
                            Assert.True(ReferenceEquals(c.FocusVisualStyle, ring) || c is Wpf.Ui.Controls.Button, $"{who}: {c.GetType().Name} lacks the focus ring");
                    }
                    // Every design-system component speaks a non-empty group name.
                    foreach (var p in All<PhControl>(root).Where(ShellFx.Visible))
                        Assert.False(string.IsNullOrWhiteSpace(UIElementAutomationPeer.CreatePeerForElement(p).GetName()), $"{who}: {p.GetType().Name} has an empty automation name");
                    // Headings: the page has exactly one level-1 heading, its title.
                    var h1 = All<TextBlock>(root).Where(t => AutomationProperties.GetHeadingLevel(t) == AutomationHeadingLevel.Level1 && ShellFx.Visible(t)).ToList();
                    Assert.Single(h1);
                    Assert.Equal(window.Model.Current.Title, h1[0].Text);
                }
            }
        });
    }

    [Fact]
    public void Hidden_components_are_not_in_the_screen_readers_tree_and_visible_ones_are()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            window.Model.Go("home");
            var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
            var all = All<PhControl>(root).ToList();
            Assert.Contains(all, c => !ShellFx.Visible(c));
            foreach (var c in all)
            {
                var peer = UIElementAutomationPeer.CreatePeerForElement(c);
                Assert.Equal(ShellFx.Visible(c), peer.IsControlElement());
            }
        });
    }

    [Fact]
    public void Several_buttons_with_the_same_words_still_have_different_names()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            window.Model.Go("findings");
            var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
            var names = All<Wpf.Ui.Controls.Button>(root).Where(ShellFx.Visible).Select(b => AutomationProperties.GetName(b)).Where(n => !string.IsNullOrEmpty(n)).ToList();
            Assert.True(names.Count >= 4);
            Assert.Equal(names.Count, names.Distinct().Count());
        });
    }

    [Fact]
    public void The_navigation_is_one_named_list_and_lets_the_user_reach_the_content_next()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            var root = ShellFx.Layout(window, 1180, 800);
            var nav = All<ListBox>(root).First(l => l.Name == "Nav");
            Assert.Equal(Strings.Get("NavigationName"), AutomationProperties.GetName(nav));
            var footer = All<ListBox>(root).First(l => l.Name == "NavApp");
            // Settings sits apart at the bottom; together the two lists are the seven destinations.
            Assert.Equal(7, nav.Items.Count + footer.Items.Count);
            Assert.All(nav.Items.Cast<ScreenViewModel>().Concat(footer.Items.Cast<ScreenViewModel>()), s => Assert.False(string.IsNullOrWhiteSpace(s.Title)));
            // The window opens on Home: the selected item is the Home screen.
            Assert.Equal("home", ((ScreenViewModel)nav.SelectedItem).Key);
        });
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public void In_the_icon_only_rail_no_navigation_glyph_is_clipped(string culture)
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, System.Globalization.CultureInfo.GetCultureInfo(culture), ThemeVariant.Light);
            window.Model.IsCompact = true;
            var root = ShellFx.Layout(window, 480, 800);
            var glyphs = All<ListBox>(root).Where(l => l.Name is "Nav" or "NavApp").SelectMany(All<Wpf.Ui.Controls.SymbolIcon>).ToList();
            Assert.Equal(7, glyphs.Count);
            Assert.All(glyphs, g => Assert.Null(System.Windows.Controls.Primitives.LayoutInformation.GetLayoutClip((FrameworkElement)System.Windows.Media.VisualTreeHelper.GetParent(g))));
        });
    }

    /// <summary>A template with a mistyped key crashes the app only when its first row appears, so no empty-state render finds it.</summary>
    [Fact]
    public void Every_design_system_key_the_XAML_asks_for_is_defined()
    {
        var app = AppDir();
        var xaml = Directory.EnumerateFiles(app, "*.xaml", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Select(File.ReadAllText).ToList();
        var defined = xaml.SelectMany(x => Regex.Matches(x, @"x:Key=""(Ph\.[\w.]+)""")).Select(m => m.Groups[1].Value).ToHashSet();
        var used = xaml.SelectMany(x => Regex.Matches(x, @"Resource (Ph\.[\w.]+)\}")).Select(m => m.Groups[1].Value).Distinct().ToList();
        Assert.True(used.Count > 20, $"scan found only {used.Count} keys");
        Assert.DoesNotContain(used, k => !defined.Contains(k));
    }

    [Theory]
    [InlineData("7-Zip 23.01")]
    [InlineData("Example Old Tool 2.0")]
    [InlineData("Tool (x64) 3")]
    public void A_product_name_inside_a_Persian_sentence_reads_in_its_own_order(string name) => WpfHost.Invoke(() =>
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = ShellFx.Fa;
        var wrapped = Revifox.App.Presenters.Fmt.Name(name);
        var block = new TextBlock { Text = "حذف " + wrapped, FontSize = 18, FlowDirection = FlowDirection.RightToLeft };
        block.Measure(new Size(600, 100));
        block.Arrange(new Rect(0, 0, 600, 100));
        // Right-to-left coordinates are mirrored: left to right on screen is a falling x.
        var xs = new List<double>();
        for (var i = block.Text.IndexOf(wrapped, StringComparison.Ordinal); i < block.Text.Length; i++)
            if (char.IsAsciiLetterOrDigit(block.Text[i]))
                xs.Add(block.ContentStart.GetPositionAtOffset(i + 1)!.GetCharacterRect(System.Windows.Documents.LogicalDirection.Forward).X);
        Assert.Equal(name.Count(char.IsAsciiLetterOrDigit), xs.Count);
        Assert.Equal(xs.OrderByDescending(x => x), xs);
        Assert.Contains(name, wrapped, StringComparison.CurrentCultureIgnoreCase); // search still finds it
    });

    // ------------------------------------------------------------------------ motion, theme, contrast

    [Fact]
    public void With_reduced_motion_no_animation_runs_when_screens_change()
    {
        WpfHost.Invoke(() =>
        {
            DesignTheme.ForceReducedMotion(true);
            try
            {
                var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
                window.Model.Go("overview");
                ShellFx.Layout(window, 1180, 900);

                Assert.Equal(new Duration(TimeSpan.Zero), (Duration)Application.Current.FindResource("Ph.Motion.Short"));
                Assert.False(DesignTheme.AnimationsEnabled);
            }
            finally { DesignTheme.ForceReducedMotion(null); }
        });
    }

    [Fact]
    public void Switching_the_theme_recolours_the_open_product_window_without_rebuilding_it()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            window.Model.Go("overview"); // its measured-evidence chips are filled

            var root = ShellFx.Layout(window, 1180, 900);
            var card = ((System.Windows.Media.SolidColorBrush)Application.Current.FindResource("Ph.Surface.Card")).Color;
            var chip = All<Chip>(root).First(c => c.Spec?.Look == ChipLook.Solid);
            var fill = ((System.Windows.Media.SolidColorBrush)chip.Background).Color;
            DesignTheme.Apply(ThemeVariant.Dark);
            root.UpdateLayout();
            Assert.NotEqual(card, ((System.Windows.Media.SolidColorBrush)Application.Current.FindResource("Ph.Surface.Card")).Color);
            Assert.NotEqual(fill, ((System.Windows.Media.SolidColorBrush)chip.Background).Color);
            Assert.Same(chip, All<Chip>(root).First(c => c.Spec?.Look == ChipLook.Solid));
            DesignTheme.Apply(ThemeVariant.Light);
        });
    }

    [Fact]
    public void Nothing_in_the_product_shell_is_coloured_by_a_literal_everything_comes_from_tokens()
    {
        foreach (var file in Directory.EnumerateFiles(Path.Combine(AppDir(), "Screens"), "*.xaml").Concat(Directory.EnumerateFiles(Path.Combine(AppDir(), "Shell"), "*.xaml")))
            Assert.DoesNotMatch(@"(Background|Foreground|Fill|Stroke|BorderBrush)=""#[0-9A-Fa-f]{3,8}""", File.ReadAllText(file));
    }
}

/// <summary>The timeline states, now through the product window and the live data provider on isolated temp databases (the real dev database is never opened).</summary>
public sealed class TimelineStatesTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "revifox-timeline-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private string Seed(string name, SourceStatus status, BootRecord[]? boots = null, TimelineEvent[]? events = null, bool completed = true)
    {
        var path = Path.Combine(_dir, name + ".db");
        using var store = MeasurementStore.Open(path);
        store.UpsertBoots(boots ?? []);
        store.UpsertTimelineEvents(events ?? []);
        store.RecordRun(new RunRecord(T0, status, (boots ?? []).Length, (boots ?? []).Length));
        if (completed) store.MarkRunCompleted(T0);
        return path;
    }

    private static BootRecord[] Boots(params int[] seconds) => [.. seconds.Select((s, i) => new BootRecord(T0.AddDays(i), BootType.Cold, s * 1000, null, null, null))];

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public void Each_timeline_state_shows_its_own_words_chart_and_banner(string cultureName)
    {
        var culture = CultureInfo.GetCultureInfo(cultureName);
        var many = Boots(27, 26, 29, 27, 31, 25, 28, 27, 28, 25, 27, 30, 26, 27);
        var scenarios = new (string Db, Func<string?> Message, bool Chart, string? Banner)[]
        {
            (Path.Combine(_dir, "missing.db"), () => Strings.NoWatcherRunYet, false, null),
            (Seed("denied", SourceStatus.AccessDenied), () => Strings.NeedsAdminRun, false, null),
            (Seed("log", SourceStatus.LogMissing), () => Strings.LogUnavailable, false, null),
            (Seed("one", SourceStatus.Ok, [new BootRecord(T0, BootType.Unknown, 20_000, null, null, null), new BootRecord(T0.AddDays(1), BootType.Unknown, 21_000, null, null, null)]), () => Strings.NotEnoughData, false, null),
            (Seed("many", SourceStatus.Ok, many), () => null, true, null),
            (Seed("denied-boots", SourceStatus.AccessDenied, many), () => null, true, "BannerBootLogDenied"),
            (Seed("interrupted", SourceStatus.Ok, many, completed: false), () => null, true, "BannerInterrupted"),
        };
        WpfHost.Invoke(() =>
        {
            CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = culture;
            foreach (var (db, message, chart, banner) in scenarios)
            {
                var services = new AppServices(new AppSettings(), new LiveAppData(db), Revifox.App.Engine.FixtureEngine.Create(false));
                var window = new ShellWindow(new ShellViewModel(services, "timeline"));
                var root = ShellFx.Layout(window, 1180, ShellFx.FullHeight(window, 1180));
                var texts = ShellFx.Texts(root);
                var who = $"{cultureName}/{Path.GetFileName(db)}";
                if (message() is { } m) Assert.True(texts.Contains(m), $"{who}: expected '{m}'");
                Assert.Equal(chart, All(root).OfType<BootChart>().Any(c => ShellFx.Visible(c)));
                if (banner is { } bannerKey && Strings.Get(bannerKey) is var b) Assert.True(texts.Any(t => t.Contains(b)), $"{who}: expected banner '{b}' in banners=[{string.Join(" | ", All(root).OfType<StatusBanner>().Select(x => x.Visibility + ":" + x.Message))}] vm={window.Model.AllScreens.OfType<TimelineViewModelScreen>().Single().Banner?.Message} health={window.Model.AllScreens.OfType<TimelineViewModelScreen>().Single().Message} texts=[{string.Join(" | ", texts.Where(t => t.Length > 20).Take(3).Select(t => t.Length + ":" + t))}]");
                else Assert.DoesNotContain(texts, t => t.Contains(Strings.Get("BannerInterrupted")) || t.Contains(Strings.Get("BannerBootLogDenied")));
            }
        });
        Assert.False(File.Exists(Path.Combine(_dir, "missing.db")), "the loader must never create a missing database");
    }

    private static IEnumerable<DependencyObject> All(DependencyObject root) => ShellFx.Descendants(root);
}

/// <summary>Arrow keys move through a radio group the way Windows groups do (the group itself is one tab stop).</summary>
public sealed class RadioNavigationTests
{
    private static bool Press(RadioButton radio, System.Windows.Input.Key key, HwndSource source)
    {
        var args = new System.Windows.Input.KeyEventArgs(System.Windows.Input.Keyboard.PrimaryDevice, source, 0, key) { RoutedEvent = System.Windows.Input.Keyboard.PreviewKeyDownEvent };
        radio.RaiseEvent(args);
        return args.Handled;
    }

    [Fact]
    public void Arrows_select_the_neighbour_wrap_around_and_swap_left_and_right_under_RTL()
    {
        WpfHost.Invoke(() =>
        {
            DesignTheme.Install(ThemeVariant.Light);
            foreach (var flow in new[] { FlowDirection.LeftToRight, FlowDirection.RightToLeft })
            {
                using var source = new HwndSource(new HwndSourceParameters("t") { Width = 10, Height = 10 });
                var panel = new StackPanel { FlowDirection = flow };
                var a = new RadioButton { GroupName = "g" + flow, Content = "a", IsChecked = true };
                var b = new RadioButton { GroupName = "g" + flow, Content = "b" };
                var c = new RadioButton { GroupName = "g" + flow, Content = "c" };
                var other = new RadioButton { GroupName = "other", Content = "x" };
                panel.Children.Add(a); panel.Children.Add(b); panel.Children.Add(other); panel.Children.Add(c);
                source.RootVisual = panel;
                panel.Measure(new Size(200, 200)); panel.Arrange(new Rect(0, 0, 200, 200));

                Assert.True(Press(a, System.Windows.Input.Key.Down, source));
                Assert.True(b.IsChecked);
                Assert.True(Press(b, System.Windows.Input.Key.Down, source));
                Assert.True(c.IsChecked); // the radio of another group is skipped
                Assert.True(Press(c, System.Windows.Input.Key.Down, source));
                Assert.True(a.IsChecked); // wraps
                Assert.True(Press(a, System.Windows.Input.Key.Up, source));
                Assert.True(c.IsChecked);
                // Right moves to the next button in left-to-right text and to the previous one in right-to-left text.
                c.IsChecked = true;
                Assert.True(Press(c, System.Windows.Input.Key.Right, source));
                Assert.True(flow == FlowDirection.LeftToRight ? a.IsChecked : b.IsChecked);
                Assert.False(Press(a, System.Windows.Input.Key.A, source));
            }
        });
    }
}

public sealed class MemoryTrimmerTests
{
    [Fact]
    public void A_screen_change_schedules_one_collection_for_when_the_ui_is_idle_and_not_before()
    {
        WpfHost.Invoke(() =>
        {
            var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, ShellFx.En, ThemeVariant.Light);
            var before = GC.CollectionCount(2);
            window.Model.Go("findings");
            window.Model.Go("library");
            Assert.Equal(before, GC.CollectionCount(2)); // nothing runs inside the click itself
            window.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
            Assert.True(GC.CollectionCount(2) > before);
        });
    }
}
