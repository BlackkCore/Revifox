using Revifox.App.Design;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Globalization;
using System.IO;
using Revifox.App.Data;
using Revifox.App.Engine;
using Revifox.App.Resources;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.Catalog;
using Revifox.CatalogView;

namespace Revifox.App.Tests.Shell;

/// <summary>The Library: every admitted catalog entry has its own way in, and picking changes nothing until Home.</summary>
public sealed class LibraryTests
{
    private static LibraryViewModel Live(string culture = "en-US")
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(culture);
        var missing = Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N") + ".db");
        var library = new LibraryViewModel(new AppServices(new AppSettings(), new LiveAppData(missing), new IpcEngineClient(_ => throw new IOException("no engine"))));
        library.Refresh();
        return library;
    }

    private static LibraryViewModel Sample(out AppServices services)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
        services = new AppServices(new AppSettings(), new FixtureAppData(FixtureScenario.Healthy, (_, _) => Task.CompletedTask), Revifox.App.Engine.FixtureEngine.Create(false));
        var library = new LibraryViewModel(services);
        library.Refresh();
        return library;
    }

    private static List<CatalogEntry> ShippedEntries()
    {
        var directory = ShippedCatalog.Locate(AppContext.BaseDirectory)!;
        return [.. Directory.EnumerateFiles(directory, "*.json").SelectMany(f => CatalogJson.Deserialize(File.ReadAllText(f)).Entries)];
    }

    [Theory]
    [InlineData("en-US", "Choose a game…")]
    [InlineData("fa-IR", "انتخاب بازی…")]
    public void The_two_game_graphics_entries_are_rows_with_a_file_picker_and_are_never_ticked_like_the_others(string culture, string button)
    {
        var library = Live(culture);
        var games = library.Items.Where(i => i.EntryId.StartsWith("run-selected-game-on-", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, games.Count);
        Assert.All(games, g =>
        {
            Assert.True(g.HasOpen);
            Assert.Equal(button, g.OpenText);
            Assert.False(g.IsSelectable);   // a path is needed first, so there is nothing to tick
            Assert.Null(g.Startup);
            Assert.Equal(LibraryCategory.Gaming, g.Category);
        });
        Assert.Contains(library.Routes, r => r.EntryId == "run-selected-game-on-high-performance-gpu");
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public void An_open_row_shows_its_Protect_box_and_a_protected_row_says_so(string culture) => WpfHost.Invoke(() =>
    {
        var (window, _) = ShellFx.Build(FixtureScenario.OneFinding, CultureInfo.GetCultureInfo(culture), ThemeVariant.Light, UiMode.Simple, "library");
        var library = window.Model.Screens.OfType<LibraryViewModel>().Single();
        var item = library.Items.First(i => i.CanProtect && i.IsSelectable);
        item.IsOpen = true;
        item.IsProtected = true;
        var root = ShellFx.Layout(window, 1180, 900);
        var box = Assert.Single(ShellFx.Descendants(root).OfType<CheckBox>(), c => AutomationProperties.GetName(c) == item.ProtectName);
        Assert.True(box.IsChecked);
        Assert.Contains(Strings.Get("LibraryProtectedTag"), ShellFx.Texts(root));
        ShellFx.Save(ShellFx.Render(root, 1180, 900), $"library-protected-{culture}.png");
    });

    [Fact]
    public void A_protected_change_cannot_be_picked_and_never_reaches_the_Home_list()
    {
        var library = Sample(out var services);
        var home = new HomeViewModel(services);
        home.Refresh();
        var onHome = home.StartupCandidates.Select(c => c.CatalogEntryId).ToHashSet();
        var item = library.Items.First(i => i.CanProtect && i.IsSelectable && !onHome.Contains(i.EntryId));
        services.PendingReview = new ReviewHandoff([item.EntryId], []);
        home.Refresh();
        Assert.Contains(home.Picked, c => c.CatalogEntryId == item.EntryId);

        item.IsSelected = true;
        item.IsProtected = true;
        Assert.False(item.IsSelected);
        Assert.False(item.IsSelectable);
        item.IsSelected = true;
        Assert.False(item.IsSelected);
        Assert.Contains(item.EntryId, services.Settings.Optimization.ProtectedEntryIds);

        home.Refresh();
        Assert.DoesNotContain(home.Picked, c => c.CatalogEntryId == item.EntryId);
        services.PendingReview = new ReviewHandoff([item.EntryId], []);
        home.Optimizer.Refresh();
        Assert.DoesNotContain(item.EntryId, home.Optimizer.Items.Select(r => r.Id));

        // Settings is the other way out of protection.
        var settings = new SettingsViewModel(services);
        settings.Refresh();
        Assert.Single(settings.Protected).RemoveCommand.Execute(null);
        Assert.Empty(services.Settings.Optimization.ProtectedEntryIds);
        Assert.False(settings.HasProtected);
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("fa-IR")]
    public void Every_shipped_catalog_entry_has_exactly_one_route(string culture)
    {
        var library = Live(culture);
        var audit = CatalogRouteAuditor.Audit(ShippedEntries(), library.Routes);
        Assert.True(audit.IsComplete, $"missing: {string.Join(", ", audit.MissingEntryIds)}; orphaned: {string.Join(", ", audit.OrphanedRouteEntryIds)}; twice: {string.Join(", ", audit.DuplicateRouteEntryIds)}");
        // Everything a row says is real text, not a missing resource key, and no entry falls into "Other".
        Assert.All(library.Items, i =>
        {
            Assert.NotEqual(LibraryCategory.Other, i.Category);
            foreach (var text in new[] { i.Title, i.GroupName, i.ScopeText, i.AvailabilityText, i.ProposedText, i.RestartText, i.RequirementsText, i.CurrentText })
            {
                Assert.False(string.IsNullOrWhiteSpace(text), i.Id);
                Assert.DoesNotMatch("^(Library|Scope|State|Restart|Availability|Dependency|ServiceStart)[A-Za-z]*_", text);
            }
        });
    }

    [Fact]
    public void Search_and_filters_narrow_the_list_and_never_lose_a_pick()
    {
        var library = Live();
        var all = library.View.Count;
        var transparency = library.Items.Single(i => i.EntryId == "disable-transparency-effects");
        transparency.IsSelected = true;

        library.Search = "transparency";
        Assert.Equal([transparency], library.View.Cast<LibraryItem>());
        library.Search = "no such change anywhere";
        Assert.True(library.NothingMatches);
        library.Search = "";
        library.Category = library.Categories.Single(c => c.Key == nameof(LibraryCategory.Repair));
        Assert.All(library.View.Cast<LibraryItem>(), i => Assert.Equal(LibraryCategory.Repair, i.Category));
        library.Category = library.Categories[0];
        library.Risk = library.Risks.Single(r => r.Key == "Permanent");
        Assert.NotEmpty(library.View.Cast<LibraryItem>());
        Assert.All(library.View.Cast<LibraryItem>(), i => Assert.NotEqual(Revifox.App.Design.ReversibilityClass.Reversible, i.Reversibility));
        library.Risk = library.Risks[0];
        library.Scope = library.Scopes.Single(s => s.Key == "Machine");
        Assert.DoesNotContain(library.View.Cast<LibraryItem>(), i => i.Scope == LibraryScope.User);
        library.Scope = library.Scopes[0];
        Assert.Equal(all, library.View.Count);
        Assert.True(transparency.IsSelected);

        library.Refresh(); // leaving the page and coming back
        Assert.True(library.Items.Single(i => i.EntryId == "disable-transparency-effects").IsSelected);
        Assert.Contains("1", library.SelectedText);
    }

    [Fact]
    public void Continue_takes_the_picks_to_Home_where_only_the_undoable_ones_are_already_ticked()
    {
        var library = Sample(out var services);
        Assert.False(library.ContinueCommand.CanExecute(null));
        library.Items.Single(i => i.EntryId == "fixture-startup-helper").IsSelected = true;
        library.Items.Single(i => i.EntryId == "fixture-delete-leftovers").IsSelected = true;
        string? navigated = null;
        services.Navigate = key => navigated = key;

        library.ContinueCommand.Execute(null);
        Assert.Equal("home", navigated);
        var home = new HomeViewModel(services);
        home.Refresh();
        var listed = home.StartupCandidates.Concat(home.Picked).ToList();
        Assert.True(listed.Single(c => c.CatalogEntryId == "fixture-startup-helper").IsChecked);
        Assert.False(listed.Single(c => c.CatalogEntryId == "fixture-delete-leftovers").IsChecked);
        Assert.False(home.Optimizer.HasPlan);
    }

    [Fact]
    public void The_row_for_other_startup_apps_cannot_be_picked_and_opens_the_startup_list()
    {
        var library = Sample(out var services);
        var row = library.Items.Single(i => !i.IsSelectable);
        row.IsSelected = true;
        Assert.False(row.IsSelected);
        string? navigated = null;
        services.Navigate = key => navigated = key;
        row.OpenCommand!.Execute(null);
        Assert.Equal("startup", navigated);
    }

    [Fact]
    public async Task Checking_a_current_value_without_an_engine_says_so_and_changes_nothing()
    {
        var library = Live();
        var item = library.Items.First(i => i.CanCheckCurrent);
        Assert.Equal(Strings.Get("LibraryCurrentNotRead"), item.CurrentText);
        await library.CheckCurrentAsync(item);
        Assert.Equal(Strings.Get("LibraryCheckFailed"), item.CurrentText);
    }
}
