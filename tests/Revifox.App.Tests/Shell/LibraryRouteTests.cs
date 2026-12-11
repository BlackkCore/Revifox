using System.Globalization;
using System.IO;
using Revifox.App.Data;
using Revifox.App.Design;
using Revifox.App.Engine;
using Revifox.App.Screens;
using Revifox.App.Shell;
using Revifox.App.Tests.Engine;
using Revifox.Catalog;
using Revifox.CatalogView;
using Revifox.Core;

namespace Revifox.App.Tests.Shell;

/// <summary>
/// P8-I05: the id audit is a smoke test. Here the expected (entry, operation, target) set is derived from the catalog files themselves, without
/// the view's own projection, and each row's real control path is exercised. Shipped content only: it is not what the engine admits on a PC.
/// </summary>
public sealed class LibraryRouteTests
{
    private static LibraryViewModel Library(IAppData data, out AppServices services)
    {
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
        services = new AppServices(new AppSettings(), data, new IpcEngineClient(_ => throw new IOException("no engine")));
        var library = new LibraryViewModel(services);
        library.Refresh();
        return library;
    }

    private static LibraryViewModel Shipped(out AppServices services) =>
        Library(new LiveAppData(Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N") + ".db")), out services);

    private static List<CatalogEntry> Files()
    {
        var directory = ShippedCatalog.Locate(AppContext.BaseDirectory)!;
        return [.. Directory.EnumerateFiles(directory, "*.json").SelectMany(f => CatalogJson.Deserialize(File.ReadAllText(f)).Entries)];
    }

    // Deliberately not ShippedCatalog's projection: the operation's own fields.
    private static string TargetOf(Operation op) => op switch
    {
        SetPowerSetting p => p.Setting + "." + p.Source,
        CleanRegenerableLocation c => c.Location.ToString(),
        _ => op.GetType().GetProperties().Where(x => x.PropertyType == typeof(EngineTargetId)).Select(x => ((EngineTargetId)x.GetValue(op)!).Value).Single(),
    };

    private static IEnumerable<string> Expected() => Files().Where(e => e.TargetTemplate is null)
        .SelectMany(e => e.Apply.Select(op => $"{e.Id}|{op.GetType().Name}|{TargetOf(op)}"));

    private static IEnumerable<string> Actual(IEnumerable<LibraryItem> rows) => rows.Where(r => r.Startup is null && r.HasTarget)
        .SelectMany(r => r.Operations.Select(o => $"{r.EntryId}|{o.Kind}|{o.Target}"));

    private static List<string> Mismatches(IEnumerable<string> expected, IEnumerable<string> actual)
    {
        var left = expected.ToList();
        var extra = new List<string>();
        foreach (var a in actual) if (!left.Remove(a)) extra.Add("extra " + a);
        return [.. left.Select(m => "missing " + m), .. extra];
    }

    [Fact]
    public void Every_operation_of_every_shipped_entry_is_on_its_row_and_nothing_else_is()
    {
        var rows = Shipped(out _).Items;
        Assert.NotEmpty(Expected());
        Assert.Empty(Mismatches(Expected(), Actual(rows)));
        // The comparison itself notices a lost, an extra and a re-targeted operation.
        var actual = Actual(rows).ToList();
        Assert.Single(Mismatches(Expected(), actual.Skip(1)));
        Assert.Single(Mismatches(Expected(), actual.Append(actual[0])));
        Assert.Equal(2, Mismatches(Expected(), actual.Skip(1).Append(actual[0] + "-other")).Count);
        Assert.Equal(rows.Count, rows.Select(r => r.RouteKey).Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void Every_row_leads_somewhere_with_exactly_its_own_identity()
    {
        var library = Shipped(out var services);
        foreach (var row in library.Items)
        {
            if (!row.HasTarget)
            {
                Assert.False(row.IsSelectable);
                Assert.True(row.OpenCommand!.CanExecute(null), row.Id);
                continue;
            }
            library.ClearCommand.Execute(null);
            row.IsSelected = true;
            library.ContinueCommand.Execute(null);
            var handoff = services.PendingReview!;
            Assert.Equal([row.EntryId], handoff.EntryIds);
            Assert.Empty(handoff.Startup);
        }
    }

    [Fact]
    public void Discovered_registrations_are_separate_routes_that_carry_their_own_token_and_state()
    {
        var data = new StubAppData
        {
            Startup = new(
            [
                new StartupRow("1", "One", null, StartupSource.RunKeyUser, true, null, null, StartupEligibility.EligibleRunEntry, Selection: new("startup-template", "hkcu.one.000000000001")),
                new StartupRow("2", "Two", null, StartupSource.RunKeyMachine, false, null, null, StartupEligibility.EligibleRunEntry, Selection: new("startup-template", "hklm.two.000000000002")),
            ], false, "startup-template"),
        };
        var library = Library(data, out var services);
        var found = library.Items.Where(i => i.Startup is not null).ToList();
        Assert.Equal(2, found.Select(i => i.RouteKey).Distinct().Count());
        Assert.NotEqual(found[0].CurrentText, found[1].CurrentText);
        var two = found.Single(i => i.StartupName == "Two");
        two.IsSelected = true;
        library.ContinueCommand.Execute(null);
        Assert.Empty(services.PendingReview!.EntryIds);
        Assert.Equal("hklm.two.000000000002", Assert.Single(services.PendingReview.Startup).Selection.Token);
    }

    [Fact]
    public void A_row_whose_operations_differ_states_every_scope_state_and_restart()
    {
        var info = new CatalogEntryInfo("two-effects", "Two effects", "", CatalogTier.NeedsOk, CatalogReversibility.Reversible, CatalogValidation.FakeTested, CatalogCategory.Other, [], false, [])
        {
            Operations = [new("SetRegistryValue", "visual-effects.transparency", "0"), new("SetRegistryValue", "graphics.hardware-gpu-scheduling", "2")],
        };
        var data = new StubAppData { Review = new([new FixOption("two-effects", "Two effects", "", ReversibilityClass.Reversible, ActionTier.NeedsOk, Catalog: info)], true) };
        var library = Library(data, out _);
        var row = Assert.Single(library.Items);
        Assert.Contains(Revifox.App.Resources.Strings.Get("Scope_User"), row.ScopeText);
        Assert.Contains(Revifox.App.Resources.Strings.Get("Scope_Machine"), row.ScopeText);
        Assert.Contains("visual-effects.transparency", row.ProposedText);
        Assert.Contains("graphics.hardware-gpu-scheduling", row.ProposedText);
        Assert.Equal(Revifox.App.Resources.Strings.Get("RestartNeeded"), row.RestartText);
        foreach (var scope in library.Scopes.Skip(1))
        {
            library.Scope = scope;
            Assert.Equal(1, library.View.Count);
        }
    }

    [Fact]
    public void Each_availability_state_reads_differently_and_agrees_with_whether_it_can_be_applied()
    {
        var kinds = Enum.GetValues<AvailabilityKind>();
        var data = new StubAppData { Review = new([.. kinds.Select(k => new FixOption("e" + (int)k, k.ToString(), "", ReversibilityClass.Reversible, ActionTier.NeedsOk, Availability: k))], true) };
        var rows = Library(data, out _).Items;
        Assert.Equal(kinds.Length, rows.Select(r => r.AvailabilityText).Distinct(StringComparer.Ordinal).Count());
        Assert.All(kinds, k => Assert.Equal(new EntryAvailability(k).CanApply, rows.Single(r => r.EntryId == "e" + (int)k).CanApply));
    }

    [Fact]
    public void The_id_audit_also_refuses_one_route_key_shared_by_two_entries()
    {
        var entries = Files().Take(2).ToList();
        var audit = CatalogRouteAuditor.Audit(entries, [.. entries.Select(e => new LibraryRouteRecord(e.Id, "c", "library/same"))]);
        Assert.False(audit.IsComplete);
        Assert.Equal([entries[1].Id], audit.DuplicateRouteEntryIds);
    }
}
