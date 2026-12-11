using Revifox.App.Design;
using Revifox.App.Resources;
using Revifox.CatalogView;
using Revifox.Core;
using Revifox.Windows;

namespace Revifox.App.Data;

/// <summary>
/// The shipped catalog as the app sees it: lint-clean entries and profiles from the read-only CatalogView, never applied from here. Built once and kept,
/// because the entries cannot change while the app runs. The kept text is the catalog's English; <see cref="CatalogText"/> translates it on each read, so a language switch applies.
/// </summary>
public sealed partial class LiveAppData
{
    private static readonly Lazy<ReviewModel> ReviewCache = new(() => BuildReview(ShippedCatalog.Current));
    private static readonly Lazy<ProfilesModel> ProfilesCache = new(BuildProfiles);

    // Both Safe and NeedsOk entries are listed with their tier; the template entry is bound by the engine at plan time and is never listed as a fix here.
    public ReviewModel LoadReview()
    {
        var model = startupCatalog is { } catalog ? BuildReview(catalog) : ReviewCache.Value;
        return model with
        {
            Options = [.. model.Options.Select(o => CatalogText.For(o.EntryId, o.Title, o.Body) is var t ? o with { Title = t.Title, Body = t.Body } : o)],
        };
    }

    public ProfilesModel LoadProfiles() => ProfilesCache.Value with
    {
        Profiles = [.. ProfilesCache.Value.Profiles.Select(p => CatalogText.For("profile:" + p.Id, p.Title, p.Body) is var t ? p with { Title = t.Title, Body = t.Body } : p)],
    };

    private static ReviewModel BuildReview(CatalogSnapshot catalog)
    {
        var os = OsInfoReader.Read(new WindowsRegistryReader());
        var managed = ManagedPcReader.ReadThisPc() is { Data: { } facts } ? ManagedPcClassifier.Classify(facts).State : (ManagedPcState?)null;
        var pc = os.Data is { } info ? PcFacts.From(info, managed) : PcFacts.Unknown;
        var now = DateTimeOffset.UtcNow;
        return new(
            [.. catalog.Entries.Where(e => !e.IsTemplate).Select(e => new FixOption(
                e.Id, e.Title, e.Explanation, Map(e.Reversibility), e.Tier == CatalogTier.Safe ? ActionTier.Safe : ActionTier.NeedsOk, FindingId: null, Category: Map(e.Category),
                Availability: catalog.AvailabilityFor(e.Id, pc, now).Kind, Catalog: e))],
            CatalogAvailable: catalog.Available,
            TemplateEntryId: catalog.Entries.FirstOrDefault(e => e.Template == "DiscoveredRunEntry")?.Id,
            CatalogRejected: catalog.WasRejected)
        {
            GameOptions = [.. catalog.Entries.Where(e => e.Template == "SelectedGame").Select(e => new FixOption(
                e.Id, e.Title, e.Explanation, Map(e.Reversibility), ActionTier.NeedsOk, FindingId: null, Category: Map(e.Category),
                Availability: catalog.AvailabilityFor(e.Id, pc, now).Kind, Catalog: e))],
        };
    }

    private static ProfilesModel BuildProfiles()
    {
        var catalog = ShippedCatalog.Current;
        return new([.. catalog.Profiles.Select(p => new ProfileOption(p.Id, p.Title, p.Explanation, p.EntryIds))], catalog.Available);
    }

    private static ReversibilityClass Map(CatalogReversibility r) => r switch
    {
        CatalogReversibility.Reversible => ReversibilityClass.Reversible,
        CatalogReversibility.PartlyReversible => ReversibilityClass.PartlyReversible,
        _ => ReversibilityClass.NotReversible,
    };

    private static FixCategory Map(CatalogCategory c) => c switch
    {
        CatalogCategory.Startup => FixCategory.Startup,
        CatalogCategory.Debloat => FixCategory.Debloat,
        CatalogCategory.Gaming => FixCategory.Gaming,
        CatalogCategory.Cleanup => FixCategory.Cleanup,
        _ => FixCategory.Other,
    };
}
