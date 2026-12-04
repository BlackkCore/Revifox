using System.IO;
using Revifox.App.Data;
using Revifox.Core;

namespace Revifox.App.Tests.Data;

/// <summary>The Phase 1 screens read real data in live mode: the shipped catalog and this PC's startup items, not fixtures.</summary>
public sealed class LivePhase1DataTests
{
    private static LiveAppData Live() => new(Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N") + ".db"));

    [Fact]
    public void Review_and_profiles_come_from_the_shipped_catalog_and_every_option_is_dry_run_only_data()
    {
        var live = Live();
        Assert.Equal(DataSource.Live, live.Source);

        var review = live.LoadReview();
        Assert.True(review.CatalogAvailable);
        Assert.NotEmpty(review.Options);
        Assert.Contains(review.Options, o => o.Category == FixCategory.Startup);
        Assert.Contains(review.Options, o => o.Category == FixCategory.Debloat);
        Assert.Contains(review.Options, o => o.Category == FixCategory.Gaming);
        Assert.DoesNotContain(review.Options, o => o.EntryId == "disable-discovered-startup-item"); // the template is bound by the engine, never listed

        var profiles = live.LoadProfiles();
        Assert.True(profiles.CatalogAvailable);
        Assert.Equal(["gaming", "laptop-battery", "work"], profiles.Profiles.Select(p => p.Id).Order());
        var offered = review.Options.Select(o => o.EntryId).ToHashSet();
        Assert.All(profiles.Profiles.SelectMany(p => p.EntryIds), id => Assert.Contains(id, offered));
    }

    [Fact]
    public void Startup_rows_are_this_pcs_items_with_the_template_id_and_only_run_items_are_eligible()
    {
        var model = Live().LoadStartup();
        Assert.Equal("disable-discovered-startup-item", model.TemplateEntryId);
        Assert.All(model.Rows, r =>
        {
            Assert.Equal(StartupEligibilityRules.Classify(new StartupItem(r.Id, r.Source, r.Name, null, r.Enabled, r.Publisher)), r.Eligibility);
            if (StartupTargetToken.ScopeOf(r.Source) is null) Assert.Equal(StartupEligibility.ExplainedOnly, r.Eligibility);
            Assert.True(r.CostSeconds is null or >= 0);
        });
    }
}
