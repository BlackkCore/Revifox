namespace Revifox.Core;

public class ChangeMeasurementTests
{
    private static readonly DateTimeOffset Day0 = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Applied = Day0.AddDays(5).AddHours(12);

    // One cold boot per day starting at firstDay.
    private static IEnumerable<BootRecord> Boots(int firstDay, params int[] seconds) =>
        seconds.Select((s, i) => new BootRecord(Day0.AddDays(firstDay + i), BootType.Cold, s * 1000, null, null, null));

    private static IReadOnlyList<BootRecord> Series(int[] before, int[] after) => [.. Boots(0, before), .. Boots(6, after)];

    private static AppliedChange Change(ApplyMode mode, DateTimeOffset? at = null, string id = "startup.example") => new(id, "Example change", at ?? Applied, mode);

    [Fact]
    public void Default_mode_is_a_dry_run_and_not_a_real_commit()
    {
        Assert.Equal(ApplyMode.DryRun, default);
        Assert.False(Change(default).IsRealCommit);
        Assert.True(Change(ApplyMode.Committed).IsRealCommit);
    }

    [Fact]
    public void Dry_run_rows_never_create_a_result_or_a_pending_entry()
    {
        var boots = Series([60, 61, 59, 60, 60], [40, 41, 39, 40, 40]);
        Assert.Empty(ChangeMeasurement.Measure([Change(ApplyMode.DryRun), Change(default, id: "other")], boots, []));
    }

    [Fact]
    public void Dry_run_does_not_close_the_window_of_a_real_commit()
    {
        var boots = Series([60, 61, 59, 60, 60], [40, 41, 39, 40, 40]);
        var m = ChangeMeasurement.Measure([Change(ApplyMode.Committed), Change(ApplyMode.DryRun, Applied.AddDays(1), "dry")], boots, []);
        Assert.Equal("startup.example", Assert.Single(m).Change.EntryId);
        Assert.Equal(5, m[0].BootsSeen);
    }

    [Fact]
    public void Real_commit_with_enough_boots_is_improved()
    {
        var m = Assert.Single(ChangeMeasurement.Measure([Change(ApplyMode.Committed)], Series([60, 61, 59, 60, 60], [40, 41, 39, 40, 40]), []));
        Assert.False(m.IsPending);
        Assert.Equal(ComparisonOutcome.Improved, m.Result!.Outcome);
        Assert.Equal(60, m.Result.BeforeMedian);
        Assert.Equal(40, m.Result.AfterMedian);
    }

    [Fact]
    public void Real_commit_that_got_slower_is_regressed()
    {
        var m = Assert.Single(ChangeMeasurement.Measure([Change(ApplyMode.Committed)], Series([60, 61, 59, 60, 60], [80, 81, 79, 80, 80]), []));
        Assert.Equal(ComparisonOutcome.Regressed, m.Result!.Outcome);
    }

    [Fact]
    public void Change_inside_normal_variation_is_no_measurable_change()
    {
        var m = Assert.Single(ChangeMeasurement.Measure([Change(ApplyMode.Committed)], Series([60, 66, 54, 60, 62], [61, 55, 67, 60, 63]), []));
        Assert.False(m.IsPending);
        Assert.Equal(ComparisonOutcome.NoMeasurableChange, m.Result!.Outcome);
    }

    [Fact]
    public void Two_after_boots_that_look_like_an_improvement_stay_pending()
    {
        var boots = Series([60, 61, 59, 60, 60], [40, 41]);
        // The comparison engine alone would already call this Improved (preliminary); the measurement must not.
        Assert.Equal(ComparisonOutcome.Improved, Comparison.Compare(
            [.. Boots(0, 60, 61, 59, 60, 60).Select(b => new ComparisonSample(b.BootTimeUtc, b.TotalMs!.Value / 1000.0, "s", null))],
            [.. Boots(6, 40, 41).Select(b => new ComparisonSample(b.BootTimeUtc, b.TotalMs!.Value / 1000.0, "s", null))]).Outcome);
        var m = Assert.Single(ChangeMeasurement.Measure([Change(ApplyMode.Committed)], boots, []));
        Assert.True(m.IsPending);
        Assert.Equal(2, m.BootsSeen);
        Assert.Equal(Comparison.MinSamples, m.BootsNeeded);
    }

    [Fact]
    public void No_boots_after_the_apply_is_pending_with_zero_seen()
    {
        var m = Assert.Single(ChangeMeasurement.Measure([Change(ApplyMode.Committed)], [.. Boots(0, 60, 61, 59, 60, 60)], []));
        Assert.True(m.IsPending);
        Assert.Equal(0, m.BootsSeen);
    }

    [Fact]
    public void Boots_during_update_servicing_do_not_count()
    {
        var boots = Series([60, 61, 59, 60, 60], [40, 41, 39]);
        // An update installed just before the first two after-boots leaves one usable boot.
        var m = Assert.Single(ChangeMeasurement.Measure([Change(ApplyMode.Committed)], boots, [Day0.AddDays(6).AddMinutes(-30), Day0.AddDays(7).AddMinutes(-30)]));
        Assert.True(m.IsPending);
        Assert.Equal(1, m.BootsSeen);
    }

    [Fact]
    public void A_later_change_closes_the_earlier_ones_after_window()
    {
        var boots = Series([60, 61, 59, 60, 60], [40, 41, 39, 40, 40]);
        var later = Day0.AddDays(8).AddHours(12); // boots on days 6, 7, 8 are after the first apply and before the second
        var m = ChangeMeasurement.Measure([Change(ApplyMode.Committed), Change(ApplyMode.Committed, later, "second")], boots, []);
        Assert.Equal(3, m.Single(x => x.Change.EntryId == "startup.example").BootsSeen);
        Assert.Equal(2, m.Single(x => x.Change.EntryId == "second").BootsSeen);
    }

    [Fact]
    public void A_batch_applied_at_one_instant_shares_its_window()
    {
        var boots = Series([60, 61, 59, 60, 60], [40, 41, 39, 40, 40]);
        var m = ChangeMeasurement.Measure([Change(ApplyMode.Committed), Change(ApplyMode.Committed, id: "same-instant")], boots, []);
        Assert.All(m, x => Assert.Equal(5, x.BootsSeen));
    }
}
