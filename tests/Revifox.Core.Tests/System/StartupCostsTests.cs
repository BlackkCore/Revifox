namespace Revifox.Core;

public class StartupCostsTests
{
    private static readonly DateTimeOffset Boot = new(2026, 11, 20, 8, 0, 0, TimeSpan.Zero);

    private static StartupItem Item(string name, StartupSource source = StartupSource.RunKeyUser, string? command = null, bool? enabled = true, string? publisher = null) =>
        new(StartupItem.MakeId(source, name), source, name, command, enabled, publisher);

    private static ReaderResult<IReadOnlyList<DegradationInfo>> Ok(params DegradationInfo[] d) => ReaderResult<IReadOnlyList<DegradationInfo>>.Ok(d);

    private static DegradationInfo Deg(string? name, double? ms, int day = 0) => new(Boot.AddDays(day), name, ms, false);

    [Fact]
    public void Item_without_a_matching_event_has_no_cost()
    {
        var rows = StartupCosts.For([Item("Example Sync")], Ok(Deg("Other Thing", 9000)));
        Assert.Null(Assert.Single(rows).CostSeconds);
    }

    [Fact]
    public void Matching_event_gives_windows_own_cost_in_seconds()
    {
        var rows = StartupCosts.For([Item("Example Sync")], Ok(Deg("example sync", 7500)));
        Assert.Equal(7.5, Assert.Single(rows).CostSeconds);
    }

    [Fact]
    public void Event_names_match_the_executable_file_name_too()
    {
        var items = new[] { Item("Sync", command: "\"C:\\Program Files\\Example\\sync.exe\" --background"), Item("Other", command: "C:\\Tools\\other.exe /s") };
        var rows = StartupCosts.For(items, Ok(Deg("sync.exe", 4000), Deg("other", 2000)));
        Assert.Equal(4, rows[0].CostSeconds);
        Assert.Equal(2, rows[1].CostSeconds);
    }

    [Fact]
    public void Several_boots_use_the_median_cost()
    {
        var rows = StartupCosts.For([Item("Example Sync")], Ok(Deg("Example Sync", 3000, 0), Deg("Example Sync", 9000, 1), Deg("Example Sync", 5000, 2)));
        Assert.Equal(5, rows[0].CostSeconds);
    }

    [Fact]
    public void A_name_shared_by_two_items_gives_neither_a_cost()
    {
        var items = new[] { Item("Example Sync", StartupSource.RunKeyUser), Item("Example Sync", StartupSource.RunKeyMachine) };
        Assert.All(StartupCosts.For(items, Ok(Deg("Example Sync", 8000))), r => Assert.Null(r.CostSeconds));
    }

    [Fact]
    public void Unreadable_log_or_unusable_events_leave_every_cost_null()
    {
        var item = new[] { Item("Example Sync") };
        Assert.Null(StartupCosts.For(item, ReaderResult<IReadOnlyList<DegradationInfo>>.Denied([])).Single().CostSeconds);
        Assert.Null(StartupCosts.For(item, ReaderResult<IReadOnlyList<DegradationInfo>>.ReadError([])).Single().CostSeconds);
        Assert.Null(StartupCosts.For(item, Ok(Deg("Example Sync", null), Deg("Example Sync", 0), Deg("Example Sync", double.NaN), Deg(null, 5000))).Single().CostSeconds);
    }

    [Fact]
    public void Eligibility_comes_from_the_existing_rules()
    {
        var items = new[]
        {
            Item("Run entry"),
            Item("Off entry", enabled: false),
            Item("Folder entry", StartupSource.StartupFolderUser),
            Item("Windows thing", StartupSource.RunKeyMachine, publisher: "Microsoft Corporation"),
        };
        var rows = StartupCosts.For(items, Ok());
        Assert.Equal(items.Select(StartupEligibilityRules.Classify), rows.Select(r => r.Eligibility));
        Assert.Equal([StartupEligibility.EligibleRunEntry, StartupEligibility.AlreadyDisabled, StartupEligibility.ExplainedOnly, StartupEligibility.MicrosoftPublisher],
            rows.Select(r => r.Eligibility));
    }
}
