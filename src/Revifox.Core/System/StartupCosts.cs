namespace Revifox.Core;

/// <summary><paramref name="CostSeconds"/> is null = "not measured" (the usual case), never an estimate.</summary>
public sealed record StartupCostRow(StartupItem Item, StartupEligibility Eligibility, double? CostSeconds);

/// <summary>
/// Startup items with the boot cost Windows itself recorded for them. Windows logs a degradation event only above its own threshold and only an admin can
/// read the log, so most rows stay null. An event is matched to an item by exact name only (case-insensitive: the item name or its executable file name),
/// and only when exactly one item carries that name; a name shared by two items gives none of them a cost, because the number would be a guess.
/// </summary>
public static class StartupCosts
{
    public static IReadOnlyList<StartupCostRow> For(IReadOnlyList<StartupItem> items, ReaderResult<IReadOnlyList<DegradationInfo>> degradations)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(degradations);
        var keys = items.Select(Keys).ToArray();
        var events = degradations.Status != SourceStatus.Ok ? [] : degradations.Data
            .Where(d => !string.IsNullOrWhiteSpace(d.ItemName) && d.TimeCostMs is { } c && double.IsFinite(c) && c > 0).ToList();

        return [.. items.Select((item, i) =>
        {
            var costs = events.Where(d => keys[i].Contains(d.ItemName!.Trim()) && keys.Count(k => k.Contains(d.ItemName.Trim())) == 1)
                .Select(d => d.TimeCostMs!.Value).ToList();
            return new StartupCostRow(item, StartupEligibilityRules.Classify(item), Stats.Median(costs) / 1000.0);
        })];
    }

    private static HashSet<string> Keys(StartupItem item)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { item.Name.Trim() };
        if (ExeName(item.CommandPath) is { } exe)
        {
            set.Add(exe);
            if (exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) set.Add(exe[..^4]);
        }
        return set;
    }

    private static string? ExeName(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = command.Trim();
        string path;
        if (command[0] == '"') { var end = command.IndexOf('"', 1); path = end > 0 ? command[1..end] : command[1..]; }
        else { var i = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase); path = i >= 0 ? command[..(i + 4)] : command; }
        var name = path[(path.LastIndexOfAny(['\\', '/']) + 1)..].Trim();
        return name.Length == 0 ? null : name;
    }
}
