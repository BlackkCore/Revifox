using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.CatalogView;

public enum CatalogCategory { Other, Startup, Debloat, Gaming, Cleanup }

public enum CatalogTier { Safe, NeedsOk }

public enum CatalogReversibility { Reversible, PartlyReversible, NotReversible }

/// <summary>The highest validation status any feature version of the entry has reached. Everything shipped today is FakeTested (dry-run only).</summary>
public enum CatalogValidation { Draft, FakeTested, DevPcValidated, BetaValidated, Released }

/// <summary>One catalog entry as the app shows it. Plain types only: nothing here can apply, run or resolve anything.</summary>
public sealed record CatalogEntryInfo(
    string Id,
    string Title,
    string Explanation,
    CatalogTier Tier,
    CatalogReversibility Reversibility,
    CatalogValidation Validation,
    CatalogCategory Category,
    IReadOnlyList<string> TargetIds,
    bool IsTemplate,
    IReadOnlyList<string> ProfileIds);

public sealed record CatalogProfileInfo(string Id, string Title, string Explanation, CatalogTier Tier, IReadOnlyList<string> EntryIds);

/// <summary>
/// The lint-clean part of the shipped catalog. Fail closed: an entry with any lint error, a duplicated id, or a profile that is itself faulty or lists
/// a hidden entry is not in here; a catalog-level error or an unreadable directory leaves <see cref="Available"/> false and the lists empty.
/// </summary>
public sealed class CatalogSnapshot
{
    private readonly IReadOnlyDictionary<string, CatalogEntryInfo> _byId;
    private readonly IReadOnlyDictionary<string, CatalogEntryInfo> _byStartupTarget;

    private readonly IReadOnlyDictionary<string, CatalogEntry> _sources = new Dictionary<string, CatalogEntry>();

    internal CatalogSnapshot(IReadOnlyList<CatalogEntryInfo> entries, IReadOnlyList<CatalogProfileInfo> profiles, IReadOnlyDictionary<string, CatalogEntryInfo> byStartupTarget, int hiddenEntries, int hiddenProfiles, IReadOnlyDictionary<string, CatalogEntry> sources)
    {
        _sources = sources;
        Available = true;
        Entries = entries;
        Profiles = profiles;
        HiddenEntryCount = hiddenEntries;
        HiddenProfileCount = hiddenProfiles;
        _byId = entries.ToDictionary(e => e.Id, StringComparer.Ordinal);
        _byStartupTarget = byStartupTarget;
    }

    private CatalogSnapshot()
    {
        Entries = [];
        Profiles = [];
        _byId = new Dictionary<string, CatalogEntryInfo>();
        _byStartupTarget = new Dictionary<string, CatalogEntryInfo>();
    }

    /// <summary>No catalog could be read or trusted.</summary>
    public static CatalogSnapshot Unavailable { get; } = new();

    public bool Available { get; }

    /// <summary>Entries sorted by id, template entries included (a screen lists only the ones where <see cref="CatalogEntryInfo.IsTemplate"/> is false).</summary>
    public IReadOnlyList<CatalogEntryInfo> Entries { get; }

    public IReadOnlyList<CatalogProfileInfo> Profiles { get; }

    public int HiddenEntryCount { get; }

    public int HiddenProfileCount { get; }

    /// <summary>Label for one entry on this PC (see <see cref="EntryAvailability"/>). Unknown id: preview only.</summary>
    public EntryAvailability AvailabilityFor(string id, PcFacts pc, DateTimeOffset now) =>
        id is not null && _sources.TryGetValue(id, out var entry) ? EntryAvailabilityRules.Evaluate(entry, pc, now) : new(AvailabilityKind.Unknown);

    public CatalogEntryInfo? Find(string id) => id is not null && _byId.TryGetValue(id, out var e) ? e : null;

    /// <summary>
    /// The entry that turns off the Run value <paramref name="runValueName"/> of <paramref name="scope"/>, or null. A startup target matches either the engine
    /// token for that scope and name or the plain value name (Run value names are case-insensitive, so is the match). The template entry never matches:
    /// it is bound by the engine, not by name.
    /// </summary>
    public CatalogEntryInfo? ForRunValue(RunScope scope, string runValueName)
    {
        if (string.IsNullOrEmpty(runValueName)) return null;
        return _byStartupTarget.TryGetValue(StartupTargetToken.For(scope, runValueName), out var byToken) ? byToken
            : _byStartupTarget.TryGetValue(runValueName, out var byName) ? byName : null;
    }
}
