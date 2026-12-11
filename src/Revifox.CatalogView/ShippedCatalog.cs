using Revifox.Catalog;

namespace Revifox.CatalogView;

/// <summary>
/// Reads, lints and projects the shipped <c>catalog/entries/*.json</c>. Read-only and non-elevated: it opens files for reading, applies nothing and returns
/// plain display records. The engine re-reads and re-lints its own copy; this view never feeds it.
/// </summary>
public static class ShippedCatalog
{
    private const int MaxFiles = 64;
    private const long MaxFileBytes = 1024 * 1024;

    private static readonly Lazy<CatalogSnapshot> Cached = new(() => Load(Locate(AppContext.BaseDirectory)), LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>The catalog next to the app (or, in a source tree, the repository's), read once and kept.</summary>
    public static CatalogSnapshot Current => Cached.Value;

    /// <summary>
    /// <c>catalog\entries</c> next to the executable (how the packaged app ships it). Development fallback: walk up to a folder that
    /// holds both <c>Revifox.sln</c> and <c>catalog\entries</c>; the solution file is required so an installed copy never reads a stray folder higher up.
    /// </summary>
    public static string? Locate(string baseDirectory)
    {
        var staged = Path.Combine(baseDirectory, "catalog", "entries");
        if (Directory.Exists(staged)) return staged;
        var dir = new DirectoryInfo(baseDirectory);
        for (var i = 0; dir is not null && i < 12; i++, dir = dir.Parent)
        {
            var dev = Path.Combine(dir.FullName, "catalog", "entries");
            if (File.Exists(Path.Combine(dir.FullName, "Revifox.sln")) && Directory.Exists(dev)) return dev;
        }
        return null;
    }

    /// <summary>Loads every <c>*.json</c> in <paramref name="entriesDirectory"/> as one combined catalog (profiles reference entries of any file). Never throws.</summary>
    public static CatalogSnapshot Load(string? entriesDirectory)
    {
        if (entriesDirectory is null) return CatalogSnapshot.Unavailable;
        try
        {
            var files = Directory.EnumerateFiles(entriesDirectory, "*.json").OrderBy(f => f, StringComparer.Ordinal).Take(MaxFiles + 1).ToList();
            if (files.Count == 0) return CatalogSnapshot.Unavailable;
            if (files.Count > MaxFiles) return CatalogSnapshot.Rejected;

            var entries = new List<(CatalogEntry Entry, CatalogCategory Category)>();
            var profiles = new List<Profile>();
            foreach (var file in files)
            {
                // an unreadable, oversized, unparsable or other-schema file contributes nothing (fail closed)
                try
                {
                    if (new FileInfo(file).Length > MaxFileBytes) continue;
                    var doc = CatalogJson.Deserialize(File.ReadAllText(file));
                    if (doc.SchemaVersion != CatalogSchema.CurrentVersion) continue;
                    var category = CategoryOf(Path.GetFileNameWithoutExtension(file));
                    entries.AddRange(doc.Entries.Select(e => (e, category)));
                    profiles.AddRange(doc.Profiles ?? []);
                }
                catch (Exception ex) when (ex is CatalogFormatException or IOException or UnauthorizedAccessException) { }
            }
            return entries.Count == 0 ? CatalogSnapshot.Rejected : Project(entries, profiles);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CatalogSnapshot.Unavailable;
        }
    }

    private static CatalogSnapshot Project(List<(CatalogEntry Entry, CatalogCategory Category)> entries, List<Profile> profiles)
    {
        var errors = CatalogLinter.Lint(new Revifox.Catalog.Catalog { SchemaVersion = CatalogSchema.CurrentVersion, MinEngineVersion = "1.0.0", Version = 1, Entries = [.. entries.Select(e => e.Entry)], Profiles = profiles })
            .Where(f => f.Severity == LintSeverity.Error).ToList();
        if (errors.Any(f => f.EntryId is null)) return CatalogSnapshot.Rejected; // catalog-level fault: trust nothing

        // by id, so a duplicated id hides every holder of it
        var badEntries = errors.Where(f => !f.EntryId!.StartsWith("profile:", StringComparison.Ordinal)).Select(f => f.EntryId!).ToHashSet(StringComparer.Ordinal);
        var badProfiles = errors.Where(f => f.EntryId!.StartsWith("profile:", StringComparison.Ordinal)).Select(f => f.EntryId!["profile:".Length..]).ToHashSet(StringComparer.Ordinal);

        var visibleEntries = entries.Where(e => !badEntries.Contains(e.Entry.Id)).ToList();
        var visibleIds = visibleEntries.Select(e => e.Entry.Id).ToHashSet(StringComparer.Ordinal);
        var visibleProfiles = profiles.Where(p => !badProfiles.Contains(p.Id) && p.EntryIds.All(visibleIds.Contains)).OrderBy(p => p.Id, StringComparer.Ordinal).ToList();

        var shown = visibleEntries.OrderBy(e => e.Entry.Id, StringComparer.Ordinal).Select(e => (e.Entry, Info: ToInfo(e.Entry, e.Category, visibleProfiles))).ToList();
        var byTarget = new Dictionary<string, CatalogEntryInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var (entry, info) in shown.Where(s => !s.Info.IsTemplate))
            foreach (var op in entry.Apply.OfType<DisableStartupEntry>())
                byTarget.TryAdd(op.Entry.Value, info);

        return new CatalogSnapshot(
            [.. shown.Select(s => s.Info)],
            [.. visibleProfiles.Select(p => new CatalogProfileInfo(p.Id, p.Title, p.Explanation, Map(p.Tier), [.. p.EntryIds]))],
            byTarget,
            hiddenEntries: entries.Count - visibleEntries.Count,
            hiddenProfiles: profiles.Count - visibleProfiles.Count,
            sources: shown.ToDictionary(s => s.Entry.Id, s => s.Entry, StringComparer.Ordinal));
    }

    private static CatalogEntryInfo ToInfo(CatalogEntry e, CatalogCategory category, List<Profile> profiles) => new(
        e.Id, e.Title, e.Explanation, Map(e.Tier), Map(e.Reversibility),
        // Conservative: the weakest status across every supported feature version, so an entry validated on one build is never shown as validated everywhere;
        // likewise a validated record that does not cover every compatible edition counts as FakeTested at most (the engine's per-edition gate).
        (CatalogValidation)(int)e.Compatibility.FeatureVersions.Select(v => e.Validation.FirstOrDefault(r => r.FeatureVersion == v) is { } r
                ? r.Status >= ValidationStatus.DevPcValidated && !e.Compatibility.Editions.All(ed => (r.Editions ?? []).Contains(ed)) ? ValidationStatus.FakeTested : r.Status
                : ValidationStatus.Draft)
            .DefaultIfEmpty(ValidationStatus.Draft).Min(),
        category,
        [.. e.Apply.Select(Target).Distinct(StringComparer.Ordinal)],
        e.TargetTemplate is not null,
        [.. profiles.Where(p => p.EntryIds.Contains(e.Id)).Select(p => p.Id)])
    {
        Operations = [.. e.Apply.Select(Describe)],
        Prerequisites = e.PrerequisiteEntryIds ?? [],
        DependencyChecks = [.. e.DependencyChecks.Select(d => d.ToString())],
        FeatureVersions = e.Compatibility.FeatureVersions,
        Template = e.TargetTemplate?.ToString(),
    };

    private static CatalogOperationInfo Describe(Operation op) => new(op.GetType().Name, Target(op), op switch
    {
        SetRegistryValue s => s.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        SetServiceStartType s => s.StartType.ToString(),
        DisableScheduledTask t => t.State.ToString(),
        DisableStartupEntry d => d.State.ToString(),
        SetPowerSetting p => p.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        SetNetworkDns n => n.Preset.ToString(),
        SetWindowsOptionalFeature f => f.State.ToString(),
        SetPerAppGpuPreference g => g.Preference.ToString(),
        UninstallMsiProduct m => m.Scope.ToString(),
        _ => "",
    });

    private static string Target(Operation op) => op switch
    {
        SetRegistryValue s => s.Setting.Value,
        SetServiceStartType s => s.Service.Value,
        DisableScheduledTask t => t.Task.Value,
        DisableStartupEntry d => d.Entry.Value,
        RemoveAppPackage p => p.Package.Value,
        CleanRegenerableLocation c => c.Location.ToString(),
        SetPowerSetting p => p.Setting + "." + p.Source,
        SetNetworkDns n => n.Interface.Value,
        SetWindowsOptionalFeature f => f.Feature.Value,
        SetPerAppGpuPreference g => g.App.Value,
        UninstallMsiProduct m => m.Product.Value,
        RemoveProvisionedPackage p => p.Package.Value,
        _ => "",
    };

    private static CatalogCategory CategoryOf(string fileStem) => fileStem.ToLowerInvariant() switch
    {
        "startup" => CatalogCategory.Startup,
        "debloat" or "packages" => CatalogCategory.Debloat,
        "gaming" => CatalogCategory.Gaming,
        "cleanup" => CatalogCategory.Cleanup,
        _ => CatalogCategory.Other,
    };

    private static CatalogTier Map(Tier t) => t == Tier.Safe ? CatalogTier.Safe : CatalogTier.NeedsOk;

    private static CatalogReversibility Map(Reversibility r) => r switch
    {
        Reversibility.Reversible => CatalogReversibility.Reversible,
        Reversibility.PartlyReversible => CatalogReversibility.PartlyReversible,
        _ => CatalogReversibility.NotReversible,
    };
}
