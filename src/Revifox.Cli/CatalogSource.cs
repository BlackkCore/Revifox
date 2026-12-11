using Revifox.Catalog;

namespace Revifox.Cli;

internal sealed record LoadedCatalog(IReadOnlyList<CatalogEntry> Entries, IReadOnlyList<Profile> Profiles, long Version, IReadOnlyList<string> Problems)
{
    public CatalogEntry? Find(string id) => Entries.FirstOrDefault(e => e.Id == id);
}

/// <summary>Reads the shipped <c>catalog/entries/*.json</c> documents (each a catalog) into one entry list. A file that does not parse is skipped and reported by name only; the engine re-lints every entry at plan time anyway.</summary>
internal static class CatalogSource
{
    /// <summary>The <c>--catalog</c> directory, else <c>catalog/entries</c> found by walking up from the program's folder (installed: next to it; repo: at the root). Null when there is none.</summary>
    public static string? ResolveDirectory(string? explicitDir)
    {
        if (explicitDir is not null) return Directory.Exists(explicitDir) ? explicitDir : null;
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "catalog", "entries");
            if (Directory.Exists(candidate)) return candidate;
        }
        return null;
    }

    public static LoadedCatalog Load(string directory)
    {
        var entries = new List<CatalogEntry>();
        var profiles = new List<Profile>();
        var problems = new List<string>();
        long version = 0;
        foreach (var file in Directory.EnumerateFiles(directory, "*.json").Order(StringComparer.Ordinal))
        {
            var name = Path.GetFileName(file);
            try
            {
                if (new FileInfo(file).Length > CatalogJson.MaxJsonChars) { problems.Add($"{name}: too large, skipped"); continue; }
                var catalog = CatalogJson.Deserialize(File.ReadAllText(file));
                version = Math.Max(version, catalog.Version);
                foreach (var e in catalog.Entries)
                {
                    if (entries.Any(x => x.Id == e.Id)) problems.Add($"{name}: an entry id is listed twice, the first one is used");
                    else entries.Add(e);
                }
                foreach (var p in catalog.Profiles ?? [])
                {
                    if (profiles.Any(x => x.Id == p.Id)) problems.Add($"{name}: a profile id is listed twice, the first one is used");
                    else profiles.Add(p);
                }
            }
            catch (Exception ex) when (ex is CatalogFormatException or IOException or UnauthorizedAccessException)
            {
                problems.Add($"{name}: not a valid catalog document, skipped");
            }
        }
        return new LoadedCatalog(entries, profiles, version, problems);
    }
}
