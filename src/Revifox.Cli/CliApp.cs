using Revifox.Catalog;
using Revifox.Core;
using Revifox.Diagnostics;
using Revifox.Engine;

namespace Revifox.Cli;

/// <summary>What a scan found, as plain data for printing. Findings are fixed ids and words, never names from this PC.</summary>
internal sealed record ScanReport(int? Overall, int BasedOn, IReadOnlyList<ScanItem> Items, IReadOnlyList<string> FindingLines);

/// <summary>The program's only outside world, so tests run without touching the PC. <see cref="ReadPc"/> gives the PC facts a plan is judged against.</summary>
internal sealed record CliServices(Func<string?, string?> ResolveCatalogDir, Func<(PcProfile Pc, string FeatureVersion)> ReadPc, Func<CancellationToken, ScanReport> Scan);

/// <summary>
/// The command line: scan, plan, export, import, help. There is no verb that changes anything. Exit codes: 0 done, 1 usage or I/O problem, 2 ran but not everything was accepted
/// (an excluded entry, an unknown id, a rejected file, a scan with too few measurements). Output never echoes text taken from the command line or a file, except ids that passed the id check.
/// </summary>
internal sealed class CliApp(TextWriter output, TextWriter error, CliServices services)
{
    public static readonly IReadOnlyList<string> Verbs = ["scan", "plan", "export", "import", "help"];

    public const string Usage = """
        revifox - read-only PC health tool. It never changes anything on this PC.

        usage:
          revifox scan                                   measure this PC (read-only) and print the score and findings
          revifox plan --profile <id> | --entries <id,id,...>
                                                          show what WOULD change (dry-run on a simulated PC) and why anything is left out
          revifox export [--profile <id>] [--out <file>] write a shareable list of ids (never overwrites a file)
          revifox import <file>                          check a config file strictly, then show its dry-run plan; nothing is applied
          revifox help

        options: --catalog <folder> use another catalog/entries folder
        exit codes: 0 done, 1 usage or I/O problem, 2 done but something was excluded, unknown or rejected
        """;

    public int Run(string[] args, CancellationToken ct)
    {
        if (args.Length == 0 || args[0] is "help" or "--help" or "-h" or "-?") { output.WriteLine(Usage); return args.Length == 0 ? 1 : 0; }
        var verb = args[0];
        if (!Verbs.Contains(verb)) return Fail($"unknown command '{(verb.Length <= 20 && verb.All(char.IsAsciiLetter) ? verb : "?")}'");
        if (!Options.TryParse(args[1..], out var o, out var problem)) return Fail(problem!);
        return verb switch
        {
            "scan" => o.Any ? Fail("scan takes no options") : Scan(ct),
            "plan" => Plan(o),
            "export" => Export(o),
            "import" => Import(o),
            _ => 0,
        };
    }

    private int Fail(string message)
    {
        error.WriteLine("error: " + message);
        error.WriteLine("try: revifox help");
        return 1;
    }

    private sealed record Options(string? Profile, string? Entries, string? Out, string? Catalog, string? File)
    {
        public bool Any => Profile is not null || Entries is not null || Out is not null || Catalog is not null || File is not null;

        public static bool TryParse(string[] args, out Options options, out string? problem)
        {
            string? profile = null, entries = null, outFile = null, catalog = null, file = null;
            problem = null;
            for (var i = 0; i < args.Length; i++)
            {
                string? Next() => i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal) ? args[++i] : null;
                switch (args[i])
                {
                    case "--profile" when profile is null && Next() is { } v: profile = v; break;
                    case "--entries" when entries is null && Next() is { } v: entries = v; break;
                    case "--out" when outFile is null && Next() is { } v: outFile = v; break;
                    case "--catalog" when catalog is null && Next() is { } v: catalog = v; break;
                    case var a when !a.StartsWith("--", StringComparison.Ordinal) && file is null: file = a; break;
                    default: problem = "unknown, repeated or incomplete option"; break;
                }
                if (problem is not null) break;
            }
            options = new Options(profile, entries, outFile, catalog, file);
            return problem is null;
        }
    }

    // ---- scan ----

    private int Scan(CancellationToken ct)
    {
        ScanReport report;
        try { report = services.Scan(ct); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            return Fail($"the scan could not run ({ex.GetType().Name})");
        }
        output.WriteLine(report.Overall is { } score ? $"health score: {score}/100 (based on {report.BasedOn} of 6 measurements)" : "health score: not enough measurements yet");
        foreach (var item in report.Items)
            output.WriteLine($"  {item.Input}: {(item.Status == ScanItemStatus.Collected ? "measured" : "missing - " + Text.Clean(item.Reason))}");
        output.WriteLine(report.FindingLines.Count == 0 ? "findings: none" : "findings:");
        foreach (var line in report.FindingLines) output.WriteLine("  " + line);
        return report.Overall is null ? 2 : 0;
    }

    // ---- plan / import ----

    private int Plan(Options o)
    {
        if (o.File is not null || o.Out is not null || (o.Profile is null) == (o.Entries is null)) return Fail("plan needs exactly one of --profile <id> or --entries <id,id,...>");
        if (!LoadCatalog(o.Catalog, out var catalog)) return 1;

        IReadOnlyList<string> ids;
        if (o.Profile is not null)
        {
            if (!ConfigDocumentCodec.IsEntryId(o.Profile)) return Fail("not a valid profile id");
            if (catalog.Profiles.FirstOrDefault(p => p.Id == o.Profile) is not { } profile)
                return Fail(catalog.Profiles.Count == 0 ? "this catalog has no profiles" : "unknown profile; available: " + string.Join(", ", catalog.Profiles.Select(p => p.Id)));
            ids = profile.EntryIds;
        }
        else
        {
            var parts = o.Entries!.Split(',');
            if (parts.Length > ConfigDocumentCodec.MaxEntryIds || !parts.All(ConfigDocumentCodec.IsEntryId) || parts.Distinct().Count() != parts.Length)
                return Fail("--entries must be distinct entry ids separated by commas");
            ids = parts;
        }
        return PlanIds(catalog, ids);
    }

    private int Import(Options o)
    {
        if (o.File is null || o.Profile is not null || o.Entries is not null || o.Out is not null) return Fail("import needs exactly one file");
        byte[] bytes;
        try
        {
            if (new FileInfo(o.File).Length > ConfigDocumentCodec.MaxBytes) return Rejected("the file is too large");
            bytes = File.ReadAllBytes(o.File);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return Fail("the file could not be read"); }
        if (!ConfigDocumentCodec.TryParse(bytes, out var doc, out var why)) return Rejected(why);
        if (!LoadCatalog(o.Catalog, out var catalog)) return 1;

        output.WriteLine($"config: {doc.EntryIds.Count} entry id(s)" + (doc.ProfileId is { } p ? $", profile '{p}'" : "") + $", {doc.WinGetPackageIds.Count} app(s)");
        if (doc.ProfileId is { } pid && catalog.Profiles.Count > 0 && catalog.Profiles.All(x => x.Id != pid)) return Rejected("the profile is not in this catalog");
        if (doc.CatalogVersion is { } v && v > catalog.Version) output.WriteLine("note: exported from a newer catalog than this one");
        if (doc.WinGetPackageIds.Count > 0)
        {
            output.WriteLine("apps listed (a checklist only; nothing is installed):");
            foreach (var id in doc.WinGetPackageIds) output.WriteLine("  " + id);
        }
        var result = doc.EntryIds.Count == 0 ? 0 : PlanIds(catalog, doc.EntryIds);
        output.WriteLine("nothing was applied.");
        return result;
    }

    private int Rejected(string reason)
    {
        error.WriteLine("rejected: " + reason);
        return 2;
    }

    private bool LoadCatalog(string? explicitDir, out LoadedCatalog catalog)
    {
        catalog = new LoadedCatalog([], [], 0, []);
        var dir = services.ResolveCatalogDir(explicitDir);
        if (dir is null) { Fail("catalog/entries folder not found (use --catalog <folder>)"); return false; }
        catalog = CatalogSource.Load(dir);
        foreach (var problem in catalog.Problems) error.WriteLine("warning: " + problem);
        return true;
    }

    private int PlanIds(LoadedCatalog catalog, IReadOnlyList<string> ids)
    {
        var unknown = ids.Where(id => catalog.Find(id) is null).ToList();
        if (unknown.Count > 0)
        {
            foreach (var id in unknown) error.WriteLine($"rejected: unknown entry id '{id}'"); // ids here already passed the id check
            error.WriteLine("nothing was planned.");
            return 2;
        }
        var entries = ids.Select(id => catalog.Find(id)!).ToList();
        var (pc, featureVersion) = services.ReadPc();
        var report = DryRunPlanner.Plan(entries, ids.ToHashSet(StringComparer.Ordinal), pc, featureVersion);

        output.WriteLine("DRY-RUN on a simulated PC: nothing is changed, and the values shown as 'now' are assumed, not read from this PC. Dependency checks (printers, Bluetooth, battery) are not evaluated here.");
        if (report.ManagedPcBanner) output.WriteLine(PcProfile.ManagedBannerText);
        var excluded = 0;
        foreach (var r in report.Entries)
        {
            var entry = catalog.Find(r.EntryId)!;
            if (r.Disposition == EntryDisposition.Planned)
            {
                output.WriteLine($"WOULD CHANGE  {r.EntryId} [{entry.Tier}] {Text.Clean(entry.Title)}");
                foreach (var c in r.Changes) output.WriteLine($"    {c.Description}  (now {c.Current ?? "unknown"}, would be {c.Target})");
                output.WriteLine("    " + ReversibilityText(entry.Reversibility));
            }
            else
            {
                excluded++;
                output.WriteLine($"EXCLUDED      {r.EntryId} [{entry.Tier}] {(r.Disposition == EntryDisposition.Skipped ? "not selected" : "refused")}{(r.DiagnosisOnly ? ", finding only" : "")}: {Text.Clean(r.Reason)}");
            }
        }
        foreach (var issue in report.PreflightIssues) output.WriteLine("note: " + Text.Clean(issue));
        output.WriteLine($"{report.Entries.Count - excluded} would change, {excluded} excluded. Nothing was applied.");
        return excluded == 0 ? 0 : 2;
    }

    private static string ReversibilityText(Reversibility r) => r switch
    {
        Reversibility.Reversible => "can be undone",
        Reversibility.PartlyReversible => "can only be partly undone",
        _ => "cannot be undone",
    };

    // ---- export ----

    private int Export(Options o)
    {
        if (o.Entries is not null || o.File is not null) return Fail("export takes only --profile and --out");
        if (o.Profile is not null && !ConfigDocumentCodec.IsEntryId(o.Profile)) return Fail("not a valid profile id");
        var dir = services.ResolveCatalogDir(o.Catalog);
        if (dir is null && (o.Profile is not null || o.Catalog is not null)) return Fail("catalog/entries folder not found (use --catalog <folder>)");
        var catalog = dir is null ? null : CatalogSource.Load(dir);

        IReadOnlyList<string> ids = [];
        if (o.Profile is not null)
        {
            if (catalog!.Profiles.FirstOrDefault(p => p.Id == o.Profile) is not { } profile) return Fail("unknown profile");
            ids = profile.EntryIds;
        }
        // Phase 1 applies nothing, so there are no "applied" ids to list: a profile's ids, or none.
        var doc = new ConfigDocument(ConfigDocumentCodec.CurrentFormatVersion, o.Profile, ids, catalog is { Version: > 0 } ? catalog.Version : null, []);
        string json;
        try { json = ConfigDocumentCodec.Serialize(doc); }
        catch (ArgumentException) { return Fail("the catalog holds an id that cannot be exported"); }

        if (o.Out is null) { output.WriteLine(json); return 0; }
        try
        {
            using var file = new FileStream(o.Out, FileMode.CreateNew, FileAccess.Write, FileShare.None); // never overwrites
            using var writer = new StreamWriter(file, new System.Text.UTF8Encoding(false));
            writer.Write(json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return Fail("the file could not be created (it may already exist)"); }
        output.WriteLine("exported to the file.");
        return 0;
    }
}

internal static class Text
{
    /// <summary>Plain single-line text: control characters (terminal escapes included) are dropped.</summary>
    public static string Clean(string? s) => new((s ?? "").Where(c => !char.IsControl(c)).Take(300).ToArray());
}
