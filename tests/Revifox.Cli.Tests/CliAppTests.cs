using System.Text;
using Revifox.Catalog;
using Revifox.Diagnostics;
using Revifox.Engine;

namespace Revifox.Cli.Tests;

public sealed class CliAppTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-cli-tests-" + Guid.NewGuid().ToString("N"));
    private readonly string _catalogDir;

    public CliAppTests()
    {
        _catalogDir = Path.Combine(_dir, "entries");
        Directory.CreateDirectory(_catalogDir);
        WriteCatalog("a.json", withProfiles: true);
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string EntryJson(string id, string tier, string publisher, string startupName) => $$"""
        {"id":"{{id}}","title":"Stop {{startupName}} from starting","explanation":"Test entry.","tier":"{{tier}}","reversibility":"Reversible","targetPublisher":"{{publisher}}","oemRole":"None",
         "compatibility":{"featureVersions":["11-26H2"],"editions":["Home","Pro","Enterprise","Education"],"architectures":["X64"]},"dependencyChecks":[],"testedOn":[],
         "validation":[{"featureVersion":"11-26H2","status":"FakeTested"}],
         "operations":[{"op":"DisableStartupEntry","entry":"{{startupName}}","state":"Disabled"},{"op":"DisableStartupEntry","entry":"{{startupName}}","state":"Enabled"}],
         "detect":[{"op":"DisableStartupEntry","entry":"{{startupName}}","state":"Disabled"}],"apply":[{"op":"DisableStartupEntry","entry":"{{startupName}}","state":"Disabled"}],
         "verify":[{"op":"DisableStartupEntry","entry":"{{startupName}}","state":"Disabled"}],"undo":[{"op":"DisableStartupEntry","entry":"{{startupName}}","state":"Enabled"}]}
        """;

    private void WriteCatalog(string name, bool withProfiles) => File.WriteAllText(Path.Combine(_catalogDir, name), $$"""
        {"schemaVersion":2,"minEngineVersion":"1.0.0","version":5,
         "entries":[{{EntryJson("stop-spotify", "Safe", "ThirdParty", "Spotify")}},{{EntryJson("stop-onedrive", "NeedsOk", "Microsoft", "OneDrive")}}]
         {{(withProfiles ? ""","profiles":[{"id":"gaming","tier":"NeedsOk","title":"Gaming","explanation":"x","entryIds":["stop-spotify","stop-onedrive"]},{"id":"ghost","tier":"Safe","title":"Ghost","explanation":"x","entryIds":["stop-spotify","no-such-entry"]}]""" : "")}}}
        """);

    private static readonly PcProfile Unmanaged = new(WindowsEdition.Pro, CpuArchitecture.X64, new Revifox.Core.ManagedPcAssessment(Revifox.Core.ManagedPcState.Unmanaged, []));
    private static readonly PcProfile Managed = new(WindowsEdition.Pro, CpuArchitecture.X64, new Revifox.Core.ManagedPcAssessment(Revifox.Core.ManagedPcState.Managed, []));

    private (int Code, string Out, string Err) Run(string[] args, PcProfile? pc = null, string feature = "11-26H2", ScanReport? scan = null)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var services = new CliServices(dir => dir, () => (pc ?? Unmanaged, feature), _ => scan ?? throw new InvalidOperationException("scan must not run"));
        var code = new CliApp(output, error, services).Run(args, TestContext.Current.CancellationToken);
        return (code, output.ToString(), error.ToString());
    }

    private string Cat => _catalogDir;

    // ---- argument handling ----

    [Fact]
    public void Help_prints_usage_and_no_arguments_is_a_usage_error()
    {
        var help = Run(["--help"]);
        Assert.Equal(0, help.Code);
        Assert.Contains("never changes anything", help.Out);
        Assert.Equal(1, Run([]).Code);
    }

    [Theory]
    [InlineData("apply")]
    [InlineData("fix")]
    [InlineData("undo")]
    [InlineData("\u001b[2J")]
    public void Unknown_verbs_including_any_apply_are_usage_errors(string verb)
    {
        var r = Run([verb, "--entries", "stop-spotify"]);
        Assert.Equal(1, r.Code);
        Assert.Equal("", r.Out);
        Assert.False(r.Err.Contains('\u001b'));
    }

    [Theory]
    [InlineData("plan")]
    [InlineData("plan", "--profile", "gaming", "--entries", "stop-spotify")]
    [InlineData("plan", "--entries", "Not_An_Id")]
    [InlineData("plan", "--entries", "a,a")]
    [InlineData("plan", "--profile")]
    [InlineData("plan", "--bogus", "x")]
    [InlineData("plan", "--entries", "stop-spotify", "extra-file")]
    [InlineData("scan", "--profile", "gaming")]
    [InlineData("import")]
    [InlineData("import", "a", "b")]
    [InlineData("export", "--entries", "stop-spotify")]
    public void Bad_arguments_are_usage_errors_and_change_nothing(params string[] args)
    {
        Assert.Equal(1, Run([.. args, "--catalog", Cat]).Code);
    }

    // ---- dry-run plan ----

    [Fact]
    public void Plan_shows_what_would_change_and_that_nothing_is_applied()
    {
        var r = Run(["plan", "--entries", "stop-spotify", "--catalog", Cat]);
        Assert.Equal(0, r.Code);
        Assert.Contains("DRY-RUN on a simulated PC", r.Out);
        Assert.Contains("WOULD CHANGE  stop-spotify [Safe]", r.Out);
        Assert.Contains("set startup entry 'Spotify' to enabled:Disabled", r.Out);
        Assert.Contains("can be undone", r.Out);
        Assert.Contains("Nothing was applied.", r.Out);
    }

    [Fact]
    public void A_named_NeedsOk_entry_counts_as_ticked_and_a_profile_plans_its_entries()
    {
        var r = Run(["plan", "--profile", "gaming", "--catalog", Cat]);
        Assert.Equal(0, r.Code);
        Assert.Contains("stop-spotify", r.Out);
        Assert.Contains("stop-onedrive [NeedsOk]", r.Out);
        Assert.Contains("2 would change, 0 excluded", r.Out);
    }

    [Fact]
    public void A_managed_pc_or_unknown_version_excludes_everything_with_the_reason()
    {
        var managed = Run(["plan", "--entries", "stop-spotify", "--catalog", Cat], Managed);
        Assert.Equal(2, managed.Code);
        Assert.Contains("EXCLUDED", managed.Out);
        Assert.Contains("managed", managed.Out);
        Assert.Contains(PcProfile.ManagedBannerText, managed.Out);

        var unknownVersion = Run(["plan", "--entries", "stop-spotify", "--catalog", Cat], feature: "");
        Assert.Equal(2, unknownVersion.Code);
        Assert.Contains("EXCLUDED", unknownVersion.Out);
        Assert.Contains("finding only", unknownVersion.Out);
    }

    [Fact]
    public void Unknown_entry_ids_are_reported_and_nothing_is_planned()
    {
        var r = Run(["plan", "--entries", "stop-spotify,no-such-entry", "--catalog", Cat]);
        Assert.Equal(2, r.Code);
        Assert.Contains("unknown entry id 'no-such-entry'", r.Err);
        Assert.DoesNotContain("WOULD CHANGE", r.Out);

        Assert.Equal(2, Run(["plan", "--profile", "ghost", "--catalog", Cat]).Code); // a profile naming a missing entry
        Assert.Equal(1, Run(["plan", "--profile", "nope", "--catalog", Cat]).Code);
    }

    [Fact]
    public void A_missing_catalog_folder_or_a_catalog_without_profiles_is_reported()
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var none = new CliServices(_ => null, () => (Unmanaged, "11-26H2"), _ => throw new InvalidOperationException());
        Assert.Equal(1, new CliApp(output, error, none).Run(["plan", "--entries", "stop-spotify"], TestContext.Current.CancellationToken));
        Assert.Contains("catalog/entries folder not found", error.ToString());

        File.Delete(Path.Combine(_catalogDir, "a.json"));
        WriteCatalog("b.json", withProfiles: false);
        var r = Run(["plan", "--profile", "gaming", "--catalog", Cat]);
        Assert.Equal(1, r.Code);
        Assert.Contains("no profiles", r.Err);
    }

    [Fact]
    public void A_broken_catalog_file_is_skipped_with_a_warning_that_does_not_echo_its_content()
    {
        File.WriteAllText(Path.Combine(_catalogDir, "z.json"), "{ \"evil\u001b[2J\": 1 }");
        var r = Run(["plan", "--entries", "stop-spotify", "--catalog", Cat]);
        Assert.Equal(0, r.Code);
        Assert.Contains("z.json: not a valid catalog document", r.Err);
        Assert.False(r.Err.Contains('\u001b'));
    }

    // ---- export / import ----

    [Fact]
    public void Export_writes_ids_only_never_overwrites_and_import_plans_it_without_applying()
    {
        var file = Path.Combine(_dir, "config.json");
        var export = Run(["export", "--profile", "gaming", "--out", file, "--catalog", Cat]);
        Assert.Equal(0, export.Code);
        Assert.True(Revifox.Core.ConfigDocumentCodec.TryParse(File.ReadAllBytes(file), out var doc, out _));
        Assert.Equal("gaming", doc!.ProfileId);
        Assert.Equal(["stop-spotify", "stop-onedrive"], doc.EntryIds);
        Assert.Equal(5, doc.CatalogVersion);

        var before = File.ReadAllText(file);
        Assert.Equal(1, Run(["export", "--profile", "gaming", "--out", file, "--catalog", Cat]).Code); // refuses to overwrite
        Assert.Equal(before, File.ReadAllText(file));

        var import = Run(["import", file, "--catalog", Cat]);
        Assert.Equal(0, import.Code);
        Assert.Contains("WOULD CHANGE  stop-spotify", import.Out);
        Assert.Contains("nothing was applied.", import.Out);
    }

    [Fact]
    public void Export_to_the_console_and_an_unknown_profile()
    {
        var r = Run(["export", "--profile", "gaming", "--catalog", Cat]);
        Assert.Equal(0, r.Code);
        Assert.Contains("\"formatVersion\": 1", r.Out);
        Assert.Equal(1, Run(["export", "--profile", "nope", "--catalog", Cat]).Code);
    }

    [Fact]
    public void Import_rejects_unknown_ids_hostile_files_and_oversize_files_without_echoing_them()
    {
        string Write(string name, byte[] bytes) { var p = Path.Combine(_dir, name); File.WriteAllBytes(p, bytes); return p; }

        var unknown = Run(["import", Write("u.json", Encoding.UTF8.GetBytes("""{"formatVersion":1,"entryIds":["stop-spotify","no-such-entry"]}""")), "--catalog", Cat]);
        Assert.Equal(2, unknown.Code);
        Assert.Contains("unknown entry id 'no-such-entry'", unknown.Err);
        Assert.DoesNotContain("WOULD CHANGE", unknown.Out);

        var hostile = Run(["import", Write("h.json", Encoding.UTF8.GetBytes("""{"formatVersion":1,"entryIds":["EVIL\u001b[2J"]}""")), "--catalog", Cat]);
        Assert.Equal(2, hostile.Code);
        Assert.DoesNotContain("EVIL", hostile.Err + hostile.Out);

        Assert.Equal(2, Run(["import", Write("big.json", new byte[Revifox.Core.ConfigDocumentCodec.MaxBytes + 1]), "--catalog", Cat]).Code);
        Assert.Equal(1, Run(["import", Path.Combine(_dir, "missing.json"), "--catalog", Cat]).Code);

        var ghostProfile = Run(["import", Write("p.json", Encoding.UTF8.GetBytes("""{"formatVersion":1,"profileId":"nope","entryIds":["stop-spotify"]}""")), "--catalog", Cat]);
        Assert.Equal(2, ghostProfile.Code);
    }

    [Fact]
    public void Import_lists_apps_as_a_checklist_only()
    {
        var file = Path.Combine(_dir, "apps.json");
        File.WriteAllText(file, """{"formatVersion":1,"entryIds":[],"winGetPackageIds":["Git.Git","Notepad++.Notepad++"]}""");
        var r = Run(["import", file, "--catalog", Cat]);
        Assert.Equal(0, r.Code);
        Assert.Contains("a checklist only; nothing is installed", r.Out);
        Assert.Contains("Notepad++.Notepad++", r.Out);
    }

    // ---- scan ----

    [Fact]
    public void Scan_prints_the_score_inputs_and_findings()
    {
        var report = new ScanReport(82, 5, [new ScanItem("boot", ScanItemStatus.Collected), new ScanItem("stability", ScanItemStatus.Missing, "an event log could not be read")],
            ["FreeSpace (Notice, Actionable)"]);
        var r = Run(["scan"], scan: report);
        Assert.Equal(0, r.Code);
        Assert.Contains("health score: 82/100 (based on 5 of 6 measurements)", r.Out);
        Assert.Contains("boot: measured", r.Out);
        Assert.Contains("stability: missing - an event log could not be read", r.Out);
        Assert.Contains("FreeSpace", r.Out);

        Assert.Equal(2, Run(["scan"], scan: new ScanReport(null, 3, [], [])).Code); // too few measurements
    }
}
