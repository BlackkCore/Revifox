using Revifox.Catalog;
using Revifox.CatalogSign;

namespace Revifox.Security.Tests;

/// <summary>the production catalog gate refuses everything that is not a complete, current, exactly assembled release under the production roots. Disposable keys only.</summary>
public sealed class ProductionCatalogGateTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2027, 3, 1, 12, 0, 0, TimeSpan.Zero);
    private const string Engine = "1.1.0";
    private readonly string _work = Path.Combine(Path.GetTempPath(), "revifox-gate-" + Guid.NewGuid().ToString("N")[..10]);
    private readonly (string Pem, string Pub) _root = CatalogSigner.GenerateKeyPair(), _release = CatalogSigner.GenerateKeyPair(), _catalog = CatalogSigner.GenerateKeyPair();
    private readonly string _entries;

    public ProductionCatalogGateTests()
    {
        Directory.CreateDirectory(_work);
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) dir = dir.Parent;
        _entries = Path.Combine(_work, "entries");
        Directory.CreateDirectory(_entries);
        foreach (var f in Directory.EnumerateFiles(Path.Combine(dir!.FullName, "catalog", "entries"), "*.json")) File.Copy(f, Path.Combine(_entries, Path.GetFileName(f)));
    }

    public void Dispose() { try { Directory.Delete(_work, true); } catch { } }

    private string Bundle(long? issued = null, long? tsExpires = null, long? keyExpires = null, long revocationsAtTimestamp = 1, bool timestamp = true, bool revocations = true, bool keylist = true, (string Pem, string Pub)? rootKey = null)
    {
        var dir = Path.Combine(_work, "b-" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(dir);
        var t = Now.ToUnixTimeSeconds();
        var catalog = CatalogSigner.Assemble(_entries, 7);
        File.WriteAllBytes(Path.Combine(dir, "catalog.json"), catalog);
        var manifest = CatalogSigner.SignManifest(_catalog.Pem, catalog);
        File.WriteAllBytes(Path.Combine(dir, "manifest.json"), manifest);
        if (keylist) File.WriteAllBytes(Path.Combine(dir, "keylist.json"), CatalogSigner.SignKeyList((rootKey ?? _root).Pem, _catalog.Pub, 1, t - 3600, keyExpires ?? t + 365 * 86400));
        if (revocations) File.WriteAllBytes(Path.Combine(dir, "revocations.json"), CatalogSigner.SignRevocations(_catalog.Pem, 1, []));
        if (timestamp) File.WriteAllBytes(Path.Combine(dir, "timestamp.json"), CatalogSigner.SignTimestamp(_catalog.Pem, manifest, revocationsAtTimestamp, issued ?? t - 3600, tsExpires ?? t + 6 * 86400));
        return dir;
    }

    private IReadOnlyList<string> Check(string dir, string? root = null, string? release = null, string? entries = null) =>
        ProductionGate.Check(dir, entries ?? _entries, root ?? _root.Pub, release ?? _release.Pub, Engine, Now);

    [Fact]
    public void A_fresh_complete_exactly_assembled_bundle_under_the_given_roots_passes()
        => Assert.Empty(Check(Bundle()));

    [Theory]
    [InlineData("timestamp")]
    [InlineData("revocations")]
    [InlineData("keylist")]
    public void A_missing_required_file_is_refused_even_though_a_bundle_without_it_would_verify_with_a_warning(string missing)
    {
        var dir = Bundle(timestamp: missing != "timestamp", revocations: missing != "revocations", keylist: missing != "keylist");
        Assert.Contains(Check(dir), f => f.Contains("Missing", StringComparison.Ordinal) && f.Contains(missing, StringComparison.Ordinal));
    }

    [Fact]
    public void A_catalog_signed_under_another_root_is_refused_as_wrong_root_or_development_signed()
    {
        var devRoot = CatalogSigner.GenerateKeyPair();
        Assert.NotEmpty(Check(Bundle(rootKey: devRoot)));
    }

    [Fact]
    public void An_expired_timestamp_is_refused_where_the_verifier_alone_only_warns()
    {
        var t = Now.ToUnixTimeSeconds();
        var dir = Bundle(issued: t - 9 * 86400, tsExpires: t - 2 * 86400);
        var failure = Assert.Single(Check(dir));
        Assert.Contains("warning", failure, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_timestamp_that_goes_stale_within_the_margin_is_refused()
        => Assert.NotEmpty(Check(Bundle(tsExpires: Now.ToUnixTimeSeconds() + 2 * 3600)));

    [Fact]
    public void A_key_list_that_expires_within_the_margin_is_refused()
        => Assert.NotEmpty(Check(Bundle(keyExpires: Now.ToUnixTimeSeconds() + 2 * 3600)));

    [Fact]
    public void A_timestamp_that_names_another_revocation_list_version_is_an_incomplete_revocation_set_and_is_refused()
        => Assert.NotEmpty(Check(Bundle(revocationsAtTimestamp: 2)));

    [Fact]
    public void A_catalog_that_differs_from_the_reviewed_entries_is_refused()
    {
        var dir = Bundle();
        var changed = Path.Combine(_work, "changed-entries");
        Directory.CreateDirectory(changed);
        var files = Directory.EnumerateFiles(_entries, "*.json").Order(StringComparer.Ordinal).ToList();
        foreach (var f in files.Skip(1)) File.Copy(f, Path.Combine(changed, Path.GetFileName(f)));   // one reviewed entry file gone
        Assert.Contains(Check(dir, entries: changed), f => f.Contains("reviewed entries", StringComparison.Ordinal));
    }

    [Fact]
    public void Equal_or_empty_or_malformed_pins_are_refused()
    {
        var dir = Bundle();
        Assert.Contains(Check(dir, release: _root.Pub), f => f.Contains("distinct", StringComparison.Ordinal));
        Assert.Contains(Check(dir, root: ""), f => f.Contains("empty", StringComparison.Ordinal));
        Assert.Contains(Check(dir, release: "zz"), f => f.Contains("SubjectPublicKeyInfo", StringComparison.Ordinal));
    }

    [Fact]
    public void The_committed_catalog_directory_is_refused_once_its_timestamp_has_lapsed()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) dir = dir.Parent;
        var failures = ProductionGate.Check(Path.Combine(dir!.FullName, "catalog", "signed"), Path.Combine(dir.FullName, "catalog", "entries"),
            Revifox.Engine.Host.EngineHostTrustConfig.ProductionRootPublicKeyHex, _release.Pub, Engine, Now);
        Assert.Contains(failures, f => f.StartsWith("Accepted only with warnings", StringComparison.Ordinal));
    }

    [Fact]
    public void The_command_line_exits_nonzero_for_a_refusal_and_zero_for_a_pass()
    {
        var good = Bundle();
        string Hex(string v) { var p = Path.Combine(_work, Guid.NewGuid().ToString("N")); File.WriteAllText(p, v); return p; }
        string[] Args(string dir) => ["verify-production", "--dir", dir, "--entries", _entries, "--root-public", Hex(_root.Pub), "--release-root-public", Hex(_release.Pub), "--engine", Engine, "--now", Now.ToUnixTimeSeconds().ToString()];
        Assert.Equal(0, Cli.Run(Args(good), new StringWriter(), new StringWriter()));
        var bad = Bundle(timestamp: false);
        var err = new StringWriter();
        Assert.Equal(3, Cli.Run(Args(bad), new StringWriter(), err));
        Assert.Contains("refused:", err.ToString(), StringComparison.Ordinal);
    }
}
