using System.Text;
using Revifox.CatalogSign;
using static Revifox.Catalog.Tests.Spec;

namespace Revifox.Catalog.Tests;

/// <summary>The offline signing tool (tools/catalog-sign): its output must be exactly what the verifier and store accept. Temp dirs and throwaway keys only.</summary>
public sealed class SignerTests : IDisposable
{
    private readonly string _tmp = Path.Combine(Path.GetTempPath(), "pch-sign-" + Guid.NewGuid().ToString("N"));
    private readonly (string Pem, string Pub) _root = CatalogSigner.GenerateKeyPair();
    private readonly (string Pem, string Pub) _cat = CatalogSigner.GenerateKeyPair();

    public SignerTests() => Directory.CreateDirectory(_tmp);

    public void Dispose() => Directory.Delete(_tmp, recursive: true);

    private static byte[] CatalogJsonBytes(Catalog c) => new UTF8Encoding(false).GetBytes(CatalogJson.Serialize(c));

    private CatalogBundle Release(Catalog? c = null, long rev = 0, long issued = T0 - 10, long ttl = 7 * 86_400)
    {
        var catalog = CatalogJsonBytes(c ?? Fx.ValidCatalog());
        var manifest = CatalogSigner.SignManifest(_cat.Pem, catalog);
        return new CatalogBundle(
            CatalogSigner.SignKeyList(_root.Pem, _cat.Pub, 1, T0 - 100, T0 + 30 * 86_400),
            manifest,
            CatalogSigner.SignTimestamp(_cat.Pem, manifest, rev, issued, issued + ttl),
            rev == 0 ? null : CatalogSigner.SignRevocations(_cat.Pem, rev, [new RevocationEntry { EntryId = "x-y", Reason = RevocationReason.Broken, Action = RevocationAction.StopOffering }]),
            new Dictionary<string, byte[]> { [Manifest.CatalogArtifactName] = catalog });
    }

    private VerificationResult V(CatalogBundle b) =>
        CatalogVerifier.Verify(b, VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(T0), Engine, Convert.FromHexString(_root.Pub));

    [Fact]
    public void A_release_made_by_the_tool_is_accepted_with_no_warnings()
    {
        var r = V(Release());
        Assert.True(r.IsAccepted, r.Reason.ToString());
        Assert.Empty(r.Warnings);
    }

    [Fact]
    public void A_release_with_revocations_is_accepted()
    {
        var r = V(Release(rev: 3));
        Assert.True(r.IsAccepted);
        Assert.Equal(3, r.NewState!.HighestRevocationVersion);
    }

    [Fact]
    public void The_tools_payload_bytes_equal_the_independent_test_builders()
    {
        using var pki = new Pki();
        var theirs = new Spec(pki).Build();
        Assert.True(CatalogCodec.TryDecodeManifest(theirs.Manifest, out var a));
        Assert.True(CatalogCodec.TryDecodeManifest(Release().Manifest, out var b));
        Assert.Equal(CatalogCodec.PayloadBytes(a!.Payload), CatalogCodec.PayloadBytes(b!.Payload));
    }

    [Fact]
    public void The_tool_refuses_to_sign_a_catalog_that_fails_lint()
    {
        var evil = Fx.Cat(Fx.SvcEntry("WinDefend", ServiceStartType.Disabled, ServiceStartType.Automatic));
        var ex = Assert.Throws<SigningException>(() => CatalogSigner.SignManifest(_cat.Pem, CatalogJsonBytes(evil)));
        Assert.Contains("fails lint", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_tool_refuses_a_catalog_that_does_not_parse()
    {
        Assert.Throws<SigningException>(() => CatalogSigner.SignManifest(_cat.Pem, Encoding.UTF8.GetBytes("{}")));
        Assert.Throws<SigningException>(() => CatalogSigner.SignManifest(_cat.Pem, [0xFF, 0xFE]));
    }

    [Fact]
    public void The_root_key_cannot_be_made_the_catalog_key()
    {
        Assert.Throws<SigningException>(() => CatalogSigner.SignKeyList(_root.Pem, _root.Pub, 1, T0 - 1, T0 + 1));
    }

    [Fact]
    public void Bad_key_list_inputs_are_refused()
    {
        Assert.Throws<SigningException>(() => CatalogSigner.SignKeyList(_root.Pem, "zz", 1, 1, 2));
        Assert.Throws<SigningException>(() => CatalogSigner.SignKeyList(_root.Pem, "00", 1, 1, 2));
        Assert.Throws<SigningException>(() => CatalogSigner.SignKeyList(_root.Pem, _cat.Pub, 0, 1, 2));
        Assert.Throws<SigningException>(() => CatalogSigner.SignKeyList(_root.Pem, _cat.Pub, 1, 2, 2));
        Assert.Throws<SigningException>(() => CatalogSigner.SignKeyList("not a pem", _cat.Pub, 1, 1, 2));
    }

    [Fact]
    public void A_timestamp_that_would_never_confirm_freshness_is_refused()
    {
        var m = CatalogSigner.SignManifest(_cat.Pem, CatalogJsonBytes(Fx.ValidCatalog()));
        Assert.Throws<SigningException>(() => CatalogSigner.SignTimestamp(_cat.Pem, m, 0, 1, 1 + 9 * 86_400));
        Assert.Throws<SigningException>(() => CatalogSigner.SignTimestamp(_cat.Pem, m, 0, 5, 5));
        Assert.Throws<SigningException>(() => CatalogSigner.SignTimestamp(_cat.Pem, [1, 2], 0, 1, 2));
    }

    [Fact]
    public void Extra_artifacts_are_hash_listed_and_catalog_json_cannot_be_overridden()
    {
        var cat = CatalogJsonBytes(Fx.ValidCatalog());
        var m = CatalogSigner.SignManifest(_cat.Pem, cat, new Dictionary<string, byte[]> { ["notes.txt"] = [1, 2, 3] });
        Assert.True(CatalogCodec.TryDecodeManifest(m, out var d));
        Assert.Equal(["catalog.json", "notes.txt"], d!.Payload.Artifacts.Select(a => a.Name));
        Assert.Throws<SigningException>(() => CatalogSigner.SignManifest(_cat.Pem, cat, new Dictionary<string, byte[]> { ["catalog.json"] = [1] }));
    }

    [Fact]
    public void A_tool_signed_release_goes_through_the_store_end_to_end_on_disk()
    {
        var store = new CatalogStore(new DiskCatalogDirectory(Path.Combine(_tmp, "store")), Engine, Convert.FromHexString(_root.Pub));
        Assert.True(store.Update(Release(), DateTimeOffset.FromUnixTimeSeconds(T0)).Swapped);
        Assert.True(store.Load(DateTimeOffset.FromUnixTimeSeconds(T0))!.IsAccepted);
        var down = Fx.ValidCatalog() with { Version = 6 };
        Assert.Equal(VerificationReason.Downgrade, store.Update(Release(down), DateTimeOffset.FromUnixTimeSeconds(T0)).Verification.Reason);
    }

    // ---- CLI ----

    private (int Code, string Out, string Err) Cli(params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        return (Revifox.CatalogSign.Cli.Run(args, o, e), o.ToString(), e.ToString());
    }

    private string P(string name) => Path.Combine(_tmp, name);

    [Fact]
    public void The_cli_produces_a_release_directory_that_its_own_verify_command_accepts()
    {
        var dir = Path.Combine(_tmp, "rel");
        Directory.CreateDirectory(dir);
        Assert.Equal(0, Cli("keygen", "--private", P("root.pem"), "--public", P("root.pub")).Code);
        Assert.Equal(0, Cli("keygen", "--private", P("cat.pem"), "--public", P("cat.pub")).Code);
        File.WriteAllBytes(Path.Combine(dir, "catalog.json"), CatalogJsonBytes(Fx.ValidCatalog()));
        Assert.Equal(0, Cli("keylist", "--root-key", P("root.pem"), "--catalog-public", P("cat.pub"), "--version", "1", "--not-before", (T0 - 100).ToString(), "--expires", (T0 + 86_400).ToString(), "--out", Path.Combine(dir, "keylist.json")).Code);
        Assert.Equal(0, Cli("manifest", "--catalog-key", P("cat.pem"), "--catalog", Path.Combine(dir, "catalog.json"), "--out", Path.Combine(dir, "manifest.json")).Code);
        Assert.Equal(0, Cli("timestamp", "--catalog-key", P("cat.pem"), "--manifest", Path.Combine(dir, "manifest.json"), "--revocations-version", "1", "--issued", (T0 - 5).ToString(), "--expires", (T0 + 86_400).ToString(), "--out", Path.Combine(dir, "timestamp.json")).Code);
        Assert.Equal(0, Cli("revocations", "--catalog-key", P("cat.pem"), "--version", "1", "--entry", "old-thing:Unsafe:RecommendUndo", "--out", Path.Combine(dir, "revocations.json")).Code);
        var (code, output, _) = Cli("verify", "--dir", dir, "--root-public", P("root.pub"), "--engine", Engine, "--now", T0.ToString());
        Assert.Equal(0, code);
        Assert.Contains("Accepted", output, StringComparison.Ordinal);

        File.AppendAllText(Path.Combine(dir, "catalog.json"), " ");
        var bad = Cli("verify", "--dir", dir, "--root-public", P("root.pub"), "--engine", Engine, "--now", T0.ToString());
        Assert.Equal(2, bad.Code);
        Assert.Contains("ArtifactHashMismatch", bad.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void The_cli_never_overwrites_an_existing_file()
    {
        Assert.Equal(0, Cli("keygen", "--private", P("k.pem"), "--public", P("k.pub")).Code);
        var before = File.ReadAllText(P("k.pem"));
        var again = Cli("keygen", "--private", P("k.pem"), "--public", P("k2.pub"));
        Assert.Equal(1, again.Code);
        Assert.Equal(before, File.ReadAllText(P("k.pem")));
    }

    [Fact]
    public void The_cli_refuses_to_write_a_private_key_inside_a_git_working_tree()
    {
        Directory.CreateDirectory(Path.Combine(_tmp, "repo", ".git"));
        Directory.CreateDirectory(Path.Combine(_tmp, "repo", "sub"));
        var r = Cli("keygen", "--private", Path.Combine(_tmp, "repo", "sub", "k.pem"), "--public", P("k.pub"));
        Assert.Equal(1, r.Code);
        Assert.Contains("git working tree", r.Err, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(_tmp, "repo", "sub", "k.pem")));
    }

    [Theory]
    [InlineData("nonsense")]
    [InlineData("keygen")]
    public void The_cli_reports_bad_usage_with_a_nonzero_exit_code(string cmd) => Assert.Equal(1, Cli(cmd).Code);

    [Fact]
    public void The_cli_with_no_arguments_prints_usage_to_stderr()
    {
        var r = Cli();
        Assert.Equal(1, r.Code);
        Assert.Contains("keygen", r.Err, StringComparison.Ordinal);
    }

    [Fact]
    public void A_revocation_entry_with_an_undefined_enum_value_is_refused()
    {
        Assert.Equal(1, Cli("revocations", "--catalog-key", P("x"), "--version", "1", "--entry", "a-b:7:StopOffering", "--out", P("r.json")).Code);
        Assert.Equal(1, Cli("revocations", "--catalog-key", P("x"), "--version", "1", "--entry", "a-b:Unsafe", "--out", P("r.json")).Code);
    }

    [Fact]
    public void The_repository_ignores_key_material()
    {
        var ignore = File.ReadAllText(Path.Combine(SchemaTests.RepoRoot(), ".gitignore"));
        foreach (var pattern in new[] { "*.pem", "*.pk8", "*.key", "catalog-keys/" })
            Assert.Contains(pattern, ignore, StringComparison.Ordinal);
    }

    [Fact]
    public void No_private_key_material_is_checked_in_anywhere()
    {
        // scoped to the source folders: the repo root can also contain agent worktrees and ignored scratch folders
        var root = SchemaTests.RepoRoot();
        string[] skip = [Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar, Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar];
        foreach (var dir in new[] { "src", "tests", "tools", "catalog", "docs" }.Select(d => Path.Combine(root, d)).Where(Directory.Exists))
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).Where(f => !skip.Any(s => f.Contains(s, StringComparison.Ordinal)) && (f.EndsWith(".cs", StringComparison.Ordinal) || f.EndsWith(".json", StringComparison.Ordinal) || f.EndsWith(".md", StringComparison.Ordinal) || f.EndsWith(".pem", StringComparison.Ordinal))))
                Assert.DoesNotContain("-----BEGIN " + "PRIVATE KEY", File.ReadAllText(f), StringComparison.Ordinal);
    }
}
