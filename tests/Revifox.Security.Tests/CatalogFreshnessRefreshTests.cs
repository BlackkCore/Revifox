using Revifox.Catalog;
using Revifox.CatalogSign;
using Revifox.Engine.Host;
using Revifox.Ipc.Contracts;

namespace Revifox.Security.Tests;

/// <summary>a catalog that would go stale, or a newly revoked key, reaches an installed host as signed metadata the engine verifies itself. The sender's word counts for nothing.</summary>
public sealed class CatalogFreshnessRefreshTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2027, 3, 1, 12, 0, 0, TimeSpan.Zero);
    private const string Engine = "1.1.0";
    private readonly string _work = Path.Combine(Path.GetTempPath(), "revifox-refresh-" + Guid.NewGuid().ToString("N")[..10]);
    private readonly (string Pem, string Pub) _root = CatalogSigner.GenerateKeyPair(), _catalog = CatalogSigner.GenerateKeyPair(), _rogue = CatalogSigner.GenerateKeyPair();
    private readonly byte[] _manifest;
    private readonly string _store;
    private readonly byte[] _rootKey;

    public CatalogFreshnessRefreshTests()
    {
        Directory.CreateDirectory(_work);
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln"))) dir = dir.Parent;
        var entries = Path.Combine(_work, "entries");
        Directory.CreateDirectory(entries);
        foreach (var f in Directory.EnumerateFiles(Path.Combine(dir!.FullName, "catalog", "entries"), "*.json")) File.Copy(f, Path.Combine(entries, Path.GetFileName(f)));
        var catalog = CatalogSigner.Assemble(entries, 7);
        _manifest = CatalogSigner.SignManifest(_catalog.Pem, catalog);
        _rootKey = Convert.FromHexString(_root.Pub);
        _store = Path.Combine(_work, "store");
        var t = T0.ToUnixTimeSeconds();
        var bundle = new CatalogBundle(CatalogSigner.SignKeyList(_root.Pem, _catalog.Pub, 1, t - 3600, t + 365 * 86400), _manifest,
            Timestamp(t - 3600, t + 6 * 86400), Revocations(1), new Dictionary<string, byte[]> { [Revifox.Catalog.Manifest.CatalogArtifactName] = catalog });
        Assert.True(new CatalogStore(new DiskCatalogDirectory(_store), Engine, _rootKey).Update(bundle, T0).Swapped);
    }

    public void Dispose() { try { Directory.Delete(_work, true); } catch { } }

    private byte[] Timestamp(long issued, long expires, string? pem = null, long revocations = 1) => CatalogSigner.SignTimestamp(pem ?? _catalog.Pem, _manifest, revocations, issued, expires);
    private byte[] Revocations(long version, string? pem = null) => CatalogSigner.SignRevocations(pem ?? _catalog.Pem, version, []);
    private readonly StringWriter _log = new();
    private HostCatalogRefresher Refresher(string? dir = null) => new(dir ?? _store, Engine, _rootKey, () => T0.AddDays(7), _log);
    private bool Fresh(DateTimeOffset at) => new CatalogStore(new DiskCatalogDirectory(_store), Engine, _rootKey).Load(at)?.VerifiedCatalog?.IsFresh == true;

    [Fact]
    public void A_stale_catalog_becomes_fresh_only_through_a_newer_signed_timestamp()
    {
        var later = T0.AddDays(7);
        Assert.False(Fresh(later));   // the seeded timestamp expired a day ago: forward changes are refused until it is refreshed
        var t = later.ToUnixTimeSeconds();

        // Replaying the stored (expired) timestamp can never make the catalog fresh: its own expiry still decides.
        _ = Refresher().Refresh(Timestamp(T0.ToUnixTimeSeconds() - 3600, T0.ToUnixTimeSeconds() + 6 * 86400), Revocations(1), null);
        Assert.False(Fresh(later));

        var forged = Refresher().Refresh(Timestamp(t - 60, t + 6 * 86400, _rogue.Pem), Revocations(1), null);
        Assert.Equal(CatalogRefreshOutcome.Rejected, forged.Outcome);
        Assert.Equal(CatalogRefreshOutcome.Rejected, Refresher().Refresh([1, 2, 3], Revocations(1), null).Outcome);
        Assert.False(Fresh(later));

        var ok = Refresher().Refresh(Timestamp(t - 60, t + 6 * 86400), Revocations(1), null);
        Assert.True(CatalogRefreshOutcome.Refreshed == ok.Outcome, _log.ToString());
        Assert.Equal(7, ok.CatalogVersion);
        Assert.True(Fresh(later));
    }

    [Fact]
    public void A_running_session_that_loaded_a_stale_catalog_regains_forward_eligibility_only_when_nothing_but_the_timestamp_changed()
    {
        // Mirrors EngineHostRunner.ForwardCatalogStillCurrent: the session pins the verified state it loaded and re-reads the store before every forward change.
        var later = T0.AddDays(7);
        var t = later.ToUnixTimeSeconds();
        CatalogStore Store() => new(new DiskCatalogDirectory(_store), Engine, _rootKey);
        var loaded = Store().Load(later)!;
        Assert.False(loaded.VerifiedCatalog!.IsFresh);
        bool Eligible() => Store().LoadCurrent(later) is { VerifiedCatalog: { IsFresh: true } } now && EngineHostRunner.SameVerifiedBinding(now.NewState, loaded.NewState!);

        Assert.False(Eligible());
        Assert.Equal(CatalogRefreshOutcome.Refreshed, Refresher().Refresh(Timestamp(t - 60, t + 6 * 86400), Revocations(1), null).Outcome);
        Assert.True(Eligible());   // same revocation list and manifest: the session that asked for the refresh can continue

        // A new revocation list changes what the session was bound to: it refuses forward changes (fail closed) until the next session loads it.
        Assert.Equal(CatalogRefreshOutcome.Refreshed, Refresher().Refresh(Timestamp(t - 30, t + 7 * 86400, revocations: 2), Revocations(2), null).Outcome);
        Assert.False(Eligible());
    }

    [Fact]
    public void A_revocation_list_can_only_move_forward_and_must_be_signed_by_the_catalog_key()
    {
        var t = T0.AddDays(7).ToUnixTimeSeconds();
        Assert.Equal(CatalogRefreshOutcome.Refreshed, Refresher().Refresh(Timestamp(t - 60, t + 6 * 86400, revocations: 2), Revocations(2), null).Outcome);
        // Going back to revocation list 1 would un-revoke whatever list 2 revoked: refused, and the stored list stays at 2.
        Assert.Equal(CatalogRefreshOutcome.Rejected, Refresher().Refresh(Timestamp(t - 30, t + 7 * 86400, revocations: 1), Revocations(1), null).Outcome);
        Assert.Equal(CatalogRefreshOutcome.Rejected, Refresher().Refresh(Timestamp(t - 30, t + 7 * 86400, revocations: 3), Revocations(3, _rogue.Pem), null).Outcome);
        Assert.Equal(2, new CatalogStore(new DiskCatalogDirectory(_store), Engine, _rootKey).Load(T0.AddDays(7))!.NewState!.HighestRevocationVersion);
    }

    [Fact]
    public void Without_a_verified_store_or_pinned_root_nothing_is_accepted_and_nothing_is_created()
    {
        var t = T0.AddDays(7).ToUnixTimeSeconds();
        var missing = Path.Combine(_work, "no-such-store");
        Assert.Equal(CatalogRefreshOutcome.Unavailable, Refresher(missing).Refresh(Timestamp(t, t + 86400), Revocations(1), null).Outcome);
        Assert.False(Directory.Exists(missing));
        Assert.Equal(CatalogRefreshOutcome.Unavailable, new HostCatalogRefresher(_store, Engine, [], () => T0, TextWriter.Null).Refresh(Timestamp(t, t + 86400), Revocations(1), null).Outcome);
    }

    [Fact]
    public void The_wire_request_carries_only_small_base64_metadata()
    {
        string B64(int n) => Convert.ToBase64String(new byte[n].Select(_ => (byte)7).ToArray());
        Assert.Null(RequestValidator.ValidateRefreshCatalog(new RefreshCatalogBody { Timestamp = B64(700), Revocations = B64(500), KeyList = B64(600) }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateRefreshCatalog(new RefreshCatalogBody { Timestamp = B64(RequestValidator.MaxCatalogMetadataBytes + 1), Revocations = B64(10) }));   // a catalog never fits
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateRefreshCatalog(new RefreshCatalogBody { Timestamp = "not base64 !!", Revocations = B64(10) }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateRefreshCatalog(new RefreshCatalogBody { Timestamp = "", Revocations = B64(10) }));
        Assert.Equal(ErrorCode.Malformed, RequestValidator.ValidateRefreshCatalog(new RefreshCatalogBody { Timestamp = B64(10), Revocations = B64(10), KeyList = "***" }));
    }

    [Fact]
    public async Task The_app_feed_hands_the_published_files_over_unread_and_only_when_updates_are_enabled()
    {
        var calls = new List<string>();
        var transport = new FakeTransport(calls);
        var feed = new Revifox.App.Engine.CatalogMetadataFeed("https://github.com/BlackkCore/Revifox", transport, () => true);
        var body = await feed.FetchAsync(CancellationToken.None);
        Assert.NotNull(body);
        Assert.Equal(Convert.ToBase64String([1, 2, 3]), body!.Timestamp);
        Assert.All(calls, c => Assert.StartsWith("https://github.com/BlackkCore/Revifox/releases/download/catalog-metadata/", c, StringComparison.Ordinal));
        Assert.Null(await new Revifox.App.Engine.CatalogMetadataFeed("https://github.com/BlackkCore/Revifox", transport, () => false).FetchAsync(CancellationToken.None));
        Assert.Null(await new Revifox.App.Engine.CatalogMetadataFeed("https://evil.example/x/y", transport, () => true).FetchAsync(CancellationToken.None));
    }

    private sealed class FakeTransport(List<string> calls) : Revifox.Updater.IGitHubReleaseTransport
    {
        public Task<Revifox.Updater.GitHubApiResponse> FetchReleasesAsync(Uri apiUri, CancellationToken ct) => throw new NotSupportedException();
        public Task<byte[]> DownloadBytesAsync(Uri uri, long maxBytes, CancellationToken ct) { calls.Add(uri.ToString()); return Task.FromResult(new byte[] { 1, 2, 3 }); }
    }
}
