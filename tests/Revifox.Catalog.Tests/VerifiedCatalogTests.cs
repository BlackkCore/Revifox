using System.Reflection;

namespace Revifox.Catalog.Tests;

/// <summary>
/// Provenance guarantees for <see cref="VerifiedCatalog"/> and <see cref="VerifiedCatalogEntry"/>:
/// unforgeable constructors, pinned-root binding, revocation exclusion, freshness/expiration flags, and deep-copy materialization.
/// </summary>
public sealed class VerifiedCatalogTests
{
    [Fact]
    public void VerifiedCatalog_and_VerifiedCatalogEntry_have_no_public_constructors()
    {
        Assert.Empty(typeof(VerifiedCatalog).GetConstructors(BindingFlags.Public | BindingFlags.Instance));
        Assert.Empty(typeof(VerifiedCatalogEntry).GetConstructors(BindingFlags.Public | BindingFlags.Instance));
    }

    [Fact]
    public void Accepted_verification_mints_VerifiedCatalog_bound_to_pinned_root_and_revocations()
    {
        using var p = new Pki();
        var spec = new Spec(p);
        var entryId = spec.Cat.Entries[0].Id;

        var res = CatalogVerifier.Verify(spec.Build(), VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(Spec.T0), Spec.Engine, p.RootPub);
        Assert.True(res.IsAccepted);
        Assert.NotNull(res.VerifiedCatalog);

        var vc = res.VerifiedCatalog;
        Assert.True(vc.MatchesPinnedRoot(p.RootPub));
        Assert.False(vc.MatchesPinnedRoot(p.Other.ExportSubjectPublicKeyInfo()));
        Assert.True(vc.IsFresh);
        Assert.False(vc.HasExpiredKey);
        Assert.False(vc.IsRevoked(entryId));

        var ve = vc.TryGetEntry(entryId);
        Assert.NotNull(ve);
        Assert.Same(vc, ve.Catalog);

        // Materialize produces independent copies (caller cannot corrupt internal verified entry)
        var copy1 = ve.Materialize();
        var copy2 = ve.Materialize();
        Assert.NotSame(copy1, copy2);
        Assert.Equal(copy1.Id, copy2.Id);
    }

    [Fact]
    public void Rejected_or_revoked_catalog_never_exposes_untrusted_or_revoked_entries()
    {
        using var p = new Pki();
        var badSpec = new Spec(p) { KlSigner = p.Other };
        var rejected = CatalogVerifier.Verify(badSpec.Build(), VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(Spec.T0), Spec.Engine, p.RootPub);
        Assert.False(rejected.IsAccepted);
        Assert.Null(rejected.VerifiedCatalog);

        var entryId = Fx.ValidCatalog().Entries[0].Id;
        var revSpec = new Spec(p) { Rev = Spec.Revoke(1, (entryId, RevocationAction.RecommendUndo)) };
        var accepted = CatalogVerifier.Verify(revSpec.Build(), VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(Spec.T0), Spec.Engine, p.RootPub);
        Assert.True(accepted.IsAccepted);
        Assert.NotNull(accepted.VerifiedCatalog);
        Assert.True(accepted.VerifiedCatalog.IsRevoked(entryId));
        Assert.Null(accepted.VerifiedCatalog.TryGetEntry(entryId));
    }

    [Fact]
    public void Stale_timestamp_is_surfaced_as_not_fresh_on_VerifiedCatalog()
    {
        using var p = new Pki();
        var spec = new Spec(p) { WithTimestamp = false };
        var res = CatalogVerifier.Verify(spec.Build(), VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(Spec.T0), Spec.Engine, p.RootPub);
        Assert.True(res.IsAccepted);
        Assert.NotNull(res.VerifiedCatalog);
        Assert.False(res.VerifiedCatalog.IsFresh);
    }
}
