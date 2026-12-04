using System.Security.Cryptography;
using static Revifox.Catalog.Tests.Spec;

namespace Revifox.Catalog.Tests;

/// <summary>Spec section 18 / M4 acceptance 2: every rejection with a minimal tampered bundle. Keys are generated per test class instance.</summary>
public sealed class VerifierTests : IDisposable
{
    private readonly Pki _k = new();

    public void Dispose() => _k.Dispose();

    private Spec S() => new(_k);

    private VerificationResult V(CatalogBundle b, VerifierState? state = null, long now = T0, IReadOnlySet<string>? applied = null) =>
        CatalogVerifier.Verify(b, state ?? VerifierState.Initial, DateTimeOffset.FromUnixTimeSeconds(now), Engine, _k.RootPub, applied);

    private static void Rejected(VerificationResult r, VerificationReason why)
    {
        Assert.Equal(VerificationStatus.Rejected, r.Status);
        Assert.Equal(why, r.Reason);
        Assert.Null(r.Catalog);
        Assert.Null(r.NewState);
    }

    private VerificationResult Accepted(CatalogBundle b, VerifierState? state = null, long now = T0)
    {
        var r = V(b, state, now);
        Assert.True(r.IsAccepted, $"expected Accepted, got {r.Status}/{r.Reason} {string.Join(",", r.LintCodes)}");
        Assert.NotNull(r.Catalog);
        Assert.NotNull(r.NewState);
        return r;
    }

    private string RootId => CatalogCodec.KeyId(_k.RootPub);
    private string CatId => CatalogCodec.KeyId(_k.CatPub);

    // ---- happy path ----

    [Fact]
    public void A_correctly_signed_bundle_is_accepted_with_no_warnings()
    {
        var r = Accepted(S().Build());
        Assert.Empty(r.Warnings);
        Assert.Equal(VerificationReason.None, r.Reason);
        Assert.Equal(CatalogJson.Serialize(Fx.ValidCatalog()), CatalogJson.Serialize(r.Catalog!));
        Assert.Equal(7, r.NewState!.HighestAcceptedVersion);
        Assert.Equal(1, r.NewState.HighestKeyListVersion);
        Assert.Equal(CatId, r.NewState.CatalogKeyId);
    }

    [Fact]
    public void Verification_is_a_pure_function_of_its_inputs()
    {
        var b = S().Build();
        Assert.Equal(V(b).NewState, V(b).NewState);
        Assert.Equal(V(b).Reason, V(b).Reason);
    }

    [Fact]
    public void Bad_arguments_are_programmer_errors_not_verdicts()
    {
        var b = S().Build();
        Assert.Throws<ArgumentException>(() => CatalogVerifier.Verify(b, VerifierState.Initial, At(T0), "1.2", _k.RootPub));
        Assert.Throws<ArgumentException>(() => CatalogVerifier.Verify(b, VerifierState.Initial, At(T0), Engine, [1, 2, 3]));
    }

    private static DateTimeOffset At(long unix) => DateTimeOffset.FromUnixTimeSeconds(unix);

    // ---- wrong key ----

    [Fact]
    public void Key_list_signed_by_a_key_that_is_not_the_pinned_root_is_rejected() =>
        Rejected(V(new Spec(_k) { KlSigner = _k.Other }.Build()), VerificationReason.KeyListNotSignedByRoot);

    [Fact]
    public void Key_list_signed_by_an_attacker_but_claiming_the_roots_key_id_is_rejected() =>
        Rejected(V(new Spec(_k) { KlSigner = _k.Other, KlSignerId = RootId }.Build()), VerificationReason.KeyListNotSignedByRoot);

    [Fact]
    public void A_whole_bundle_from_a_different_root_is_rejected_under_the_pinned_root()
    {
        using var evil = new Pki();
        Rejected(V(new Spec(evil).Build()), VerificationReason.KeyListNotSignedByRoot);
    }

    [Fact]
    public void Key_list_whose_envelope_names_another_key_id_is_rejected()
    {
        var b = S().Build();
        var text = Utf8Text(b.KeyList).Replace(RootId, new string('a', 64), StringComparison.Ordinal);
        Rejected(V(b with { KeyList = Spec.Utf8(text) }), VerificationReason.KeyListNotSignedByRoot);
    }

    [Fact]
    public void Manifest_signed_by_the_catalog_key_id_but_a_different_key_is_a_bad_signature() =>
        Rejected(V(new Spec(_k) { CatSigner = _k.Other, CatSignerId = CatId }.Build()), VerificationReason.BadSignature);

    [Fact]
    public void Manifest_signed_by_a_key_the_key_list_does_not_name_is_rejected() =>
        Rejected(V(new Spec(_k) { CatSigner = _k.Other }.Build()), VerificationReason.CatalogKeyNotNamed);

    [Fact]
    public void The_root_key_cannot_sign_catalogs_directly() =>
        Rejected(V(new Spec(_k) { CatSigner = _k.Root }.Build()), VerificationReason.CatalogKeyNotNamed);

    [Fact]
    public void The_root_key_cannot_be_named_as_the_catalog_key() =>
        Rejected(V(new Spec(_k) { CatalogKeyPublic = _k.RootPub, CatalogKeyPrivate = _k.Root }.Build()), VerificationReason.Malformed);

    [Fact]
    public void Manifest_keeping_its_signature_but_naming_another_key_id_is_rejected()
    {
        var b = S().Build();
        var text = Utf8Text(b.Manifest).Replace(CatId, new string('0', 64), StringComparison.Ordinal);
        Rejected(V(b with { Manifest = Spec.Utf8(text) }), VerificationReason.CatalogKeyNotNamed);
    }

    [Fact]
    public void Timestamp_signed_with_a_wrong_key_is_rejected()
    {
        var forged = new Spec(_k) { CatSigner = _k.Other, CatSignerId = CatId }.Build();
        Rejected(V(S().Build() with { Timestamp = forged.Timestamp }), VerificationReason.BadSignature);
    }

    [Fact]
    public void Revocation_list_signed_with_a_wrong_key_is_rejected()
    {
        var forged = new Spec(_k) { Rev = Revoke(1), CatSigner = _k.Other, CatSignerId = CatId }.Build();
        Rejected(V(S().Build() with { Revocations = forged.Revocations }), VerificationReason.BadSignature);
    }

    [Fact]
    public void Revocation_list_naming_an_unlisted_key_is_rejected()
    {
        var forged = new Spec(_k) { Rev = Revoke(1), CatSigner = _k.Other }.Build();
        Rejected(V(S().Build() with { Revocations = forged.Revocations }), VerificationReason.CatalogKeyNotNamed);
    }

    [Fact]
    public void Key_list_whose_key_id_does_not_match_its_public_key_is_rejected() =>
        Rejected(V(new Spec(_k) { EditKeyList = k => k with { CatalogKeyId = new string('0', 64) } }.Build()), VerificationReason.Malformed);

    [Fact]
    public void Key_list_with_a_non_hex_public_key_is_rejected() =>
        Rejected(V(new Spec(_k) { EditKeyList = k => k with { CatalogPublicKey = "zz" } }.Build()), VerificationReason.Malformed);

    [Fact]
    public void Key_list_with_a_key_on_another_curve_is_rejected()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Rejected(V(new Spec(_k) { CatalogKeyPublic = p384.ExportSubjectPublicKeyInfo(), CatalogKeyPrivate = p384 }.Build()), VerificationReason.Malformed);
    }

    private static string Utf8Text(byte[] b) => System.Text.Encoding.UTF8.GetString(b);

    // ---- key list expiry (NotBefore inclusive, Expires exclusive; boundaries at one-second resolution) ----

    [Theory]
    [InlineData(-1, VerificationReason.KeyListNotYetValid)]
    [InlineData(0, VerificationReason.None)]
    [InlineData(1, VerificationReason.None)]
    public void Key_list_not_before_boundary(long offset, VerificationReason expected)
    {
        var r = V(new Spec(_k) { KlNotBefore = T0 + 500 }.Build(), now: T0 + 500 + offset);
        Assert.Equal(expected, r.Reason);
        Assert.Equal(expected == VerificationReason.None, r.IsAccepted);
    }

    [Theory]
    [InlineData(-1, VerificationReason.None)]
    [InlineData(0, VerificationReason.KeyListExpired)]
    [InlineData(1, VerificationReason.KeyListExpired)]
    [InlineData(86_400, VerificationReason.KeyListExpired)]
    public void Key_list_expiry_boundary(long offset, VerificationReason expected)
    {
        var s = new Spec(_k);
        var r = V(s.Build(), now: s.KlExpires + offset);
        Assert.Equal(expected, r.Reason);
        Assert.Equal(expected == VerificationReason.None, r.IsAccepted);
    }

    [Fact]
    public void Key_list_that_expires_before_it_starts_is_rejected() =>
        Rejected(V(new Spec(_k) { KlNotBefore = T0 + 10, KlExpires = T0 + 10 }.Build(), now: T0 + 10), VerificationReason.Malformed);

    // ---- tampering ----

    [Fact]
    public void A_flipped_byte_in_the_catalog_is_a_hash_mismatch()
    {
        var b = S().Build();
        var bytes = (byte[])b.Artifacts[Manifest.CatalogArtifactName].Clone();
        bytes[bytes.Length / 2] ^= 1;
        Rejected(V(b with { Artifacts = new Dictionary<string, byte[]> { [Manifest.CatalogArtifactName] = bytes } }), VerificationReason.ArtifactHashMismatch);
    }

    [Fact]
    public void An_extra_artifact_not_in_the_manifest_is_rejected()
    {
        var b = S().Build();
        var files = new Dictionary<string, byte[]>(b.Artifacts) { ["extra.bin"] = [1] };
        Rejected(V(b with { Artifacts = files }), VerificationReason.ArtifactSetMismatch);
    }

    [Fact]
    public void A_missing_artifact_is_rejected() =>
        Rejected(V(S().Build() with { Artifacts = new Dictionary<string, byte[]>() }), VerificationReason.ArtifactSetMismatch);

    [Fact]
    public void An_artifact_under_another_name_is_rejected()
    {
        var b = S().Build();
        Rejected(V(b with { Artifacts = new Dictionary<string, byte[]> { ["catalog2.json"] = b.Artifacts[Manifest.CatalogArtifactName] } }), VerificationReason.ArtifactSetMismatch);
    }

    [Fact]
    public void A_manifest_listing_an_artifact_that_was_not_delivered_is_rejected() =>
        Rejected(V(new Spec(_k)
        {
            EditManifest = m => m with { Artifacts = [.. m.Artifacts, new ManifestArtifact { Name = "more.json", Sha256 = new string('0', 64) }] },
        }.Build()), VerificationReason.ArtifactSetMismatch);

    [Fact]
    public void A_manifest_without_the_catalog_artifact_is_rejected() =>
        Rejected(V(new Spec(_k)
        {
            EditManifest = m => m with { Artifacts = [new ManifestArtifact { Name = "other.json", Sha256 = m.Artifacts[0].Sha256 }] },
        }.Build()), VerificationReason.Malformed);

    [Theory]
    [InlineData("../catalog.json")]
    [InlineData("a/b.json")]
    [InlineData("C:\\x.json")]
    [InlineData("Catalog.JSON")]
    [InlineData("")]
    public void A_manifest_artifact_name_that_is_not_a_plain_name_is_rejected(string name) =>
        Rejected(V(new Spec(_k)
        {
            EditManifest = m => m with { Artifacts = [.. m.Artifacts, new ManifestArtifact { Name = name, Sha256 = m.Artifacts[0].Sha256 }] },
        }.Build()), VerificationReason.Malformed);

    [Fact]
    public void A_manifest_with_duplicate_artifact_names_is_rejected() =>
        Rejected(V(new Spec(_k) { EditManifest = m => m with { Artifacts = [m.Artifacts[0], m.Artifacts[0]] } }.Build()), VerificationReason.Malformed);

    [Fact]
    public void A_manifest_edited_after_signing_fails_its_signature()
    {
        var b = S().Build();
        var text = Utf8Text(b.Manifest);
        var edited = text.Replace("\"version\":7", "\"version\":8", StringComparison.Ordinal);
        Assert.NotEqual(text, edited);
        Rejected(V(b with { Manifest = Spec.Utf8(edited) }), VerificationReason.BadSignature);
    }

    [Fact]
    public void A_key_list_edited_after_signing_fails_the_root_signature()
    {
        var b = S().Build();
        var s = new Spec(_k);
        var text = Utf8Text(b.KeyList);
        var edited = text.Replace($"\"expires\":{s.KlExpires}", $"\"expires\":{s.KlExpires + 999_999}", StringComparison.Ordinal);
        Assert.NotEqual(text, edited);
        Rejected(V(b with { KeyList = Spec.Utf8(edited) }), VerificationReason.KeyListNotSignedByRoot);
    }

    [Fact]
    public void A_manifest_whose_version_disagrees_with_the_catalog_is_rejected() =>
        Rejected(V(new Spec(_k) { EditManifest = m => m with { Version = 8 } }.Build()), VerificationReason.ManifestMismatch);

    [Fact]
    public void A_manifest_whose_min_engine_disagrees_with_the_catalog_is_rejected() =>
        Rejected(V(new Spec(_k) { EditManifest = m => m with { MinEngineVersion = "0.9.0" } }.Build()), VerificationReason.ManifestMismatch);

    // ---- version: downgrade vs replay ----

    [Fact]
    public void A_lower_version_than_the_highest_accepted_is_a_downgrade() =>
        Rejected(V(S().Build(), new VerifierState { HighestAcceptedVersion = 8, ContentSha256 = "x" }), VerificationReason.Downgrade);

    [Fact]
    public void The_same_version_with_different_content_is_a_replay_not_a_downgrade()
    {
        var first = Accepted(S().Build());
        var other = new Spec(_k) { Cat = Fx.Cat(Fx.Entry()) with { Version = 7 } }.Build();
        Rejected(V(other, first.NewState), VerificationReason.Replay);
    }

    [Fact]
    public void The_same_version_and_content_re_signed_is_accepted_again()
    {
        var first = Accepted(S().Build());
        Accepted(S().Build(), first.NewState); // ECDSA signatures are randomised: re-signing must not look like a replay
    }

    [Fact]
    public void A_higher_version_is_accepted_and_advances_the_state()
    {
        var first = Accepted(S().Build());
        var next = Accepted(new Spec(_k) { Cat = Fx.ValidCatalog() with { Version = 9 } }.Build(), first.NewState);
        Assert.Equal(9, next.NewState!.HighestAcceptedVersion);
        Assert.NotEqual(first.NewState!.ContentSha256, next.NewState.ContentSha256);
    }

    [Fact]
    public void Downgrade_after_a_real_accept_is_rejected()
    {
        var v9 = Accepted(new Spec(_k) { Cat = Fx.ValidCatalog() with { Version = 9 } }.Build());
        Rejected(V(S().Build(), v9.NewState), VerificationReason.Downgrade);
    }

    // ---- compatibility: ignored, not rejected ----

    [Fact]
    public void A_newer_schema_is_ignored_not_rejected()
    {
        var r = V(new Spec(_k) { Cat = Fx.ValidCatalog() with { SchemaVersion = CatalogSchema.CurrentVersion + 1 } }.Build());
        Assert.Equal(VerificationStatus.Ignored, r.Status);
        Assert.Equal(VerificationReason.Incompatible, r.Reason);
        Assert.Null(r.Catalog);
        Assert.Null(r.NewState);
    }

    [Fact]
    public void A_newer_schema_that_this_engine_cannot_even_parse_is_still_just_ignored()
    {
        var s = new Spec(_k) { CatalogBytes = Utf8("{\"schemaVersion\":" + (CatalogSchema.CurrentVersion + 1) + ",\"somethingNew\":[1,2,3]}") };
        s.EditManifest = m => m with { SchemaVersion = CatalogSchema.CurrentVersion + 1 };
        Assert.Equal(VerificationStatus.Ignored, V(s.Build()).Status);
    }

    [Fact]
    public void A_catalog_needing_a_newer_engine_is_ignored() =>
        Assert.Equal(VerificationStatus.Ignored, V(new Spec(_k) { Cat = Fx.ValidCatalog() with { MinEngineVersion = "9.0.0" } }.Build()).Status);

    [Fact]
    public void A_catalog_needing_exactly_this_engine_is_accepted() =>
        Accepted(new Spec(_k) { Cat = Fx.ValidCatalog() with { MinEngineVersion = Engine } }.Build());

    [Fact]
    public void An_ignored_catalog_leaves_no_state_behind()
    {
        var r = V(new Spec(_k) { Cat = Fx.ValidCatalog() with { SchemaVersion = CatalogSchema.CurrentVersion + 1, Version = 99 } }.Build());
        Assert.Equal(VerificationStatus.Ignored, r.Status);
        Assert.Null(r.NewState); // a later compatible catalog with a lower version is still acceptable
    }

    [Fact]
    public void A_malformed_min_engine_version_is_rejected() =>
        Rejected(V(new Spec(_k) { EditManifest = m => m with { MinEngineVersion = "1.0" } }.Build()), VerificationReason.Malformed);

    // ---- A3: a correctly signed catalog is still linted (ENGINE-MUST #1) ----

    [Fact]
    public void A_signed_catalog_that_disables_defender_fails_lint_and_is_rejected_with_the_lint_codes()
    {
        var evil = Fx.Cat(Fx.SvcEntry("WinDefend", ServiceStartType.Disabled, ServiceStartType.Automatic));
        var expected = CatalogLinter.Lint(evil).Where(f => f.Severity == LintSeverity.Error).Select(f => f.Code).Distinct().Order(StringComparer.Ordinal).ToList();
        Assert.NotEmpty(expected);
        var r = V(new Spec(_k) { Cat = evil }.Build());
        Rejected(r, VerificationReason.LintFailed);
        Assert.Equal(expected, r.LintCodes);
    }

    [Fact]
    public void A_signed_catalog_with_an_unknown_operation_is_rejected_as_lint_failed()
    {
        var json = CatalogJson.Serialize(Fx.ValidCatalog());
        var evil = json.Replace("\"DisableStartupEntry\"", "\"RunProgram\"", StringComparison.Ordinal);
        Assert.NotEqual(json, evil);
        var r = V(new Spec(_k) { CatalogBytes = Utf8(evil) }.Build());
        Rejected(r, VerificationReason.LintFailed);
        Assert.Contains("CAT-OP-UNKNOWN", r.LintCodes);
    }

    [Fact]
    public void A_signed_catalog_with_an_unknown_field_is_malformed()
    {
        var json = CatalogJson.Serialize(Fx.ValidCatalog());
        var evil = json.Replace("\"version\": 7", "\"version\": 7, \"extra\": 1", StringComparison.Ordinal);
        Assert.NotEqual(json, evil);
        Rejected(V(new Spec(_k) { CatalogBytes = Utf8(evil) }.Build()), VerificationReason.Malformed);
    }

    [Fact]
    public void A_signed_catalog_with_duplicate_keys_is_malformed()
    {
        var json = CatalogJson.Serialize(Fx.ValidCatalog());
        var evil = json.Replace("\"version\": 7", "\"version\": 7, \"version\": 8", StringComparison.Ordinal);
        Assert.NotEqual(json, evil);
        Rejected(V(new Spec(_k) { CatalogBytes = Utf8(evil) }.Build()), VerificationReason.Malformed);
    }

    [Fact]
    public void An_empty_catalog_file_that_matches_its_hash_is_malformed() =>
        Rejected(V(new Spec(_k) { CatalogBytes = [] }.Build()), VerificationReason.Malformed);

    [Fact]
    public void A_catalog_with_a_utf8_bom_is_malformed() =>
        Rejected(V(new Spec(_k) { CatalogBytes = [0xEF, 0xBB, 0xBF, .. Utf8(CatalogJson.Serialize(Fx.ValidCatalog()))] }.Build()), VerificationReason.Malformed);

    [Fact]
    public void A_catalog_with_invalid_utf8_is_malformed() =>
        Rejected(V(new Spec(_k) { CatalogBytes = [0xC3, 0x28] }.Build()), VerificationReason.Malformed);

    [Fact]
    public void A_catalog_with_json_null_is_malformed() =>
        Rejected(V(new Spec(_k) { CatalogBytes = Utf8("null") }.Build()), VerificationReason.Malformed);

    // ---- timestamp: freshness is a warning, never a block ----

    [Fact]
    public void A_stale_timestamp_is_accepted_with_a_freshness_warning()
    {
        var s = new Spec(_k);
        var r = Accepted(s.Build(), now: s.TsExpires + 86_400);
        Assert.Equal([VerificationWarning.CatalogFreshnessUnconfirmed], r.Warnings);
        Assert.NotEmpty(r.Catalog!.Entries); // the fixes are still offered
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, true)]
    [InlineData(1, true)]
    public void Timestamp_expiry_boundary(long offset, bool warns)
    {
        var s = new Spec(_k);
        Assert.Equal(warns, Accepted(s.Build(), now: s.TsExpires + offset).Warnings.Contains(VerificationWarning.CatalogFreshnessUnconfirmed));
    }

    [Fact]
    public void A_missing_timestamp_warns_but_accepts() =>
        Assert.Equal([VerificationWarning.CatalogFreshnessUnconfirmed], Accepted(new Spec(_k) { WithTimestamp = false }.Build()).Warnings);

    [Fact]
    public void A_timestamp_for_an_older_manifest_warns_but_accepts() =>
        Assert.Contains(VerificationWarning.CatalogFreshnessUnconfirmed, Accepted(new Spec(_k) { EditTimestamp = t => t with { ManifestVersion = 6 } }.Build()).Warnings);

    [Fact]
    public void A_timestamp_announcing_a_newer_manifest_warns_that_this_bundle_is_behind() =>
        Assert.Contains(VerificationWarning.CatalogFreshnessUnconfirmed, Accepted(new Spec(_k) { EditTimestamp = t => t with { ManifestVersion = 8 } }.Build()).Warnings);

    [Fact]
    public void A_timestamp_announcing_a_newer_revocation_list_than_the_bundle_has_warns() =>
        Assert.Contains(VerificationWarning.CatalogFreshnessUnconfirmed, Accepted(new Spec(_k) { EditTimestamp = t => t with { RevocationsVersion = 5 } }.Build()).Warnings);

    [Fact]
    public void A_timestamp_that_never_goes_stale_does_not_confirm_freshness() =>
        Assert.Contains(VerificationWarning.CatalogFreshnessUnconfirmed,
            Accepted(new Spec(_k) { TsExpires = T0 + 365 * 86_400 }.Build()).Warnings);

    [Fact]
    public void A_timestamp_for_the_same_version_but_different_content_is_rejected() =>
        Rejected(V(new Spec(_k) { EditTimestamp = t => t with { ManifestSha256 = new string('0', 64) } }.Build()), VerificationReason.TimestampMismatch);

    [Fact]
    public void A_timestamp_that_expires_before_it_was_issued_is_rejected() =>
        Rejected(V(new Spec(_k) { TsIssued = T0, TsExpires = T0 - 1 }.Build()), VerificationReason.Malformed);

    // ---- revocation ----

    [Fact]
    public void A_revoked_entry_is_removed_from_the_offered_set_and_reported()
    {
        var r = Accepted(new Spec(_k) { Rev = Revoke(1, ("disable-print-spooler", RevocationAction.StopOffering)) }.Build());
        Assert.Equal(["disable-foo-helper-startup"], r.Catalog!.Entries.Select(e => e.Id));
        Assert.Equal(["disable-print-spooler"], r.Revocations.Select(e => e.EntryId));
        Assert.Empty(r.RevokedApplied);
        Assert.Equal(1, r.NewState!.HighestRevocationVersion);
    }

    [Fact]
    public void A_revoked_entry_that_is_already_applied_is_reported_for_undo()
    {
        var rev = Revoke(1, ("disable-print-spooler", RevocationAction.RecommendUndo), ("disable-foo-helper-startup", RevocationAction.StopOffering));
        var b = new Spec(_k) { Rev = rev }.Build();
        var r = CatalogVerifier.Verify(b, VerifierState.Initial, At(T0), Engine, _k.RootPub, new HashSet<string> { "disable-print-spooler", "unrelated" });
        Assert.Empty(r.Catalog!.Entries);
        var applied = Assert.Single(r.RevokedApplied);
        Assert.Equal("disable-print-spooler", applied.EntryId);
        Assert.Equal(RevocationAction.RecommendUndo, applied.Action);
    }

    [Fact]
    public void Revoking_an_id_that_is_not_in_the_catalog_changes_nothing()
    {
        var r = Accepted(new Spec(_k) { Rev = Revoke(1, ("nothing-like-this", RevocationAction.StopOffering)) }.Build());
        Assert.Equal(2, r.Catalog!.Entries.Count);
    }

    [Fact]
    public void A_lower_revocation_version_than_seen_is_a_rollback()
    {
        var first = Accepted(new Spec(_k) { Rev = Revoke(3, ("disable-print-spooler", RevocationAction.StopOffering)) }.Build());
        Rejected(V(new Spec(_k) { Rev = Revoke(2) }.Build(), first.NewState), VerificationReason.RevocationRollback);
    }

    [Fact]
    public void The_same_revocation_version_with_different_content_is_rejected()
    {
        var first = Accepted(new Spec(_k) { Rev = Revoke(3, ("disable-print-spooler", RevocationAction.StopOffering)) }.Build());
        Rejected(V(new Spec(_k) { Rev = Revoke(3) }.Build(), first.NewState), VerificationReason.RevocationRollback);
    }

    [Fact]
    public void Dropping_the_revocation_list_after_one_was_seen_is_rejected()
    {
        var first = Accepted(new Spec(_k) { Rev = Revoke(1, ("disable-print-spooler", RevocationAction.StopOffering)) }.Build());
        Rejected(V(S().Build(), first.NewState), VerificationReason.RevocationRollback);
    }

    [Fact]
    public void A_newer_revocation_list_is_accepted_and_advances_the_state()
    {
        var first = Accepted(new Spec(_k) { Rev = Revoke(1, ("disable-print-spooler", RevocationAction.StopOffering)) }.Build());
        var next = Accepted(new Spec(_k) { Rev = Revoke(2, ("disable-print-spooler", RevocationAction.StopOffering), ("disable-foo-helper-startup", RevocationAction.StopOffering)) }.Build(), first.NewState);
        Assert.Equal(2, next.NewState!.HighestRevocationVersion);
        Assert.Empty(next.Catalog!.Entries);
    }

    [Theory]
    [InlineData("Bad_Id")]
    [InlineData("UPPER")]
    [InlineData("a b")]
    [InlineData("")]
    [InlineData("-x")]
    public void A_revocation_entry_with_an_invalid_id_is_rejected(string id) =>
        Rejected(V(new Spec(_k) { Rev = Revoke(1, (id, RevocationAction.StopOffering)) }.Build()), VerificationReason.Malformed);

    [Fact]
    public void Duplicate_revocation_ids_are_rejected() =>
        Rejected(V(new Spec(_k) { Rev = Revoke(1, ("same-id", RevocationAction.StopOffering), ("same-id", RevocationAction.RecommendUndo)) }.Build()), VerificationReason.Malformed);

    [Fact]
    public void A_revocation_list_with_version_zero_is_rejected() =>
        Rejected(V(new Spec(_k) { Rev = Revoke(0) }.Build()), VerificationReason.Malformed);

    // ---- key rotation ----

    private Spec Rotated(long catalogVersion = 8) => new(_k)
    {
        KlVersion = 2,
        CatalogKeyPublic = _k.Other.ExportSubjectPublicKeyInfo(),
        CatalogKeyPrivate = _k.Other,
        Cat = Fx.ValidCatalog() with { Version = catalogVersion },
    };

    [Fact]
    public void A_new_key_list_naming_a_new_catalog_key_is_accepted()
    {
        var first = Accepted(S().Build());
        var rotated = Accepted(Rotated().Build(), first.NewState);
        Assert.Equal(2, rotated.NewState!.HighestKeyListVersion);
        Assert.Equal(CatalogCodec.KeyId(_k.Other.ExportSubjectPublicKeyInfo()), rotated.NewState.CatalogKeyId);
    }

    [Fact]
    public void After_rotation_the_old_key_list_and_old_catalog_key_are_rejected()
    {
        var first = Accepted(S().Build());
        var rotated = Accepted(Rotated().Build(), first.NewState);
        Rejected(V(new Spec(_k) { Cat = Fx.ValidCatalog() with { Version = 9 } }.Build(), rotated.NewState), VerificationReason.KeyListRollback);
    }

    [Fact]
    public void After_rotation_a_catalog_signed_by_the_retired_key_under_the_new_key_list_is_rejected()
    {
        var spec = Rotated(9);
        spec.CatalogKeyPrivate = null; // the new key list names the new key, but the manifest is signed by the old one
        spec.CatSigner = _k.Cat;
        Rejected(V(spec.Build()), VerificationReason.CatalogKeyNotNamed);
    }

    [Fact]
    public void A_catalog_signed_by_the_new_key_under_the_old_key_list_is_rejected() =>
        Rejected(V(new Spec(_k) { CatSigner = _k.Other }.Build()), VerificationReason.CatalogKeyNotNamed);

    [Fact]
    public void The_same_key_list_version_naming_a_different_key_is_rejected()
    {
        var state = new VerifierState { HighestKeyListVersion = 1, CatalogKeyId = CatalogCodec.KeyId(_k.Other.ExportSubjectPublicKeyInfo()) };
        Rejected(V(S().Build(), state), VerificationReason.KeyListRollback);
    }

    // ---- caps ----

    [Fact]
    public void An_empty_bundle_is_malformed() =>
        Rejected(V(new CatalogBundle([], [], null, null, new Dictionary<string, byte[]>())), VerificationReason.Malformed);

    [Fact]
    public void A_bundle_over_the_total_size_cap_is_too_large()
    {
        var b = S().Build();
        var files = new Dictionary<string, byte[]>(b.Artifacts) { ["filler.bin"] = new byte[CatalogVerifier.MaxBundleBytes] };
        Rejected(V(b with { Artifacts = files }), VerificationReason.TooLarge);
    }

    [Fact]
    public void Too_many_artifacts_is_too_large()
    {
        var b = S().Build();
        var files = new Dictionary<string, byte[]>(b.Artifacts);
        for (var i = 0; i < CatalogVerifier.MaxArtifacts; i++) files[$"f{i}.bin"] = [1];
        Rejected(V(b with { Artifacts = files }), VerificationReason.TooLarge);
    }

    [Fact]
    public void An_oversized_signed_document_is_too_large()
    {
        var big = new byte[CatalogVerifier.MaxSignedDocumentBytes + 1];
        var b = S().Build();
        Rejected(V(b with { KeyList = big }), VerificationReason.TooLarge);
        Rejected(V(b with { Manifest = big }), VerificationReason.TooLarge);
        Rejected(V(b with { Timestamp = big }), VerificationReason.TooLarge);
        Rejected(V(b with { Revocations = big }), VerificationReason.TooLarge);
    }

    [Fact]
    public void A_catalog_over_the_document_cap_but_under_the_bundle_cap_is_too_large() =>
        Rejected(V(new Spec(_k) { CatalogBytes = Utf8(new string(' ', CatalogJson.MaxJsonChars + 1)) }.Build()), VerificationReason.TooLarge);

    [Fact]
    public void Too_many_revocation_entries_is_too_large()
    {
        var entries = Enumerable.Range(0, CatalogVerifier.MaxRevocationEntries + 1)
            .Select(i => new RevocationEntry { EntryId = "r-" + i, Reason = RevocationReason.Broken, Action = RevocationAction.StopOffering }).ToList();
        Rejected(V(new Spec(_k) { Rev = new RevocationList { Version = 1, Entries = entries } }.Build()), VerificationReason.TooLarge);
    }

    [Fact]
    public void Too_many_catalog_entries_is_too_large()
    {
        var entries = Enumerable.Range(0, CatalogVerifier.MaxCatalogEntries + 1).Select(i => Fx.Entry("e-" + i)).ToArray();
        Rejected(V(new Spec(_k) { Cat = Fx.Cat(entries) }.Build()), VerificationReason.TooLarge);
    }

    // ---- robustness: nothing throws, nothing slips through ----

    [Fact]
    public void Single_byte_corruption_anywhere_is_never_accepted_and_never_throws()
    {
        var good = new Spec(_k) { Rev = Revoke(1, ("disable-print-spooler", RevocationAction.StopOffering)) }.Build();
        Assert.True(V(good).IsAccepted);
        var rng = new Random(12345);
        for (var i = 0; i < 400; i++)
        {
            var which = rng.Next(5);
            byte[] Flip(byte[] src) { var c = (byte[])src.Clone(); c[rng.Next(c.Length)] ^= (byte)(1 << rng.Next(8)); return c; }
            var bad = which switch
            {
                0 => good with { KeyList = Flip(good.KeyList) },
                1 => good with { Manifest = Flip(good.Manifest) },
                2 => good with { Timestamp = Flip(good.Timestamp!) },
                3 => good with { Revocations = Flip(good.Revocations!) },
                _ => good with { Artifacts = new Dictionary<string, byte[]> { [Manifest.CatalogArtifactName] = Flip(good.Artifacts[Manifest.CatalogArtifactName]) } },
            };
            Assert.False(V(bad).IsAccepted, $"iteration {i}, doc {which}");
        }
    }

    [Fact]
    public void Random_garbage_bundles_are_rejected_without_throwing()
    {
        var rng = new Random(99);
        for (var i = 0; i < 100; i++)
        {
            byte[] Junk() { var b = new byte[rng.Next(0, 400)]; rng.NextBytes(b); return b; }
            var r = V(new CatalogBundle(Junk(), Junk(), Junk(), Junk(), new Dictionary<string, byte[]> { ["catalog.json"] = Junk() }));
            Assert.Equal(VerificationStatus.Rejected, r.Status);
        }
    }

    [Fact]
    public void Rejected_results_never_carry_a_catalog_or_state()
    {
        var r = V(new Spec(_k) { KlSigner = _k.Other }.Build());
        Assert.Null(r.Catalog);
        Assert.Null(r.NewState);
        Assert.Empty(r.Revocations);
    }
}
