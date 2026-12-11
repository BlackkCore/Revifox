using static Revifox.Catalog.Tests.Spec;

namespace Revifox.Catalog.Tests;

/// <summary>In-memory <see cref="ICatalogDirectory"/> with fault injection: any operation can be made to throw, to prove no half-state is ever served.</summary>
internal sealed class MemDir : ICatalogDirectory
{
    public Dictionary<string, Dictionary<string, byte[]>> Slots { get; } = new(StringComparer.Ordinal);
    public Func<string, string, bool>? FailOn { get; set; } // (op, slot) -> throw
    public List<string> Log { get; } = [];

    private void Hit(string op, string slot)
    {
        Log.Add(op + ":" + slot);
        if (FailOn?.Invoke(op, slot) == true) throw new IOException("injected " + op + " " + slot);
    }

    public bool SlotExists(string slot) => Slots.ContainsKey(slot);
    public IReadOnlyList<string> ListNames(string slot) => Slots.TryGetValue(slot, out var s) ? [.. s.Keys] : [];
    public byte[]? Read(string slot, string name) => Slots.TryGetValue(slot, out var s) && s.TryGetValue(name, out var b) ? b : null;

    public void Write(string slot, string name, byte[] data)
    {
        Hit("write", slot);
        if (!Slots.TryGetValue(slot, out var s)) Slots[slot] = s = new(StringComparer.Ordinal);
        s[name] = data;
    }

    public void DeleteSlot(string slot)
    {
        Hit("delete", slot);
        Slots.Remove(slot);
    }

    public void RenameSlot(string from, string to)
    {
        Hit("rename", to);
        if (Slots.ContainsKey(to)) throw new IOException("target exists");
        Slots[to] = Slots[from];
        Slots.Remove(from);
    }
}

public sealed class StoreTests : IDisposable
{
    private readonly Pki _k = new();
    private readonly MemDir _d = new();

    public void Dispose() => _k.Dispose();

    private Spec S(long version = 7)
    {
        var s = new Spec(_k);
        s.Cat = s.Cat with { Version = version };
        return s;
    }

    private CatalogStore Store() => new(_d, Engine, _k.RootPub);
    private static DateTimeOffset At(long t) => DateTimeOffset.FromUnixTimeSeconds(t);

    [Fact]
    public void An_empty_store_loads_nothing()
    {
        Assert.Null(Store().Load(At(T0)));
    }

    [Fact]
    public void An_accepted_bundle_is_swapped_in_and_loads_back_identically()
    {
        var u = Store().Update(S().Build(), At(T0));
        Assert.True(u.Swapped);
        Assert.True(u.Verification.IsAccepted);
        Assert.False(_d.SlotExists("staging"));
        var l = Store().Load(At(T0))!;
        Assert.True(l.IsAccepted);
        Assert.Equal(7, l.NewState!.HighestAcceptedVersion);
        Assert.Equal(CatalogJson.Serialize(Fx.ValidCatalog() with { Version = 7 }), CatalogJson.Serialize(l.Catalog!));
    }

    [Fact]
    public void A_rejected_bundle_never_touches_the_last_good_catalog()
    {
        Store().Update(S().Build(), At(T0));
        var before = Snapshot();
        var bad = S(8).Build();
        var tampered = new CatalogBundle(bad.KeyList, bad.Manifest, bad.Timestamp, bad.Revocations, new Dictionary<string, byte[]> { [Manifest.CatalogArtifactName] = [.. bad.Artifacts[Manifest.CatalogArtifactName], 0x20] });
        var u = Store().Update(tampered, At(T0));
        Assert.False(u.Swapped);
        Assert.Equal(VerificationReason.ArtifactHashMismatch, u.Verification.Reason);
        Assert.Equal(before, Snapshot());
        Assert.Equal(7, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void A_signed_but_lint_failing_catalog_is_rejected_and_the_last_good_stays()
    {
        Store().Update(S().Build(), At(T0));
        var s = S(8);
        s.Cat = Fx.Cat(Fx.SvcEntry("WinDefend", ServiceStartType.Disabled, ServiceStartType.Automatic)) with { Version = 8 };
        var u = Store().Update(s.Build(), At(T0));
        Assert.False(u.Swapped);
        Assert.Equal(VerificationReason.LintFailed, u.Verification.Reason);
        Assert.Equal(7, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void A_downgrade_and_a_replay_are_rejected_by_the_stored_state()
    {
        Store().Update(S(9).Build(), At(T0));
        var down = Store().Update(S(8).Build(), At(T0));
        Assert.Equal(VerificationReason.Downgrade, down.Verification.Reason);
        var other = S(9);
        other.Cat = other.Cat with { Entries = other.Cat.Entries.Take(1).ToList() };
        var replay = Store().Update(other.Build(), At(T0));
        Assert.Equal(VerificationReason.Replay, replay.Verification.Reason);
        Assert.False(replay.Swapped);
        Assert.Equal(9, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void An_incompatible_catalog_is_ignored_and_the_last_compatible_one_is_kept()
    {
        Store().Update(S().Build(), At(T0));
        var s = S(8);
        s.Cat = s.Cat with { MinEngineVersion = "9.0.0" };
        var u = Store().Update(s.Build(), At(T0));
        Assert.Equal(VerificationStatus.Ignored, u.Verification.Status);
        Assert.False(u.Swapped);
        Assert.Equal(7, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void A_newer_accepted_bundle_keeps_the_previous_one_as_a_fallback()
    {
        Store().Update(S(7).Build(), At(T0));
        Store().Update(S(8).Build(), At(T0));
        Assert.True(_d.SlotExists("previous"));
        Assert.Equal(7, Version("previous"));
        Assert.Equal(8, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void A_third_accept_drops_the_oldest_generation()
    {
        foreach (var v in new long[] { 7, 8, 9 }) Store().Update(S(v).Build(), At(T0));
        Assert.Equal(9, Version("current"));
        Assert.Equal(8, Version("previous"));
        Assert.Equal(2, _d.Slots.Count);
    }

    [Theory]
    [InlineData("write", "staging")]
    [InlineData("rename", "previous")]
    [InlineData("rename", "current")]
    [InlineData("delete", "previous")]
    public void A_failure_at_any_step_of_the_swap_never_loses_a_loadable_catalog(string op, string slot)
    {
        Store().Update(S(7).Build(), At(T0));
        _d.FailOn = (o, s) => o == op && s == slot;
        var u = Store().Update(S(8).Build(), At(T0));
        Assert.False(u.Swapped);
        Assert.True(u.IoFailed);
        _d.FailOn = null;
        var loaded = Store().Load(At(T0));
        Assert.NotNull(loaded);
        Assert.Contains(loaded.NewState!.HighestAcceptedVersion, new long[] { 7 });
        // and the next update heals the store
        var again = Store().Update(S(8).Build(), At(T0));
        Assert.True(again.Swapped);
        Assert.Equal(8, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
        Assert.False(_d.SlotExists("staging"));
    }

    [Fact]
    public void A_crash_between_the_two_renames_is_recovered_from_the_previous_slot()
    {
        Store().Update(S(7).Build(), At(T0));
        _d.RenameSlot("current", "previous"); // exactly the on-disk state after the first rename and before the second
        var l = Store().Load(At(T0));
        Assert.NotNull(l);
        Assert.Equal(7, l.NewState!.HighestAcceptedVersion);
        var u = Store().Update(S(8).Build(), At(T0));
        Assert.True(u.Swapped);
        Assert.Equal(8, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void A_leftover_half_written_staging_slot_is_never_loaded_and_is_cleaned_up()
    {
        Store().Update(S(7).Build(), At(T0));
        _d.Write("staging", "manifest.json", [1, 2, 3]);
        Assert.Equal(7, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
        Store().Update(S(8).Build(), At(T0));
        Assert.False(_d.SlotExists("staging"));
    }

    [Fact]
    public void A_corrupted_current_slot_falls_back_to_the_previous_one()
    {
        Store().Update(S(7).Build(), At(T0));
        Store().Update(S(8).Build(), At(T0));
        _d.Slots["current"]["artifact.catalog.json"] = [0x7B, 0x7D];
        var l = Store().Load(At(T0))!;
        Assert.Equal(7, l.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void A_stored_state_that_disagrees_with_the_stored_bundle_is_not_trusted()
    {
        Store().Update(S(7).Build(), At(T0));
        Store().Update(S(8).Build(), At(T0));
        _d.Slots["current"]["state.json"] = _d.Slots["previous"]["state.json"]; // state claims 7 over a version-8 bundle: not a state this bundle produced
        var l = Store().Load(At(T0))!;
        Assert.Equal(7, l.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void An_unparseable_state_falls_back_to_the_previous_slots_state_so_a_downgrade_still_fails()
    {
        Store().Update(S(7).Build(), At(T0));
        Store().Update(S(8).Build(), At(T0));
        _d.Slots["current"]["state.json"] = [0xFF];
        Assert.Equal(VerificationReason.Downgrade, Store().Update(S(6).Build(), At(T0)).Verification.Reason);
        Assert.Equal(7, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion); // current is untrusted without its state
    }

    [Fact]
    public void A_stale_timestamp_in_a_stored_catalog_warns_but_the_catalog_is_still_served()
    {
        Store().Update(S().Build(), At(T0));
        var l = Store().Load(At(T0 + 60 * 86_400))!;
        Assert.True(l.IsAccepted);
        Assert.Contains(VerificationWarning.CatalogFreshnessUnconfirmed, l.Warnings);
    }

    [Fact]
    public void A_stored_catalog_survives_its_key_list_expiring_with_a_warning()
    {
        Store().Update(S().Build(), At(T0));
        var l = Store().Load(At(T0 + 90 * 86_400))!; // key list expired at T0 + 30 days
        Assert.True(l.IsAccepted);
        Assert.Contains(VerificationWarning.CatalogKeyExpiredSinceAcceptance, l.Warnings);
    }

    [Fact]
    public void A_new_download_under_an_expired_key_list_is_still_rejected()
    {
        var u = Store().Update(S().Build(), At(T0 + 90 * 86_400));
        Assert.Equal(VerificationReason.KeyListExpired, u.Verification.Reason);
        Assert.Null(Store().Load(At(T0)));
    }

    [Fact]
    public void A_stored_catalog_is_re_verified_against_the_pinned_root_on_every_load()
    {
        Store().Update(S().Build(), At(T0));
        using var other = new Pki();
        Assert.Null(new CatalogStore(_d, Engine, other.RootPub).Load(At(T0)));
    }

    [Fact]
    public void A_revocation_arriving_with_the_same_catalog_version_is_accepted_and_survives_reload()
    {
        Store().Update(S().Build(), At(T0));
        var s = S();
        var id = Fx.ValidCatalog().Entries[0].Id;
        s.Rev = Revoke(1, (id, RevocationAction.RecommendUndo));
        var u = Store().Update(s.Build(), At(T0), new HashSet<string> { id });
        Assert.True(u.Swapped);
        Assert.Single(u.Verification.RevokedApplied);
        var l = Store().Load(At(T0), new HashSet<string> { id })!;
        Assert.DoesNotContain(l.Catalog!.Entries, e => e.Id == id);
        Assert.Equal(RevocationAction.RecommendUndo, Assert.Single(l.RevokedApplied).Action);
        // and the revocation can never be rolled back by an older bundle that lacks it
        var withdrawn = Store().Update(S().Build(), At(T0));
        Assert.Equal(VerificationReason.RevocationRollback, withdrawn.Verification.Reason);
    }

    private string RevokeSameVersion()
    {
        Store().Update(S().Build(), At(T0));
        var id = Fx.ValidCatalog().Entries[0].Id;
        var s = S();
        s.Rev = Revoke(1, (id, RevocationAction.RecommendUndo));
        Assert.True(Store().Update(s.Build(), At(T0)).Swapped);
        return id;
    }

    [Fact]
    public void Falling_back_to_previous_never_un_revokes_an_entry()
    {
        var id = RevokeSameVersion();
        _d.Slots["current"]["artifact.catalog.json"] = [0x7B, 0x7D]; // current no longer loads; previous holds the same catalog without the revocation
        var l = Store().Load(At(T0), new HashSet<string> { id })!;
        Assert.NotNull(l);
        Assert.DoesNotContain(l.Catalog!.Entries, e => e.Id == id);
        Assert.Equal(RevocationAction.RecommendUndo, Assert.Single(l.RevokedApplied).Action);
        Assert.Equal(1, l.NewState!.HighestRevocationVersion);
    }

    [Fact]
    public void Falling_back_to_previous_fails_closed_when_the_newer_revocations_cannot_be_applied()
    {
        RevokeSameVersion();
        _d.Slots["current"]["artifact.catalog.json"] = [0x7B, 0x7D];
        _d.Slots["current"].Remove("revocations.json"); // state still says revocation version 1 was accepted
        Assert.Null(Store().Load(At(T0)));
    }

    [Fact]
    public void Falling_back_to_previous_fails_closed_when_the_current_revocation_list_is_forged()
    {
        RevokeSameVersion();
        _d.Slots["current"]["artifact.catalog.json"] = [0x7B, 0x7D];
        _d.Slots["current"]["revocations.json"][^3] ^= 1; // a flipped byte: fails canonical form or signature
        Assert.Null(Store().Load(At(T0)));
    }

    [Fact]
    public void Falling_back_to_previous_is_unchanged_when_no_newer_revocations_exist()
    {
        Store().Update(S(7).Build(), At(T0));
        Store().Update(S(8).Build(), At(T0));
        _d.Slots["current"]["artifact.catalog.json"] = [0x7B, 0x7D];
        Assert.Equal(7, Store().Load(At(T0))!.NewState!.HighestAcceptedVersion);
    }

    [Fact]
    public void Only_manifest_listed_artifact_names_ever_reach_the_directory()
    {
        var s = S();
        s.EditManifest = m => m with { Artifacts = [.. m.Artifacts, new ManifestArtifact { Name = "../evil", Sha256 = new string('0', 64) }] };
        var u = Store().Update(s.Build(), At(T0));
        Assert.False(u.Swapped);
        Assert.Empty(_d.Slots);
        Assert.DoesNotContain(_d.Log, l => l.StartsWith("write", StringComparison.Ordinal));
    }

    [Fact]
    public void An_artifact_name_with_a_trailing_dot_is_rejected_because_windows_would_alias_it()
    {
        var s = S();
        s.EditManifest = m => m with { Artifacts = [.. m.Artifacts, new ManifestArtifact { Name = "extra.", Sha256 = new string('0', 64) }] };
        Assert.Equal(VerificationReason.Malformed, CatalogVerifier.Verify(s.Build(), VerifierState.Initial, At(T0), Engine, _k.RootPub).Reason);
    }

    [Fact]
    public void Extra_artifacts_round_trip_through_the_store()
    {
        var s = S();
        var extra = new byte[] { 1, 2, 3 };
        s.ExtraArtifacts["notes.txt"] = extra;
        var b = s.Build();
        Assert.True(Store().Update(b, At(T0)).Swapped);
        Assert.True(Store().Load(At(T0))!.IsAccepted);
        Assert.Equal(extra, _d.Read("current", "artifact.notes.txt"));
    }

    [Fact]
    public void The_store_needs_a_valid_engine_version_and_root_key()
    {
        Assert.Throws<ArgumentException>(() => new CatalogStore(_d, "x", _k.RootPub));
        Assert.Throws<ArgumentException>(() => new CatalogStore(_d, Engine, [1, 2, 3]));
    }

    private Dictionary<string, byte[]> Snapshot() =>
        _d.Slots.SelectMany(s => s.Value.Select(f => (Key: s.Key + "/" + f.Key, f.Value))).ToDictionary(x => x.Key, x => x.Value);

    private long Version(string slot)
    {
        Assert.True(CatalogCodec.TryDecodeManifest(_d.Read(slot, "manifest.json")!, out var m));
        return m!.Payload.Version;
    }
}
