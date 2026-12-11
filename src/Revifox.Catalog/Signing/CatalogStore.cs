using System.Text.Json;

namespace Revifox.Catalog;

/// <summary>
/// The only thing the store knows about storage: named slots (directories) holding named files. The real implementation lives in the
/// admin-only directory; tests use an in-memory fake. Names are never caller-controlled paths: slot names are the
/// constants of <see cref="CatalogStore"/> and file names come from <see cref="CatalogFiles"/>, so an implementation may (and the disk
/// one does) reject anything that is not a single plain name.
/// </summary>
public interface ICatalogDirectory
{
    bool SlotExists(string slot);
    IReadOnlyList<string> ListNames(string slot);

    /// <summary>Null when the slot or file does not exist.</summary>
    byte[]? Read(string slot, string name);

    /// <summary>Creates the slot if needed. The data is durable when this returns.</summary>
    void Write(string slot, string name, byte[] data);

    /// <summary>No-op when the slot does not exist.</summary>
    void DeleteSlot(string slot);

    /// <summary>Atomic. Throws when <paramref name="to"/> exists or <paramref name="from"/> does not.</summary>
    void RenameSlot(string from, string to);
}

/// <summary>Names of the files in a stored (or released) catalog bundle.</summary>
public static class CatalogFiles
{
    public const string KeyList = "keylist.json";
    public const string Manifest = "manifest.json";
    public const string Timestamp = "timestamp.json";
    public const string Revocations = "revocations.json";
    public const string State = "state.json";

    /// <summary>Prefix of artifact files, so an artifact name can never collide with a fixed name or a Windows device name.</summary>
    public const string ArtifactPrefix = "artifact.";
}

/// <param name="Verification">The verdict on the candidate. Anything but Accepted leaves the store untouched.</param>
/// <param name="Swapped">The candidate is now the current catalog.</param>
/// <param name="IoFailed">The candidate was accepted but could not be stored; the previous good catalog is still in place.</param>
public sealed record StoreUpdateResult(VerificationResult Verification, bool Swapped, bool IoFailed);

/// <summary>
/// Last-good catalog retention: a candidate is verified first and only then staged and swapped in. Slots:
/// <c>current</c> (served), <c>previous</c> (the generation before, fallback), <c>staging</c> (never served, never trusted).
/// Swap = delete previous, current to previous, staging to current. A crash or I/O failure at any point leaves either current, or
/// (between the two renames) previous, loadable; <see cref="Load"/> falls back to previous and the next <see cref="Update"/> repairs.
/// The verifier state is stored inside the slot, so it moves atomically with its catalog. Time comes from the caller.
/// </summary>
public sealed class CatalogStore
{
    public const string Current = "current";
    public const string Previous = "previous";
    public const string Staging = "staging";

    private readonly ICatalogDirectory _dir;
    private readonly string _engineVersion;
    private readonly byte[] _root;

    public CatalogStore(ICatalogDirectory directory, string engineVersion, byte[] pinnedRootPublicKey)
    {
        _dir = directory ?? throw new ArgumentNullException(nameof(directory));
        _engineVersion = engineVersion ?? throw new ArgumentNullException(nameof(engineVersion));
        _root = pinnedRootPublicKey ?? throw new ArgumentNullException(nameof(pinnedRootPublicKey));
        // fail fast on a bad version or key (the verifier throws ArgumentException for them) instead of on the first load
        CatalogVerifier.Verify(new CatalogBundle([], [], null, null, new Dictionary<string, byte[]>()), VerifierState.Initial, DateTimeOffset.UnixEpoch, engineVersion, pinnedRootPublicKey);
    }

    /// <summary>
    /// The newest stored catalog that still verifies against the pinned root and its own stored state, or null. Re-verified on every
    /// call (nothing stored is trusted), judged at acceptance time for key-list validity, and at <paramref name="now"/> for freshness.
    /// Falling back to <c>previous</c> never un-revokes: when <c>current</c> holds a newer revocation list, that list is applied to the
    /// previous catalog (re-verified with it substituted); if the newer list cannot be proven, nothing is served (fail closed).
    /// </summary>
    public VerificationResult? Load(DateTimeOffset now, IReadOnlySet<string>? appliedIds = null) =>
        LoadSlots(now, appliedIds, [Current, Previous]);

    /// <summary>Revalidates the authoritative current slot for a new forward authorization.</summary>
    public VerificationResult? LoadCurrent(DateTimeOffset now) => LoadSlots(now, null, [Current]);

    private VerificationResult? LoadSlots(DateTimeOffset now, IReadOnlySet<string>? appliedIds, string[] slots)
    {
        foreach (var slot in slots)
        {
            if (!TryReadSlot(slot, out var bundle, out var stored)) continue;
            var expected = stored;
            if (slot == Previous && !NewerRevocationsApplied(ref bundle, stored, out expected)) continue;
            var r = CatalogVerifier.VerifyCore(bundle, stored, now, _engineVersion, _root, appliedIds, DateTimeOffset.FromUnixTimeSeconds(stored.AcceptedAtUnix));
            // the stored state must be exactly what accepting this bundle produces: a lowered or edited state file is not trusted
            if (r.IsAccepted && r.NewState! with { AcceptedAtUnix = stored.AcceptedAtUnix } == expected
                && TryReadState(slot) == stored)
                return r with { NewState = expected, VerifiedCatalog = r.VerifiedCatalog?.WithState(expected) };
        }
        return null;
    }

    /// <summary>
    /// The version of the stored catalog when it is signed, intact and consistent with its state, and fails nothing but lint rules this
    /// engine added after accepting it (an app upgrade); otherwise null. Such a catalog is never served, only replaced by a newer one.
    /// </summary>
    public long? VersionOutdatedByLint(DateTimeOffset now)
    {
        if (!TryReadSlot(_dir.SlotExists(Current) ? Current : Previous, out var bundle, out var stored)) return null;
        var acceptedAt = DateTimeOffset.FromUnixTimeSeconds(stored.AcceptedAtUnix);
        VerificationResult Check(bool lint) => CatalogVerifier.VerifyCore(bundle, stored, now, _engineVersion, _root, null, acceptedAt, lint);
        if (Check(lint: true).Reason != VerificationReason.LintFailed) return null;
        var rest = Check(lint: false); // the checks after lint (revocations, timestamp) and the state match must still hold
        return rest.IsAccepted && rest.NewState! with { AcceptedAtUnix = stored.AcceptedAtUnix } == stored ? stored.HighestAcceptedVersion : null;
    }

    /// <summary>
    /// Every stored slot names a key-list signer that is not the pinned root and is one of <paramref name="revokedKeyIds"/>, with a readable state: the
    /// store of a root that a protected recovery replaced. It can never verify again; the stored high-water marks still bind whatever replaces it.
    /// </summary>
    public bool BelongsToRevokedRoot(IReadOnlyCollection<string> revokedKeyIds)
    {
        var pinned = CatalogCodec.KeyId(_root);
        var slots = new[] { Current, Previous }.Where(_dir.SlotExists).ToList();
        return slots.Count > 0 && slots.All(slot => TryReadSlot(slot, out var bundle, out _)
            && CatalogCodec.TryDecodeKeyList(bundle.KeyList, out var keyList) && keyList!.KeyId != pinned && revokedKeyIds.Contains(keyList.KeyId));
    }

    /// <summary>False = current proves a newer revocation list than previous has but it cannot be applied: serve nothing from previous.</summary>
    private bool NewerRevocationsApplied(ref CatalogBundle previous, VerifierState previousState, out VerifierState expected)
    {
        expected = previousState;
        if (!_dir.SlotExists(Current)) return true;
        VerifierState? cur;
        byte[]? curRev;
        try
        {
            cur = TryReadState(Current);
            curRev = _dir.Read(Current, CatalogFiles.Revocations);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        var claimed = Math.Max(cur?.HighestRevocationVersion ?? 0, curRev is not null && CatalogCodec.TryDecodeRevocations(curRev, out var d) ? d!.Payload.Version : 0);
        if (claimed <= previousState.HighestRevocationVersion) return true;
        if (curRev is null || cur is null) return false;
        previous = previous with { Revocations = curRev };
        expected = previousState with { HighestRevocationVersion = cur.HighestRevocationVersion, RevocationContentSha256 = cur.RevocationContentSha256 };
        return true;
    }

    /// <summary>
    /// Replaces only the freshness metadata of the stored catalog with newly signed ones: the timestamp, the revocation list and optionally a rotated key list. The signed manifest and
    /// artifacts stay as stored. Everything is verified exactly as for any update (signatures, expiry, the high-water marks for key list, revocation list and timestamp), so a replayed,
    /// older, mismatched or unsigned file changes nothing. This is how a catalog that would otherwise go stale, or a newly revoked key or entry, reaches an installed host between releases.
    /// </summary>
    public StoreUpdateResult RefreshFreshness(byte[] timestamp, byte[] revocations, byte[]? keyList, DateTimeOffset now, IReadOnlySet<string>? appliedIds = null)
    {
        ArgumentNullException.ThrowIfNull(timestamp);
        ArgumentNullException.ThrowIfNull(revocations);
        CatalogBundle bundle;
        try
        {
            Repair();
            if (!TryReadSlot(Current, out bundle, out _)) return new StoreUpdateResult(VerificationResult.Rejected(VerificationReason.None), false, false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new StoreUpdateResult(VerificationResult.Rejected(VerificationReason.None), false, true);
        }
        return Update(bundle with { Timestamp = timestamp, Revocations = revocations, KeyList = keyList ?? bundle.KeyList }, now, appliedIds);
    }

    public StoreUpdateResult Update(CatalogBundle candidate, DateTimeOffset now, IReadOnlySet<string>? appliedIds = null)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        VerifierState state;
        try
        {
            Repair();
            state = (TryReadState(Current) ?? TryReadState(Previous)) ?? VerifierState.Initial;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new StoreUpdateResult(VerificationResult.Rejected(VerificationReason.None), false, true);
        }
        var verdict = CatalogVerifier.Verify(candidate, state, now, _engineVersion, _root, appliedIds);
        if (!verdict.IsAccepted) return new StoreUpdateResult(verdict, false, false);
        return Swap(candidate, verdict) ? new StoreUpdateResult(verdict, true, false) : new StoreUpdateResult(verdict, false, true);
    }

    private bool Swap(CatalogBundle bundle, VerificationResult verdict)
    {
        try
        {
            _dir.DeleteSlot(Staging);
            _dir.Write(Staging, CatalogFiles.KeyList, bundle.KeyList);
            _dir.Write(Staging, CatalogFiles.Manifest, bundle.Manifest);
            if (bundle.Timestamp is not null) _dir.Write(Staging, CatalogFiles.Timestamp, bundle.Timestamp);
            if (bundle.Revocations is not null) _dir.Write(Staging, CatalogFiles.Revocations, bundle.Revocations);
            foreach (var (name, bytes) in bundle.Artifacts) _dir.Write(Staging, CatalogFiles.ArtifactPrefix + name, bytes); // names are verifier-checked plain names
            _dir.Write(Staging, CatalogFiles.State, JsonSerializer.SerializeToUtf8Bytes(verdict.NewState!, SignedJsonContext.Default.VerifierState));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(Staging);
            return false;
        }
        var movedAside = false;
        try
        {
            _dir.DeleteSlot(Previous);
            if (_dir.SlotExists(Current)) { _dir.RenameSlot(Current, Previous); movedAside = true; }
            _dir.RenameSlot(Staging, Current);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (movedAside) TryRename(Previous, Current); // put the last good one back; Load/Repair cover a failure here too
            TryDelete(Staging);
            return false;
        }
    }

    /// <summary>Drops a leftover staging slot and, after a crash between the two renames, promotes previous back to current.</summary>
    private void Repair()
    {
        _dir.DeleteSlot(Staging);
        if (!_dir.SlotExists(Current) && _dir.SlotExists(Previous)) _dir.RenameSlot(Previous, Current);
    }

    private void TryDelete(string slot)
    {
        try { _dir.DeleteSlot(slot); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* best effort: staging is never trusted anyway */ }
    }

    private void TryRename(string from, string to)
    {
        try { _dir.RenameSlot(from, to); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* Load falls back to the previous slot */ }
    }

    private VerifierState? TryReadState(string slot)
    {
        try
        {
            var bytes = _dir.Read(slot, CatalogFiles.State);
            return bytes is null ? null : JsonSerializer.Deserialize(bytes, SignedJsonContext.Default.VerifierState);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private bool TryReadSlot(string slot, out CatalogBundle bundle, out VerifierState state)
    {
        bundle = null!;
        state = null!;
        try
        {
            var s = TryReadState(slot);
            var keyList = _dir.Read(slot, CatalogFiles.KeyList);
            var manifest = _dir.Read(slot, CatalogFiles.Manifest);
            if (s is null || keyList is null || manifest is null) return false;
            var artifacts = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (var f in _dir.ListNames(slot).Where(f => f.StartsWith(CatalogFiles.ArtifactPrefix, StringComparison.Ordinal)))
                artifacts[f[CatalogFiles.ArtifactPrefix.Length..]] = _dir.Read(slot, f) ?? [];
            bundle = new CatalogBundle(keyList, manifest, _dir.Read(slot, CatalogFiles.Timestamp), _dir.Read(slot, CatalogFiles.Revocations), artifacts);
            state = s;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
