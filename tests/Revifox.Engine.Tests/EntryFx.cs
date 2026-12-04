using System.Security.Cryptography;
using System.Text;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;

namespace Revifox.Engine.Tests;

/// <summary>In-memory ICatalogDirectory for signed-catalog tests (never touches disk).</summary>
internal sealed class InMemoryCatalogDirectory : ICatalogDirectory
{
    private readonly Dictionary<string, Dictionary<string, byte[]>> _slots = new(StringComparer.Ordinal);

    public bool SlotExists(string slot) => _slots.ContainsKey(slot);

    public IReadOnlyList<string> ListNames(string slot) =>
        _slots.TryGetValue(slot, out var files) ? files.Keys.ToList() : [];

    public byte[]? Read(string slot, string name) =>
        _slots.TryGetValue(slot, out var files) && files.TryGetValue(name, out var bytes) ? (byte[])bytes.Clone() : null;

    public void Write(string slot, string name, byte[] data)
    {
        if (!_slots.TryGetValue(slot, out var files))
            _slots[slot] = files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        files[name] = (byte[])data.Clone();
    }

    public void DeleteSlot(string slot) => _slots.Remove(slot);

    public void RenameSlot(string from, string to)
    {
        if (!_slots.TryGetValue(from, out var files)) throw new IOException($"Slot '{from}' does not exist.");
        if (_slots.ContainsKey(to)) throw new IOException($"Slot '{to}' already exists.");
        _slots.Remove(from);
        _slots[to] = files;
    }
}

/// <summary>
/// Throwaway ECDSA P-256 signing &amp; CatalogStore fixture for Engine tests.
/// Produces genuine root-signed key lists, catalog-signed manifests, timestamps, and revocation lists verified through <see cref="CatalogStore"/>.
/// </summary>
internal sealed class SignedCatalogRig : IDisposable
{
    public static readonly DateTimeOffset DefaultNow = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
    public const string DefaultEngineVersion = "1.2.0";

    private readonly ECDsa _root;
    private readonly bool _ownsRoot;
    private readonly ECDsa _cat = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private long _version;
    private long _revVersion;
    private DateTimeOffset _now = DefaultNow;

    public InMemoryCatalogDirectory Directory { get; } = new();
    public byte[] RootPublicKey { get; }
    public byte[] CatalogPublicKey { get; }
    public CatalogStore Store { get; }
    public VerifiedCatalogProvider Provider { get; }
    public DateTimeOffset Now => _now;

    public SignedCatalogRig(string engineVersion = DefaultEngineVersion, ECDsa? sharedRoot = null)
    {
        _root = sharedRoot ?? ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _ownsRoot = sharedRoot is null;
        RootPublicKey = _root.ExportSubjectPublicKeyInfo();
        CatalogPublicKey = _cat.ExportSubjectPublicKeyInfo();
        Store = new CatalogStore(Directory, engineVersion, RootPublicKey);
        Provider = new VerifiedCatalogProvider(Store, RootPublicKey, () => _now);
    }

    public void AdvanceClock(TimeSpan delta) => _now += delta;

    public CatalogBundle BuildBundle(
        IReadOnlyList<CatalogEntry> entries,
        long? version = null,
        IReadOnlyList<RevocationEntry>? revocations = null,
        long? revVersion = null,
        bool includeTimestamp = true,
        long? timestampExpiresOffsetSeconds = null,
        long? keyListExpiresOffsetSeconds = null,
        ECDsa? overrideRootSigner = null,
        ECDsa? overrideCatalogSigner = null,
        string minEngineVersion = "1.0.0",
        int schemaVersion = CatalogSchema.CurrentVersion)
    {
        var ver = version ?? ++_version;
        var t = _now.ToUnixTimeSeconds();
        var cat = new Revifox.Catalog.Catalog
        {
            SchemaVersion = schemaVersion,
            MinEngineVersion = minEngineVersion,
            Version = ver,
            Entries = entries,
        };
        var catalogBytes = new UTF8Encoding(false).GetBytes(CatalogJson.Serialize(cat));

        var kl = new KeyList
        {
            Version = 1,
            CatalogKeyId = CatalogCodec.KeyId(CatalogPublicKey),
            CatalogPublicKey = Convert.ToHexStringLower(CatalogPublicKey),
            NotBefore = t - 3600,
            Expires = t + (keyListExpiresOffsetSeconds ?? 30L * 86400),
        };
        var rootSigner = overrideRootSigner ?? _root;
        var klBytes = CatalogCodec.Envelope(kl, CatalogCodec.KeyId(rootSigner.ExportSubjectPublicKeyInfo()), Sign(rootSigner, CatalogCodec.PayloadBytes(kl)));

        var catSigner = overrideCatalogSigner ?? _cat;
        var catKeyId = CatalogCodec.KeyId(catSigner.ExportSubjectPublicKeyInfo());

        var manifest = new Manifest
        {
            Version = ver,
            SchemaVersion = schemaVersion,
            MinEngineVersion = minEngineVersion,
            Artifacts = [new ManifestArtifact { Name = Manifest.CatalogArtifactName, Sha256 = Convert.ToHexStringLower(SHA256.HashData(catalogBytes)) }],
        };
        var manifestBytes = CatalogCodec.Envelope(manifest, catKeyId, Sign(catSigner, CatalogCodec.PayloadBytes(manifest)));

        RevocationList? revList = null;
        byte[]? revBytes = null;
        if (revocations is not null)
        {
            var rv = revVersion ?? ++_revVersion;
            revList = new RevocationList { Version = rv, Entries = revocations };
            revBytes = CatalogCodec.Envelope(revList, catKeyId, Sign(catSigner, CatalogCodec.PayloadBytes(revList)));
        }

        byte[]? tsBytes = null;
        if (includeTimestamp)
        {
            var ts = new Timestamp
            {
                ManifestVersion = manifest.Version,
                ManifestSha256 = CatalogCodec.ContentHash(manifest),
                RevocationsVersion = revList?.Version ?? 0,
                IssuedAt = t - 60,
                Expires = t + (timestampExpiresOffsetSeconds ?? 3L * 86400),
            };
            tsBytes = CatalogCodec.Envelope(ts, catKeyId, Sign(catSigner, CatalogCodec.PayloadBytes(ts)));
        }

        return new CatalogBundle(
            klBytes,
            manifestBytes,
            tsBytes,
            revBytes,
            new Dictionary<string, byte[]>(StringComparer.Ordinal) { [Manifest.CatalogArtifactName] = catalogBytes });
    }

    public StoreUpdateResult Publish(
        IReadOnlyList<CatalogEntry> entries,
        IReadOnlyList<RevocationEntry>? revocations = null,
        bool includeTimestamp = true,
        long? timestampExpiresOffsetSeconds = null,
        long? keyListExpiresOffsetSeconds = null)
    {
        var bundle = BuildBundle(
            entries,
            revocations: revocations,
            includeTimestamp: includeTimestamp,
            timestampExpiresOffsetSeconds: timestampExpiresOffsetSeconds,
            keyListExpiresOffsetSeconds: keyListExpiresOffsetSeconds);
        return Store.Update(bundle, _now);
    }

    public StoreUpdateResult Revoke(IReadOnlyList<CatalogEntry> entries, params string[] entryIds) =>
        Publish(
            entries,
            revocations: entryIds.Select(id => new RevocationEntry
            {
                EntryId = id,
                Reason = RevocationReason.Unsafe,
                Action = RevocationAction.RecommendUndo,
            }).ToList());

    private static byte[] Sign(ECDsa key, byte[] data) =>
        key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public void Dispose()
    {
        if (_ownsRoot) _root.Dispose();
        _cat.Dispose();
    }
}

/// <summary>Fake, anonymous catalog entries and executor wiring for the executor and undo tests.</summary>
internal static class EntryFx
{
    public const string Fv = "11-26H2";

    /// <summary>In-memory throwaway root key shared by default test fixtures so engine root pinning is independently configured.</summary>
    private static readonly ECDsa SharedTestRoot = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public static byte[] DefaultTestRootPublicKey { get; } = SharedTestRoot.ExportSubjectPublicKeyInfo();

    private static Compatibility Compat() => new()
    {
        FeatureVersions = ["11-24H2", Fv],
        Editions = [WindowsEdition.Home, WindowsEdition.Pro],
        Architectures = [CpuArchitecture.X64],
    };

    private static IReadOnlyList<ValidationRecord> Status(ValidationStatus? s) => s is null ? [] : [new ValidationRecord { FeatureVersion = Fv, Status = s.Value, Editions = [WindowsEdition.Home, WindowsEdition.Pro] }];

    /// <summary>A valid Safe entry that disables a (fake) third-party startup entry; undo enables it again.</summary>
    public static CatalogEntry Startup(string id = "disable-foo-helper-startup", string target = "foo-helper", ValidationStatus? status = ValidationStatus.DevPcValidated) => new()
    {
        Id = id,
        Title = "Stop the Foo helper from starting with Windows",
        Explanation = "The Foo helper checks for new versions every time you sign in. Turning it off does not remove Foo and you can turn it back on at any time.",
        Tier = Tier.Safe,
        Reversibility = Reversibility.Reversible,
        TargetPublisher = TargetPublisher.ThirdParty,
        OemRole = OemRole.None,
        Compatibility = Compat(),
        DependencyChecks = [],
        TestedOn = [new TestedBuild { FeatureVersion = Fv, Build = 26300 }],
        Validation = Status(status),
        Operations = [Ops.Startup(target), Ops.Startup(target, EnabledState.Enabled)],
        Detect = [Ops.Startup(target)],
        Apply = [Ops.Startup(target)],
        Verify = [Ops.Startup(target)],
        Undo = [Ops.Startup(target, EnabledState.Enabled)],
    };

    /// <summary>The strict path (record, tested range, servicing) still governs a fix that cannot be fully undone.</summary>
    public static CatalogEntry NotFullyReversible(CatalogEntry e) => e with { Reversibility = Reversibility.PartlyReversible, Tier = Tier.NeedsOk };

    /// <summary>A valid NeedsOk entry that sets a (fake) service to Disabled; the catalog's undo hint is <paramref name="undo"/>.</summary>
    public static CatalogEntry Service(string service = "foo-svc", ServiceStartType undo = ServiceStartType.Manual, string id = "disable-foo-svc", ValidationStatus? status = ValidationStatus.DevPcValidated) =>
        Startup(id, "x", status) with
        {
            Tier = Tier.NeedsOk,
            Operations = [Ops.Svc(service), Ops.Svc(service, undo)],
            Detect = [Ops.Svc(service)],
            Apply = [Ops.Svc(service)],
            Verify = [Ops.Svc(service)],
            Undo = [Ops.Svc(service, undo)],
        };

    /// <summary>NeedsOk, NotReversible entry removing a package.</summary>
    public static CatalogEntry Remove(string package = "Contoso.Bloat_1a2b", string id = "remove-bloat") =>
        Startup(id, "x") with
        {
            Tier = Tier.NeedsOk,
            Reversibility = Reversibility.NotReversible,
            Operations = [Ops.Pkg(package)],
            Detect = [Ops.Pkg(package)],
            Apply = [Ops.Pkg(package)],
            Verify = [Ops.Pkg(package)],
            Undo = null,
        };

    /// <summary>An unmanaged Pro x64 PC: inside the range of every entry here.</summary>
    public static readonly PcProfile Pc = new(WindowsEdition.Pro, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    public static PcProfile Managed(ManagedPcState state = ManagedPcState.Managed, ManagedPcMode mode = ManagedPcMode.DiagnosisOnly) =>
        Pc with { Managed = new ManagedPcAssessment(state, ["PC is domain-joined"]), ManagedMode = mode };

    public static ExecutionOptions Dry(params string[] approved) => new() { FeatureVersion = Fv, Pc = Pc, ApprovedEntryIds = approved.ToHashSet() };
    public static ExecutionOptions Real(params string[] approved) => Dry(approved) with { DryRun = false, ExplicitOptIn = true };

    public static Executor Executor(ChangeJournal j, FakeSystemAdapter w, long freeBytes = 10L << 30, BatteryStatus? battery = null, ISystemAdapter? adapter = null, TimeProvider? clock = null) =>
        new(j, adapter ?? w, w, new Preflight(new Space(freeBytes), new Battery(battery ?? new BatteryStatus(false, 100, true))), clock: clock);

    /// <summary>Builds a genuine signed-catalog VerifiedCatalogProvider containing <paramref name="entries"/> (fresh unique root key by default).</summary>
    public static SignedCatalogRig SignedCatalog(params CatalogEntry[] entries) => SignedCatalogWithRoot(null, entries);

    /// <summary>Builds a genuine signed-catalog VerifiedCatalogProvider signed under <paramref name="rootKey"/> (or a fresh unique key if null).</summary>
    public static SignedCatalogRig SignedCatalogWithRoot(ECDsa? rootKey, params CatalogEntry[] entries)
    {
        var rig = new SignedCatalogRig(sharedRoot: rootKey);
        var updated = rig.Publish(entries);
        if (!updated.Swapped)
            throw new InvalidOperationException($"Test catalog failed signing/verification: {updated.Verification.Status}/{updated.Verification.Reason} ({string.Join(",", updated.Verification.LintCodes)})");
        return rig;
    }

    /// <summary>Everything a stay-fixed re-apply checks, backed by a real cryptographically signed CatalogStore.</summary>
    public static ReApplyChecks Checks(
        FakeSystemAdapter w,
        IRevocationCheck? revocation = null,
        PcProfile? pc = null,
        long freeBytes = 10L << 30,
        BatteryStatus? battery = null,
        CatalogEntry? entry = null,
        string? featureVersion = Fv,
        bool explicitOptIn = true,
        IDependencyProbe? dependencies = null,
        IReadOnlySet<string>? approved = null,
        string service = "foo-svc",
        string entryId = "entry-a",
        VerifiedCatalogProvider? catalogSource = null)
    {
        var e = entry ?? Service(service: service, id: entryId);
        var source = catalogSource ?? SignedCatalogWithRoot(SharedTestRoot, e).Provider;
        return new(
            CatalogSource: source,
            Preflight: new Preflight(new Space(freeBytes), new Battery(battery ?? new BatteryStatus(false, 100, true))),
            Pc: pc ?? Pc,
            Targets: w,
            FeatureVersion: featureVersion ?? "",
            ExplicitOptIn: explicitOptIn,
            Dependencies: dependencies,
            ApprovedEntryIds: approved ?? new HashSet<string>(StringComparer.Ordinal) { e.Id },
            Revocation: revocation);
    }

    private sealed class Space(long free) : IFreeSpaceProbe { public long FreeBytes() => free; }
    private sealed class Battery(BatteryStatus s) : IBatteryProbe { public BatteryStatus Read() => s; }
}
