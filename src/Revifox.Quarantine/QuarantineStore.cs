using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Revifox.Quarantine;

/// <summary>
/// Non-elevated user-file quarantine store (spec §7, §17, §21; threat model T14).
/// <para>
/// Security invariants:
/// <list type="bullet">
/// <item><b>No automatic deletion of the last good copy:</b> automatic staging/rollback/recovery cleanup NEVER calls
/// single-file deletion; it requires atomic peer verification via <see cref="IFileSystem.DeleteFileIfIdentityAndPeerMatch"/>
/// proving another verified copy exists. Only explicitly authorized permanent deletions (<see cref="DeletePermanently"/>,
/// <see cref="PurgeExpired"/>) use identity-and-hash-verified single-file deletion.</item>
/// <item><b>Active transaction isolation:</b> every mutating transaction and recovery pass acquires an exclusive
/// <see cref="IFileSystem.TryAcquireTransactionLease"/> on the entry (and source path for new quarantines) for the full
/// transaction lifecycle, shared across all <see cref="QuarantineStore"/> instances on the same root. Recovery never removes
/// or mutates an active transaction owned by another live instance, while crash unwind releases the lease for safe recovery.</item>
/// <item><b>Immutable generation-numbered manifests (create-new only, no pruning):</b> every manifest commit creates a brand-new
/// <c>manifest.&lt;20-digit-gen&gt;.json</c> via <see cref="IFileSystem.WriteAllBytesAtomicConditional"/> with
/// <c>expectedIdentity = null</c> (atomic create-new, never overwriting an existing manifest). Automatic pruning is intentionally
/// absent in v1 so generation numbers cannot be reused. When another writer wins generation <c>G + 1</c>, the losing writer reloads
/// the latest committed manifest and re-evaluates its operation before retrying. Every load validates strict contiguous history
/// <c>1..G_max</c> and refuses invalid generation names, unexplained gaps, and corrupt history. Any legacy <c>manifest.json</c>
/// is preserved untouched and refused fail-closed until a verified migration is available.</item>
/// <item><b>Checksum scope (honest boundary):</b> each generation manifest carries an unkeyed SHA-256 <c>integrityHash</c> over
/// its canonical JSON payload (including <c>schemaVersion</c>, <c>generation</c>, <c>permanentlyFreedBytes</c>, and all entries).
/// It detects accidental corruption, partial writes, bit flips, generation swaps, and naive manual edits; it does <b>not</b>
/// stop a same-user process with write access from forging a replacement file with a recomputed SHA-256 (which requires OS ACL
/// isolation or a keyed MAC outside user-writable storage).</item>
/// <item><b>Identity-bound operations everywhere:</b> every mutating operation requires valid <see cref="FileIdentity"/>;
/// post-copy path lookup is never used as proof of ownership; safe overwrite uses <see cref="IFileSystem.AtomicReplaceIfIdentitiesMatch"/>
/// so existing data is preserved until replacement is secured.</item>
/// <item><b>Reparse-point &amp; tamper defense:</b> reparse points anywhere in source, target, staging, locks, or quarantine root
/// are refused; full manifest generation history is verified on every load.</item>
/// </list>
/// </para>
/// </summary>
public sealed partial class QuarantineStore
{
    public const int CurrentSchemaVersion = 2;
    public const string LegacyManifestFileName = "manifest.json";
    private const string ManifestFilePrefix = "manifest.";
    private const string ManifestFileSuffix = ".json";
    private const int ManifestGenerationDigits = 20;
    public static readonly TimeSpan DefaultRetention = TimeSpan.FromDays(7);
    public const long DefaultSafetyMarginBytes = 10L * 1024 * 1024;
    private const int MaxManifestCasRetries = 32;

    private readonly object _storeGate = new();
    private readonly IFileSystem _fs;
    private readonly string _root;
    private readonly string _itemsDir;
    private readonly string _stagingDir;
    private readonly string _locksDir;
    private readonly string _receiptsDir;
    private readonly TimeSpan _retention;
    private readonly long _safetyMarginBytes;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<string> _idGenerator;
    private long _lastObservedGeneration;

    public QuarantineStore(
        IFileSystem fs,
        string quarantineRoot,
        TimeSpan? retention = null,
        long safetyMarginBytes = DefaultSafetyMarginBytes,
        Func<DateTimeOffset>? clock = null,
        Func<string>? idGenerator = null)
    {
        ArgumentNullException.ThrowIfNull(fs);
        ArgumentOutOfRangeException.ThrowIfNegative(safetyMarginBytes);
        _fs = fs;
        _root = fs.NormalizePath(quarantineRoot);
        if (_root.Length <= 3)
            throw new ArgumentException("Quarantine root cannot be a bare drive root.", nameof(quarantineRoot));
        _itemsDir = _root + @"\items";
        _stagingDir = _root + @"\staging";
        _locksDir = _root + @"\locks";
        _receiptsDir = _root + @"\receipts";
        _retention = retention ?? DefaultRetention;
        if (_retention <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(retention), "Retention must be positive.");
        _safetyMarginBytes = safetyMarginBytes;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _idGenerator = idGenerator ?? (() => Guid.NewGuid().ToString("N"));
    }

    public string RootPath => _root;

    /// <summary>Path of the legacy single-file manifest (<c>manifest.json</c>) preserved untouched if encountered.</summary>
    public string LegacyManifestPath => _root + @"\" + LegacyManifestFileName;

    /// <summary>
    /// Path of the latest observed generation manifest (or generation 1 before the first commit).
    /// Use <see cref="ManifestPathForGeneration"/> to address a specific generation explicitly.
    /// </summary>
    public string ManifestPath => ManifestPathForGeneration(_lastObservedGeneration > 0 ? _lastObservedGeneration : 1);

    /// <summary>Returns the canonical path for generation <paramref name="generation"/> (<c>manifest.&lt;20-digits&gt;.json</c>).</summary>
    public string ManifestPathForGeneration(long generation)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(generation, 1);
        return _root + @"\" + ManifestFilePrefix + generation.ToString("D20", CultureInfo.InvariantCulture) + ManifestFileSuffix;
    }

    /// <summary>
    /// Verifies the full manifest history and returns the latest committed generation (0 for an unobserved empty history).
    /// The highest verified or committed generation is remembered for the lifetime of this store instance.
    /// </summary>
    public long GetCurrentManifestGeneration()
    {
        lock (_storeGate)
        {
            _ = LoadVerifiedManifest(out var generation);
            return generation;
        }
    }

    /// <summary>
    /// Parses a generation manifest basename (<c>manifest.&lt;20-ASCII-digits&gt;.json</c> with generation &gt;= 1).
    /// Rejects non-canonical casing, wrong digit width, generation 0, overflow, and trailing suffixes.
    /// </summary>
    public static bool IsGenerationManifestFileName(string fileName, out long generation)
    {
        generation = 0;
        const int expectedLen = 9 + ManifestGenerationDigits + 5;
        if (string.IsNullOrEmpty(fileName) || fileName.Length != expectedLen)
            return false;
        if (!fileName.StartsWith(ManifestFilePrefix, StringComparison.Ordinal)
            || !fileName.EndsWith(ManifestFileSuffix, StringComparison.Ordinal))
            return false;

        var digits = fileName.AsSpan(ManifestFilePrefix.Length, ManifestGenerationDigits);
        for (var i = 0; i < digits.Length; i++)
        {
            if (digits[i] < '0' || digits[i] > '9')
                return false;
        }

        return long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out generation) && generation >= 1;
    }

    internal string StagingPathOf(string id) => _stagingDir + @"\" + id + ".part";

    internal string EntryLockPath(string id) => _locksDir + @"\" + id + ".lock";

    internal string ReceiptPathOf(string id, string transactionId) => _receiptsDir + @"\" + id + "-" + transactionId + ".receipt.json";

    internal string SourcePathLockPath(string normSource)
    {
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(normSource.ToUpperInvariant())));
        return _locksDir + @"\src-" + hash[..16] + ".lock";
    }

    internal static string BuildRestoreStagingPath(string normOriginal, string id)
    {
        var parent = ParentOf(normOriginal) ?? normOriginal[..3];
        var sep = parent.EndsWith('\\') ? "" : @"\";
        return parent + sep + ".revifox-restore-" + id + ".part";
    }

    /// <summary>Moves a regular user file into quarantine (manifest first, atomic same-volume or staged copy-hash-delete cross-volume).</summary>

    public IReadOnlyList<QuarantineEntry> ListEntries()
    {
        lock (_storeGate) return LoadVerifiedManifest(out _).Entries;
    }

    /// <summary>Returns "freed now" vs "after quarantine" accounting. Throws <see cref="ManifestTamperedException"/> if tampered.</summary>
    public QuarantineAccounting GetAccounting()
    {
        lock (_storeGate)
        {
            var manifest = LoadVerifiedManifest(out _);
            var now = _clock();
            var active = manifest.Entries.Where(e => e.State == QuarantineState.Quarantined).ToList();
            return new QuarantineAccounting(
                FreedNowBytes: manifest.PermanentlyFreedBytes,
                AfterQuarantineBytes: active.Sum(e => e.SizeBytes),
                ActiveItemCount: active.Count,
                ExpiredItemCount: active.Count(e => now >= e.ExpiresAtUtc));
        }
    }

    // ---- Concurrency-safe CAS manifest transactions & strict state transitions ----

}
