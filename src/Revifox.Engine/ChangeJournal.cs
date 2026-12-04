using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Revifox.Catalog;

namespace Revifox.Engine;

/// <summary>One journal row as of some event (the "changes" view shows the latest event per change).</summary>
public sealed record JournalRow(
    long Seq, string BatchId, string ChangeId, string EntryId, int OpIndex, string OperationText, ChangeState State,
    string? OriginalText, string TargetText, string? ObservedText, string? Fingerprint, Reversibility Reversibility,
    string Note, string CreatedUtc, string UpdatedUtc, string? DependencyChecksText = null, string? Account = null)
{
    public Operation Operation => OperationCodec.Decode(OperationText);
    public StateSnapshot? Original => OriginalText is null ? null : StateSnapshot.Parse(OriginalText);
    public StateSnapshot Target => StateSnapshot.Parse(TargetText);
    public StateSnapshot? Observed => ObservedText is null ? null : StateSnapshot.Parse(ObservedText);

    /// <summary>
    /// True when the journal durably recorded the change's dependency policy (even if explicitly empty).
    /// False for legacy or unestablished rows (<c>DependencyChecksText == null</c>), which must fail closed on disabling restores.
    /// </summary>
    public bool HasPersistedDependencyChecks => DependencyChecksText is not null;

    /// <summary>
    /// Decoded persisted dependency checks: <c>null</c> when metadata is missing/legacy, empty when explicitly none,
    /// or the canonical list of persisted <see cref="DependencyCheck"/> requirements.
    /// </summary>
    public IReadOnlyList<DependencyCheck>? DependencyChecks => ChangeJournal.DecodeDependencyChecks(DependencyChecksText);
}

public readonly record struct IntegrityResult(bool Ok, string Reason)
{
    public static IntegrityResult Intact { get; } = new(true, "");
}

/// <summary>The journal failed its integrity check (corruption or tampering, threat T6). Nothing may act on it.</summary>
public sealed class JournalTamperedException(string reason) : Exception("Journal integrity check failed: " + reason)
{
    public string Reason { get; } = reason;
}

/// <summary>
/// The change journal: SQLite, WAL, <c>synchronous=FULL</c>, in the admin-only directory (spec section 17, threats T6/T20).
///
/// DURABILITY ORDERING (the contract the runner relies on): every state change is ONE SQLite transaction that is committed (WAL fsync)
/// before the call returns, and the caller takes the next step only after that return. In particular the ORIGINAL snapshot is committed
/// (OriginalRecorded) before Applying is written, and Applying is committed before the adapter is asked to Apply. A write that fails
/// or is killed before COMMIT leaves the previous state; a write killed after COMMIT leaves the new state. Nothing else is ever visible.
///
/// STORAGE: an append-only <c>events</c> table; the <c>changes</c> view is the latest event per change. Each event carries the whole row
/// and a SHA-256 hash chained over (prev hash, seq, every column); <c>meta</c> holds the head (seq, hash).
/// INTEGRITY CHECK (on open and before Recovery): contiguous seq 1..N, hash chain and head, every transition legal, immutable columns
/// constant per change, original snapshot set once and present from OriginalRecorded on, snapshots/operations strictly parseable.
/// It detects corruption, edited bytes (any column, including state), deleted or reordered rows and head/tail mismatch.
/// HONEST LIMIT: an unkeyed hash chain does not stop an attacker who can write the file AND recomputes the chain and head; the real
/// protection is the admin-only directory ACL plus a keyed MAC (M7). Single writer: the engine process.
/// </summary>
public sealed class ChangeJournal : IDisposable
{
    public const string FileName = "journal.db";
    public const int MinMacKeyBytes = 32;
    private const string MacModeKey = "mac_mode";
    private const string MacModeHmacV1 = "hmac-sha256-v1";
    private const string Genesis = "GENESIS";

    private const string EventColumns = "seq,batch_id,change_id,entry_id,op_index,operation,state,original_snapshot,target_snapshot,observed_snapshot,fingerprint,reversibility,note,created_utc,updated_utc";
    private const string QualifiedColumns = "e.seq,e.batch_id,e.change_id,e.entry_id,e.op_index,e.operation,e.state,e.original_snapshot,e.target_snapshot,e.observed_snapshot,e.fingerprint,e.reversibility,e.note,e.created_utc,e.updated_utc,p.dependency_checks,a.account";
    private const string Joins = "e LEFT JOIN change_policies p ON p.change_id=e.change_id LEFT JOIN change_accounts a ON a.change_id=e.change_id";

    private static readonly Regex SafeId = new(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z", RegexOptions.CultureInvariant);

    private readonly SqliteConnection _db;
    private readonly TimeProvider _time;
    private readonly byte[]? _macKey;
    private string _writerLockPath = "";
    private long _headSeq;
    private string _headHash = Genesis;
    private IntegrityResult _integrity = IntegrityResult.Intact;

    private ChangeJournal(SqliteConnection db, TimeProvider time, byte[]? macKey)
    {
        _db = db;
        _time = time;
        _macKey = macKey;
    }

    /// <summary>True when this journal uses an HMAC-SHA256 keyed MAC chain (M7 production hardening, threat T6).</summary>
    public bool UsesKeyedMac => _macKey is not null;

    /// <summary>Test seam, called inside the write transaction just before COMMIT (a throw there rolls the write back).</summary>
    internal Action? BeforeCommit { get; set; }

    public IntegrityResult Integrity => _integrity;

    /// <summary>
    /// Held while changes run or are recovered. Engine sessions are separate processes sharing one journal: without it, one session's recovery
    /// would settle rows another is still applying. Null = another session holds it. Released when disposed or when the process ends.
    /// </summary>
    public IDisposable? TryAcquireWriter()
    {
        // An exclusive transaction on a database of its own is the lock; closing the connection releases it.
        var gate = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _writerLockPath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
        try
        {
            gate.Open();
            using var begin = gate.CreateCommand();
            begin.CommandText = "BEGIN EXCLUSIVE;";
            begin.CommandTimeout = 1;
            begin.ExecuteNonQuery();
            return gate;
        }
        catch (SqliteException)
        {
            gate.Dispose();
            return null;
        }
    }

    public static ChangeJournal Open(IEngineDataDirectory directory, TimeProvider? time = null) =>
        Open(directory, time, ReadOnlyMemory<byte>.Empty);

    /// <summary>
    /// Opens the change journal. Passing a <paramref name="macKey"/> (at least 32 bytes, stored in the admin-only directory)
    /// enables HMAC-SHA256 authentication on every chained event and refuses unkeyed/wrong-key opens or downgrade attempts.
    /// </summary>
    public static ChangeJournal Open(IEngineDataDirectory directory, TimeProvider? time, ReadOnlyMemory<byte> macKey)
    {
        ArgumentNullException.ThrowIfNull(directory);
        byte[]? keyCopy = null;
        if (!macKey.IsEmpty)
        {
            if (macKey.Length < MinMacKeyBytes)
                throw new ArgumentException($"Journal MAC key must be at least {MinMacKeyBytes} bytes.", nameof(macKey));
            keyCopy = macKey.ToArray();
        }

        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = directory.GetFilePath(FileName),
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false, // release the file handle on Dispose so a restart really reopens the file
        }.ToString());
        try
        {
            connection.Open();
            // per-connection settings: set on EVERY open
            Exec(connection, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
            Exec(connection, """
                CREATE TABLE IF NOT EXISTS events(
                  seq INTEGER PRIMARY KEY, batch_id TEXT NOT NULL, change_id TEXT NOT NULL, entry_id TEXT NOT NULL, op_index INTEGER NOT NULL,
                  operation TEXT NOT NULL, state TEXT NOT NULL, original_snapshot TEXT, target_snapshot TEXT NOT NULL, observed_snapshot TEXT,
                  fingerprint TEXT, reversibility TEXT NOT NULL, note TEXT NOT NULL, created_utc TEXT NOT NULL, updated_utc TEXT NOT NULL,
                  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_change ON events(change_id);
                CREATE TABLE IF NOT EXISTS change_policies(change_id TEXT PRIMARY KEY, dependency_checks TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS change_accounts(change_id TEXT PRIMARY KEY, account TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE VIEW IF NOT EXISTS changes AS SELECT * FROM events WHERE seq IN (SELECT MAX(seq) FROM events GROUP BY change_id);
                INSERT INTO meta(key,value) SELECT 'head_seq','0' WHERE NOT EXISTS(SELECT 1 FROM meta) UNION ALL SELECT 'head_hash','GENESIS' WHERE NOT EXISTS(SELECT 1 FROM meta);
                """);

            // Initialize mac_mode on a brand-new empty keyed journal before Recheck validates mode consistency.
            if (keyCopy is not null)
            {
                using var tx = connection.BeginTransaction();
                using var countCmd = connection.CreateCommand();
                countCmd.Transaction = tx;
                countCmd.CommandText = "SELECT COUNT(*) FROM events;";
                var eventCount = (long)countCmd.ExecuteScalar()!;

                using var modeCmd = connection.CreateCommand();
                modeCmd.Transaction = tx;
                modeCmd.CommandText = "SELECT value FROM meta WHERE key=@k;";
                modeCmd.Parameters.AddWithValue("@k", MacModeKey);
                var existingMode = modeCmd.ExecuteScalar() as string;

                if (eventCount == 0 && existingMode is null)
                {
                    using var ins = connection.CreateCommand();
                    ins.Transaction = tx;
                    ins.CommandText = "INSERT INTO meta(key,value) VALUES(@k,@v);";
                    ins.Parameters.AddWithValue("@k", MacModeKey);
                    ins.Parameters.AddWithValue("@v", MacModeHmacV1);
                    ins.ExecuteNonQuery();
                }
                tx.Commit();
            }
        }
        catch (SqliteException ex)
        {
            connection.Dispose();
            throw new JournalTamperedException("the journal file is unreadable (" + ex.Message + ")");
        }
        var journal = new ChangeJournal(connection, time ?? TimeProvider.System, keyCopy) { _writerLockPath = directory.GetFilePath("journal.writer") };
        journal.Recheck();
        return journal;
    }

    public void Dispose()
    {
        if (_macKey is not null)
            CryptographicOperations.ZeroMemory(_macKey);
        _db.Dispose();
    }

    /// <summary>The effective per-connection durability settings (test hook): journal mode and synchronous level (2 = FULL).</summary>
    internal (string JournalMode, long Synchronous) Pragmas()
    {
        using var a = _db.CreateCommand();
        a.CommandText = "PRAGMA journal_mode;";
        using var b = _db.CreateCommand();
        b.CommandText = "PRAGMA synchronous;";
        return ((string)a.ExecuteScalar()!, (long)b.ExecuteScalar()!);
    }

    // ---------------------------------------------------------------- writes

    /// <summary>
    /// Writes a new change as Planned. No snapshot of the world exists yet; the target snapshot (what the app will set) is a pure function of the operation.
    /// <paramref name="dependencyChecks"/> persists the applicable dependency policy for all future rollback/undo paths:
    /// pass a non-null list (including empty <c>[]</c>) when the catalog policy is established, or <c>null</c> only when unknown (which fails closed on disabling restores).
    /// <paramref name="account"/> is whom the change belongs to (<see cref="ChangeOwner.Of"/>); <c>null</c> reads as an earlier release's row.
    /// </summary>
    public JournalRow Plan(
        string batchId,
        int index,
        string entryId,
        int opIndex,
        Operation op,
        Reversibility reversibility,
        IReadOnlyList<DependencyCheck>? dependencyChecks = null,
        string? account = null)
    {
        if (!SafeId.IsMatch(batchId)) throw new ArgumentException("Batch id must be 1-64 characters of letters, digits, '.', '_', '-'.", nameof(batchId));
        if (!SafeId.IsMatch(entryId)) throw new ArgumentException("Entry id is not a safe slug.", nameof(entryId));
        if (account is not null && !SafeId.IsMatch(account)) throw new ArgumentException("Account is not a safe identifier.", nameof(account));
        if (index < 0 || opIndex < 0) throw new ArgumentOutOfRangeException(nameof(index));
        if (!Enum.IsDefined(reversibility)) throw new ArgumentException("Unknown reversibility.", nameof(reversibility));
        if (OperationInfo.Validate(op) is { } bad) throw new ArgumentException("Operation rejected at plan time: " + bad, nameof(op));
        var depText = EncodeDependencyChecks(dependencyChecks);
        var now = Now();
        var row = new JournalRow(0, batchId, $"{batchId}:{index}", entryId, opIndex, OperationCodec.Encode(op), ChangeState.Planned,
            null, OperationInfo.TargetSnapshot(op).Serialize(), null, null, reversibility, "", now, now, depText, account);
        return Write(row.ChangeId, existing => existing is null ? row : throw new InvalidOperationException("Change already exists: " + row.ChangeId));
    }

    /// <summary>Planned to OriginalRecorded: the world's current state, captured BEFORE anything is touched.</summary>
    public JournalRow RecordOriginal(string changeId, StateSnapshot original)
    {
        ArgumentNullException.ThrowIfNull(original);
        return Write(changeId, cur =>
        {
            var c = Require(cur, changeId);
            Allow(c.State, ChangeState.OriginalRecorded);
            if (original.Kind != c.Target.Kind || original.Target != c.Target.Target) throw new ArgumentException("Original snapshot is for a different target.", nameof(original));
            return c with { State = ChangeState.OriginalRecorded, OriginalText = original.Serialize(), Fingerprint = original.Fingerprint, UpdatedUtc = Now() };
        });
    }

    /// <summary>Any other transition. <paramref name="observed"/> records what the world held (Conflict).</summary>
    public JournalRow Transition(string changeId, ChangeState to, string note = "", StateSnapshot? observed = null)
    {
        if (to is ChangeState.Planned or ChangeState.OriginalRecorded) throw new IllegalTransitionException(to, to);
        if (note.Length > 500 || note.Any(char.IsControl)) throw new ArgumentException("Note must be short plain text.", nameof(note));
        return Write(changeId, cur =>
        {
            var c = Require(cur, changeId);
            Allow(c.State, to);
            return c with { State = to, Note = note, ObservedText = observed?.Serialize() ?? c.ObservedText, UpdatedUtc = Now() };
        });
    }

    private static JournalRow Require(JournalRow? row, string changeId) => row ?? throw new KeyNotFoundException("No such change: " + changeId);

    private static void Allow(ChangeState from, ChangeState to)
    {
        if (!ChangeStates.CanTransition(from, to)) throw new IllegalTransitionException(from, to);
    }

    private string Now() => _time.GetUtcNow().UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

    private JournalRow Write(string changeId, Func<JournalRow?, JournalRow> build)
    {
        EnsureIntact();
        using var tx = _db.BeginTransaction();
        long headSeq;
        string headHash;
        try { (headSeq, headHash) = ReadHead(tx); }
        catch (FormatException ex)
        {
            _integrity = new IntegrityResult(false, ex.Message);
            throw new JournalTamperedException(ex.Message);
        }
        if (headSeq != _headSeq || headHash != _headHash)
        {
            _integrity = new IntegrityResult(false, "the journal head changed behind the engine's back");
            throw new JournalTamperedException(_integrity.Reason);
        }
        var next = build(Latest(changeId, tx)) with { Seq = headSeq + 1 };
        var hash = HashOf(headHash, next);
        using (var cmd = _db.CreateCommand())
        {
            cmd.Transaction = tx;
            var policySql = next.State == ChangeState.Planned && next.DependencyChecksText is not null
                ? "INSERT INTO change_policies(change_id,dependency_checks) VALUES(@c,@dc);"
                : "";
            if (next.State == ChangeState.Planned && next.Account is not null)
                policySql += "INSERT INTO change_accounts(change_id,account) VALUES(@c,@ac);";
            cmd.CommandText = $"INSERT INTO events({EventColumns},prev_hash,hash) VALUES(@seq,@b,@c,@e,@oi,@op,@st,@os,@ts,@ob,@fp,@rv,@nt,@cr,@up,@ph,@h);" +
                policySql +
                "UPDATE meta SET value=@seq WHERE key='head_seq'; UPDATE meta SET value=@h WHERE key='head_hash';";
            cmd.Parameters.AddWithValue("@seq", next.Seq);
            cmd.Parameters.AddWithValue("@b", next.BatchId);
            cmd.Parameters.AddWithValue("@c", next.ChangeId);
            cmd.Parameters.AddWithValue("@e", next.EntryId);
            cmd.Parameters.AddWithValue("@oi", next.OpIndex);
            cmd.Parameters.AddWithValue("@op", next.OperationText);
            cmd.Parameters.AddWithValue("@st", Strict.Name(next.State));
            cmd.Parameters.AddWithValue("@os", (object?)next.OriginalText ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@ts", next.TargetText);
            cmd.Parameters.AddWithValue("@ob", (object?)next.ObservedText ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@fp", (object?)next.Fingerprint ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@rv", Strict.Name(next.Reversibility));
            cmd.Parameters.AddWithValue("@nt", next.Note);
            cmd.Parameters.AddWithValue("@cr", next.CreatedUtc);
            cmd.Parameters.AddWithValue("@up", next.UpdatedUtc);
            if (next.State == ChangeState.Planned && next.DependencyChecksText is not null)
                cmd.Parameters.AddWithValue("@dc", next.DependencyChecksText);
            if (next.State == ChangeState.Planned && next.Account is not null)
                cmd.Parameters.AddWithValue("@ac", next.Account);
            cmd.Parameters.AddWithValue("@ph", headHash);
            cmd.Parameters.AddWithValue("@h", hash);
            cmd.ExecuteNonQuery();
        }
        BeforeCommit?.Invoke();
        tx.Commit(); // WAL + synchronous=FULL: durable when this returns
        _headSeq = next.Seq;
        _headHash = hash;
        return next;
    }

    // ---------------------------------------------------------------- reads

    public JournalRow? Get(string changeId)
    {
        EnsureIntact();
        return Latest(changeId, null);
    }

    /// <summary>Latest row per change, in creation order, optionally of one batch.</summary>
    public IReadOnlyList<JournalRow> Changes(string? batchId = null)
    {
        EnsureIntact();
        return Query($"SELECT {QualifiedColumns} FROM changes {Joins} WHERE (@b IS NULL OR e.batch_id=@b) ORDER BY (SELECT MIN(seq) FROM events ev WHERE ev.change_id=e.change_id)", batchId);
    }

    /// <summary>Every event of a change, oldest first.</summary>
    public IReadOnlyList<JournalRow> History(string changeId)
    {
        EnsureIntact();
        return Query($"SELECT {QualifiedColumns} FROM events {Joins} WHERE e.change_id=@b ORDER BY e.seq", changeId);
    }

    public long HeadSeq => _headSeq;

    private JournalRow? Latest(string changeId, SqliteTransaction? tx)
    {
        using var cmd = _db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = $"SELECT {QualifiedColumns} FROM events {Joins} WHERE e.change_id=@c ORDER BY e.seq DESC LIMIT 1";
        cmd.Parameters.AddWithValue("@c", changeId);
        using var r = cmd.ExecuteReader();
        return r.Read() ? Map(r) : null;
    }

    private List<JournalRow> Query(string sql, string? arg)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("@b", (object?)arg ?? DBNull.Value);
        using var r = cmd.ExecuteReader();
        var list = new List<JournalRow>();
        while (r.Read()) list.Add(Map(r));
        return list;
    }

    private static string? Str(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    private static JournalRow Map(SqliteDataReader r) => new(
        r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt32(4), r.GetString(5), Strict.Parse<ChangeState>(r.GetString(6)),
        Str(r, 7), r.GetString(8), Str(r, 9), Str(r, 10), Strict.Parse<Reversibility>(r.GetString(11)), r.GetString(12), r.GetString(13), r.GetString(14),
        Str(r, 15), Str(r, 16));

    // ---------------------------------------------------------------- integrity

    /// <summary>Throws <see cref="JournalTamperedException"/> unless the journal passed its last check (and was not changed behind the engine's back).</summary>
    public void EnsureIntact()
    {
        if (!_integrity.Ok) throw new JournalTamperedException(_integrity.Reason);
    }

    /// <summary>Full re-check of the whole journal (what Recovery runs before acting). Updates <see cref="Integrity"/>.</summary>
    public IntegrityResult Recheck()
    {
        try
        {
            _integrity = CheckAll();
        }
        catch (Exception ex) when (ex is SqliteException or FormatException or ArgumentException or InvalidCastException)
        {
            _integrity = new IntegrityResult(false, "the journal could not be read (" + ex.Message + ")");
        }
        return _integrity;
    }

    private IntegrityResult CheckAll()
    {
        List<(JournalRow Row, string Prev, string Hash)> events = [];
        using (var cmd = _db.CreateCommand())
        {
            cmd.CommandText = $"SELECT {QualifiedColumns},e.prev_hash,e.hash FROM events {Joins} ORDER BY e.rowid";
            using var r = cmd.ExecuteReader();
            while (r.Read()) events.Add((Map(r), r.GetString(17), r.GetString(18)));
        }

        // Detect orphaned account rows, then dependency policy rows, that do not correspond to any journalled change.
        using (var cmd = _db.CreateCommand())
        {
            cmd.CommandText = "SELECT COUNT(*) FROM change_accounts a WHERE NOT EXISTS(SELECT 1 FROM events e WHERE e.change_id=a.change_id)";
            if ((long)cmd.ExecuteScalar()! > 0)
                return new IntegrityResult(false, "orphaned account row found in journal");
        }

        using (var cmd = _db.CreateCommand())
        {
            cmd.CommandText = "SELECT COUNT(*) FROM change_policies p WHERE NOT EXISTS(SELECT 1 FROM events e WHERE e.change_id=p.change_id)";
            if ((long)cmd.ExecuteScalar()! > 0)
                return new IntegrityResult(false, "orphaned dependency policy row found in journal");
        }

        static IntegrityResult Bad(string why) => new(false, why);

        // Verify MAC mode consistency (prevents downgrade between keyed HMAC and unkeyed SHA-256).
        string? storedMacMode;
        using (var cmd = _db.CreateCommand())
        {
            cmd.CommandText = "SELECT value FROM meta WHERE key=@k";
            cmd.Parameters.AddWithValue("@k", MacModeKey);
            storedMacMode = cmd.ExecuteScalar() as string;
        }
        if (_macKey is not null)
        {
            if (!string.Equals(storedMacMode, MacModeHmacV1, StringComparison.Ordinal))
                return Bad("journal MAC mode is missing or altered (possible downgrade to unkeyed chain)");
        }
        else if (storedMacMode is not null)
        {
            return Bad("journal requires a MAC key for integrity verification");
        }

        var prevHash = Genesis;
        var latest = new Dictionary<string, JournalRow>(StringComparer.Ordinal);
        long expectedSeq = 0;
        foreach (var (row, prev, hash) in events)
        {
            expectedSeq++;
            if (row.Seq != expectedSeq) return Bad($"event sequence is not contiguous at {expectedSeq} (row {row.Seq}): a row was deleted or reordered");
            if (!ConstantTimeEquals(prev, prevHash)) return Bad($"hash chain broken at event {row.Seq}");
            if (!ConstantTimeEquals(HashOf(prev, row), hash)) return Bad($"event {row.Seq} does not match its hash: a stored value was changed");
            prevHash = hash;

            if (!latest.TryGetValue(row.ChangeId, out var before))
            {
                if (row.State != ChangeState.Planned || row.OriginalText is not null || row.Fingerprint is not null)
                    return Bad($"change {row.ChangeId} does not start as a clean Planned event");
                _ = row.Operation; // strict decode: a malformed or non-catalog operation is corruption
                _ = row.Target;
                _ = row.DependencyChecks; // strict decode: malformed or non-canonical dependency metadata is corruption
            }
            else
            {
                if (!ChangeStates.CanTransition(before.State, row.State)) return Bad($"change {row.ChangeId} has an illegal transition {before.State} -> {row.State}");
                if (before.BatchId != row.BatchId || before.EntryId != row.EntryId || before.OpIndex != row.OpIndex || before.OperationText != row.OperationText
                    || before.TargetText != row.TargetText || before.Reversibility != row.Reversibility || before.CreatedUtc != row.CreatedUtc
                    || before.DependencyChecksText != row.DependencyChecksText || before.Account != row.Account)
                    return Bad($"an immutable column of change {row.ChangeId} was altered");
                if (before.OriginalText is not null && (row.OriginalText != before.OriginalText || row.Fingerprint != before.Fingerprint))
                    return Bad($"the recorded original of change {row.ChangeId} was altered");
                var needsOriginal = !(row.State == ChangeState.NotApplied && before.State == ChangeState.Planned);
                if (needsOriginal && row.OriginalText is null) return Bad($"change {row.ChangeId} is {row.State} without a recorded original");
                if (row.OriginalText is not null)
                {
                    var o = row.Original!;
                    if (row.Fingerprint != o.Fingerprint || o.Kind != row.Target.Kind || o.Target != row.Target.Target)
                        return Bad($"the original of change {row.ChangeId} does not match its target or fingerprint");
                }
                _ = row.Observed;
            }
            latest[row.ChangeId] = row;
        }

        long headSeq;
        string headHash;
        try { (headSeq, headHash) = ReadHead(null); }
        catch (FormatException) { return Bad("the journal head is unreadable (missing or malformed)"); }
        if (headSeq != expectedSeq || !ConstantTimeEquals(headHash, prevHash)) return Bad("the journal head does not match its last event: rows were removed from the end or the head was edited");
        _headSeq = headSeq;
        _headHash = headHash;
        return IntegrityResult.Intact;
    }

    private (long Seq, string Hash) ReadHead(SqliteTransaction? tx)
    {
        using var cmd = _db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT key,value FROM meta WHERE key IN ('head_seq','head_hash')";
        long seq = -1;
        string? hash = null;
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            if (r.GetString(0) == "head_seq") seq = long.TryParse(r.GetString(1), NumberStyles.None, CultureInfo.InvariantCulture, out var s) ? s : -1;
            else hash = r.GetString(1);
        }
        if (seq < 0 || hash is null) throw new FormatException("journal head is missing or malformed");
        return (seq, hash);
    }

    /// <summary>Length-prefixed canonical encoding of every column (null distinct from empty) chained onto the previous hash/MAC.</summary>
    private string HashOf(string prevHash, JournalRow r)
    {
        var sb = new StringBuilder();
        void F(string? s)
        {
            if (s is null) sb.Append('~');
            else sb.Append(s.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(s);
            sb.Append(';');
        }

        if (_macKey is not null)
            sb.Append("mac-v1;");

        F(prevHash);
        F(r.Seq.ToString(CultureInfo.InvariantCulture));
        F(r.BatchId); F(r.ChangeId); F(r.EntryId); F(r.OpIndex.ToString(CultureInfo.InvariantCulture)); F(r.OperationText);
        F(Strict.Name(r.State)); F(r.OriginalText); F(r.TargetText); F(r.ObservedText); F(r.Fingerprint);
        F(Strict.Name(r.Reversibility)); F(r.Note); F(r.CreatedUtc); F(r.UpdatedUtc);
        // Preserve hash-chain compatibility with legacy rows (DependencyChecksText == null) while cryptographically
        // binding non-null persisted dependency metadata (both empty "" and non-empty lists) into the hash chain.
        if (r.DependencyChecksText is not null)
            F("dep:" + r.DependencyChecksText);
        // Same rule for the account: rows from earlier releases have none and keep their hash.
        if (r.Account is not null)
            F("acct:" + r.Account);

        var bytes = Encoding.UTF8.GetBytes(sb.ToString());
        return _macKey is not null
            ? Convert.ToHexString(HMACSHA256.HashData(_macKey, bytes))
            : Convert.ToHexString(SHA256.HashData(bytes));
    }

    private static bool ConstantTimeEquals(string a, string b)
    {
        var ba = Encoding.UTF8.GetBytes(a);
        var bb = Encoding.UTF8.GetBytes(b);
        return CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    internal static string? EncodeDependencyChecks(IReadOnlyList<DependencyCheck>? checks)
    {
        if (checks is null) return null;
        if (checks.Count == 0) return "";
        var names = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var check in checks)
        {
            if (!Enum.IsDefined(check))
                throw new ArgumentException($"Unknown dependency check: {check}.", nameof(checks));
            names.Add(Strict.Name(check));
        }
        return string.Join(',', names);
    }

    internal static IReadOnlyList<DependencyCheck>? DecodeDependencyChecks(string? text)
    {
        if (text is null) return null;
        if (text.Length == 0) return [];
        var parts = text.Split(',');
        var list = new List<DependencyCheck>(parts.Length);
        var seen = new HashSet<DependencyCheck>();
        foreach (var part in parts)
        {
            if (string.IsNullOrEmpty(part))
                throw new FormatException("Malformed empty token in persisted dependency_checks.");
            var parsed = Strict.Parse<DependencyCheck>(part);
            if (!seen.Add(parsed))
                throw new FormatException($"Duplicate dependency check '{part}' in persisted dependency_checks.");
            list.Add(parsed);
        }
        return list;
    }

    private static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
