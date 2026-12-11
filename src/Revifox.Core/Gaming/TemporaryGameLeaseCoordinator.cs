using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revifox.Core;

public enum TemporaryLeaseState
{
    Active = 0,
    Restored = 1,
    ConflictPreservedExternalEdit = 2,
    RecoveredAfterProcessLoss = 3,
    Restoring = 4,
}

public enum LeaseOperationOutcome
{
    Acquired = 0,
    BlockedLiveMutationGated = 1,
    BlockedOverlappingGameConflict = 2,
    Restored = 3,
    AlreadyRestored = 4,
    ConflictPreservedExternalEdit = 5,
    NotFound = 6,
    TamperedReceipt = 7,
    RestoreUnverified = 8,
}

public sealed record LeaseCapturedSetting(
    string SettingKey,
    string OriginalValue,
    string AppliedValue,
    string PostApplyFingerprint,
    string? OriginalFingerprint = null);

public sealed record GameOptimizationLeaseRecord(
    string LeaseId,
    string GameId,
    int ProcessId,
    DateTimeOffset ProcessCreationTimeUtc,
    DateTimeOffset AcquiredAtUtc,
    TemporaryLeaseState State,
    IReadOnlyList<LeaseCapturedSetting> Settings,
    string ReceiptMacHex)
{
    // Absent on legacy receipts so their original MAC encoding remains valid.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? SettledRestores { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool RestoreHadConflict { get; init; }

    public bool HasPendingRestoration() => State is TemporaryLeaseState.Active or TemporaryLeaseState.Restoring;
}

/// <summary>Stores the committed inventory MAC outside the lease file-store rollback set.</summary>
public interface IGameLeaseWitness
{
    byte[]? Read();
    void Commit(byte[] inventoryMac);
}

/// <summary>
/// temporary game optimization lease coordinator with HMAC-SHA256 authenticated durable receipts,
/// exact original-state capture, overlapping-game conflict detection, idempotent game-exit restoration,
/// external-edit preservation, and process-loss/restart recovery.
/// Live temporary mutation stays hard-gated (<see cref="LiveTemporaryMutationEnabled"/> == false) until
/// restoration behavior is independently validated.
/// </summary>
public sealed class TemporaryGameLeaseCoordinator
{
    /// <summary>Hard gate: temporary live mutation remains disabled until independent G6 restoration validation.</summary>
    public static bool LiveTemporaryMutationEnabled => false;

    private readonly byte[] _receiptMacKey;
    private readonly bool _allowIsolatedFixtureExecution;
    private readonly string? _receiptPath;
    private readonly string? _anchorPath;
    private readonly IGameLeaseWitness? _witness;
    private readonly object _gate = new();
    private readonly Dictionary<string, GameOptimizationLeaseRecord> _leases = new(StringComparer.Ordinal);

    public TemporaryGameLeaseCoordinator(byte[] receiptMacKey, bool allowIsolatedFixtureExecution = false, string? receiptPath = null,
        string? anchorPath = null, IGameLeaseWitness? witness = null)
    {
        if (receiptMacKey is null || receiptMacKey.Length < 32)
            throw new ArgumentException("At least 32-byte HMAC key is required for authenticated lease receipts.", nameof(receiptMacKey));
        _receiptMacKey = [.. receiptMacKey];
        _allowIsolatedFixtureExecution = allowIsolatedFixtureExecution;
        _receiptPath = receiptPath is null ? null : Path.GetFullPath(receiptPath);
        _anchorPath = anchorPath is null ? null : Path.GetFullPath(anchorPath);
        _witness = witness;
        if (witness is not null && (_receiptPath is null || _anchorPath is not null))
            throw new ArgumentException("Supply a receipt path and exactly one anchor authority.", nameof(witness));
        if (_anchorPath is not null && (_receiptPath is null || new[] { "", ".pending", ".lock" }.Any(suffix =>
                string.Equals(_receiptPath + suffix, _anchorPath, StringComparison.OrdinalIgnoreCase)
                || string.Equals(_receiptPath + suffix, _anchorPath + ".pending", StringComparison.OrdinalIgnoreCase))))
            throw new ArgumentException("The anchor requires a distinct receipt path.", nameof(anchorPath));
        if (_receiptPath is not null && !allowIsolatedFixtureExecution && _anchorPath is null && _witness is null)
            throw new InvalidOperationException("Persistent game lease inventory requires an authenticated anchor.");
    }

    public IReadOnlyCollection<GameOptimizationLeaseRecord> Leases =>
        WithReceipts<IReadOnlyCollection<GameOptimizationLeaseRecord>>(() => _leases.Values.ToArray());

    /// <summary>Initializes an empty protected inventory once. The platform owns safe creation and publication.</summary>
    public void ProvisionEmptyWitness(Action<byte[]> writePending, Action publishPending)
    {
        if (_receiptPath is null || _witness is null) throw new InvalidOperationException("A machine witness is required for provisioning.");
        lock (_gate)
        {
            using var writer = new FileStream(_receiptPath + ".lock", FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            if (_witness.Read() is not null) return;
            if (ReadBounded(_receiptPath, 34, 4 * 1024 * 1024) is not null)
                throw new InvalidDataException("Existing gaming receipts require authenticated migration.");
            var snapshot = EncodeSnapshot([]);
            var pending = ReadBounded(_receiptPath + ".pending", 34, 4 * 1024 * 1024);
            if (pending is not null && !CryptographicOperations.FixedTimeEquals(pending, snapshot))
                throw new InvalidDataException("Pending gaming inventory is not the expected empty snapshot.");
            if (pending is null) writePending(snapshot);
            _witness.Commit(AnchorMac(snapshot));
            publishPending();
        }
    }

    public (LeaseOperationOutcome Outcome, GameOptimizationLeaseRecord? Lease, string Reason) AcquireLease(
        string leaseId,
        string gameId,
        int processId,
        DateTimeOffset processCreationTimeUtc,
        IReadOnlyList<LeaseCapturedSetting> capturedSettings,
        DateTimeOffset nowUtc) => WithReceipts(() =>
            AcquireUnderLock(leaseId, gameId, processId, processCreationTimeUtc, capturedSettings, nowUtc));

    private (LeaseOperationOutcome, GameOptimizationLeaseRecord?, string) AcquireUnderLock(
        string leaseId, string gameId, int processId, DateTimeOffset processCreationTimeUtc,
        IReadOnlyList<LeaseCapturedSetting> capturedSettings, DateTimeOffset nowUtc)
    {
        if (!LiveTemporaryMutationEnabled && !_allowIsolatedFixtureExecution)
            return (LeaseOperationOutcome.BlockedLiveMutationGated, null, "Temporary live game optimization leases are disabled until independent G6 restoration validation.");

        if (string.IsNullOrWhiteSpace(leaseId) || string.IsNullOrWhiteSpace(gameId) || processId <= 0 || capturedSettings.Count == 0)
            return (LeaseOperationOutcome.NotFound, null, "Invalid lease identity or empty settings.");
        var settings = Array.AsReadOnly(capturedSettings.ToArray());
        if (_leases.ContainsKey(leaseId) || settings.Select(s => s.SettingKey).Distinct(StringComparer.OrdinalIgnoreCase).Count() != settings.Count)
            return (LeaseOperationOutcome.BlockedOverlappingGameConflict, null, "Duplicate lease or setting identity.");
        if (_receiptPath is not null && settings.Any(s => string.IsNullOrEmpty(s.OriginalFingerprint) || string.IsNullOrEmpty(s.PostApplyFingerprint)))
            return (LeaseOperationOutcome.NotFound, null, "A persistent lease requires exact before and after fingerprints.");

        // Overlapping-game conflict check across all active leases.
        var activeKeys = _leases.Values
            .Where(l => l.HasPendingRestoration())
            .SelectMany(l => l.Settings.Select(s => s.SettingKey))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var conflict = settings.FirstOrDefault(s => activeKeys.Contains(s.SettingKey));
        if (conflict is not null)
            return (LeaseOperationOutcome.BlockedOverlappingGameConflict, null, $"Setting '{conflict.SettingKey}' is already leased by another active game session.");

        var record = Seal(new GameOptimizationLeaseRecord(leaseId, gameId, processId, processCreationTimeUtc, nowUtc, TemporaryLeaseState.Active, settings, ""));
        Save(record);
        return (LeaseOperationOutcome.Acquired, record, "Lease acquired with authenticated receipt.");
    }

    public bool VerifyReceipt(GameOptimizationLeaseRecord lease)
    {
        ArgumentNullException.ThrowIfNull(lease);
        if (lease.ReceiptMacHex is not { Length: 64 }) return false;
        try { return CryptographicOperations.FixedTimeEquals(ReceiptMac(lease), Convert.FromHexString(lease.ReceiptMacHex)); }
        catch (FormatException) { return false; }
    }

    public (LeaseOperationOutcome Outcome, string Reason) RestoreLease(
        string leaseId,
        Func<string, (string CurrentValue, string CurrentFingerprint)> probeLive,
        Action<string, string> restoreOriginal,
        bool isOrphanRecovery = false) => RestoreLease(leaseId, probeLive, setting =>
    {
        restoreOriginal(setting.SettingKey, setting.OriginalValue);
        return true;
    }, isOrphanRecovery);

    public (LeaseOperationOutcome Outcome, string Reason) RestoreLease(
        string leaseId,
        Func<string, (string CurrentValue, string CurrentFingerprint)> probeLive,
        Func<LeaseCapturedSetting, bool> restoreIfExpected,
        bool isOrphanRecovery = false) => WithReceipts(() =>
            RestoreUnderLock(leaseId, probeLive, restoreIfExpected, isOrphanRecovery));

    private (LeaseOperationOutcome, string) RestoreUnderLock(string leaseId,
        Func<string, (string CurrentValue, string CurrentFingerprint)> probeLive,
        Func<LeaseCapturedSetting, bool> restoreIfExpected, bool isOrphanRecovery)
    {
        if (!LiveTemporaryMutationEnabled && !_allowIsolatedFixtureExecution)
            return (LeaseOperationOutcome.BlockedLiveMutationGated, "Temporary live game optimization leases are disabled.");

        if (!_leases.TryGetValue(leaseId, out var lease))
            return (LeaseOperationOutcome.NotFound, "Lease not found.");

        if (!VerifyReceipt(lease))
            return (LeaseOperationOutcome.TamperedReceipt, "Authenticated lease receipt MAC verification failed; refused.");

        if (lease.State is TemporaryLeaseState.Restored or TemporaryLeaseState.RecoveredAfterProcessLoss)
            return (LeaseOperationOutcome.AlreadyRestored, "Lease was already restored (idempotent).");

        if (lease.State == TemporaryLeaseState.ConflictPreservedExternalEdit)
            return (LeaseOperationOutcome.ConflictPreservedExternalEdit, "External edit conflict already recorded; preserving user/external state.");

        if (lease.State == TemporaryLeaseState.Active && _receiptPath is not null)
        {
            lease = Seal(lease with { State = TemporaryLeaseState.Restoring });
            Save(lease);
        }

        foreach (var s in lease.Settings)
        {
            if (lease.SettledRestores?.Contains(s.SettingKey, StringComparer.Ordinal) == true)
                continue;

            var (curVal, curFp) = probeLive(s.SettingKey);
            var alreadyOriginal = s.OriginalFingerprint is not null && curVal == s.OriginalValue && curFp == s.OriginalFingerprint;
            var conflict = !alreadyOriginal && (curVal != s.AppliedValue || curFp != s.PostApplyFingerprint);
            if (!alreadyOriginal && !conflict)
            {
                conflict = !restoreIfExpected(s);
                if (!conflict)
                {
                    var readback = probeLive(s.SettingKey);
                    if (readback.CurrentValue != s.OriginalValue
                        || s.OriginalFingerprint is not null && readback.CurrentFingerprint != s.OriginalFingerprint)
                        return (LeaseOperationOutcome.RestoreUnverified, "Restoration readback failed. The lease remains unresolved.");
                }
            }

            // A retry must never restore a setting which this lease already settled.
            lease = Seal(lease with
            {
                SettledRestores = Array.AsReadOnly<string>([.. lease.SettledRestores ?? [], s.SettingKey]),
                RestoreHadConflict = lease.RestoreHadConflict || conflict,
            });
            Save(lease);
        }

        if (lease.RestoreHadConflict)
        {
            Save(Seal(lease with { State = TemporaryLeaseState.ConflictPreservedExternalEdit }));
            return (LeaseOperationOutcome.ConflictPreservedExternalEdit, "One or more settings were modified externally after Apply; external state preserved.");
        }

        var nextState = isOrphanRecovery ? TemporaryLeaseState.RecoveredAfterProcessLoss : TemporaryLeaseState.Restored;
        Save(Seal(lease with { State = nextState }));
        return (LeaseOperationOutcome.Restored, isOrphanRecovery ? "Orphaned lease recovered after process loss/restart." : "Lease restored to exact original state.");
    }

    public IReadOnlyList<(string LeaseId, LeaseOperationOutcome Outcome)> RecoverOrphanedLeases(
        Func<int, DateTimeOffset, bool> isProcessStillAlive,
        Func<string, (string CurrentValue, string CurrentFingerprint)> probeLive,
        Action<string, string> restoreOriginal) => RecoverOrphanedLeases(isProcessStillAlive, probeLive, setting =>
    {
        restoreOriginal(setting.SettingKey, setting.OriginalValue);
        return true;
    });

    public IReadOnlyList<(string LeaseId, LeaseOperationOutcome Outcome)> RecoverOrphanedLeases(
        Func<int, DateTimeOffset, bool> isProcessStillAlive,
        Func<string, (string CurrentValue, string CurrentFingerprint)> probeLive,
        Func<LeaseCapturedSetting, bool> restoreIfExpected) => WithReceipts<IReadOnlyList<(string, LeaseOperationOutcome)>>(() =>
    {
        var results = new List<(string, LeaseOperationOutcome)>();
        foreach (var lease in _leases.Values.Where(l => l.HasPendingRestoration()).ToList())
        {
            if (lease.State == TemporaryLeaseState.Active && isProcessStillAlive(lease.ProcessId, lease.ProcessCreationTimeUtc))
                continue;
            var (outcome, _) = RestoreUnderLock(lease.LeaseId, probeLive, restoreIfExpected, isOrphanRecovery: true);
            results.Add((lease.LeaseId, outcome));
        }
        return results;
    });

    public async Task<LeaseOperationOutcome> RestoreOnGameExitAsync(string leaseId, Process game,
        Func<string, (string CurrentValue, string CurrentFingerprint)> probe,
        Action<string, string> restore,
        CancellationToken ct = default)
    {
        var lease = Leases.SingleOrDefault(l => l.LeaseId == leaseId);
        if (lease is null || game.Id != lease.ProcessId
            || game.StartTime.ToUniversalTime().Ticks != lease.ProcessCreationTimeUtc.UtcTicks)
            return LeaseOperationOutcome.NotFound;

        await game.WaitForExitAsync(ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        return RestoreLease(leaseId, probe, restore).Outcome;
    }

    private GameOptimizationLeaseRecord Seal(GameOptimizationLeaseRecord lease) =>
        lease with { ReceiptMacHex = Convert.ToHexString(ReceiptMac(lease)) };

    private byte[] ReceiptMac(GameOptimizationLeaseRecord lease) =>
        HMACSHA256.HashData(_receiptMacKey, JsonSerializer.SerializeToUtf8Bytes(
            lease with { ReceiptMacHex = "" }, GameLeaseJsonContext.Default.GameOptimizationLeaseRecord));

    private T WithReceipts<T>(Func<T> action)
    {
        lock (_gate)
        {
            if (_receiptPath is null) return action();
            using var writer = new FileStream(_receiptPath + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            _leases.Clear();
            var bytes = ReadBounded(_receiptPath, 34, 4 * 1024 * 1024);
            if (_anchorPath is not null || _witness is not null)
                bytes = ReadAnchoredSnapshot(bytes);
            if (bytes is not null)
            {
                var payload = bytes.AsSpan(32);
                if (!CryptographicOperations.FixedTimeEquals(bytes.AsSpan(0, 32), HMACSHA256.HashData(_receiptMacKey, payload)))
                    throw new InvalidDataException("Lease file authentication failed.");
                var leases = JsonSerializer.Deserialize(payload, GameLeaseJsonContext.Default.GameOptimizationLeaseRecordArray)
                    ?? throw new InvalidDataException("Missing lease snapshot.");
                foreach (var lease in leases)
                {
                    if (!VerifyReceipt(lease) || !_leases.TryAdd(lease.LeaseId, lease with
                    {
                        Settings = Array.AsReadOnly(lease.Settings.ToArray()),
                        SettledRestores = lease.SettledRestores is { } settled ? Array.AsReadOnly(settled.ToArray()) : null,
                    }))
                        throw new InvalidDataException("Invalid or duplicate lease receipt.");
                }
            }
            return action();
        }
    }

    private byte[]? ReadAnchoredSnapshot(byte[]? published)
    {
        var anchor = _witness is null ? ReadBounded(_anchorPath!, 32, 32) : _witness.Read();
        if (anchor is null)
        {
            if (published is not null || !_allowIsolatedFixtureExecution)
                throw new InvalidDataException("The lease snapshot has no committed authentication anchor.");
            return null;
        }
        if (anchor.Length != 32) throw new InvalidDataException("Invalid lease witness length.");

        if (published is not null && CryptographicOperations.FixedTimeEquals(anchor, AnchorMac(published)))
            return published;
        var pendingPath = _receiptPath + ".pending";
        var pending = ReadBounded(pendingPath, 34, 4 * 1024 * 1024);
        if (pending is null || !CryptographicOperations.FixedTimeEquals(anchor, AnchorMac(pending)))
            throw new InvalidDataException("The lease snapshot does not match the committed authentication anchor.");

        File.Move(pendingPath, _receiptPath!, overwrite: true);
        return pending;
    }

    private static byte[]? ReadBounded(string path, int minimumBytes, int maximumBytes)
    {
        try
        {
            using var input = File.OpenRead(path);
            if (input.Length < minimumBytes || input.Length > maximumBytes)
                throw new InvalidDataException("Invalid lease persistence file length.");
            var bytes = new byte[(int)input.Length];
            input.ReadExactly(bytes);
            return bytes;
        }
        catch (FileNotFoundException) { return null; }
    }

    private byte[] AnchorMac(byte[] snapshot)
    {
        var key = HMACSHA256.HashData(_receiptMacKey, "revifox game lease snapshot anchor v1"u8);
        return HMACSHA256.HashData(key, snapshot);
    }

    private void Save(GameOptimizationLeaseRecord lease)
    {
        if (_receiptPath is not null)
        {
            var next = _leases.Values.Where(l => l.LeaseId != lease.LeaseId).Append(lease).ToArray();
            var snapshot = EncodeSnapshot(next);
            var pending = _receiptPath + ".pending";
            WriteDurable(pending, snapshot);
            if (_witness is not null)
                _witness.Commit(AnchorMac(snapshot));
            else if (_anchorPath is not null)
            {
                var pendingAnchor = _anchorPath + ".pending";
                WriteDurable(pendingAnchor, AnchorMac(snapshot));
                File.Move(pendingAnchor, _anchorPath, overwrite: true);
            }
            File.Move(pending, _receiptPath, overwrite: true);
        }
        _leases[lease.LeaseId] = lease;
    }

    private byte[] EncodeSnapshot(GameOptimizationLeaseRecord[] records)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(records, GameLeaseJsonContext.Default.GameOptimizationLeaseRecordArray);
        if (payload.Length > 4 * 1024 * 1024 - 32) throw new InvalidDataException("Lease file is full.");
        var snapshot = new byte[32 + payload.Length];
        HMACSHA256.HashData(_receiptMacKey, payload, snapshot.AsSpan(0, 32));
        payload.CopyTo(snapshot, 32);
        return snapshot;
    }

    private static void WriteDurable(string path, byte[] bytes)
    {
        using var output = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        output.Write(bytes);
        output.Flush(flushToDisk: true);
    }
}

[JsonSerializable(typeof(GameOptimizationLeaseRecord))]
[JsonSerializable(typeof(GameOptimizationLeaseRecord[]))]
internal sealed partial class GameLeaseJsonContext : JsonSerializerContext;
