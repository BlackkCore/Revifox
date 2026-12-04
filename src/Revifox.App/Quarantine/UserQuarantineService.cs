using System.IO;
using System.Text;
using Revifox.Quarantine;
using Revifox.Quarantine.Windows;

namespace Revifox.App.Quarantine;

/// <summary>One quarantined user file exposed to the UI (basename only; never exposes raw user-profile paths in share reports).</summary>
public sealed record UserQuarantineItem(
    string Id,
    string FileName,
    long SizeBytes,
    DateTimeOffset QuarantinedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    QuarantineState State,
    string? ConflictReason);

/// <summary>Read-only snapshot of non-elevated user-file quarantine state and byte accounting (spec section 7 and 17).</summary>
public sealed record UserQuarantineSnapshot(
    bool IsSimulated,
    bool ManifestTampered,
    string? TamperMessage,
    long FreedNowBytes,
    long AfterQuarantineBytes,
    int ActiveItemCount,
    int ExpiredItemCount,
    IReadOnlyList<UserQuarantineItem> Items);

/// <summary>
/// Non-elevated user-file quarantine service owned exclusively by <c>Revifox.App</c> (spec section 9, 17; threat model T14).
/// The elevated engine never accesses user-chosen files or quarantine storage.
/// </summary>
public interface IUserQuarantineService
{
    bool IsSimulated { get; }
    bool IsDiagnosisOnlyBlocked => false;
    string DiagnosisOnlyRefusalMessage => PortableDiagnosisOnlyQuarantineService.RefusalMessage;
    UserQuarantineSnapshot LoadSnapshot();
    QuarantineResult QuarantineFile(string sourcePath);
    RestoreResult RestoreItem(string entryId, bool overwriteExisting = false);
    PurgeReport DeletePermanently(string entryId, bool confirmedIrreversible);
    PurgeReport PurgeExpired();
    RecoveryReport Recover();
}

/// <summary>
/// Enforces diagnosis-only mode for user-file quarantine (portable mode and private scan-and-diagnose builds): blocks all live quarantine moves,
/// restores, permanent deletes, and purges without creating or touching any directory on disk.
/// </summary>
public sealed class PortableDiagnosisOnlyQuarantineService(string? refusalMessage = null) : IUserQuarantineService
{
    public const string RefusalMessage =
        "Portable mode is diagnosis-only. Install Revifox with its installer to quarantine, restore, or delete files.";

    private readonly string _refusalMessage = refusalMessage ?? RefusalMessage;

    public bool IsSimulated => false;
    public bool IsDiagnosisOnlyBlocked => true;
    public string DiagnosisOnlyRefusalMessage => _refusalMessage;

    public UserQuarantineSnapshot LoadSnapshot() => new(
        IsSimulated: false,
        ManifestTampered: false,
        TamperMessage: null,
        FreedNowBytes: 0,
        AfterQuarantineBytes: 0,
        ActiveItemCount: 0,
        ExpiredItemCount: 0,
        Items: []);

    public QuarantineResult QuarantineFile(string sourcePath) =>
        new(QuarantineOutcome.Failed, null, _refusalMessage);

    public RestoreResult RestoreItem(string entryId, bool overwriteExisting = false) =>
        new(RestoreOutcome.Failed, null, _refusalMessage);

    public PurgeReport DeletePermanently(string entryId, bool confirmedIrreversible) =>
        new(ManifestTampered: false, PurgedCount: 0, BytesFreed: 0, Notes: [_refusalMessage]);

    public PurgeReport PurgeExpired() =>
        new(ManifestTampered: false, PurgedCount: 0, BytesFreed: 0, Notes: [_refusalMessage]);

    public RecoveryReport Recover() =>
        new(ManifestTampered: false, CompletedMoves: 0, RevertedMoves: 0, CompletedRestores: 0, RevertedRestores: 0,
            Conflicts: 0, CorruptedEntries: 0, Notes: [_refusalMessage]);
}

/// <summary>Wraps a verified <see cref="QuarantineStore"/> (either live NTFS or in-memory fixture) with explicit irreversible-delete gating.</summary>
public sealed class StoreBackedUserQuarantineService(QuarantineStore store, bool isSimulated) : IUserQuarantineService
{
    public bool IsSimulated { get; } = isSimulated;

    public UserQuarantineSnapshot LoadSnapshot()
    {
        try
        {
            var accounting = store.GetAccounting();
            var entries = store.ListEntries()
                .Where(e => e.State is QuarantineState.Quarantined or QuarantineState.Conflict or QuarantineState.Corrupted or QuarantineState.Pending or QuarantineState.Restoring or QuarantineState.Purging)
                .Select(e => new UserQuarantineItem(
                    e.Id,
                    Path.GetFileName(e.OriginalPath),
                    e.SizeBytes,
                    e.QuarantinedAtUtc,
                    e.ExpiresAtUtc,
                    e.State,
                    e.ConflictReason))
                .ToList();

            return new(
                IsSimulated,
                ManifestTampered: false,
                TamperMessage: null,
                accounting.FreedNowBytes,
                accounting.AfterQuarantineBytes,
                accounting.ActiveItemCount,
                accounting.ExpiredItemCount,
                entries);
        }
        catch (ManifestTamperedException ex)
        {
            return new(
                IsSimulated,
                ManifestTampered: true,
                TamperMessage: ex.Message,
                FreedNowBytes: 0,
                AfterQuarantineBytes: 0,
                ActiveItemCount: 0,
                ExpiredItemCount: 0,
                Items: []);
        }
    }

    public QuarantineResult QuarantineFile(string sourcePath) => store.Quarantine(sourcePath);

    public RestoreResult RestoreItem(string entryId, bool overwriteExisting = false) =>
        store.Restore(entryId, overwriteExisting);

    public PurgeReport DeletePermanently(string entryId, bool confirmedIrreversible)
    {
        if (!confirmedIrreversible)
        {
            return new(
                ManifestTampered: false,
                PurgedCount: 0,
                BytesFreed: 0,
                Notes: ["Permanent deletion refused: explicit 'this can't be undone' confirmation is required."]);
        }

        return store.DeletePermanently(entryId);
    }

    public PurgeReport PurgeExpired() => store.PurgeExpired();

    public RecoveryReport Recover() => store.Recover();
}

/// <summary>Factory for the live non-elevated Windows NTFS user-file quarantine service.</summary>
public static class LocalUserQuarantineService
{
    public static string DefaultRoot()
    {
        if (Environment.GetEnvironmentVariable("REVIFOX_QUARANTINE_DIR") is { Length: > 0 } envRoot)
            return envRoot;
        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Revifox",
            "Quarantine");
    }

    public static IUserQuarantineService Create(string? rootOverride = null, Func<DateTimeOffset>? clock = null)
    {
        var root = rootOverride ?? DefaultRoot();
        var store = new QuarantineStore(new WindowsFileSystem(), root, clock: clock);
        return new StoreBackedUserQuarantineService(store, isSimulated: false);
    }
}

/// <summary>In-memory fixture user-file quarantine service for `--fixture` runs and UI tests (never touches host files).</summary>
public static class FixtureUserQuarantineService
{
    internal const string SampleSourcePath = @"C:\Users\Demo\Downloads\sample-file.tmp";
    private const string FixtureRoot = @"C:\Users\Demo\AppData\Local\Revifox\Quarantine";

    public static IUserQuarantineService Empty()
    {
        var fs = new FakeFileSystem().AddFile(SampleSourcePath, new byte[4096]);
        var store = new QuarantineStore(fs, FixtureRoot, clock: () => new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero));
        return new StoreBackedUserQuarantineService(store, isSimulated: true);
    }

    public static IUserQuarantineService Create(bool withSampleItem)
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var fs = new FakeFileSystem().SetFreeBytes("C:", 100L * 1024 * 1024).AddFile(SampleSourcePath, new byte[4096]);
        var seq = 0;
        var store = new QuarantineStore(fs, FixtureRoot, TimeSpan.FromDays(7), 1024, () => now, () => $"fix-q-{++seq:D4}");
        if (withSampleItem)
        {
            var samplePath = @"C:\Users\Demo\Downloads\old-installer-cache.tmp";
            fs.AddFile(samplePath, new byte[18_432]);
            _ = store.Quarantine(samplePath);
        }
        return new StoreBackedUserQuarantineService(store, isSimulated: true);
    }
}
