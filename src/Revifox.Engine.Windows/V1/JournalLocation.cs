using Revifox.Core;
using System.Runtime.Versioning;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows.V1;

/// <summary>
/// Prepares the folder that holds the Undo history. The app runs elevated and Undo replays what the history says, so the folder must be ours alone:
/// administrator-owned, locked to administrators, with no history file another account could have planted. Anything untrusted is renamed aside, never deleted or imported.
/// </summary>
public static class JournalLocation
{
    /// <param name="DatabasePath">The history database to open.</param>
    /// <param name="Notice">Set when something untrusted was found and moved aside; shown to the user in Undo &amp; Proof.</param>
    public sealed record Result(string DatabasePath, string? Notice);

    private static readonly string[] SqliteSuffixes = ["", "-wal", "-shm", "-journal"];

    /// <summary>
    /// Where a downloaded update is unpacked: only administrators can write there, so nothing can alter the verified files before the user starts them
    /// (they are read- and run-able by everyone). Null when the folder cannot be made safe; the update is then not offered.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static string? PrepareUpdateStaging()
    {
        var root = Path.GetDirectoryName(Path.GetDirectoryName(RevifoxJournalStore.DefaultPath())!)!;
        var dir = Path.Combine(root, "updates");
        Directory.CreateDirectory(dir);
        return DirectoryAclGuard.SecureAdminDirectory(dir, AclProfile.ExportReadOnly, out _) is null ? dir : null;
    }

    /// <summary>Production entry point. Throws when the folder cannot be made safe: the app then refuses to change Windows instead of using a place any user can write to.</summary>
    [SupportedOSPlatform("windows")]
    public static Result Prepare()
    {
        var db = RevifoxJournalStore.DefaultPath();
        var engine = Path.GetDirectoryName(db)!;
        var root = Path.GetDirectoryName(engine)!;
        var notes = new List<string>();

        foreach (var (dir, profile) in new[] { (root, AclProfile.ExportReadOnly), (engine, AclProfile.AdminOnlyEngine) })
        {
            var refused = DirectoryAclGuard.SecureAdminDirectory(dir, profile, out var aside);
            if (aside is not null) notes.Add(RuntimeText.T("journal.untrusted", "Revifox found a history location it could not trust and kept it, untouched, at {0}. History saved there is not shown.", aside));
            if (refused is not null) throw new UnauthorizedAccessException(RuntimeText.T("journal.unsafe", "The Revifox history folder cannot be made safe: {0}", refused));
        }

        // 1.0.0 fell back to this per-user copy when ProgramData failed. The user's own programs can change it, so Undo never replays it; it is left where it is.
        var userCopy = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revifox", "revifox-v1.db");
        if (File.Exists(userCopy))
            notes.Add(RuntimeText.T("journal.userCopy", "Revifox 1.0.0 also kept history in a folder your own programs can change ({0}). It is not shown and cannot be undone from Revifox; the file was left where it is.", userCopy));

        var moved = MoveUntrustedFilesAside(db, TrustedFile);
        if (moved is not null) notes.Add(RuntimeText.T("journal.untrusted", "Revifox found a history location it could not trust and kept it, untouched, at {0}. History saved there is not shown.", moved));
        return new Result(db, notes.Count == 0 ? null : string.Join(" ", notes));
    }

    [SupportedOSPlatform("windows")]
    private static bool TrustedFile(string path) =>
        DirectoryAclGuard.IsFileOwnedByAdministrators(path)
        && PreMainActivationGuard.TryInspectFileIdentity(path, out var id, out _)
        && !id.IsReparsePoint && id.HasSingleHardLink;

    /// <summary>
    /// Renames whatever fails <paramref name="isTrusted"/> to <c>*.untrusted-yyyyMMddHHmmss</c> and returns where the first of it went (null when everything was trusted or nothing existed).
    /// An untrusted database takes all its side files with it. A trusted database keeps its history: only the untrusted side files go, because SQLite would
    /// otherwise replay a planted <c>-journal</c> or <c>-wal</c> into it, and another account cannot replace the real ones, which administrators own.
    /// </summary>
    public static string? MoveUntrustedFilesAside(string databasePath, Func<string, bool> isTrusted)
    {
        var present = SqliteSuffixes.Select(s => databasePath + s).Where(File.Exists).ToList();
        var untrusted = present.Where(f => !isTrusted(f)).ToList();
        if (untrusted.Count == 0) return null;

        var move = untrusted.Contains(databasePath) ? present : untrusted;
        var stamp = DateTime.UtcNow.ToString("yyyyMMddHHmmss");
        foreach (var file in move)
            File.Move(file, $"{file}.untrusted-{stamp}");
        return $"{move[0]}.untrusted-{stamp}";
    }
}
