using Revifox.Catalog;

namespace Revifox.Engine.Windows;

/// <summary>
/// complete removal is allowed only once nothing is left to recover. The host (which holds the decoder) checks that, and moves the
/// journal and its key into an archive beside it; nothing is deleted.
/// </summary>
public static class JournalRetirement
{
    public const string ArchiveFolder = "retired-journals";

    /// <summary>A change in one of these states left nothing on the PC that Revifox still has to put back, and asks nothing of the person.</summary>
    public static bool IsSettled(ChangeState state) => state is ChangeState.Planned or ChangeState.RolledBack or ChangeState.NotApplied
        or ChangeState.Reverted or ChangeState.NoLongerApplicable or ChangeState.Kept;

    /// <summary>Null when the journal is now archived (or there was none); otherwise why it must stay where it is.</summary>
    public static string? Retire(IEngineDataDirectory directory, Func<ChangeJournal> open, DateTimeOffset now)
    {
        var journalPath = directory.GetFilePath(ChangeJournal.FileName);
        var engine = Path.GetDirectoryName(journalPath)!;
        if (File.Exists(journalPath))
        {
            try
            {
                using var journal = open();
                using var writer = journal.TryAcquireWriter();
                if (writer is null) return "Revifox is running changes right now. Close it and try again.";
                if (!journal.Recheck().Ok) return "The change history could not be verified, so it is kept together with the program that reads it.";
                var unsettled = journal.Changes().Count(row => !IsSettled(row.State));
                if (unsettled > 0) return $"{unsettled} change(s) are still in effect or waiting for your decision. Open Revifox, use Revert Everything, then remove it.";
            }
            catch (Exception ex) when (ex is JournalTamperedException or UnsupportedJournalDecoderException or FormatException or IOException)
            {
                return "The change history could not be verified, so it is kept together with the program that reads it.";
            }
        }

        // The database first and its key last: a database left without its key would get a fresh one and read as tampered.
        var files = Directory.GetFiles(engine, "journal.*")
            .OrderBy(f => Path.GetFileName(f).StartsWith(ChangeJournal.FileName, StringComparison.OrdinalIgnoreCase) ? 0 : f.EndsWith(".key", StringComparison.OrdinalIgnoreCase) ? 2 : 1)
            .ToList();
        if (files.Count == 0) return null;
        var archive = Path.Combine(engine, ArchiveFolder, now.UtcDateTime.ToString("yyyyMMdd-HHmmss-fff", System.Globalization.CultureInfo.InvariantCulture));
        var moved = new Stack<(string From, string To)>();
        try
        {
            Directory.CreateDirectory(archive);
            foreach (var file in files)
            {
                var to = Path.Combine(archive, Path.GetFileName(file));
                File.Move(file, to);
                moved.Push((file, to));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            while (moved.TryPop(out var step)) File.Move(step.To, step.From);
            return "The change history is in use, so it was left in place. Close Revifox and try again.";
        }
        return null;
    }
}
