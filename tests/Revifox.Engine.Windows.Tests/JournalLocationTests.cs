using Revifox.Engine.Windows.V1;

namespace Revifox.Engine.Windows.Tests;

/// <summary>A history database we cannot trust is kept aside, never imported, never deleted; a trusted one is left exactly as it is.</summary>
public sealed class JournalLocationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "revifox-jl-" + Guid.NewGuid().ToString("N"));
    public JournalLocationTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    [Fact]
    public void Untrusted_database_and_its_side_files_are_renamed_not_deleted()
    {
        var db = Path.Combine(_dir, "revifox-v1.db");
        File.WriteAllText(db, "planted");
        File.WriteAllText(db + "-wal", "wal");

        var moved = JournalLocation.MoveUntrustedFilesAside(db, _ => false);

        Assert.NotNull(moved);
        Assert.False(File.Exists(db));
        Assert.False(File.Exists(db + "-wal"));
        Assert.Equal("planted", File.ReadAllText(moved!));
        Assert.Single(Directory.GetFiles(_dir, "*-wal.untrusted-*"));
    }

    [Fact]
    public void A_trusted_1_0_0_database_stays_in_place_with_its_history()
    {
        var db = Path.Combine(_dir, "revifox-v1.db");
        using (var j = new RevifoxJournalStore(db))
            j.RecordApply("tweak.WPFToggleGameMode", "Game Mode", "x", "Tweaks", ActionReversibility.Reversible, ActionRecordState.Applied, "{}", "{}", "from 1.0.0");

        Assert.Null(JournalLocation.MoveUntrustedFilesAside(db, _ => true));

        using var reopened = new RevifoxJournalStore(db);
        Assert.Equal("from 1.0.0", reopened.GetAction("tweak.WPFToggleGameMode")!.LastNote);
    }

    [Fact]
    public void A_side_file_another_account_planted_is_set_aside_alone_and_the_trusted_history_is_kept()
    {
        var db = Path.Combine(_dir, "revifox-v1.db");
        using (var j = new RevifoxJournalStore(db))
            j.RecordApply("tweak.WPFToggleGameMode", "Game Mode", "x", "Tweaks", ActionReversibility.Reversible, ActionRecordState.Applied, "{}", "{}", "from 1.0.0");
        File.WriteAllText(db + "-journal", "planted hot journal");

        var moved = JournalLocation.MoveUntrustedFilesAside(db, f => !f.EndsWith("-journal", StringComparison.Ordinal));

        Assert.NotNull(moved);
        Assert.StartsWith(db + "-journal.untrusted-", moved);
        Assert.Equal("planted hot journal", File.ReadAllText(moved!));
        Assert.False(File.Exists(db + "-journal"));
        using var reopened = new RevifoxJournalStore(db);
        Assert.Equal("from 1.0.0", reopened.GetAction("tweak.WPFToggleGameMode")!.LastNote);
    }

    [Fact]
    public void Nothing_to_move_when_there_is_no_database_yet() =>
        Assert.Null(JournalLocation.MoveUntrustedFilesAside(Path.Combine(_dir, "none.db"), _ => false));
}
