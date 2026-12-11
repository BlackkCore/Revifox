using Revifox.Catalog;

namespace Revifox.Engine.Windows.Tests;

public sealed class JournalRetirementTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly SetRegistryValue Off = new() { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 10, 0, 0, TimeSpan.Zero);

    private static (RetirementData Dir, FakeSystemAdapter World, string ChangeId) Applied()
    {
        var dir = new RetirementData();
        var world = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 1);
        using var journal = ChangeJournal.Open(dir, null, Key);
        var change = new ChangeRunner(journal, world).Run("b1", [new ChangeSpec("entry-a", 0, Off, Reversibility.Reversible)]).Changes[0];
        File.WriteAllBytes(dir.GetFilePath("journal.key"), Key);
        return (dir, world, change.ChangeId);
    }

    private static string? Retire(RetirementData dir) => JournalRetirement.Retire(dir, () => ChangeJournal.Open(dir, null, Key), Now);

    private static string Archive(RetirementData dir) =>
        Path.Combine(Path.GetDirectoryName(dir.GetFilePath("journal.db"))!, JournalRetirement.ArchiveFolder);

    [Fact]
    public void A_change_still_in_effect_keeps_the_journal_where_it_is()
    {
        var (dir, _, _) = Applied();
        using var _ = dir;

        Assert.Contains("1 change", Retire(dir));
        Assert.True(File.Exists(dir.GetFilePath("journal.db")));
        Assert.False(Directory.Exists(Archive(dir)));
    }

    [Fact]
    public void After_undo_the_journal_and_its_key_are_archived_and_still_readable()
    {
        var (dir, world, changeId) = Applied();
        using var _ = dir;
        using (var journal = ChangeJournal.Open(dir, null, Key)) new UndoService(journal, world).Undo(changeId, UndoOptions.Live);

        Assert.Null(Retire(dir));

        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(dir.GetFilePath("journal.db"))!, "journal.*"));
        var folder = Assert.Single(Directory.GetDirectories(Archive(dir)));
        Assert.True(File.Exists(Path.Combine(folder, "journal.db")));
        Assert.Equal(Key, File.ReadAllBytes(Path.Combine(folder, "journal.key")));
    }

    [Fact]
    public void A_journal_that_does_not_verify_is_never_moved()
    {
        var (dir, _, _) = Applied();
        using var _ = dir;

        Assert.NotNull(JournalRetirement.Retire(dir, () => ChangeJournal.Open(dir, null, new byte[32]), Now));
        Assert.True(File.Exists(dir.GetFilePath("journal.db")));
    }

    [Theory]
    [InlineData("journal.db")]
    [InlineData("journal.key")]
    public void A_file_somebody_holds_leaves_the_journal_and_its_key_together(string held)
    {
        var (dir, world, changeId) = Applied();
        using var _ = dir;
        using (var journal = ChangeJournal.Open(dir, null, Key)) new UndoService(journal, world).Undo(changeId, UndoOptions.Live);

        using (new FileStream(dir.GetFilePath(held), FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            Assert.Contains("in use", Retire(dir));

        Assert.True(File.Exists(dir.GetFilePath("journal.db")));
        Assert.True(File.Exists(dir.GetFilePath("journal.key")));
    }

    [Fact]
    public void No_journal_is_nothing_to_keep()
    {
        using var dir = new RetirementData();
        Assert.Null(Retire(dir));
    }
}

/// <summary>A throwaway engine data folder for the retirement tests.</summary>
internal sealed class RetirementData : IEngineDataDirectory, IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("revifox-retire-");
    public string GetFilePath(string fileName) => Path.Combine(_dir.FullName, fileName);
    public void Dispose() { try { _dir.Delete(recursive: true); } catch (IOException) { } }
}
