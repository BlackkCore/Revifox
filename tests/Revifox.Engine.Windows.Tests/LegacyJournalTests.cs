using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine.Windows.Tests;

public sealed class LegacyJournalTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

    [Fact]
    public void A_journal_written_by_1_0_1_opens_undoes_and_then_allows_complete_removal()
    {
        using var dir = new RetirementData();
        // Written by the build at tag baseline-v1.0.1 with this key: transparency set to 0 and still in effect; one startup entry disabled and put back.
        File.Copy(Path.Combine(AppContext.BaseDirectory, "Fixtures", "journal-1.0.1.db"), dir.GetFilePath("journal.db"));
        var world = new FakeSystemAdapter().SeedRegistry("visual-effects.transparency", 0).SeedStartup("foo-helper", EnabledState.Enabled);

        using (var journal = ChangeJournal.Open(dir, null, Key))
        {
            journal.EnsureIntact();
            var open = Assert.Single(journal.Changes(), r => r.State == ChangeState.Verified);
            Assert.Single(journal.Changes(), r => r.State == ChangeState.Reverted);
            Assert.NotNull(JournalRetirement.Retire(dir, () => ChangeJournal.Open(dir, null, Key), DateTimeOffset.UnixEpoch));

            new UndoService(journal, world).Undo(open.ChangeId, UndoOptions.Live);

            Assert.Equal(ChangeState.Reverted, journal.Get(open.ChangeId)!.State);
            Assert.Equal(Vocabulary.Dword(1), world.Detect(open.Operation).Value);
        }

        Assert.Null(JournalRetirement.Retire(dir, () => ChangeJournal.Open(dir, null, Key), DateTimeOffset.UnixEpoch));
    }
}
