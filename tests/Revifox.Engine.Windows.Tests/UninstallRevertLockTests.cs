using Revifox.Catalog;

namespace Revifox.Engine.Windows.Tests;

public class UninstallRevertLockTests
{
    private sealed class Folder : IEngineDataDirectory, IDisposable
    {
        private readonly string _root = Directory.CreateTempSubdirectory("revifox-revert-lock-").FullName;
        public string GetFilePath(string fileName) => Path.Combine(_root, fileName);
        public void Dispose() => Directory.Delete(_root, recursive: true);
    }

    [Fact]
    public void Revert_on_uninstall_changes_nothing_while_another_session_holds_the_writer_lock()
    {
        using var folder = new Folder();
        using var journal = ChangeJournal.Open(folder);
        var world = new FakeSystemAdapter().Put(OperationKind.SetServiceStartType, "foo-svc", "start:Automatic", "image:a1");
        var op = new SetServiceStartType { Service = new EngineTargetId("foo-svc"), StartType = ServiceStartType.Disabled };
        var id = new ChangeRunner(journal, world).Run("b1", [new ChangeSpec("entry-a", 0, op, Reversibility.Reversible)]).Changes[0].ChangeId;

        using (var otherSession = ChangeJournal.Open(folder))
        using (var held = otherSession.TryAcquireWriter())
        {
            Assert.NotNull(held);
            var blocked = UninstallRevertCoordinator.Execute(journal, world, world, dryRun: false, userConfirmedRevert: true);
            Assert.False(blocked.ExecutedLive);
            Assert.False(blocked.AllRevertedCleanly);
            Assert.Equal(ChangeState.Verified, journal.Get(id)!.State);
            Assert.Equal("start:Disabled", world.ValueOf(op));
        }

        Assert.True(UninstallRevertCoordinator.Execute(journal, world, world, dryRun: false, userConfirmedRevert: true).AllRevertedCleanly);
        Assert.Equal("start:Automatic", world.ValueOf(op));
    }
}
