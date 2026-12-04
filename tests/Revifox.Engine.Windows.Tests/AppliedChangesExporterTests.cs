using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine.Windows.Tests;

public class AppliedChangesExporterTests : IDisposable
{
    private sealed class Dir(string root) : IEngineDataDirectory
    {
        public string GetFilePath(string fileName) => Path.Combine(root, fileName);
    }

    private readonly string _root = Directory.CreateTempSubdirectory("revifox-export-").FullName;

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_root, recursive: true);
    }

    private static readonly SetServiceStartType Op = new() { Service = new EngineTargetId("foo-svc"), StartType = ServiceStartType.Disabled };
    private static readonly StateSnapshot Original = new(OperationKind.SetServiceStartType, "foo-svc", "start:Automatic", "-");

    /// <summary>N2: a folder that is not locked to administrators is never written by the elevated engine.</summary>
    [Fact]
    public void An_export_folder_without_the_admin_only_permissions_is_refused()
    {
        using var journal = ChangeJournal.Open(new Dir(_root));
        var export = Path.Combine(_root, "export");
        Directory.CreateDirectory(export);

        Assert.False(AppliedChangesExporter.TryExport(journal, export));
        Assert.False(File.Exists(Path.Combine(export, AppPaths.AppliedChangesFileName)));
        Assert.True(AppliedChangesExporter.TryExport(journal, export, enforceAdminAcl: false));
    }

    /// <summary>N1: a change that was recovered or kept without ever being verified is not a result.</summary>
    [Fact]
    public void A_change_that_was_never_verified_is_not_exported()
    {
        using var journal = ChangeJournal.Open(new Dir(_root));
        var row = journal.Plan("b1", 0, "never-verified", 0, Op, Reversibility.Reversible, []);
        journal.RecordOriginal(row.ChangeId, Original);
        journal.Transition(row.ChangeId, ChangeState.Applying);
        journal.Transition(row.ChangeId, ChangeState.Conflict);
        Assert.Empty(AppliedChangesExporter.BuildDocument(journal).Changes);
        journal.Transition(row.ChangeId, ChangeState.Kept);
        Assert.Empty(AppliedChangesExporter.BuildDocument(journal).Changes);
    }

    [Fact]
    public void The_app_finds_the_export_beside_the_measurements_folder() =>
        Assert.Equal(AppPaths.DefaultAppliedChangesPath, AppPaths.AppliedChangesPathFor(AppPaths.DefaultMeasurementsDbPath));
}
