using Revifox.Catalog;
using Revifox.Engine;

namespace Revifox.Cli;

/// <summary>
/// Plans entries through the engine's own <see cref="Executor"/> against an in-memory <see cref="FakeSystemAdapter"/>. This program has no other adapter, so nothing here can
/// touch the PC. The simulated world assumes each entry's targets exist in their "before" state (the entry's own undo value, else a neutral one), so the plan shows what the
/// engine WOULD do, not what this PC currently holds. The journal the executor writes lives in a throw-away temp folder that is deleted afterwards.
/// </summary>
internal static class DryRunPlanner
{
    private sealed class TempDir(string root) : IEngineDataDirectory
    {
        public string GetFilePath(string fileName)
        {
            Directory.CreateDirectory(root);
            return Path.Combine(root, fileName);
        }
    }

    private sealed class RoomyDisk : IFreeSpaceProbe { public long FreeBytes() => long.MaxValue / 4; }
    private sealed class NoBattery : IBatteryProbe { public BatteryStatus Read() => new(false, 100, true); }

    /// <param name="approved">The ids the user named: they count as ticked, so a NeedsOk entry shows as planned rather than skipped.</param>
    public static ExecutionReport Plan(IReadOnlyList<CatalogEntry> entries, IReadOnlySet<string> approved, PcProfile pc, string featureVersion)
    {
        var world = new FakeSystemAdapter();
        foreach (var entry in entries) Seed(world, entry);

        var root = Path.Combine(Path.GetTempPath(), "revifox-plan-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var journal = ChangeJournal.Open(new TempDir(root));
            var report = new Executor(journal, world, world, new Preflight(new RoomyDisk(), new NoBattery()))
                .Execute("cli-" + Guid.NewGuid().ToString("N"), entries, new ExecutionOptions
                {
                    FeatureVersion = string.IsNullOrWhiteSpace(featureVersion) ? "unknown" : featureVersion, // an unknown version makes every entry come back refused, with its reason
                    Pc = pc,
                    ApprovedEntryIds = approved,
                });
            if (!report.DryRun) throw new InvalidOperationException("The planner left preview mode; refusing to continue.");
            return report;
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { Directory.Delete(root, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* a temp folder left behind is harmless */ }
        }
    }

    private static void Seed(FakeSystemAdapter world, CatalogEntry entry)
    {
        foreach (var op in entry.Apply)
        {
            var kind = OperationInfo.KindOf(op);
            var target = OperationInfo.TargetOf(op);
            var undo = entry.Undo?.FirstOrDefault(u => OperationInfo.KindOf(u) == kind && OperationInfo.TargetOf(u) == target);
            world.Put(kind, target, undo is not null ? OperationInfo.ExpectedValue(undo) : kind switch
            {
                OperationKind.RemoveAppPackage or OperationKind.RemoveProvisionedPackage or OperationKind.UninstallMsiProduct => Vocabulary.Present("1.0"),
                OperationKind.CleanRegenerableLocation => Vocabulary.Bytes(1),
                _ => Vocabulary.Absent,
            });
            if (entry.TargetPublisher == TargetPublisher.Microsoft) world.MarkMicrosoft(kind, target);
        }
    }
}
