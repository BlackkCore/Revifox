using System.IO;
using Microsoft.Data.Sqlite;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Timeline;

public static class TimelineLoader
{
    /// <summary>
    /// Reads the database once, read-only, and releases it again; the UI holds no connection, so the
    /// watcher can write freely. A missing file means no watcher run yet and is never created here.
    /// Only database failures are turned into the error flag; anything else is a bug and propagates.
    /// </summary>
    public static TimelineScreen Load(string databasePath)
    {
        if (!File.Exists(databasePath))
            return Show(new EmptyReader());

        try
        {
            using var store = MeasurementStore.Open(databasePath, readOnly: true);
            return Show(store);
        }
        catch (Exception ex) when (ex is SqliteException or InvalidOperationException)
        {
            return new TimelineScreen(new TimelineViewModel(new EmptyReader()), DatabaseError: true);
        }
    }

    private static TimelineScreen Show(IMeasurementReader reader)
    {
        var viewModel = new TimelineViewModel(reader);
        viewModel.Load();
        return new TimelineScreen(viewModel, DatabaseError: false);
    }

    private sealed class EmptyReader : IMeasurementReader
    {
        public IReadOnlyList<BootRecord> GetBoots() => [];
        public RunRecord? GetLastRun() => null;
        public LastRunHealth GetLastRunHealth() => LastRunHealth.NoRun;
        public IReadOnlyList<TimelineEvent> GetTimelineEvents(DateTimeOffset? fromUtc = null, DateTimeOffset? toUtc = null) => [];
    }
}
