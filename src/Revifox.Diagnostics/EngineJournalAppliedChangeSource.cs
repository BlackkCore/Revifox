using System.Text.Json;
using Revifox.Core;

namespace Revifox.Diagnostics;

/// <summary>
/// Live <see cref="IAppliedChangeSource"/> backed by two journal-derived <c>applied-changes.json</c> summaries: the machine-wide one the
/// elevated engine writes into the admin-written export folder, and this account's own one, which the app saves from the engine's status reply.
/// Dry-run entries are never included.
/// </summary>
public sealed class EngineJournalAppliedChangeSource(string? appliedChangesPath = null, string? ownChangesPath = null) : IAppliedChangeSource
{
    private readonly string _path = string.IsNullOrWhiteSpace(appliedChangesPath)
        ? AppPaths.DefaultAppliedChangesPath
        : appliedChangesPath;

    public IReadOnlyList<AppliedChange> Read()
    {
        // Collapse multi-operation entries within the same batch into one AppliedChange per (BatchId, EntryId),
        // strictly excluding any non-committed or dry-run state.
        var list = new List<AppliedChange>();
        foreach (var group in ReadRecords(_path).Concat(ReadRecords(ownChangesPath))
            .Where(IsCommittedState)
            .DistinctBy(c => c.ChangeId)
            .GroupBy(c => (c.BatchId, c.EntryId)))
        {
            var items = group.ToList();
            var first = items[0];
            var appliedAt = items.Max(x => x.AppliedAtUtc);
            var title = string.IsNullOrWhiteSpace(first.Title) ? first.EntryId : first.Title;
            DateTimeOffset? revertedAt = items.All(x => x.IsReverted)
                ? items.Where(x => x.RevertedAtUtc.HasValue).Select(x => x.RevertedAtUtc!.Value).DefaultIfEmpty(appliedAt).Max()
                : null;
            list.Add(new AppliedChange(
                first.EntryId,
                title,
                appliedAt,
                ApplyMode.Committed,
                revertedAt,
                first.BatchId,
                first.ChangeId,
                first.State,
                first.TargetRef));
        }
        return list.OrderBy(c => c.AppliedAtUtc).ToList();
    }

    private static IReadOnlyList<AppliedChangeExportRecord> ReadRecords(string? path)
    {
        if (path is null || !File.Exists(path)) return [];
        try
        {
            var doc = JsonSerializer.Deserialize(File.ReadAllBytes(path), AppliedChangesJsonContext.Default.AppliedChangesExportDocument);
            return doc is { SchemaVersion: AppliedChangesExportDocument.CurrentSchemaVersion, Changes: { } changes } ? changes : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return [];
        }
    }

    /// <summary>Replaces this account's own summary with what the engine just reported. Best-effort: Results simply stay as they were.</summary>
    public static void SaveOwn(string path, IReadOnlyList<AppliedChangeExportRecord> records)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temp = path + ".tmp";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(
                new AppliedChangesExportDocument { SchemaVersion = AppliedChangesExportDocument.CurrentSchemaVersion, UpdatedUtc = DateTimeOffset.UtcNow, Changes = records },
                AppliedChangesJsonContext.Default.AppliedChangesExportDocument));
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static bool IsCommittedState(AppliedChangeExportRecord r) =>
        r is not null
        && !string.IsNullOrWhiteSpace(r.EntryId)
        && r.State is "Verified" or "Conflict" or "Kept" or "Reverted" or "NoLongerApplicable";
}
