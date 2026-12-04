using System.Text.Json;
using Revifox.Core;

namespace Revifox.Diagnostics;

/// <summary>
/// Live <see cref="IAppliedChangeSource"/> backed by the journal-derived <c>applied-changes.json</c> summary
/// exported by the elevated engine into the admin-written export folder. Dry-run entries are never included.
/// </summary>
public sealed class EngineJournalAppliedChangeSource(string? appliedChangesPath = null) : IAppliedChangeSource
{
    private readonly string _path = string.IsNullOrWhiteSpace(appliedChangesPath)
        ? AppPaths.DefaultAppliedChangesPath
        : appliedChangesPath;

    public IReadOnlyList<AppliedChange> Read()
    {
        if (!File.Exists(_path)) return [];
        try
        {
            var bytes = File.ReadAllBytes(_path);
            var doc = JsonSerializer.Deserialize(bytes, AppliedChangesJsonContext.Default.AppliedChangesExportDocument);
            if (doc is null || doc.SchemaVersion != AppliedChangesExportDocument.CurrentSchemaVersion || doc.Changes is null)
                return [];

            // Collapse multi-operation entries within the same batch into one AppliedChange per (BatchId, EntryId),
            // strictly excluding any non-committed or dry-run state.
            var list = new List<AppliedChange>();
            foreach (var group in doc.Changes
                .Where(IsCommittedState)
                .GroupBy(c => (c.BatchId, c.EntryId)))
            {
                var items = group.ToList();
                var first = items[0];
                var appliedAt = items.Max(x => x.AppliedAtUtc);
                var title = string.IsNullOrWhiteSpace(first.Title) ? first.EntryId : first.Title;
                DateTimeOffset? revertedAt = items.All(x => x.IsReverted)
                    ? items.Where(x => x.RevertedAtUtc.HasValue).Select(x => x.RevertedAtUtc!.Value).DefaultIfEmpty(appliedAt).Max()
                    : null;
                list.Add(new AppliedChange(first.EntryId, title, appliedAt, ApplyMode.Committed, revertedAt, first.BatchId));
            }
            return list.OrderBy(c => c.AppliedAtUtc).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return [];
        }
    }

    private static bool IsCommittedState(AppliedChangeExportRecord r) =>
        r is not null
        && !string.IsNullOrWhiteSpace(r.EntryId)
        && r.State is "Verified" or "Conflict" or "Kept" or "Reverted" or "NoLongerApplicable";
}
