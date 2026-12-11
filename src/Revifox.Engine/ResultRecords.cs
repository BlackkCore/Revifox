using System.Globalization;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine.Ipc;

namespace Revifox.Engine;

/// <summary>
/// Turns journal rows into before-and-after result records. Callers choose whose rows go in: the shared export takes machine rows only,
/// an account's own rows travel only in the authenticated status reply to that account.
/// </summary>
public static class ResultRecords
{
    public static List<AppliedChangeExportRecord> From(ChangeJournal journal, IEnumerable<JournalRow> rows, IEngineCatalog? catalog)
    {
        var records = new List<AppliedChangeExportRecord>();
        foreach (var row in rows)
        {
            // Dry-run rows stay NotApplied with OriginalText == null; in-flight rows are never credited as results.
            if (row.OriginalText is null) continue;
            if (row.State is not (ChangeState.Verified or ChangeState.Conflict or ChangeState.Kept or ChangeState.Reverted or ChangeState.NoLongerApplicable))
                continue;
            // Only a change that was verified at some point is a result: a recovered or kept row that never was is not.
            if (row.State != ChangeState.Verified && !journal.History(row.ChangeId).Any(h => h.State == ChangeState.Verified))
                continue;

            var appliedAt = ParseUtc(row.CreatedUtc) ?? ParseUtc(row.UpdatedUtc) ?? DateTimeOffset.UtcNow;
            var isReverted = row.State == ChangeState.Reverted;
            string? targetRef = null;
            try
            {
                if (row.Operation is DisableStartupEntry startupOp && !string.IsNullOrWhiteSpace(startupOp.Entry.Value))
                    targetRef = startupOp.Entry.Value;
            }
            catch (Exception) { /* ignore unrecognized legacy operation text */ }

            records.Add(new AppliedChangeExportRecord
            {
                ChangeId = row.ChangeId,
                BatchId = row.BatchId,
                EntryId = row.EntryId,
                Title = catalog?.Find(row.EntryId)?.Title ?? row.EntryId,
                AppliedAtUtc = appliedAt,
                State = row.State.ToString(),
                IsReverted = isReverted,
                RevertedAtUtc = isReverted ? (ParseUtc(row.UpdatedUtc) ?? appliedAt) : null,
                TargetRef = targetRef,
            });
        }
        return records;
    }

    private static DateTimeOffset? ParseUtc(string? text) =>
        DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto)
            ? dto.ToUniversalTime()
            : null;
}
