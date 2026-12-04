using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Text.Json;
using Revifox.Core;
using Revifox.Engine.Ipc;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

/// <summary>
/// Exports a minimal, non-sensitive summary of real committed journal changes into the shared
/// export directory (<c>applied-changes.json</c>) so the unelevated UI can display real
/// before-and-after results without elevating. Never exports dry-run or in-flight rows.
/// The elevated write is safe against link swapping because only SYSTEM and Administrators can
/// write in that directory; anything else about it fails closed.
/// </summary>
[SupportedOSPlatform("windows")]
public static class AppliedChangesExporter
{
    /// <summary>Builds the export document strictly from verified/committed journal rows (excluding dry-run and in-flight rows).</summary>
    public static AppliedChangesExportDocument BuildDocument(
        ChangeJournal journal,
        IEngineCatalog? catalog = null,
        DateTimeOffset? nowUtc = null)
    {
        ArgumentNullException.ThrowIfNull(journal);
        var integrity = journal.Recheck();
        if (!integrity.Ok) throw new JournalTamperedException(integrity.Reason);

        var rows = journal.Changes();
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
            DateTimeOffset? revertedAt = isReverted ? (ParseUtc(row.UpdatedUtc) ?? appliedAt) : null;
            var title = catalog?.Find(row.EntryId)?.Title ?? row.EntryId;

            records.Add(new AppliedChangeExportRecord
            {
                ChangeId = row.ChangeId,
                BatchId = row.BatchId,
                EntryId = row.EntryId,
                Title = title,
                AppliedAtUtc = appliedAt,
                State = row.State.ToString(),
                IsReverted = isReverted,
                RevertedAtUtc = revertedAt,
            });
        }

        return new AppliedChangesExportDocument
        {
            SchemaVersion = AppliedChangesExportDocument.CurrentSchemaVersion,
            UpdatedUtc = nowUtc ?? DateTimeOffset.UtcNow,
            Changes = records,
        };
    }

    /// <summary>Atomically writes <c>applied-changes.json</c> under <paramref name="exportDirectory"/>. Best-effort: returns false if the directory is unsafe or unwritable.</summary>
    public static bool TryExport(
        ChangeJournal journal,
        string exportDirectory,
        IEngineCatalog? catalog = null,
        DateTimeOffset? nowUtc = null,
        bool enforceAdminAcl = true)
    {
        if (string.IsNullOrWhiteSpace(exportDirectory)) return false;
        try
        {
            var root = Path.GetFullPath(exportDirectory);
            if (!PrepareDirectory(root, enforceAdminAcl))
                return false;

            var target = Path.Combine(root, AppPaths.AppliedChangesFileName);
            var temp = Path.Combine(root, AppPaths.AppliedChangesFileName + ".tmp");
            if (!AppPaths.IsPathUnderRoot(target, root)
                || !DirectoryAclGuard.VerifyNoReparsePointsInPath(target).IsCompliant
                || !DirectoryAclGuard.VerifyNoReparsePointsInPath(temp).IsCompliant)
                return false;

            var doc = BuildDocument(journal, catalog, nowUtc);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(doc, AppliedChangesJsonContext.Default.AppliedChangesExportDocument);
            using (var fs = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(bytes);
                fs.Flush(flushToDisk: true);
            }
            File.Move(temp, target, overwrite: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JournalTamperedException or InvalidOperationException or PrivilegeNotHeldException)
        {
            return false;
        }
    }

    /// <summary>Creates the directory already locked, then checks it: no links in the path, the expected DACL, and administrators own it and its parent.</summary>
    private static bool PrepareDirectory(string root, bool enforceAdminAcl)
    {
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(root).IsCompliant) return false;
        if (!enforceAdminAcl)
        {
            Directory.CreateDirectory(root);
            return true;
        }
        return DirectoryAclGuard.IsOwnedByAdministrators(Path.GetDirectoryName(root)!)
            && DirectoryAclGuard.RequireAdminDirectory(root, AclProfile.ExportReadOnly) is null;
    }

    private static DateTimeOffset? ParseUtc(string? text) =>
        DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto)
            ? dto.ToUniversalTime()
            : null;
}
