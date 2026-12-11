using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Text.Json;
using Revifox.Core;
using Revifox.Engine.Ipc;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

/// <summary>
/// Exports a minimal summary of real committed machine-wide changes into the shared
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

        // Every account on this PC can read the export, so it holds machine-wide changes only. A row with no recorded account is not
        // provably machine-wide, and an hkcu- target is one account's startup item whatever its row says.
        var rows = journal.Changes().Where(r => r.Account == ChangeOwner.Machine
            && r.Target.Target?.StartsWith("hkcu-", StringComparison.Ordinal) != true);
        var records = ResultRecords.From(journal, rows, catalog);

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
            if (File.Exists(target))
                AdminDataDirectory.VerifyRegularFileNoHardlink(target);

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
}
