using System.Xml;
using System.Xml.Linq;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

public sealed record UninstallRevertSummary(
    bool ExecutedLive,
    bool AllRevertedCleanly,
    int TotalJournaledChanges,
    int RevertedOrAlreadyCleanCount,
    IReadOnlyList<string> LeftUnchangedReasons,
    string StatusMessage);

/// <summary>
/// Coordinates the spec §7 / M7-3 "Revert all changes first" uninstall workflow using <see cref="UndoService.RevertForUninstall"/>.
/// Preserves dry-run default unless explicitly opted in, fails closed on tampered journals, and never forces conflict overwrites.
/// </summary>
public static class UninstallRevertCoordinator
{
    public static UninstallRevertSummary Execute(
        ChangeJournal journal,
        ISystemAdapter adapter,
        ITargetEnumerator targets,
        IDependencyProbe? dependencies = null,
        bool dryRun = true,
        bool userConfirmedRevert = false)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentNullException.ThrowIfNull(targets);

        // A live revert holds the journal's writer lock, like every other change: never next to a session that is applying or undoing.
        using var writer = userConfirmedRevert && !dryRun ? journal.TryAcquireWriter() : null;
        if (userConfirmedRevert && !dryRun && writer is null)
            return new UninstallRevertSummary(false, false, 0, 0, [], "Another Revifox session is changing this PC, so nothing was reverted.");

        // Fail closed immediately if journal integrity check fails.
        journal.Recheck();
        journal.EnsureIntact();

        if (!userConfirmedRevert)
        {
            var pendingCount = journal.Changes().Count(r => r.State is ChangeState.Verified or ChangeState.Conflict);
            return new UninstallRevertSummary(
                ExecutedLive: false,
                AllRevertedCleanly: pendingCount == 0,
                TotalJournaledChanges: pendingCount,
                RevertedOrAlreadyCleanCount: 0,
                LeftUnchangedReasons: [],
                StatusMessage: pendingCount == 0
                    ? "No applied changes to revert before uninstall."
                    : $"Skipped revert because user did not opt in ({pendingCount} change(s) left as-is).");
        }

        var undo = new UndoService(journal, adapter, targets: targets, dependencies: dependencies);
        var report = undo.RevertForUninstall(dryRun: dryRun);
        var cleanCount = report.Results.Count - report.LeftAsIs.Count;
        var summaryMsg = dryRun
            ? $"Uninstall revert preview: {cleanCount} of {report.Results.Count} change(s) can be cleanly reverted; {report.LeftAsIs.Count} would remain unchanged."
            : report.Clean
                ? $"Reverted all {report.Results.Count} tracked change(s) cleanly before uninstall."
                : $"Reverted {cleanCount} of {report.Results.Count} change(s); {report.LeftAsIs.Count} remained unchanged (see details).";

        return new UninstallRevertSummary(
            ExecutedLive: !dryRun,
            AllRevertedCleanly: report.Clean,
            TotalJournaledChanges: report.Results.Count,
            RevertedOrAlreadyCleanCount: cleanCount,
            LeftUnchangedReasons: report.LeftAsIs,
            StatusMessage: summaryMsg);
    }
}

public sealed record WixAuditResult(bool IsCompliant, IReadOnlyList<string> Violations)
{
    public static WixAuditResult Compliant { get; } = new(true, []);
}

/// <summary>
/// Audits WiX MSI authoring (<c>installer/wix/Revifox.wxs</c>) and staged/installed directories
/// against M7-3 security and packaging requirements.
/// </summary>
public static class InstallerLayoutVerifier
{
    public const string ExpectedEngineDirSddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    public const string ExpectedMeasurementsDirSddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;LS)(A;OICI;0x1200a9;;;BU)";

    public const string ExpectedExportDirSddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

    public static readonly string[] RequiredStagedFiles =
    [
        "Revifox.App.exe",
        "Revifox.Probes.exe",
        "Revifox.Watcher.exe",
        "Revifox.Engine.Host.exe",
        @"task\RevifoxWatcherTask.xml",
    ];

    public static WixAuditResult AuditWixSource(string wxsXml)
    {
        if (string.IsNullOrWhiteSpace(wxsXml))
            return new WixAuditResult(false, ["WiX source is empty."]);

        XDocument doc;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            using var reader = XmlReader.Create(new StringReader(wxsXml), settings);
            doc = XDocument.Load(reader);
        }
        catch (Exception ex) when (ex is XmlException or InvalidOperationException)
        {
            return new WixAuditResult(false, ["WiX XML failed safe parsing: " + ex.Message]);
        }

        var violations = new List<string>();
        var ns = doc.Root?.Name.Namespace ?? XNamespace.None;

        var pkg = doc.Root?.Element(ns + "Package");
        if (pkg is null)
        {
            violations.Add("Missing Package element.");
            return new WixAuditResult(false, violations);
        }

        if (!string.Equals((string?)pkg.Attribute("Scope"), "perMachine", StringComparison.Ordinal))
            violations.Add("MSI Package Scope must be 'perMachine'.");

        var upgrade = pkg.Element(ns + "MajorUpgrade");
        if (upgrade is null || !string.Equals((string?)upgrade.Attribute("AllowDowngrades"), "no", StringComparison.OrdinalIgnoreCase))
            violations.Add("MSI must set MajorUpgrade AllowDowngrades=\"no\" (monotonic upgrade enforcement).");

        var stdDirs = pkg.Elements(ns + "StandardDirectory").Select(e => (string?)e.Attribute("Id")).ToHashSet(StringComparer.Ordinal);
        if (!stdDirs.Contains("ProgramFiles64Folder"))
            violations.Add("MSI must target ProgramFiles64Folder.");
        if (!stdDirs.Contains("CommonAppDataFolder"))
            violations.Add("MSI must provision CommonAppDataFolder (ProgramData).");

        if (!doc.Descendants(ns + "Component").Where(c => (string?)c.Attribute("Directory") == "REVIFOXDATAROOT")
                .Descendants(ns + "PermissionEx").Any(p => (string?)p.Attribute("Sddl") == ExpectedExportDirSddl))
            violations.Add("MSI is missing the protected SYSTEM+Admins+Users(ReadOnly) SDDL on the ProgramData root.");

        var sddls = doc.Descendants(ns + "PermissionEx").Select(e => (string?)e.Attribute("Sddl")).Where(s => s is not null).ToHashSet(StringComparer.Ordinal);
        if (!sddls.Contains(ExpectedEngineDirSddl))
            violations.Add("MSI is missing protected SYSTEM+Admins-only SDDL on engine data directory.");
        if (!sddls.Contains(ExpectedMeasurementsDirSddl))
            violations.Add("MSI is missing protected SYSTEM+Admins+LOCAL_SERVICE(Modify)+Users(ReadOnly) SDDL on measurements directory.");

        if (!sddls.Contains(ExpectedExportDirSddl))
            violations.Add("MSI is missing protected SYSTEM+Admins+Users(ReadOnly) SDDL on the export directory.");

        var props = pkg.Elements(ns + "Property").Select(e => (string?)e.Attribute("Id")).ToHashSet(StringComparer.Ordinal);
        if (!props.Contains("REVERT_ALL_ON_UNINSTALL"))
            violations.Add("MSI must declare REVERT_ALL_ON_UNINSTALL property for 'Revert all changes first'.");

        var packagedFiles = doc.Descendants(ns + "File").Select(e => (string?)e.Attribute("Source") ?? "").ToList();
        if (!packagedFiles.Any(s => s.EndsWith("Revifox.Engine.Host.exe", StringComparison.OrdinalIgnoreCase)))
            violations.Add("MSI must package Revifox.Engine.Host.exe.");

        var customActions = pkg.Elements(ns + "CustomAction").ToList();
        var revertAction = customActions.FirstOrDefault(ca => string.Equals((string?)ca.Attribute("Id"), "RevertAllChangesOnUninstall", StringComparison.Ordinal));
        if (revertAction is null)
        {
            violations.Add("MSI must declare RevertAllChangesOnUninstall custom action.");
        }
        else
        {
            var revertCmd = (string?)revertAction.Attribute("ExeCommand") ?? "";
            if (!revertCmd.Contains("Revifox.Engine.Host.exe", StringComparison.OrdinalIgnoreCase)
                || !revertCmd.Contains("--uninstall-revert", StringComparison.Ordinal)
                || !revertCmd.Contains("--apply", StringComparison.Ordinal)
                || !revertCmd.Contains("--user-confirmed", StringComparison.Ordinal))
            {
                violations.Add("RevertAllChangesOnUninstall custom action must invoke Revifox.Engine.Host.exe --uninstall-revert --apply --user-confirmed.");
            }
        }

        // The chosen folder is checked and locked on every install, silent ones included; task and revert steps run where the host still resolves it.
        var sequence = pkg.Elements(ns + "InstallExecuteSequence").Elements(ns + "Custom").ToList();
        bool Sequenced(string action, string position, string anchor) => sequence.Any(c =>
            (string?)c.Attribute("Action") == action && (string?)c.Attribute(position) == anchor);
        string Command(string id) => (string?)customActions.FirstOrDefault(c => (string?)c.Attribute("Id") == id)?.Attribute("ExeCommand") ?? "";

        if (!Sequenced("RequireSafeDestination", "After", "CostFinalize"))
            violations.Add("MSI must refuse an unsafe destination in InstallExecuteSequence (silent installs skip the wizard).");
        var secure = customActions.FirstOrDefault(c => (string?)c.Attribute("Id") == "SecureDestination");
        if (!Sequenced("SecureDestination", "After", "RemoveExistingProducts") || (string?)upgrade?.Attribute("Schedule") != "afterInstallInitialize"
            || (string?)secure?.Attribute("Execute") != "deferred" || (string?)secure?.Attribute("Impersonate") != "no" || (string?)secure?.Attribute("Return") != "check")
            violations.Add("MSI must lock and recheck the destination as SYSTEM, inside the transaction, after the old version is removed and before any file is created.");
        if (!Sequenced("RevertAllChangesOnUninstall", "Before", "RemoveRegistryValues"))
            violations.Add("Revert on uninstall must run before the recorded install folder is removed.");
        if (!Command("RegisterWatcherTask").Contains("Revifox.Engine.Host.exe", StringComparison.Ordinal)
            || !Command("RegisterWatcherTask").Contains("--register-watcher-task", StringComparison.Ordinal)
            || !Sequenced("RegisterWatcherTask", "After", "WriteRegistryValues"))
            violations.Add("The watcher task must be registered by the engine host, after the install folder is recorded.");
        var regTaskCond = sequence.FirstOrDefault(c => (string?)c.Attribute("Action") == "RegisterWatcherTask")?.Attribute("Condition")?.Value ?? "";
        if (!regTaskCond.Contains("REINSTALL", StringComparison.Ordinal))
            violations.Add("RegisterWatcherTask must also run on MSI Repair (REINSTALL) to restore a missing watcher task.");
        // Ensure no PowerShell or arbitrary script custom actions are embedded (Defender/SmartScreen + T3 readiness).
        foreach (var ca in customActions)
        {
            var cmd = (string?)ca.Attribute("ExeCommand") ?? "";
            if (cmd.Contains("powershell", StringComparison.OrdinalIgnoreCase) || cmd.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase))
                violations.Add($"CustomAction '{(string?)ca.Attribute("Id")}' invokes a script/shell host.");
        }

        return violations.Count == 0 ? WixAuditResult.Compliant : new WixAuditResult(false, violations);
    }

    public static AclVerificationResult VerifyStagedLayout(string stagedDir)
    {
        if (string.IsNullOrWhiteSpace(stagedDir) || !Directory.Exists(stagedDir))
            return new AclVerificationResult(false, ["Staged directory does not exist."]);

        var reparse = DirectoryAclGuard.VerifyNoReparsePointsInPath(stagedDir);
        if (!reparse.IsCompliant) return reparse;

        var violations = new List<string>();
        foreach (var rel in RequiredStagedFiles)
        {
            var path = Path.Combine(stagedDir, rel);
            if (!File.Exists(path))
                violations.Add($"Missing required staged file: {rel}");
        }

        var entriesDir = Path.Combine(stagedDir, "catalog", "entries");
        if (!Directory.Exists(entriesDir) || !Directory.EnumerateFiles(entriesDir, "*.json").Any())
            violations.Add("Missing catalog entry JSON files in staged layout.");

        return violations.Count == 0 ? AclVerificationResult.Compliant : new AclVerificationResult(false, violations);
    }
}
