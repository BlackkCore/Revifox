using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Security.Tests;

/// <summary>
/// Spec §21 &amp; M7-3 — Installer WiX MSI authoring audit, Watcher Scheduled Task XML audit,
/// staged layout verification, and uninstall "Revert all changes first" coordinator tests.
/// </summary>
public sealed class InstallerAndWatcherTaskSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-sec-inst-" + Guid.NewGuid().ToString("N"));

    public InstallerAndWatcherTaskSecurityTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Revifox.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Revifox.sln not found.");
    }

    private sealed class TempDir(string root) : IEngineDataDirectory
    {
        public string GetFilePath(string fileName)
        {
            Directory.CreateDirectory(root);
            return Path.Combine(root, fileName);
        }
    }

    [Fact]
    public void Shipped_watcher_task_xml_passes_all_security_and_performance_audits()
    {
        var xmlPath = Path.Combine(RepoRoot(), "installer", "task", "RevifoxWatcherTask.xml");
        Assert.True(File.Exists(xmlPath));
        var xml = File.ReadAllText(xmlPath);

        var audit = WatcherTaskSpec.AuditTaskXml(xml, [@"C:\Program Files\Revifox"]);
        Assert.True(audit.IsCompliant, string.Join("; ", audit.Violations));
    }

    [Fact]
    public void Watcher_task_xml_audit_rejects_user_writable_path_db_override_wrong_principal_and_missing_delay()
    {
        var xmlPath = Path.Combine(RepoRoot(), "installer", "task", "RevifoxWatcherTask.xml");
        var good = File.ReadAllText(xmlPath);
        string[] roots = [@"C:\Program Files\Revifox"];

        // 1. User-writable command path (T3).
        var badPath = good.Replace(@"C:\Program Files\Revifox\Revifox.Watcher.exe", @"C:\Users\Public\Revifox.Watcher.exe", StringComparison.Ordinal);
        Assert.False(WatcherTaskSpec.AuditTaskXml(badPath, roots).IsCompliant);

        // 2. --db argument injection (T4/T6).
        var badArgs = good.Replace("<Arguments>--installed</Arguments>", @"<Arguments>--db C:\Temp\evil.db</Arguments>", StringComparison.Ordinal);
        Assert.False(WatcherTaskSpec.AuditTaskXml(badArgs, roots).IsCompliant);

        // 3. Elevated HighestAvailable / arbitrary user principal.
        var badPrincipal = good.Replace("<UserId>S-1-5-19</UserId>", "<UserId>S-1-1-0</UserId>", StringComparison.Ordinal);
        Assert.False(WatcherTaskSpec.AuditTaskXml(badPrincipal, roots).IsCompliant);

        // 4. Too-short boot delay (T19: would inflate boot time).
        var badDelay = good.Replace("<Delay>PT3M</Delay>", "<Delay>PT10S</Delay>", StringComparison.Ordinal);
        Assert.False(WatcherTaskSpec.AuditTaskXml(badDelay, roots).IsCompliant);

        // 5. High priority (Priority 4 instead of >= 7).
        var badPrio = good.Replace("<Priority>7</Priority>", "<Priority>4</Priority>", StringComparison.Ordinal);
        Assert.False(WatcherTaskSpec.AuditTaskXml(badPrio, roots).IsCompliant);

        // 6. Elevated RunLevel (HighestAvailable) must always fail, while omitted default RunLevel/Priority
        // (as exported by Windows schtasks /Query /XML) remain compliant.
        var elevatedRunLevel = good.Replace("<RunLevel>LeastPrivilege</RunLevel>", "<RunLevel>HighestAvailable</RunLevel>", StringComparison.Ordinal);
        Assert.False(WatcherTaskSpec.AuditTaskXml(elevatedRunLevel, roots).IsCompliant);

        var exportedDefaults = good
            .Replace("<RunLevel>LeastPrivilege</RunLevel>", "", StringComparison.Ordinal)
            .Replace("<Priority>7</Priority>", "", StringComparison.Ordinal);
        Assert.True(WatcherTaskSpec.AuditTaskXml(exportedDefaults, roots).IsCompliant);
    }

    [Fact]
    public void Shipped_wix_installer_authoring_passes_all_m7_security_invariants()
    {
        var wxsPath = Path.Combine(RepoRoot(), "installer", "wix", "Revifox.wxs");
        Assert.True(File.Exists(wxsPath));
        var wxs = File.ReadAllText(wxsPath);

        var audit = InstallerLayoutVerifier.AuditWixSource(wxs);
        Assert.True(audit.IsCompliant, string.Join("; ", audit.Violations));
        Assert.Contains("ProgramMenuFolder", wxs, StringComparison.Ordinal);
        Assert.Contains("Id=\"StartMenuShortcut\"", wxs, StringComparison.Ordinal);
        Assert.Contains("Target=\"[#RevifoxAppExe]\"", wxs, StringComparison.Ordinal);

        // Tampering AllowDowngrades="yes" must fail audit.
        Assert.False(InstallerLayoutVerifier.AuditWixSource(wxs.Replace("AllowDowngrades=\"no\"", "AllowDowngrades=\"yes\"", StringComparison.Ordinal)).IsCompliant);

        // Tampering Scope="perUser" must fail audit.
        Assert.False(InstallerLayoutVerifier.AuditWixSource(wxs.Replace("Scope=\"perMachine\"", "Scope=\"perUser\"", StringComparison.Ordinal)).IsCompliant);

        // Tampering admin-only SDDL to grant Built-in Users full access must fail audit.
        Assert.False(InstallerLayoutVerifier.AuditWixSource(wxs.Replace(InstallerLayoutVerifier.ExpectedEngineDirSddl, "D:P(A;OICI;FA;;;BU)", StringComparison.Ordinal)).IsCompliant);
    }

    [Theory]
    // Silent installs must check and lock the folder too: both steps live in the execute sequence, never only in the wizard.
    [InlineData("<Custom Action=\"RequireSafeDestination\"", "<Custom Action=\"SomethingElse\"")]
    // After the old version is removed (inside the transaction), before any folder or file of the new one.
    [InlineData("<Custom Action=\"SecureDestination\" After=\"RemoveExistingProducts\"", "<Custom Action=\"SecureDestination\" After=\"InstallFiles\"")]
    [InlineData("Schedule=\"afterInstallInitialize\"", "Schedule=\"afterInstallValidate\"")]
    // Revert must run while the recorded folder is still in the registry, or the engine would refuse a custom location.
    [InlineData("<Custom Action=\"RevertAllChangesOnUninstall\" Before=\"RemoveRegistryValues\"", "<Custom Action=\"RevertAllChangesOnUninstall\" Before=\"RemoveFiles\"")]
    [InlineData("Directory=\"REVIFOXDATAROOT\"", "Directory=\"EXPORTDATADIR\"")]
    [InlineData("--register-watcher-task", "--version")]
    [InlineData("<Custom Action=\"RegisterWatcherTask\" After=\"WriteRegistryValues\"", "<Custom Action=\"RegisterWatcherTask\" After=\"InstallFiles\"")]
    public void Wix_audit_guards_the_chosen_folder_and_task_steps(string shipped, string broken)
    {
        var wxs = File.ReadAllText(Path.Combine(RepoRoot(), "installer", "wix", "Revifox.wxs"));
        Assert.Contains(shipped, wxs, StringComparison.Ordinal);
        Assert.False(InstallerLayoutVerifier.AuditWixSource(wxs.Replace(shipped, broken, StringComparison.Ordinal)).IsCompliant);
    }

    [Fact]
    public void UninstallRevertCoordinator_defaults_to_dry_run_requires_opt_in_and_preserves_conflicts()
    {
        var adapter = new FakeSystemAdapter();
        adapter.SeedRegistry("visual-effects.transparency", 1);
        adapter.SeedRegistry("game-mode.auto-mode", 1);

        var dir = new TempDir(Path.Combine(_tempRoot, "uninstall-revert"));
        using var journal = ChangeJournal.Open(dir);

        var op1 = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        var op2 = new SetRegistryValue { Setting = new EngineTargetId("game-mode.auto-mode"), Value = 0 };

        // Record two verified changes in journal + apply to fake world.
        var r1 = journal.Plan("b1", 0, "disable-transparency", 0, op1, Reversibility.Reversible, []);
        var orig1 = adapter.Detect(op1);
        journal.RecordOriginal(r1.ChangeId, orig1);
        journal.Transition(r1.ChangeId, ChangeState.Applying);
        Assert.True(adapter.Apply(op1, MutationPrecondition.Expecting(orig1)).IsOk);
        journal.Transition(r1.ChangeId, ChangeState.Applied);
        journal.Transition(r1.ChangeId, ChangeState.Verified);

        var r2 = journal.Plan("b1", 1, "disable-game-mode", 0, op2, Reversibility.Reversible, []);
        var orig2 = adapter.Detect(op2);
        journal.RecordOriginal(r2.ChangeId, orig2);
        journal.Transition(r2.ChangeId, ChangeState.Applying);
        Assert.True(adapter.Apply(op2, MutationPrecondition.Expecting(orig2)).IsOk);
        journal.Transition(r2.ChangeId, ChangeState.Applied);
        journal.Transition(r2.ChangeId, ChangeState.Verified);

        // Simulate external conflict on op2 (user or Windows changed it to a third value -> conflict, never silently overwritten).
        adapter.Put(OperationKind.SetRegistryValue, "game-mode.auto-mode", Vocabulary.Dword(2), "policy:none");

        // 1. Without user opt-in: does nothing.
        var skipped = UninstallRevertCoordinator.Execute(journal, adapter, adapter, dryRun: false, userConfirmedRevert: false);
        Assert.False(skipped.ExecutedLive);
        Assert.Equal(Vocabulary.Dword(0), adapter.Detect(op1).Value);

        // 2. With opt-in in dry-run (default): previews without changing world.
        var preview = UninstallRevertCoordinator.Execute(journal, adapter, adapter, dryRun: true, userConfirmedRevert: true);
        Assert.False(preview.ExecutedLive);
        Assert.Equal(2, preview.TotalJournaledChanges);
        Assert.Equal(1, preview.RevertedOrAlreadyCleanCount);
        Assert.Single(preview.LeftUnchangedReasons);
        Assert.Equal(Vocabulary.Dword(0), adapter.Detect(op1).Value);

        // 3. With live opt-in: reverts clean change (op1 -> 1) and preserves conflicting change (op2 stays 2).
        var live = UninstallRevertCoordinator.Execute(journal, adapter, adapter, dryRun: false, userConfirmedRevert: true);
        Assert.True(live.ExecutedLive);
        Assert.False(live.AllRevertedCleanly);
        Assert.Equal(1, live.RevertedOrAlreadyCleanCount);
        Assert.Single(live.LeftUnchangedReasons);
        Assert.Equal(Vocabulary.Dword(1), adapter.Detect(op1).Value);
        Assert.Equal(Vocabulary.Dword(2), adapter.Detect(op2).Value);
    }
}
