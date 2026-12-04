using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Data.Sqlite;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Revifox.Storage;
using Revifox.Watcher;
using Revifox.Windows;
using Revifox.Windows.Security;

namespace Revifox.Security.Tests;

/// <summary>
/// Spec §21 — Journal &amp; database tampering, admin-only data directory ACLs, standard-user read-only WAL access,
/// watcher --db lockdown, DB size cap roll-ups, and two-user/service-account data isolation (M7-1 / M7-2).
/// </summary>
public sealed class DataDirectoryAndJournalSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-sec-data-" + Guid.NewGuid().ToString("N"));

    public DataDirectoryAndJournalSecurityTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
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
    public void Keyed_journal_mac_detects_recomputed_sha256_forgery_and_blocks_recovery()
    {
        var dir = new TempDir(Path.Combine(_tempRoot, "mac-forge"));
        var key = RandomNumberGenerator.GetBytes(32);
        var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };

        using (var j = ChangeJournal.Open(dir, TimeProvider.System, key))
        {
            Assert.True(j.UsesKeyedMac);
            var planned = j.Plan("batch1", 0, "disable-transparency", 0, op, Reversibility.Reversible, []);
            j.RecordOriginal(planned.ChangeId, new StateSnapshot(OperationKind.SetRegistryValue, "visual-effects.transparency", "1"));
            j.Transition(planned.ChangeId, ChangeState.Applying);
        }

        // Attacker without the MAC key edits original_snapshot and recomputes an unkeyed SHA-256 hash chain.
        var dbPath = dir.GetFilePath(ChangeJournal.FileName);
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE events SET note='forged' WHERE seq=1; UPDATE events SET hash='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=1;";
            cmd.ExecuteNonQuery();
        }

        using var reopened = ChangeJournal.Open(dir, TimeProvider.System, key);
        Assert.False(reopened.Integrity.Ok);
        Assert.Throws<JournalTamperedException>(() => reopened.EnsureIntact());

        Assert.Throws<JournalTamperedException>(() => Recovery.Run(reopened, new FakeSystemAdapter()));
    }

    [Fact]
    public void Keyed_journal_rejects_wrong_key_and_unkeyed_downgrade_attempt()
    {
        var dir = new TempDir(Path.Combine(_tempRoot, "mac-downgrade"));
        var key1 = RandomNumberGenerator.GetBytes(32);
        var key2 = RandomNumberGenerator.GetBytes(32);
        var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };

        using (var j = ChangeJournal.Open(dir, TimeProvider.System, key1))
        {
            j.Plan("batch1", 0, "disable-transparency", 0, op, Reversibility.Reversible, []);
        }

        // Opening with wrong key must fail integrity check.
        using (var wrong = ChangeJournal.Open(dir, TimeProvider.System, key2))
        {
            Assert.False(wrong.Integrity.Ok);
            Assert.Throws<JournalTamperedException>(() => wrong.Changes());
        }

        // Opening without key (unkeyed downgrade) must fail integrity check.
        using (var unkeyed = ChangeJournal.Open(dir, TimeProvider.System))
        {
            Assert.False(unkeyed.Integrity.Ok);
            Assert.Contains("MAC key", unkeyed.Integrity.Reason, StringComparison.OrdinalIgnoreCase);
        }

        // Deleting mac_mode row from meta must still fail when opening with the real key.
        var dbPath = dir.GetFilePath(ChangeJournal.FileName);
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "DELETE FROM meta WHERE key='mac_mode';";
            cmd.ExecuteNonQuery();
        }
        using (var stripped = ChangeJournal.Open(dir, TimeProvider.System, key1))
        {
            Assert.False(stripped.Integrity.Ok);
            Assert.Contains("downgrade", stripped.Integrity.Reason, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_data_folder_another_account_owns_is_refused_and_left_as_it_was(bool alsoTheEngineFolder)
    {
        // What a standard user can do under ProgramData before setup: create the folder, which makes them its owner.
        var root = Path.Combine(_tempRoot, "planted-" + alsoTheEngineFolder);
        var engine = Path.Combine(root, "engine");
        var made = new List<string> { root };
        if (alsoTheEngineFolder) made.Add(engine);
        foreach (var path in made)
        {
            Directory.CreateDirectory(path);
            var own = new DirectorySecurity();
            own.SetOwner(WindowsIdentity.GetCurrent().User!);   // explicit: an elevated test run would otherwise own it as Administrators
            new DirectoryInfo(path).SetAccessControl(own);
        }
        var before = new DirectoryInfo(root).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Access);

        Assert.Throws<UnauthorizedAccessException>(() => new AdminDataDirectory(engine).EnsureSecureDirectory());
        Assert.Contains("belongs to another account", DirectoryAclGuard.ProvisionDataRoot(root));

        Assert.Equal(before, new DirectoryInfo(root).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Access));
        Assert.Equal(alsoTheEngineFolder, Directory.Exists(engine));
        Assert.False(Directory.Exists(Path.Combine(root, "export")));
    }

    [Fact]
    public void Keyed_journal_rejects_short_mac_key()
    {
        var dir = new TempDir(Path.Combine(_tempRoot, "short-key"));
        Assert.Throws<ArgumentException>(() => ChangeJournal.Open(dir, TimeProvider.System, new byte[16]));
    }

    [Fact]
    public void AdminDataDirectory_round_trips_dpapi_journal_key_and_opens_authenticated_journal()
    {
        var engineDirPath = Path.Combine(_tempRoot, "engine-dpapi");
        var adminDir = new AdminDataDirectory(engineDirPath, enforceAdminAcl: false);

        var op = new SetRegistryValue { Setting = new EngineTargetId("visual-effects.transparency"), Value = 0 };
        using (var j = adminDir.OpenAuthenticatedJournal())
        {
            Assert.True(j.UsesKeyedMac);
            j.Plan("b1", 0, "entry1", 0, op, Reversibility.Reversible, []);
        }

        // Reopen with persisted DPAPI-encrypted key.
        using (var j2 = adminDir.OpenAuthenticatedJournal())
        {
            Assert.True(j2.Integrity.Ok);
            Assert.Single(j2.Changes());
        }

        // Corrupting the DPAPI key blob must fail closed on next open.
        var keyFile = Path.Combine(engineDirPath, AppPaths.JournalMacKeyFileName);
        var bytes = File.ReadAllBytes(keyFile);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(keyFile, bytes);

        Assert.Throws<JournalTamperedException>(() => adminDir.OpenAuthenticatedJournal());
    }

    [Fact]
    public void AdminDataDirectory_refuses_traversal_and_invalid_file_names()
    {
        var adminDir = new AdminDataDirectory(Path.Combine(_tempRoot, "engine-names"), enforceAdminAcl: false);
        Assert.Throws<ArgumentException>(() => adminDir.GetFilePath(@"..\evil.db"));
        Assert.Throws<ArgumentException>(() => adminDir.GetFilePath(@"sub\journal.db"));
        Assert.Throws<ArgumentException>(() => adminDir.GetFilePath("journal.db:ads"));
        Assert.Throws<ArgumentException>(() => adminDir.GetFilePath(".."));
    }

    [Fact]
    public void DirectoryAclGuard_audits_admin_only_measurements_and_install_profiles()
    {
        var adminSec = DirectoryAclGuard.CreateDirectorySecurity(AclProfile.AdminOnlyEngine);
        Assert.True(DirectoryAclGuard.AuditDirectorySecurity(adminSec, AclProfile.AdminOnlyEngine).IsCompliant);

        // Adding Built-in Users read to AdminOnlyEngine must fail audit (journal.key/journal.db must be admin-only).
        var leakedAdmin = DirectoryAclGuard.CreateDirectorySecurity(AclProfile.AdminOnlyEngine);
        leakedAdmin.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.ReadAndExecute,
            AccessControlType.Allow));
        var leakedAudit = DirectoryAclGuard.AuditDirectorySecurity(leakedAdmin, AclProfile.AdminOnlyEngine);
        Assert.False(leakedAudit.IsCompliant);

        // ExportReadOnly: no LOCAL SERVICE entry at all and no write for users, so nothing unelevated can place a link there.
        var exportSec = DirectoryAclGuard.CreateDirectorySecurity(AclProfile.ExportReadOnly);
        Assert.True(DirectoryAclGuard.AuditDirectorySecurity(exportSec, AclProfile.ExportReadOnly).IsCompliant);
        Assert.False(DirectoryAclGuard.AuditDirectorySecurity(DirectoryAclGuard.CreateDirectorySecurity(AclProfile.MeasurementsShared), AclProfile.ExportReadOnly).IsCompliant);

        // MeasurementsShared allows LOCAL SERVICE modify + Users read-only, and rejects Users write.
        var measSec = DirectoryAclGuard.CreateDirectorySecurity(AclProfile.MeasurementsShared);
        Assert.True(DirectoryAclGuard.AuditDirectorySecurity(measSec, AclProfile.MeasurementsShared).IsCompliant);

        var writableMeas = DirectoryAclGuard.CreateDirectorySecurity(AclProfile.MeasurementsShared);
        writableMeas.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.Write,
            AccessControlType.Allow));
        Assert.False(DirectoryAclGuard.AuditDirectorySecurity(writableMeas, AclProfile.MeasurementsShared).IsCompliant);

        // InstallDirectory rejects non-admin write or Everyone ACE.
        var installSec = DirectoryAclGuard.CreateDirectorySecurity(AclProfile.InstallDirectory);
        Assert.True(DirectoryAclGuard.AuditDirectorySecurity(installSec, AclProfile.InstallDirectory).IsCompliant);

        var writableInstall = DirectoryAclGuard.CreateDirectorySecurity(AclProfile.InstallDirectory);
        writableInstall.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            FileSystemRights.Modify,
            AccessControlType.Allow));
        Assert.False(DirectoryAclGuard.AuditDirectorySecurity(writableInstall, AclProfile.InstallDirectory).IsCompliant);
    }

    [Fact]
    public void MeasurementStore_checkpoint_to_delete_leaves_no_wal_sidecars_for_standard_user_reads()
    {
        var dbPath = Path.Combine(_tempRoot, "readonly-wal", "measurements.db");
        var t0 = new DateTimeOffset(2026, 11, 28, 8, 0, 0, TimeSpan.Zero);

        using (var writer = MeasurementStore.Open(dbPath, readOnly: false, checkpointToDeleteOnClose: true))
        {
            Assert.Equal("wal", writer.JournalMode);
            writer.UpsertBoots([new BootRecord(t0, BootType.Cold, 28_500, 14_000, 14_500, 9)]);
            writer.RecordRun(new RunRecord(t0.AddMinutes(5), SourceStatus.Ok, 1, 1));
            writer.MarkRunCompleted(t0.AddMinutes(5));
        }

        // After dispose with checkpointToDeleteOnClose: no -wal or -shm files exist, so a read-only open requires zero directory write permission.
        Assert.True(File.Exists(dbPath));
        Assert.False(File.Exists(dbPath + "-wal"));
        Assert.False(File.Exists(dbPath + "-shm"));

        using var reader = MeasurementStore.Open(dbPath, readOnly: true);
        Assert.Equal("delete", reader.JournalMode);
        Assert.Single(reader.GetBoots());
        Assert.Equal(LastRunHealth.Ok, reader.GetLastRunHealth());
        Assert.False(File.Exists(dbPath + "-wal"));
        Assert.False(File.Exists(dbPath + "-shm"));
    }

    [Fact]
    public void MeasurementStore_enforces_size_cap_with_metric_rollups_and_preserves_suppressions()
    {
        var dbPath = Path.Combine(_tempRoot, "cap", "measurements.db");
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        using var store = MeasurementStore.Open(dbPath);
        store.AddSuppression("keep.this.finding", now.AddDays(-200));

        // Seed 600 old single metrics across 10 days (> 90 days ago) + 1,000 timeline events (~300 KB).
        var samples = new List<MetricSample>();
        for (var day = 0; day < 10; day++)
        {
            var baseTime = now.AddDays(-120 + day);
            for (var i = 0; i < 60; i++)
                samples.Add(new MetricSample("boot.seconds", 25.0 + (i % 5), "s", baseTime.AddMinutes(i), MetricKind.Single, 1, 0, null));
        }
        store.RecordMetrics(samples);

        var events = Enumerable.Range(0, 1500)
            .Select(i => new TimelineEvent(now.AddDays(-150).AddHours(i), TimelineEventKind.AppCrash, $"App-{i}", new string('x', 240)))
            .ToList();
        store.UpsertTimelineEvents(events);

        var cap = store.EnforceSizeCap(maxBytes: 220 * 1024, nowUtc: now, forceRollup: true);
        Assert.Equal(600, cap.MetricsRolledUp);
        Assert.True(cap.BeforeBytes > 220 * 1024, $"Expected seeded DB to exceed test cap, got {cap.BeforeBytes} bytes.");
        Assert.True(cap.AfterBytes < cap.BeforeBytes, $"Expected DB to shrink: before={cap.BeforeBytes}, after={cap.AfterBytes}.");
        Assert.True(cap.WithinCap, $"Expected DB within cap: after={cap.AfterBytes}.");

        // Old single metrics were rolled up into daily aggregate medians.
        var remaining = store.GetMetrics("boot.seconds");
        Assert.NotEmpty(remaining);
        Assert.All(remaining, m => Assert.Equal(MetricKind.Aggregate, m.Kind));
        // User suppressions are never deleted by retention.
        Assert.Single(store.GetSuppressions());
        Assert.Equal("keep.this.finding", store.GetSuppressions()[0].FindingId);
    }

    [Fact]
    public void Watcher_installed_mode_refuses_db_override_and_portable_mode_blocks_unsafe_paths()
    {
        // Installed mode MUST refuse any --db override (T4/T6).
        Assert.False(WatcherRun.TryParseArgs(["--db", Path.Combine(_tempRoot, "x.db")], RuntimeMode.Installed, out _, out _));
        Assert.True(WatcherRun.TryParseArgs([], RuntimeMode.Installed, out var installedDb, out var machineOnly));
        Assert.Equal(AppPaths.DefaultMeasurementsDbPath, installedDb);
        Assert.True(machineOnly);

        // Portable mode blocks UNC, traversal, non-.db, and system roots.
        Assert.False(WatcherRun.TryParseArgs(["--db", @"\\evil-server\share\m.db"], RuntimeMode.Portable, out _, out _));
        Assert.False(WatcherRun.TryParseArgs(["--db", @"C:\Windows\System32\m.db"], RuntimeMode.Portable, out _, out _));
        Assert.False(WatcherRun.TryParseArgs(["--db", Path.Combine(_tempRoot, "..", "escape.db")], RuntimeMode.Portable, out _, out _));
        Assert.False(WatcherRun.TryParseArgs(["--db", Path.Combine(_tempRoot, "not-a-db.exe")], RuntimeMode.Portable, out _, out _));

        // Valid temp .db path is accepted in portable/dev mode.
        var okPath = Path.Combine(_tempRoot, "dev.db");
        Assert.True(WatcherRun.TryParseArgs(["--db", okPath], RuntimeMode.Portable, out var parsed, out var portableMachineOnly));
        Assert.Equal(Path.GetFullPath(okPath), parsed);
        Assert.False(portableMachineOnly);
    }

    [Fact]
    public void Watcher_machine_only_mode_excludes_per_user_hkcu_and_startup_folder_from_shared_db()
    {
        var reg = new FakeRegistry();
        reg.Set(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "MachineTool", @"C:\Tools\m.exe");
        reg.Set(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "AlicePrivateStartup", @"C:\Users\Alice\app.exe");
        reg.Set(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MachineApp", "DisplayName", "Machine App");
        reg.Set(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\UserApp", "DisplayName", "Alice Private App");

        var startup = StartupItemReader.ReadDetailed(reg, new FakeFolders(), includeUserSources: false);
        Assert.Single(startup.Items);
        Assert.Equal("MachineTool", startup.Items[0].Name);
        Assert.Equal(SourceStatus.NotAvailable, startup.SourceStatuses[StartupSource.RunKeyUser]);
        Assert.Equal(SourceStatus.NotAvailable, startup.SourceStatuses[StartupSource.StartupFolderUser]);

        var apps = InstalledAppReader.ReadDetailed(reg, includeUserView: false);
        Assert.True(apps.IsMachineComplete);
        Assert.Single(apps.Apps);
        Assert.Equal("Machine App", apps.Apps[0].Name);
        Assert.Equal(SourceStatus.NotAvailable, apps.ViewStatuses[InstalledAppView.Hkcu]);
    }

    private sealed class FakeFolders : IDirectoryLister
    {
        public ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide) =>
            ReaderResult<IReadOnlyList<string>>.Ok(machineWide ? [] : ["alice-only.lnk"]);
    }

    private sealed class FakeRegistry : IRegistryReader
    {
        private readonly Dictionary<(RegistryHive, RegistryView, string), Dictionary<string, object>> _keys = new();

        public void Set(RegistryHive hive, RegistryView view, string subKey, string name, object value)
        {
            var k = (hive, view, subKey.ToUpperInvariant());
            if (!_keys.TryGetValue(k, out var dict)) { dict = new(StringComparer.OrdinalIgnoreCase); _keys[k] = dict; }
            dict[name] = value;
        }

        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive hive, RegistryView view, string subKey)
        {
            var prefix = subKey.ToUpperInvariant() + "\\";
            var names = _keys.Keys
                .Where(k => k.Item1 == hive && k.Item2 == view && k.Item3.StartsWith(prefix, StringComparison.Ordinal))
                .Select(k => k.Item3[prefix.Length..].Split('\\')[0])
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            return names.Count == 0 ? ReaderResult<IReadOnlyList<string>>.NotAvailable([]) : ReaderResult<IReadOnlyList<string>>.Ok(names);
        }

        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive hive, RegistryView view, string subKey) =>
            _keys.TryGetValue((hive, view, subKey.ToUpperInvariant()), out var dict)
                ? ReaderResult<IReadOnlyList<string>>.Ok(dict.Keys.ToList())
                : ReaderResult<IReadOnlyList<string>>.NotAvailable([]);

        public ReaderResult<string?> ReadString(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
            _keys.TryGetValue((hive, view, subKey.ToUpperInvariant()), out var dict) && dict.TryGetValue(valueName, out var v) && v is string s
                ? ReaderResult<string?>.Ok(s)
                : ReaderResult<string?>.NotAvailable(null);

        public ReaderResult<long?> ReadNumber(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
            _keys.TryGetValue((hive, view, subKey.ToUpperInvariant()), out var dict) && dict.TryGetValue(valueName, out var v) && v is int n
                ? ReaderResult<long?>.Ok(n)
                : ReaderResult<long?>.NotAvailable(null);

        public ReaderResult<byte[]?> ReadBytes(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
            ReaderResult<byte[]?>.NotAvailable(null);
    }
}
