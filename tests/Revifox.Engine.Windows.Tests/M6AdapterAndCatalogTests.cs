using System.Diagnostics;
using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Revifox.Windows;

namespace Revifox.Engine.Windows.Tests;

public sealed class CatalogEntriesM6Tests
{
    private static List<CatalogEntry> LoadAllEntries()
    {
        var entriesDir = Path.Combine(TestCatalog.RepoRoot(), "catalog", "entries");
        var list = new List<CatalogEntry>();
        foreach (var file in Directory.EnumerateFiles(entriesDir, "*.json").OrderBy(f => f, StringComparer.Ordinal))
        {
            var cat = CatalogJson.Deserialize(File.ReadAllText(file));
            list.AddRange(cat.Entries);
        }
        return list;
    }

    [Fact]
    public void Catalog_contains_30_to_50_entries_all_lint_clean_honestly_FakeTested_and_non_security_weakening()
    {
        var entries = LoadAllEntries();
        Assert.InRange(entries.Count, 30, 70); // Phase 1 added the gaming, debloat and startup entries and the discovered-startup template

        // Unique IDs across the whole catalog/entries/ directory.
        Assert.Equal(entries.Count, entries.Select(e => e.Id).Distinct(StringComparer.Ordinal).Count());

        var combined = new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 1,
            Entries = entries,
        };
        var findings = CatalogLinter.Lint(combined);
        Assert.False(CatalogLinter.HasErrors(findings),
            string.Join(Environment.NewLine, findings.Where(f => f.Severity == LintSeverity.Error).Select(f => $"{f.EntryId} {f.Code}: {f.Message}")));

        foreach (var e in entries)
        {
            Assert.Equal(["11-24H2", "11-25H2", "11-26H2"], e.Compatibility.FeatureVersions);
            Assert.Equal(["11-24H2", "11-25H2", "11-26H2"], e.Validation.Select(v => v.FeatureVersion));
            // Real execution is open only where a Sandbox run validated the entry (11-24H2, build 26100, Enterprise); other editions, 25H2 and 26H2 stay dry-run.
            var validatedHere = e.TestedOn.Count == 1;
            Assert.Equal(validatedHere, ExecutionGate.Evaluate(e, "11-24H2", WindowsEdition.Enterprise, explicitOptIn: true).MayLeaveDryRun);
            foreach (var other in new WindowsEdition?[] { WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Education, null })
                Assert.False(ExecutionGate.Evaluate(e, "11-24H2", other, explicitOptIn: true).MayLeaveDryRun);
            foreach (var ed in Enum.GetValues<WindowsEdition>())
            {
                Assert.False(ExecutionGate.Evaluate(e, "11-25H2", ed, explicitOptIn: true).MayLeaveDryRun);
                Assert.False(ExecutionGate.Evaluate(e, "11-26H2", ed, explicitOptIn: true).MayLeaveDryRun);
            }

            if (e.Tier == Tier.Safe)
            {
                Assert.Equal(TargetPublisher.ThirdParty, e.TargetPublisher);
                Assert.True(e.OemRole is OemRole.None or OemRole.Bloat);
                Assert.DoesNotContain(e.Apply, op => op is RemoveAppPackage);
            }
        }
    }

    [Fact]
    public void Accepting_the_warning_cannot_enable_the_shipped_gpu_scheduling_fix()
    {
        var entry = LoadAllEntries().Single(e => e.Id == "enable-hardware-gpu-scheduling");
        var world = new FakeSystemAdapter();
        SeedInitialNonTargetState(world, entry.Apply.Single(), isMicrosoft: true);
        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);

        var report = new Executor(journal, world, world, TestCatalog.PassingPreflight).Execute("b-gpu", [entry], new ExecutionOptions
        {
            FeatureVersion = "11-25H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = false,
            ExplicitOptIn = true,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { entry.Id },
            AcceptedWarningEntryIds = new HashSet<string>(StringComparer.Ordinal) { entry.Id },
        });

        Assert.NotEqual(EntryDisposition.Executed, Assert.Single(report.Entries).Disposition);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));
    }

    [Fact]
    public void Every_catalog_entry_passes_fake_adapter_apply_verify_and_undo_verify_roundtrip()
    {
        var entries = LoadAllEntries();
        var depProbe = new FakeDependencyProbe(); // all dependencies absent

        foreach (var raw in entries.Where(e => e.TargetTemplate is null))   // an unbound template fails closed by design; StartupDiscoveryTests binds and round-trips it
        {
            // In-memory test-only promotion to verify apply -> verify -> undo -> verify against FakeSystemAdapter.
            var promoted = raw with
            {
                TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
                Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Enterprise] }],
            };

            var world = new FakeSystemAdapter();
            var op = promoted.Apply.Single();
            SeedInitialNonTargetState(world, op, raw.TargetPublisher == TargetPublisher.Microsoft);

            using var dir = new TempEngineDir();
            using var journal = ChangeJournal.Open(dir);
            var executor = new Executor(journal, world, world, TestCatalog.PassingPreflight, dependencies: depProbe);
            var undo = new UndoService(journal, world, targets: world, dependencies: depProbe);

            var original = world.Detect(op);
            var report = executor.Execute("b-" + promoted.Id, [promoted], new ExecutionOptions
            {
                FeatureVersion = "11-26H2",
                Pc = TestCatalog.UnmanagedSandboxPc,
                DryRun = false,
                ExplicitOptIn = true,
                ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { promoted.Id },
            });

            Assert.False(report.Halted, $"{promoted.Id} halted: {report.HaltReason}");
            var er = Assert.Single(report.Entries);
            if (promoted.Id == "enable-hardware-gpu-scheduling")
            {
                // Preview only whatever its record says, until GPU and driver support can be checked.
                Assert.NotEqual(EntryDisposition.Executed, er.Disposition);
                Assert.Equal(0, world.CallCount(AdapterCall.Apply));
                continue;
            }
            Assert.Equal(EntryDisposition.Executed, er.Disposition);
            var change = Assert.Single(er.Changes);
            Assert.Equal(ChangeState.Verified, change.State);

            var afterApply = world.Detect(op);
            Assert.Equal(OperationInfo.ExpectedValue(op), afterApply.Value);

            if (promoted.Reversibility == Reversibility.Reversible)
            {
                var u = undo.Undo(change.ChangeId!, UndoOptions.Live);
                Assert.Equal(UndoVerdict.Restore, u.Verdict);
                Assert.True(u.WorldChanged);
                Assert.Equal(ChangeState.Reverted, u.State);
                var afterUndo = world.Detect(op);
                Assert.Equal(original.Value, afterUndo.Value);
            }
            else
            {
                var u = undo.Undo(change.ChangeId!, UndoOptions.Live);
                Assert.Equal(UndoVerdict.NotReversible, u.Verdict);
                Assert.False(u.WorldChanged);
            }
            Assert.True(journal.Recheck().Ok);
        }
    }

    private static void SeedInitialNonTargetState(FakeSystemAdapter w, Operation op, bool isMicrosoft)
    {
        switch (op)
        {
            case SetRegistryValue r:
                w.SeedRegistry(r.Setting.Value, r.Value == 0 ? 1u : 0u);
                if (isMicrosoft) w.MarkMicrosoft(OperationKind.SetRegistryValue, r.Setting.Value);
                break;
            case SetServiceStartType s:
                w.SeedService(s.Service.Value, s.StartType == ServiceStartType.Automatic ? ServiceStartType.Manual : ServiceStartType.Automatic);
                if (isMicrosoft) w.MarkMicrosoft(OperationKind.SetServiceStartType, s.Service.Value);
                break;
            case DisableScheduledTask t:
                w.SeedTask(t.Task.Value, EnabledState.Enabled);
                if (isMicrosoft) w.MarkMicrosoft(OperationKind.DisableScheduledTask, t.Task.Value);
                break;
            case DisableStartupEntry e:
                w.SeedStartup(e.Entry.Value, EnabledState.Enabled);
                if (isMicrosoft) w.MarkMicrosoft(OperationKind.DisableStartupEntry, e.Entry.Value);
                break;
            case RemoveAppPackage p:
                w.SeedPackage(p.Package.Value, "1.0.0.0");
                if (isMicrosoft) w.MarkMicrosoft(OperationKind.RemoveAppPackage, p.Package.Value);
                break;
            case CleanRegenerableLocation c:
                w.SeedLocation(c.Location, 65_536);
                if (isMicrosoft) w.MarkMicrosoft(OperationKind.CleanRegenerableLocation, Enum.GetName(c.Location)!);
                break;
            case SetPowerSetting pw:
                w.SeedPower(pw.Setting, pw.Source, pw.Value == 0 ? 1u : pw.Value + 60);
                if (isMicrosoft) w.MarkMicrosoft(OperationKind.SetPowerSetting, OperationInfo.TargetOf(pw));
                break;
        }
    }
}

public sealed class AllSevenAdapterOpsAndProbesTests : IDisposable
{
    private readonly string _tempDir = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), "revifox-m6-ops-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void All_five_allowlisted_registry_settings_are_mapped_and_safe_against_SecurityDenyList()
    {
        Assert.Equal(EngineSettings.RegistrySettingKeys.Count, RegistrySettingMap.MappedKeys.Count);
        foreach (var key in EngineSettings.RegistrySettingKeys)
        {
            Assert.True(RegistrySettingMap.TryResolve(new EngineTargetId(key), out var desc));
            Assert.NotNull(desc);
            Assert.False(SecurityDenyList.IsProtected(desc!.SubKey));
            Assert.False(SecurityDenyList.IsProtected(desc.ValueName));
        }
    }

    [Fact]
    public void WindowsRegenerableCleanStore_cleans_regular_files_and_refuses_junction_to_external_directory()
    {
        var cleanRoot = Directory.CreateDirectory(Path.Combine(_tempDir, "clean-root")).FullName;
        var outsideDir = Directory.CreateDirectory(Path.Combine(_tempDir, "outside-secret")).FullName;
        var regularFile = Path.Combine(cleanRoot, "junk.tmp");
        var secretFile = Path.Combine(outsideDir, "keep-me.txt");
        File.WriteAllText(regularFile, "temporary junk bytes");
        File.WriteAllText(secretFile, "must never be deleted");

        // Plant a directory junction inside cleanRoot pointing outside (simulates T5 System32 redirect).
        var junction = Path.Combine(cleanRoot, "redirect-link");
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("/c");
        psi.ArgumentList.Add("mklink");
        psi.ArgumentList.Add("/J");
        psi.ArgumentList.Add(junction);
        psi.ArgumentList.Add(outsideDir);
        using (var proc = Process.Start(psi)!) { proc.WaitForExit(10_000); Assert.Equal(0, proc.ExitCode); }

        var cleanStore = new WindowsRegenerableCleanStore(_ => cleanRoot, wuPendingCheck: () => false);
        Assert.True(cleanStore.IsAvailable(RegenerableLocation.TempSystem, out _));
        Assert.True(cleanStore.MeasureBytes(RegenerableLocation.TempSystem) > 0);

        var res = cleanStore.Clean(RegenerableLocation.TempSystem);
        Assert.True(res.Succeeded);
        Assert.Equal(1, res.FilesDeleted);
        Assert.True(res.ReparsePointsSkipped >= 1);
        Assert.False(File.Exists(regularFile));
        Assert.True(File.Exists(secretFile)); // external junction target completely untouched!
    }

    [Fact]
    public void WindowsRegenerableCleanStore_skips_WuDownloadCache_when_Windows_Update_is_pending()
    {
        var dir = Directory.CreateDirectory(Path.Combine(_tempDir, "wu-cache")).FullName;
        File.WriteAllText(Path.Combine(dir, "cab.bin"), "data");
        var store = new WindowsRegenerableCleanStore(_ => dir, wuPendingCheck: () => true);
        Assert.False(store.IsAvailable(RegenerableLocation.WuDownloadCache, out var reason));
        Assert.Contains("pending", reason!, StringComparison.OrdinalIgnoreCase);
        Assert.False(store.Clean(RegenerableLocation.WuDownloadCache).Succeeded);
        Assert.True(File.Exists(Path.Combine(dir, "cab.bin")));
    }

    [Fact]
    public void WindowsRegenerableCleanStore_ThumbnailCache_deletes_only_allowed_thumbcache_files_and_preserves_unrelated_files()
    {
        var explorerDir = Directory.CreateDirectory(Path.Combine(_tempDir, "explorer-mock")).FullName;
        var nestedDir = Directory.CreateDirectory(Path.Combine(explorerDir, "ThumbCacheToDelete")).FullName;

        // Explicitly allowed top-level thumbnail cache files
        var allowed1 = Path.Combine(explorerDir, "thumbcache_32.db");
        var allowed2 = Path.Combine(explorerDir, "thumbcache_256.db");
        var allowed3 = Path.Combine(explorerDir, "thumbcache_idx.db");
        File.WriteAllBytes(allowed1, new byte[1000]);
        File.WriteAllBytes(allowed2, new byte[2000]);
        File.WriteAllBytes(allowed3, new byte[500]);

        // Unrelated files & nested files that MUST survive
        var iconCache = Path.Combine(explorerDir, "iconcache_32.db");
        var notes = Path.Combine(explorerDir, "notes.txt");
        var desktopIni = Path.Combine(explorerDir, "desktop.ini");
        var backup = Path.Combine(explorerDir, "thumbcache_32.db.bak");
        var otherDb = Path.Combine(explorerDir, "custom.db");
        var nestedThumb = Path.Combine(nestedDir, "thumbcache_96.db");
        var nestedKeep = Path.Combine(nestedDir, "keep.txt");
        File.WriteAllText(iconCache, "icon-cache");
        File.WriteAllText(notes, "user-notes");
        File.WriteAllText(desktopIni, "[.ShellClassInfo]");
        File.WriteAllText(backup, "backup-file");
        File.WriteAllText(otherDb, "other-db");
        File.WriteAllText(nestedThumb, "nested-thumb-not-top-level");
        File.WriteAllText(nestedKeep, "nested-user-file");

        var store = new WindowsRegenerableCleanStore(
            loc => loc == RegenerableLocation.ThumbnailCache ? explorerDir : null,
            wuPendingCheck: () => false);

        Assert.Equal(3500, store.MeasureBytes(RegenerableLocation.ThumbnailCache));

        var res = store.Clean(RegenerableLocation.ThumbnailCache);
        Assert.True(res.Succeeded);
        Assert.Equal(3, res.FilesDeleted);
        Assert.Equal(3500, res.BytesDeleted);

        // Allowed files removed
        Assert.False(File.Exists(allowed1));
        Assert.False(File.Exists(allowed2));
        Assert.False(File.Exists(allowed3));

        // Unrelated & nested files survived completely untouched
        Assert.Equal("icon-cache", File.ReadAllText(iconCache));
        Assert.Equal("user-notes", File.ReadAllText(notes));
        Assert.Equal("[.ShellClassInfo]", File.ReadAllText(desktopIni));
        Assert.Equal("backup-file", File.ReadAllText(backup));
        Assert.Equal("other-db", File.ReadAllText(otherDb));
        Assert.Equal("nested-thumb-not-top-level", File.ReadAllText(nestedThumb));
        Assert.Equal("nested-user-file", File.ReadAllText(nestedKeep));
    }

    [Fact]
    public void Protected_packages_and_services_are_refused_by_stores()
    {
        Assert.True(WindowsAppPackageStore.IsProtectedPackage("Microsoft.WindowsStore_8wekyb3d8bbwe"));
        Assert.True(WindowsAppPackageStore.IsProtectedPackage("Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"));
        Assert.True(WindowsAppPackageStore.IsProtectedPackage("Microsoft.VCLibs.140.00_8wekyb3d8bbwe"));
        Assert.True(WindowsAppPackageStore.IsProtectedPackage("Microsoft.SecHealthUI_8wekyb3d8bbwe"));
        Assert.False(WindowsAppPackageStore.IsProtectedPackage("Microsoft.BingNews_8wekyb3d8bbwe"));

        var svcStore = new WindowsServiceControlStore();
        Assert.Null(svcStore.Probe("WinDefend"));
        Assert.Null(svcStore.OpenForWrite("WinDefend", out _));
        Assert.Null(svcStore.Probe("mpssvc"));
        Assert.Null(svcStore.Probe("wuauserv"));
    }

    [Fact]
    public void StartupApproved_binary_codec_roundtrips_enabled_and_disabled_and_fails_closed_on_unknown_byte()
    {
        var enabledBytes = WindowsStartupEntryStore.BuildApprovalBytes(EnabledState.Enabled);
        var disabledBytes = WindowsStartupEntryStore.BuildApprovalBytes(EnabledState.Disabled);
        Assert.Equal(12, enabledBytes.Length);
        Assert.Equal(12, disabledBytes.Length);
        Assert.Equal(EnabledState.Enabled, WindowsStartupEntryStore.ParseApprovalBytes(enabledBytes));
        Assert.Equal(EnabledState.Disabled, WindowsStartupEntryStore.ParseApprovalBytes(disabledBytes));
        Assert.Equal(EnabledState.Enabled, WindowsStartupEntryStore.ParseApprovalBytes(null));
        Assert.Null(WindowsStartupEntryStore.ParseApprovalBytes([0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    }

    [Fact]
    public void WindowsDependencyProbe_fails_closed_to_Unknown_when_sources_are_unreadable()
    {
        var deniedReg = new DeniedRegistry();
        var probe = new WindowsDependencyProbe(deniedReg, () => ReaderResult<PowerState>.NotAvailable());
        Assert.Equal(DependencyPresence.Unknown, probe.Probe(DependencyCheck.PrintersInstalled));
        Assert.Equal(DependencyPresence.Unknown, probe.Probe(DependencyCheck.BluetoothAdapter));
        Assert.Equal(DependencyPresence.Unknown, probe.Probe(DependencyCheck.SearchDependents));
        Assert.Equal(DependencyPresence.Unknown, probe.Probe(DependencyCheck.BatteryPresent));
    }

    private sealed class DeniedRegistry : IRegistryReader
    {
        public ReaderResult<string?> ReadString(RegistryHive h, RegistryView v, string s, string n) => ReaderResult<string?>.Denied();
        public ReaderResult<long?> ReadNumber(RegistryHive h, RegistryView v, string s, string n) => ReaderResult<long?>.Denied();
        public ReaderResult<byte[]?> ReadBytes(RegistryHive h, RegistryView v, string s, string n) => ReaderResult<byte[]?>.Denied();
        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive h, RegistryView v, string s) => ReaderResult<IReadOnlyList<string>>.Denied([]);
        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive h, RegistryView v, string s) => ReaderResult<IReadOnlyList<string>>.Denied([]);
    }
}

public sealed class RestorePointCoordinatorTests
{
    private sealed class ThrowingBackend(bool onQuery) : IRestorePointBackend
    {
        public RestorePointStatus QueryStatus(long totalBytes) => onQuery ? throw new InvalidOperationException("rpc") : new(SystemProtectionState.Enabled, false, 0, 0, "");
        public bool TryEnableSystemProtection(out string error) { error = ""; return true; }
        public (bool Succeeded, bool Hit24HourLimit, long SequenceNumber, string Error) CreateRestorePoint(string description) => throw new UnauthorizedAccessException("status 5");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_throwing_backend_never_aborts_a_batch_and_asks_for_the_no_restore_point_flow(bool onQuery)
    {
        var decision = new RestorePointCoordinator(new ThrowingBackend(onQuery)).PrepareForBatch("Revifox batch", new PreflightResult(true, true, true, true, []), 500L * 1024 * 1024 * 1024);
        Assert.Equal(RestorePointOutcome.ContinuedJournalOnlyFailed, decision.Outcome);
        Assert.False(decision.RestorePointCreated);
        Assert.True(decision.RequiresNoRestorePointFlow);
    }

    private sealed class FakeRestorePointBackend : IRestorePointBackend
    {
        public SystemProtectionState State { get; set; } = SystemProtectionState.Enabled;
        public bool Within24Hours { get; set; }
        public bool EnableSucceeds { get; set; } = true;
        public bool CreateSucceeds { get; set; } = true;
        public bool CreateHits24HourLimit { get; set; }
        public long NextSeq { get; set; } = 42;
        public int CreateCalls { get; private set; }
        public int EnableCalls { get; private set; }

        public RestorePointStatus QueryStatus(long totalBytes) =>
            new(State, Within24Hours, (long)(totalBytes * 0.03), (long)(totalBytes * 0.05), State == SystemProtectionState.Unavailable ? "no VSS" : "");

        public bool TryEnableSystemProtection(out string error)
        {
            EnableCalls++;
            error = EnableSucceeds ? "" : "denied";
            if (EnableSucceeds) State = SystemProtectionState.Enabled;
            return EnableSucceeds;
        }

        public (bool Succeeded, bool Hit24HourLimit, long SequenceNumber, string Error) CreateRestorePoint(string description)
        {
            CreateCalls++;
            if (CreateHits24HourLimit) return (false, true, 0, "24h limit");
            return CreateSucceeds ? (true, false, NextSeq, "") : (false, false, 0, "api error");
        }
    }

    private static readonly PreflightResult SpaceOk = new(true, true, true, true, []);
    private static readonly PreflightResult SpaceShortForRp = new(true, false, true, true, ["short"]);
    private const long Drive500GiB = 500L * 1024 * 1024 * 1024;

    [Fact]
    public void Creates_restore_point_when_System_Protection_is_on_and_never_promises_full_recovery()
    {
        var backend = new FakeRestorePointBackend();
        var decision = new RestorePointCoordinator(backend).PrepareForBatch("Revifox batch", SpaceOk, Drive500GiB);

        Assert.Equal(RestorePointOutcome.Created, decision.Outcome);
        Assert.True(decision.RestorePointCreated);
        Assert.Equal(42, decision.SequenceNumber);
        Assert.False(decision.RequiresNoRestorePointFlow);
        Assert.Contains("does not guarantee full recovery", decision.Explanation, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void System_Protection_off_discloses_disk_cost_and_waits_for_consent_before_enabling()
    {
        var backend = new FakeRestorePointBackend { State = SystemProtectionState.Disabled };
        var coord = new RestorePointCoordinator(backend);

        var needsConsent = coord.PrepareForBatch("Revifox batch", SpaceOk, Drive500GiB, userApprovedEnablingProtection: false);
        Assert.Equal(RestorePointOutcome.SkippedSystemProtectionOffNeedsConsent, needsConsent.Outcome);
        Assert.False(needsConsent.RestorePointCreated);
        Assert.True(needsConsent.RequiresNoRestorePointFlow);
        Assert.Contains("3-5%", needsConsent.DiskCostDisclosure, StringComparison.Ordinal);
        Assert.Equal(0, backend.CreateCalls);

        var enabled = coord.PrepareForBatch("Revifox batch", SpaceOk, Drive500GiB, userApprovedEnablingProtection: true);
        Assert.Equal(RestorePointOutcome.Created, enabled.Outcome);
        Assert.True(enabled.RestorePointCreated);
    }

    [Fact]
    public void Twenty_four_hour_limit_and_low_space_fall_back_to_journal_only_no_restore_point_flow()
    {
        var limit = new RestorePointCoordinator(new FakeRestorePointBackend { CreateHits24HourLimit = true })
            .PrepareForBatch("b1", SpaceOk, Drive500GiB);
        Assert.Equal(RestorePointOutcome.ContinuedJournalOnly24HourLimit, limit.Outcome);
        Assert.True(limit.RequiresNoRestorePointFlow);

        var shortSpace = new RestorePointCoordinator(new FakeRestorePointBackend())
            .PrepareForBatch("b2", SpaceShortForRp, Drive500GiB);
        Assert.Equal(RestorePointOutcome.ContinuedJournalOnlyInsufficientSpace, shortSpace.Outcome);
        Assert.True(shortSpace.RequiresNoRestorePointFlow);
    }

    [Fact]
    public void No_restore_point_flow_allows_Reversible_and_requires_per_item_tick_with_warning_for_PartlyReversible()
    {
        var rev = TestCatalog.LoadTransparencyEntry();
        var partly = rev with { Id = "partly-entry", Reversibility = Reversibility.PartlyReversible };

        var unticked = RestorePointCoordinator.EvaluateNoRestorePointFlow([rev, partly], restorePointCreated: false);
        Assert.True(unticked[0].Allowed);
        Assert.False(unticked[1].Allowed);
        Assert.Equal(RestorePointCoordinator.PartlyReversibleNoRestorePointWarning, unticked[1].Warning);

        var ticked = RestorePointCoordinator.EvaluateNoRestorePointFlow([rev, partly], restorePointCreated: false,
            new HashSet<string>(StringComparer.Ordinal) { partly.Id });
        Assert.True(ticked[0].Allowed);
        Assert.True(ticked[1].Allowed);
        Assert.Equal(RestorePointCoordinator.PartlyReversibleNoRestorePointWarning, ticked[1].Warning);
    }

    [Fact]
    public void Executor_with_RestorePointBatchGate_never_creates_restore_point_in_dry_run_and_enforces_no_restore_point_flow_live()
    {
        var rev = TestCatalog.LoadTransparencyEntry() with
        {
            TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
            Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Enterprise] }],
        };
        var partly = rev with
        {
            Id = "partly-entry",
            Reversibility = Reversibility.PartlyReversible,
            Operations =
            [
                new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 0 },
                new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 1 },
            ],
            Detect = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 0 }],
            Apply = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 0 }],
            Verify = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 0 }],
            Undo = [new SetRegistryValue { Setting = new EngineTargetId("visual-effects.animate-windows"), Value = 1 }],
        };

        var backend = new FakeRestorePointBackend { State = SystemProtectionState.Disabled };
        var gate = new RestorePointBatchGate(new RestorePointCoordinator(backend), Drive500GiB, userApprovedEnablingProtection: false);

        var world = new FakeSystemAdapter();
        world.SeedRegistry("visual-effects.transparency", 1u);
        world.MarkMicrosoft(OperationKind.SetRegistryValue, "visual-effects.transparency");
        world.SeedRegistry("visual-effects.animate-windows", 1u);
        world.MarkMicrosoft(OperationKind.SetRegistryValue, "visual-effects.animate-windows");

        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var executor = new Executor(journal, world, world, TestCatalog.PassingPreflight, restorePoint: gate);

        // 1. Dry-run never attempts restore-point creation or enabling.
        var dry = executor.Execute("rp-dry-1", [rev, partly], new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = true,
            ExplicitOptIn = false,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { rev.Id, partly.Id },
        });
        Assert.True(dry.DryRun);
        Assert.Equal(0, backend.CreateCalls);
        Assert.Equal(0, backend.EnableCalls);
        Assert.Equal(0, world.CallCount(AdapterCall.Apply));

        // 2. Live run with System Protection OFF: Reversible proceeds, PartlyReversible refused unless individually ticked.
        var liveRefusedPartly = executor.Execute("rp-live-1", [rev, partly], new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = false,
            ExplicitOptIn = true,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { rev.Id, partly.Id },
        });
        Assert.False(liveRefusedPartly.DryRun);
        Assert.Equal(EntryDisposition.Executed, liveRefusedPartly.Entries[0].Disposition);
        Assert.Equal(EntryDisposition.Refused, liveRefusedPartly.Entries[1].Disposition);
        Assert.Contains("no restore point", liveRefusedPartly.Entries[1].Reason, StringComparison.OrdinalIgnoreCase);

        // 3. Live run with explicit per-item NoRestorePointApprovedEntryIds allows PartlyReversible.
        var liveApprovedPartly = executor.Execute("rp-live-2", [partly], new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = false,
            ExplicitOptIn = true,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { partly.Id },
            NoRestorePointApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { partly.Id },
        });
        Assert.Equal(EntryDisposition.Executed, liveApprovedPartly.Entries[0].Disposition);
    }

    [Fact]
    public void WindowsEngineFactory_defaults_to_dry_run_and_loads_all_reviewed_catalog_entries()
    {
        var entriesDir = Path.Combine(TestCatalog.RepoRoot(), "catalog", "entries");
        var loaded = WindowsEngineFactory.LoadCatalogEntries(entriesDir);
        Assert.InRange(loaded.Count, 30, 70);

        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var catalog = new Revifox.Engine.Ipc.InMemoryEngineCatalog(loaded);
        Assert.Equal(loaded.Count, catalog.All().Count);

        var handler = WindowsEngineFactory.CreateRequestHandler(
            journal,
            catalog,
            restorePointBackend: new FakeRestorePointBackend { State = SystemProtectionState.Disabled },
            preflight: TestCatalog.PassingPreflight);

        var status = handler.GetStatus(new Revifox.Ipc.Contracts.GetStatusBody());
        Assert.True(status.DryRun);
    }
}
