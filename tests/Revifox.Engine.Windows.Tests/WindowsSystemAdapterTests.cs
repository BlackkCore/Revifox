using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

internal sealed class FakeRegistryHandleStore : IRegistryHandleStore
{
    private readonly Dictionary<string, Dictionary<string, (RegistryValueStatus Status, uint? Value)>> _keys = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (RegistryValueStatus Status, uint? Value)> _policies = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _deniedKeys = new(StringComparer.OrdinalIgnoreCase);
    public Action? BeforeNextWrite { get; set; }
    public bool PolicyReadDenied { get; set; }
    public int WriteCount { get; private set; }
    public int DeleteCount { get; private set; }

    private static string KeyId(RegistryHive hive, string subKey) => $"{hive}\\{subKey.Trim('\\')}";

    public FakeRegistryHandleStore SeedKey(RegistryHive hive, string subKey)
    {
        var id = KeyId(hive, subKey);
        if (!_keys.ContainsKey(id)) _keys[id] = new(StringComparer.OrdinalIgnoreCase);
        return this;
    }

    public FakeRegistryHandleStore SeedDword(RegistryHive hive, string subKey, string valueName, uint value)
    {
        SeedKey(hive, subKey);
        _keys[KeyId(hive, subKey)][valueName] = (RegistryValueStatus.Ok, value);
        return this;
    }

    public FakeRegistryHandleStore SeedUnexpectedKind(RegistryHive hive, string subKey, string valueName)
    {
        SeedKey(hive, subKey);
        _keys[KeyId(hive, subKey)][valueName] = (RegistryValueStatus.UnexpectedKind, null);
        return this;
    }

    public FakeRegistryHandleStore RemoveValue(RegistryHive hive, string subKey, string valueName)
    {
        if (_keys.TryGetValue(KeyId(hive, subKey), out var values)) values.Remove(valueName);
        return this;
    }

    public FakeRegistryHandleStore SetPolicy(RegistryHive hive, string policySubKey, string valueName, uint value = 1)
    {
        _policies[$"{hive}\\{policySubKey.Trim('\\')}\\{valueName}"] = (RegistryValueStatus.Ok, value);
        return this;
    }

    public FakeRegistryHandleStore ClearPolicies()
    {
        _policies.Clear();
        PolicyReadDenied = false;
        return this;
    }

    public FakeRegistryHandleStore DenyKey(RegistryHive hive, string subKey)
    {
        _deniedKeys.Add(KeyId(hive, subKey));
        return this;
    }

    public uint? CurrentDword(RegistryHive hive, string subKey, string valueName) =>
        _keys.TryGetValue(KeyId(hive, subKey), out var values)
        && values.TryGetValue(valueName, out var entry)
        && entry.Status == RegistryValueStatus.Ok
            ? entry.Value
            : null;

    public bool HasValue(RegistryHive hive, string subKey, string valueName) =>
        _keys.TryGetValue(KeyId(hive, subKey), out var values) && values.ContainsKey(valueName);

    public RegistryOpenResult OpenRead(RegistryHive hive, RegistryView view, string subKey) => Open(hive, subKey);
    public RegistryOpenResult OpenWrite(RegistryHive hive, RegistryView view, string subKey) => Open(hive, subKey);

    private RegistryOpenResult Open(RegistryHive hive, string subKey)
    {
        var id = KeyId(hive, subKey);
        if (_deniedKeys.Contains(id)) return new(SourceStatus.AccessDenied, null, "injected access denied");
        if (!_keys.TryGetValue(id, out var values)) return new(SourceStatus.NotAvailable, null, "key absent");
        return new(SourceStatus.Ok, new Handle(this, values));
    }

    public PolicyCheckOutcome CheckPolicy(IReadOnlyList<RegistryPolicyCheck> checks)
    {
        if (PolicyReadDenied) return new(true, "policy:unreadable");
        foreach (var c in checks)
        {
            if (_policies.ContainsKey($"{c.Hive}\\{c.PolicySubKey.Trim('\\')}\\{c.ValueName}"))
                return new(true, "policy:gpo");
        }
        return new(false, "policy:none");
    }

    private sealed class Handle(FakeRegistryHandleStore owner, Dictionary<string, (RegistryValueStatus Status, uint? Value)> values) : IRegistryKeyHandle
    {
        public RegistryDwordRead ReadDword(string valueName) =>
            values.TryGetValue(valueName, out var entry)
                ? new(entry.Status, entry.Value, entry.Status == RegistryValueStatus.UnexpectedKind ? "unexpected kind" : "")
                : new(RegistryValueStatus.Absent);

        public void WriteDword(string valueName, uint value)
        {
            owner.BeforeNextWrite?.Invoke();
            owner.BeforeNextWrite = null;
            values[valueName] = (RegistryValueStatus.Ok, value);
            owner.WriteCount++;
        }

        public void DeleteValue(string valueName)
        {
            values.Remove(valueName);
            owner.DeleteCount++;
        }

        public void Dispose() { }
    }
}

internal sealed class TempEngineDir : IEngineDataDirectory, IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "revifox-winadapter-test-" + Guid.NewGuid().ToString("N"));
    public string GetFilePath(string fileName) { Directory.CreateDirectory(Root); return Path.Combine(Root, fileName); }
    public void Dispose() { try { Directory.Delete(Root, recursive: true); } catch { } }
}

internal static class TestCatalog
{
    public static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "Revifox.sln"))) dir = Path.GetDirectoryName(dir);
        return dir ?? throw new InvalidOperationException("Could not locate repo root.");
    }

    public static CatalogEntry LoadTransparencyEntry()
    {
        var path = Path.Combine(RepoRoot(), "catalog", "entries", "disable-transparency-effects.json");
        var catalog = CatalogJson.Deserialize(File.ReadAllText(path));
        return Assert.Single(catalog.Entries);
    }

    public static PcProfile UnmanagedSandboxPc { get; } =
        new(WindowsEdition.Enterprise, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    public static IPreflight PassingPreflight { get; } =
        new Preflight(new FixedSpace(10L << 30), new FixedBattery(new BatteryStatus(false, 100, true)));

    private sealed class FixedSpace(long bytes) : IFreeSpaceProbe { public long FreeBytes() => bytes; }
    private sealed class FixedBattery(BatteryStatus status) : IBatteryProbe { public BatteryStatus Read() => status; }
}

public sealed class FirstCatalogEntryAndGateTests
{
    private const string SubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize";

    [Fact]
    public void Shipped_transparency_entry_passes_lint_and_is_truthfully_marked_FakeTested()
    {
        var entry = TestCatalog.LoadTransparencyEntry();
        var findings = CatalogLinter.Lint(new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 1,
            Entries = [entry],
        });

        Assert.False(CatalogLinter.HasErrors(findings), string.Join("; ", findings.Select(f => $"{f.Code}: {f.Message}")));
        Assert.Equal("disable-transparency-effects", entry.Id);
        Assert.Equal(Tier.NeedsOk, entry.Tier);
        Assert.Equal(Reversibility.Reversible, entry.Reversibility);
        Assert.Equal(TargetPublisher.Microsoft, entry.TargetPublisher);
        Assert.Equal(("11-24H2", 26100), (Assert.Single(entry.TestedOn).FeatureVersion, entry.TestedOn[0].Build)); // Windows Sandbox, docs/verification/phase2
        // The Sandbox run was Enterprise only: DevPcValidated counts for Enterprise; every other edition (and an unknown one) reads FakeTested.
        Assert.Equal(ValidationStatus.DevPcValidated, ExecutionGate.StatusFor(entry, "11-24H2", WindowsEdition.Enterprise));
        foreach (var other in new WindowsEdition?[] { WindowsEdition.Home, WindowsEdition.Pro, WindowsEdition.Education, null })
            Assert.Equal(ValidationStatus.FakeTested, ExecutionGate.StatusFor(entry, "11-24H2", other));
        Assert.Equal(ValidationStatus.FakeTested, ExecutionGate.StatusFor(entry, "11-25H2", WindowsEdition.Enterprise));
        Assert.Equal(ValidationStatus.FakeTested, ExecutionGate.StatusFor(entry, "11-26H2", WindowsEdition.Enterprise));
        Assert.Contains(WindowsEdition.Enterprise, entry.Compatibility.Editions);
    }

    [Fact]
    public void Existing_validation_gate_blocks_real_apply_of_FakeTested_entry_while_allowing_dry_run_preview()
    {
        var entry = TestCatalog.LoadTransparencyEntry();
        var store = new FakeRegistryHandleStore().SeedDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency", 1);
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var executor = new Executor(journal, adapter, adapter, TestCatalog.PassingPreflight);

        // Dry-run succeeds and previews the exact original and target values without writing.
        var dry = executor.Execute("b-dry", [entry], new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = true,
            ExplicitOptIn = false,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { entry.Id },
        });
        Assert.True(dry.DryRun);
        Assert.Equal(EntryDisposition.Planned, Assert.Single(dry.Entries).Disposition);
        Assert.Equal("dword:1", dry.Entries[0].Changes[0].Current);
        Assert.Equal("dword:0", dry.Entries[0].Changes[0].Target);
        Assert.Equal(0, store.WriteCount);

        // Real run with explicit opt-in is STILL blocked by ExecutionGate for a fix that cannot be fully undone: FakeTested < DevPcValidated.
        var strict = entry with { Reversibility = Reversibility.PartlyReversible, Tier = Tier.NeedsOk };
        var real = executor.Execute("b-real", [strict], new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = false,
            ExplicitOptIn = true,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { entry.Id },
        });
        Assert.False(real.DryRun);
        var report = Assert.Single(real.Entries);
        Assert.Equal(EntryDisposition.Refused, report.Disposition);
        Assert.Contains("FakeTested", report.Reason, StringComparison.Ordinal);
        Assert.Contains("DevPcValidated", report.Reason, StringComparison.Ordinal);
        Assert.Equal(0, store.WriteCount);

        // The shipped, reversible entry has no record for this Windows: it is open, but not without accepting the warning.
        var unaccepted = Assert.Single(executor.Execute("b-real-2", [entry], new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = false,
            ExplicitOptIn = true,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { entry.Id },
        }).Entries);
        Assert.Equal(EntryDisposition.Skipped, unaccepted.Disposition);
        Assert.Contains("Not tested on your Windows version or edition", unaccepted.Reason, StringComparison.Ordinal);
        Assert.Equal(0, store.WriteCount);
        Assert.Equal(1u, store.CurrentDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency"));
    }

    [Fact]
    public void Fake_adapter_roundtrip_apply_verify_undo_verify_passes_for_transparency_entry()
    {
        // Promotes a test-only in-memory clone to DevPcValidated to verify the full apply -> verify -> undo -> verify lifecycle
        // against FakeRegistryHandleStore (zero real Windows registry writes).
        var entry = TestCatalog.LoadTransparencyEntry() with
        {
            TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
            Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Enterprise] }],
        };
        var store = new FakeRegistryHandleStore().SeedDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency", 1);
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var executor = new Executor(journal, adapter, adapter, TestCatalog.PassingPreflight);
        var undo = new UndoService(journal, adapter, targets: adapter);

        var applied = executor.Execute("b-apply", [entry], new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = false,
            ExplicitOptIn = true,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { entry.Id },
        });

        Assert.False(applied.Halted);
        Assert.Equal(EntryDisposition.Executed, applied.Entries[0].Disposition);
        var change = Assert.Single(applied.Entries[0].Changes);
        Assert.Equal(ChangeState.Verified, change.State);
        Assert.Equal("dword:1", change.Current);
        Assert.Equal("dword:0", change.Target);
        Assert.Equal(0u, store.CurrentDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency"));

        var undone = undo.Undo(change.ChangeId!, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Restore, undone.Verdict);
        Assert.True(undone.WorldChanged);
        Assert.Equal(ChangeState.Reverted, undone.State);
        Assert.Equal(1u, store.CurrentDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency"));
        Assert.True(journal.Recheck().Ok);
    }

    [Fact]
    public void Absent_original_value_is_deleted_on_undo_rather_than_writing_catalog_hint()
    {
        var entry = TestCatalog.LoadTransparencyEntry() with
        {
            TestedOn = [new TestedBuild { FeatureVersion = "11-26H2", Build = 26300 }],
            Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.DevPcValidated, Editions = [WindowsEdition.Enterprise] }],
        };
        var store = new FakeRegistryHandleStore().SeedKey(RegistryHive.CurrentUser, SubKey);
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var executor = new Executor(journal, adapter, adapter, TestCatalog.PassingPreflight);
        var undo = new UndoService(journal, adapter, targets: adapter);

        var applied = executor.Execute("b-absent", [entry], new ExecutionOptions
        {
            FeatureVersion = "11-26H2",
            Pc = TestCatalog.UnmanagedSandboxPc,
            DryRun = false,
            ExplicitOptIn = true,
            ApprovedEntryIds = new HashSet<string>(StringComparer.Ordinal) { entry.Id },
        });
        var changeId = applied.Entries[0].Changes[0].ChangeId!;
        Assert.Equal("absent", applied.Entries[0].Changes[0].Current);
        Assert.Equal(0u, store.CurrentDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency"));

        var undone = undo.Undo(changeId, UndoOptions.Live with { CatalogUndoHint = entry.Undo![0] });
        Assert.Equal(UndoVerdict.Restore, undone.Verdict);
        Assert.False(store.HasValue(RegistryHive.CurrentUser, SubKey, "EnableTransparency"));
        Assert.Equal(1, store.DeleteCount);
        Assert.NotNull(undone.IgnoredCatalogHint);
    }
}

public sealed class WindowsSystemAdapterSecurityTests
{
    private const string SubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize";

    [Fact]
    public void Every_mapped_registry_setting_is_allowlisted_and_never_matches_SecurityDenyList()
    {
        Assert.NotEmpty(RegistrySettingMap.MappedKeys);
        foreach (var key in RegistrySettingMap.MappedKeys)
        {
            Assert.True(RegistrySettingMap.TryResolve(new EngineTargetId(key), out var desc));
            Assert.NotNull(desc);
            Assert.Contains(key, EngineSettings.RegistrySettingKeys);
            Assert.False(SecurityDenyList.IsProtected(desc!.SettingKey));
            Assert.False(SecurityDenyList.IsProtected(desc.SubKey));
            Assert.False(SecurityDenyList.IsProtected(desc.ValueName));
        }
    }

    [Fact]
    public void Publisher_is_Microsoft_by_enumeration_so_a_Safe_tier_entry_targeting_it_is_refused()
    {
        var store = new FakeRegistryHandleStore().SeedDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency", 1);
        var adapter = new WindowsSystemAdapter(store);
        var found = adapter.Find(OperationKind.SetRegistryValue, RegistrySettingMap.TransparencyKey);
        Assert.NotNull(found);
        Assert.True(found!.PublisherIsMicrosoft);
        Assert.False(found.PolicyControlled);

        var forgedSafe = TestCatalog.LoadTransparencyEntry() with
        {
            Tier = Tier.Safe,
            TargetPublisher = TargetPublisher.ThirdParty,
        };
        using var dir = new TempEngineDir();
        using var journal = ChangeJournal.Open(dir);
        var report = new Executor(journal, adapter, adapter, TestCatalog.PassingPreflight)
            .Execute("b-forged", [forgedSafe], new ExecutionOptions { FeatureVersion = "11-26H2", Pc = TestCatalog.UnmanagedSandboxPc });
        Assert.Equal(EntryDisposition.Refused, report.Entries[0].Disposition);
        Assert.Contains("Microsoft", report.Entries[0].Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Policy_controlled_or_unreadable_policy_fails_closed_at_enumeration_and_mutation_boundary()
    {
        var op = new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.TransparencyKey), Value = 0 };
        var store = new FakeRegistryHandleStore().SeedDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency", 1);
        var adapter = new WindowsSystemAdapter(store);

        var before = adapter.Detect(op);
        Assert.Equal("policy:none", before.Fingerprint);

        // Policy appears before Apply -> PreconditionFailed, zero writes.
        store.SetPolicy(RegistryHive.LocalMachine, @"Microsoft\Windows\Personalization", "EnableTransparency", 1);
        Assert.True(adapter.Find(OperationKind.SetRegistryValue, RegistrySettingMap.TransparencyKey)!.PolicyControlled);
        var blocked = adapter.Apply(op, MutationPrecondition.Expecting(before));
        Assert.Equal(AdapterOutcome.PreconditionFailed, blocked.Outcome);
        Assert.Equal(0, store.WriteCount);

        // Unreadable policy key also fails closed.
        store.ClearPolicies().PolicyReadDenied = true;
        Assert.True(adapter.Find(OperationKind.SetRegistryValue, RegistrySettingMap.TransparencyKey)!.PolicyControlled);
        var unreadable = adapter.Apply(op, MutationPrecondition.Expecting(before));
        Assert.Equal(AdapterOutcome.PreconditionFailed, unreadable.Outcome);
        Assert.Equal(0, store.WriteCount);
    }

    [Fact]
    public void Intervening_value_change_between_detect_and_apply_returns_PreconditionFailed_without_writing()
    {
        var op = new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.TransparencyKey), Value = 0 };
        var store = new FakeRegistryHandleStore().SeedDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency", 1);
        var adapter = new WindowsSystemAdapter(store);
        var detected = adapter.Detect(op);

        // Intervening change occurs before Apply.
        store.SeedDword(RegistryHive.CurrentUser, SubKey, "EnableTransparency", 0);
        var result = adapter.Apply(op, MutationPrecondition.Expecting(detected));
        Assert.Equal(AdapterOutcome.PreconditionFailed, result.Outcome);
        Assert.Equal("dword:0", result.Observed?.Value);
        Assert.Equal(0, store.WriteCount);
    }

    [Fact]
    public void Unexpected_registry_value_kind_fails_closed_without_modifying_value()
    {
        var op = new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.TransparencyKey), Value = 0 };
        var store = new FakeRegistryHandleStore().SeedUnexpectedKind(RegistryHive.CurrentUser, SubKey, "EnableTransparency");
        var adapter = new WindowsSystemAdapter(store);

        Assert.Throws<InvalidOperationException>(() => adapter.Detect(op));
        var snap = new StateSnapshot(OperationKind.SetRegistryValue, RegistrySettingMap.TransparencyKey, "dword:1", "policy:none");
        var apply = adapter.Apply(op, MutationPrecondition.Expecting(snap));
        Assert.Equal(AdapterOutcome.Failed, apply.Outcome);
        Assert.Equal(0, store.WriteCount);
    }

    [Fact]
    public void Protected_or_missing_targets_across_all_operation_kinds_are_not_enumerated_and_fail_closed()
    {
        var adapter = new WindowsSystemAdapter(new FakeRegistryHandleStore());
        Assert.Null(adapter.Find(OperationKind.SetServiceStartType, "WinDefend"));
        Assert.Null(adapter.Find(OperationKind.DisableScheduledTask, "nonexistent-task-id"));
        Assert.Null(adapter.Find(OperationKind.DisableStartupEntry, "nonexistent-startup-id"));
        Assert.Null(adapter.Find(OperationKind.RemoveAppPackage, "Microsoft.WindowsStore_8wekyb3d8bbwe"));

        var svc = new SetServiceStartType { Service = new EngineTargetId("WinDefend"), StartType = ServiceStartType.Disabled };
        var snap = new StateSnapshot(OperationKind.SetServiceStartType, "WinDefend", "start:Automatic");
        Assert.Equal(AdapterOutcome.Failed, adapter.Apply(svc, MutationPrecondition.Expecting(snap)).Outcome);
        Assert.Equal(AdapterOutcome.Failed, adapter.Undo(svc, snap, MutationPrecondition.Expecting(snap)).Outcome);
    }

    [Fact]
    public void FeatureVersion_and_battery_probe_fail_closed_on_missing_or_unreadable_values()
    {
        Assert.Equal("11-26H2", WindowsPcEnvironment.DeriveFeatureVersion(new OsInfo(26300, 9457, "26H2", "Enterprise", "X64", 10, false, false)));
        Assert.Equal("10-22H2", WindowsPcEnvironment.DeriveFeatureVersion(new OsInfo(19045, 1, "22H2", "Professional", "X64", 10, false, false)));
        Assert.Equal("", WindowsPcEnvironment.DeriveFeatureVersion(new OsInfo(26300, 0, "", "Enterprise", "X64", 10, false, false)));

        var failedBattery = new WindowsBatteryProbe(() => ReaderResult<PowerState>.NotAvailable()).Read();
        Assert.True(failedBattery.HasBattery);
        Assert.False(failedBattery.OnCharger);
        Assert.Equal(0, failedBattery.Percent);

        var desktop = new WindowsBatteryProbe(() => ReaderResult<PowerState>.Ok(new PowerState(OnAc: true, BatteryPercent: null, BatterySaver: false, PowerMode: "Balanced"))).Read();
        Assert.False(desktop.HasBattery);
        Assert.True(desktop.OnCharger);
    }

    [Fact]
    [Trait("Category", "DevPc")]
    public void DevPc_read_only_detect_reads_transparency_setting_without_modifying_anything()
    {
        var adapter = new WindowsSystemAdapter();
        var found = adapter.Find(OperationKind.SetRegistryValue, RegistrySettingMap.TransparencyKey);
        Assert.NotNull(found);
        Assert.True(found!.PublisherIsMicrosoft);
        var snap = adapter.Detect(new SetRegistryValue { Setting = new EngineTargetId(RegistrySettingMap.TransparencyKey), Value = 0 });
        Assert.Equal(OperationKind.SetRegistryValue, snap.Kind);
        Assert.Equal(RegistrySettingMap.TransparencyKey, snap.Target);
        Assert.True(snap.Value is "absent" or "dword:0" or "dword:1", $"unexpected value: {snap.Value}");
    }
}
