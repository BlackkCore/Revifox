using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Revifox.SandboxTest;
using Revifox.Windows;

namespace Revifox.SandboxTest.Tests;

internal sealed class FakeSandboxRegistry : IRegistryReader
{
    public long? ContainerType { get; set; }
    public bool HasCExecSvc { get; set; }

    public ReaderResult<string?> ReadString(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        ReaderResult<string?>.NotAvailable();

    public ReaderResult<long?> ReadNumber(RegistryHive hive, RegistryView view, string subKey, string valueName)
    {
        if (hive == RegistryHive.LocalMachine
            && string.Equals(subKey, @"SYSTEM\CurrentControlSet\Control", StringComparison.OrdinalIgnoreCase)
            && string.Equals(valueName, "ContainerType", StringComparison.OrdinalIgnoreCase)
            && ContainerType is { } v)
            return ReaderResult<long?>.Ok(v);
        return ReaderResult<long?>.NotAvailable();
    }

    public ReaderResult<byte[]?> ReadBytes(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        ReaderResult<byte[]?>.NotAvailable();

    public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive hive, RegistryView view, string subKey) =>
        ReaderResult<IReadOnlyList<string>>.NotAvailable([]);

    public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive hive, RegistryView view, string subKey)
    {
        if (hive == RegistryHive.LocalMachine
            && string.Equals(subKey, @"SYSTEM\CurrentControlSet\Services\cexecsvc", StringComparison.OrdinalIgnoreCase)
            && HasCExecSvc)
            return ReaderResult<IReadOnlyList<string>>.Ok(["ImagePath"]);
        return ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    }
}

internal sealed class InMemoryHandleStore : IRegistryHandleStore
{
    private const string SubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    private readonly Dictionary<string, uint?> _values = new(StringComparer.OrdinalIgnoreCase);
    public bool IgnoreWrites { get; set; }
    public bool CorruptUndoWrite { get; set; }
    public bool FailVerifyRead { get; set; }
    public bool PolicyControlled { get; set; }
    public int WriteCalls { get; private set; }
    public int DeleteCalls { get; private set; }

    public InMemoryHandleStore Seed(uint? value)
    {
        if (value is { } v) _values["EnableTransparency"] = v;
        else _values.Remove("EnableTransparency");
        return this;
    }

    public uint? Current => _values.TryGetValue("EnableTransparency", out var v) ? v : null;

    public RegistryOpenResult OpenRead(RegistryHive hive, RegistryView view, string subKey) =>
        string.Equals(subKey, SubKey, StringComparison.OrdinalIgnoreCase)
            ? new(SourceStatus.Ok, new Handle(this, readOnly: true))
            : new(SourceStatus.NotAvailable);

    public RegistryOpenResult OpenWrite(RegistryHive hive, RegistryView view, string subKey) =>
        string.Equals(subKey, SubKey, StringComparison.OrdinalIgnoreCase)
            ? new(SourceStatus.Ok, new Handle(this, readOnly: false))
            : new(SourceStatus.NotAvailable);

    public PolicyCheckOutcome CheckPolicy(IReadOnlyList<RegistryPolicyCheck> checks) =>
        PolicyControlled ? new(true, "policy:gpo") : new(false, "policy:none");

    private sealed class Handle(InMemoryHandleStore owner, bool readOnly) : IRegistryKeyHandle
    {
        public RegistryDwordRead ReadDword(string valueName)
        {
            if (readOnly && owner.FailVerifyRead && owner.WriteCalls > 0)
                return new(RegistryValueStatus.Ok, 1u); // simulates value not taking effect on verify
            return owner._values.TryGetValue(valueName, out var v) && v is { } val
                ? new(RegistryValueStatus.Ok, val)
                : new(RegistryValueStatus.Absent);
        }

        public void WriteDword(string valueName, uint value)
        {
            owner.WriteCalls++;
            if (owner.IgnoreWrites) return;
            if (owner.CorruptUndoWrite && owner.WriteCalls >= 2)
            {
                owner._values[valueName] = value == 0 ? 1u : 0u; // writes wrong value on undo
                return;
            }
            owner._values[valueName] = value;
        }

        public void DeleteValue(string valueName)
        {
            owner.DeleteCalls++;
            if (owner.IgnoreWrites) return;
            owner._values.Remove(valueName);
        }

        public void Dispose() { }
    }
}

internal sealed class TempDir : IEngineDataDirectory, IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "revifox-sandboxval-test-" + Guid.NewGuid().ToString("N"));
    public string GetFilePath(string fileName) { Directory.CreateDirectory(Root); return Path.Combine(Root, fileName); }
    public void Dispose() { try { Directory.Delete(Root, recursive: true); } catch { } }
}

internal static class Fx
{
    public static PcProfile SandboxPc { get; } =
        new(WindowsEdition.Enterprise, CpuArchitecture.X64, new ManagedPcAssessment(ManagedPcState.Unmanaged, []));

    public static IPreflight OkPreflight { get; } =
        new Preflight(new Space(10L << 30), new Batt(new BatteryStatus(false, 100, true)));

    private static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "Revifox.sln"))) dir = Path.GetDirectoryName(dir);
        return dir!;
    }

    public static CatalogEntry ShippedEntry()
    {
        var path = Path.Combine(RepoRoot(), "catalog", "entries", "disable-transparency-effects.json");
        return Assert.Single(CatalogJson.Deserialize(File.ReadAllText(path)).Entries);
    }

    public static CatalogEntry LabFixture24H2Entry()
    {
        var path = Path.Combine(RepoRoot(), "tools", "sandbox-test", "fixtures", "disable-transparency-effects.sandbox-lab.json");
        return Assert.Single(CatalogJson.Deserialize(File.ReadAllText(path)).Entries);
    }

    private sealed class Space(long bytes) : IFreeSpaceProbe { public long FreeBytes() => bytes; }
    private sealed class Batt(BatteryStatus status) : IBatteryProbe { public BatteryStatus Read() => status; }
}

public sealed class SandboxBoundaryGuardTests
{
    [Fact]
    public void Passes_only_when_all_four_sandbox_signals_hold()
    {
        var reg = new FakeSandboxRegistry { ContainerType = 4, HasCExecSvc = true };
        var ok = SandboxBoundaryGuard.Evaluate(() => @"SANDBOX-HOST\WDAGUtilityAccount", reg, @"C:\RevifoxSandboxTest\");
        Assert.True(ok.IsInsideWindowsSandbox);
        Assert.Empty(ok.FailedChecks);
    }

    [Theory]
    [InlineData(@"HOSTPC\Alice", 4L, true, @"C:\RevifoxSandboxTest\")]
    [InlineData(@"SANDBOX\WDAGUtilityAccount", null, true, @"C:\RevifoxSandboxTest\")]
    [InlineData(@"SANDBOX\WDAGUtilityAccount", 0L, true, @"C:\RevifoxSandboxTest\")]
    [InlineData(@"SANDBOX\WDAGUtilityAccount", 4L, false, @"C:\RevifoxSandboxTest\")]
    [InlineData(@"SANDBOX\WDAGUtilityAccount", 4L, true, @"C:\Temp\other\")]
    public void Refuses_whenever_any_single_boundary_signal_is_missing(string user, long? containerType, bool hasCExec, string dir)
    {
        var reg = new FakeSandboxRegistry { ContainerType = containerType, HasCExecSvc = hasCExec };
        var result = SandboxBoundaryGuard.Evaluate(() => user, reg, dir);
        Assert.False(result.IsInsideWindowsSandbox);
        Assert.NotEmpty(result.FailedChecks);
    }

    [Fact]
    public void Refuses_on_the_real_host_environment()
    {
        var result = SandboxBoundaryGuard.Evaluate();
        Assert.False(result.IsInsideWindowsSandbox);
        Assert.False(result.TokenAccountIsWdag);
        Assert.False(result.ContainerTypePresent);
        Assert.False(result.CExecSvcPresent);
        Assert.False(result.SandboxMountPathMatch);
    }
}

public sealed class SandboxSingleEntryValidationTests
{
    [Fact]
    public void Lab_fixture_supports_24H2_in_sandbox_only_while_normal_catalog_keeps_26H2_FakeTested()
    {
        var normal = Fx.ShippedEntry();
        Assert.Equal(["11-24H2", "11-25H2", "11-26H2"], normal.Compatibility.FeatureVersions);
        // Phase 2: validated by a real Sandbox run on Enterprise 24H2 only; every other edition and build stays below the gate.
        Assert.Equal(ValidationStatus.DevPcValidated, ExecutionGate.StatusFor(normal, "11-24H2", WindowsEdition.Enterprise));
        Assert.Equal(ValidationStatus.FakeTested, ExecutionGate.StatusFor(normal, "11-24H2", WindowsEdition.Pro));
        Assert.Equal(("11-24H2", 26100), (Assert.Single(normal.TestedOn).FeatureVersion, normal.TestedOn[0].Build));
        // 11-26H2 remains strictly FakeTested pending real 26H2 evidence.
        Assert.Equal(ValidationStatus.FakeTested, ExecutionGate.StatusFor(normal, "11-26H2", WindowsEdition.Enterprise));
        Assert.False(ExecutionGate.Evaluate(normal, "11-26H2", WindowsEdition.Enterprise, explicitOptIn: true).MayLeaveDryRun);

        var lab = Fx.LabFixture24H2Entry();
        var lint = CatalogLinter.Lint(new Revifox.Catalog.Catalog
        {
            SchemaVersion = CatalogSchema.CurrentVersion,
            MinEngineVersion = "1.0.0",
            Version = 1,
            Entries = [lab],
        });
        Assert.False(CatalogLinter.HasErrors(lint));
        Assert.Equal(["11-24H2"], lab.Compatibility.FeatureVersions);
        Assert.Equal(ValidationStatus.FakeTested, ExecutionGate.StatusFor(lab, "11-24H2", WindowsEdition.Enterprise));
        Assert.Empty(lab.TestedOn);
        Assert.False(ExecutionGate.Evaluate(lab, "11-24H2", WindowsEdition.Enterprise, explicitOptIn: true).MayLeaveDryRun);

        var store = new InMemoryHandleStore().Seed(1u);
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(dir);

        // The shipped entry is outside the guest's compatibility range even on the single-entry path.
        var refused26H2Only = SandboxSingleEntryValidation.Run(
            "b-normal-24h2", normal, "11-24H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { normal.Id },
            explicitOptIn: true, journal, adapter, adapter, Fx.OkPreflight);
        Assert.False(refused26H2Only.Passed);
        Assert.Equal(0, store.WriteCalls);

        // 24H2 lab fixture runs apply -> verify -> undo -> verify cleanly on 11-24H2.
        var labRun = SandboxSingleEntryValidation.Run(
            "b-lab-24h2", lab, "11-24H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { lab.Id },
            explicitOptIn: true, journal, adapter, adapter, Fx.OkPreflight);
        Assert.True(labRun.Passed, labRun.FailureReason);
        Assert.Equal("dword:1", labRun.OriginalBefore?.Value);
        Assert.Equal("dword:0", labRun.AfterApply?.Value);
        Assert.Equal("dword:1", labRun.AfterUndo?.Value);
        Assert.Equal(1u, store.Current);
    }

    [Fact]
    public void Happy_path_applies_verifies_undoes_and_restores_exact_original()
    {
        var entry = Fx.ShippedEntry();
        var store = new InMemoryHandleStore().Seed(1u);
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(dir);

        var r = SandboxSingleEntryValidation.Run(
            "b-pass", entry, "11-26H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { entry.Id },
            explicitOptIn: true, journal, adapter, adapter, Fx.OkPreflight);

        Assert.True(r.Passed, r.FailureReason);
        Assert.Equal("dword:1", r.OriginalBefore?.Value);
        Assert.Equal("dword:0", r.AfterApply?.Value);
        Assert.Equal(AdapterOutcome.Ok, r.VerifyResult?.Outcome);
        Assert.Equal(UndoVerdict.Restore, r.UndoResult?.Verdict);
        Assert.Equal("dword:1", r.AfterUndo?.Value);
        Assert.Equal(1u, store.Current);
        Assert.True(r.JournalIntegrityOk);
    }

    [Fact]
    public void Normal_ExecutionGate_remains_at_DevPcValidated_and_still_refuses_FakeTested()
    {
        var entry = Fx.ShippedEntry();
        Assert.Equal(ValidationStatus.DevPcValidated, ExecutionGate.MinimumStatus);
        Assert.False(ExecutionGate.Evaluate(entry, "11-26H2", WindowsEdition.Enterprise, explicitOptIn: true).MayLeaveDryRun);
        Assert.Null(typeof(ExecutionOptions).GetProperty("ValidationMode"));
    }

    [Fact]
    public void Fails_when_apply_would_produce_no_actual_change()
    {
        var entry = Fx.ShippedEntry();
        var store = new InMemoryHandleStore().Seed(0u); // already at target 0
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(dir);

        var r = SandboxSingleEntryValidation.Run(
            "b-noop", entry, "11-26H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { entry.Id },
            explicitOptIn: true, journal, adapter, adapter, Fx.OkPreflight);

        Assert.False(r.Passed);
        Assert.Contains("no actual change", r.FailureReason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, store.WriteCalls);
    }

    [Fact]
    public void Fails_when_verification_fails_after_apply()
    {
        var entry = Fx.ShippedEntry();
        var store = new InMemoryHandleStore { FailVerifyRead = true }.Seed(1u);
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(dir);

        var r = SandboxSingleEntryValidation.Run(
            "b-verfail", entry, "11-26H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { entry.Id },
            explicitOptIn: true, journal, adapter, adapter, Fx.OkPreflight);

        Assert.False(r.Passed);
        Assert.Contains("Verified", r.FailureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Fails_when_undo_does_not_restore_exact_original_state()
    {
        var entry = Fx.ShippedEntry();
        var store = new InMemoryHandleStore { CorruptUndoWrite = true }.Seed(1u);
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(dir);

        var r = SandboxSingleEntryValidation.Run(
            "b-undofail", entry, "11-26H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { entry.Id },
            explicitOptIn: true, journal, adapter, adapter, Fx.OkPreflight);

        Assert.False(r.Passed);
        Assert.Contains("undo", r.FailureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Refuses_any_other_entry_id_or_missing_opt_in_or_Draft_status()
    {
        var entry = Fx.ShippedEntry();
        var store = new InMemoryHandleStore().Seed(1u);
        var adapter = new WindowsSystemAdapter(store);
        using var dir = new TempDir();
        using var journal = ChangeJournal.Open(dir);

        var wrongId = SandboxSingleEntryValidation.Run(
            "b-wrong", entry with { Id = "other-entry" }, "11-26H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { "other-entry" },
            explicitOptIn: true, journal, adapter, adapter, Fx.OkPreflight);
        Assert.False(wrongId.Passed);
        Assert.Contains("restricted", wrongId.FailureReason, StringComparison.OrdinalIgnoreCase);

        var noOptIn = SandboxSingleEntryValidation.Run(
            "b-noopt", entry, "11-26H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { entry.Id },
            explicitOptIn: false, journal, adapter, adapter, Fx.OkPreflight);
        Assert.False(noOptIn.Passed);

        var draft = SandboxSingleEntryValidation.Run(
            "b-draft", entry with { Validation = [new ValidationRecord { FeatureVersion = "11-26H2", Status = ValidationStatus.Draft }] },
            "11-26H2", Fx.SandboxPc,
            new HashSet<string>(StringComparer.Ordinal) { entry.Id },
            explicitOptIn: true, journal, adapter, adapter, Fx.OkPreflight);
        Assert.False(draft.Passed);
        Assert.Contains("FakeTested", draft.FailureReason, StringComparison.Ordinal);

        Assert.Equal(0, store.WriteCalls);
    }
}
