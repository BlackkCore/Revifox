using Microsoft.Win32;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Engine;
using Revifox.Engine.Windows;
using Revifox.Windows;
using Xunit;

namespace Revifox.Security.Tests;

/// <summary>
/// Byte-exact startup adapter state preservation, absence vs present native type/bytes,
/// recorded SID + hive/view binding, wrong-account refusal, ambiguous format rejection, protected target
/// refusal, external edit preservation, and A04 cross-user dependency probing.
/// </summary>
public sealed class StartupAdapterExactStateTests
{
    private const string UserASid = "S-1-5-21-1000-2000-3000-1001";
    private const string UserBSid = "S-1-5-21-1000-2000-3000-2002";

    private static StartupLocationSpec MustResolve(RunScope scope, string? userSid = null)
    {
        Assert.True(StartupTargetToken.TryResolveLocation(scope, userSid, out var loc, out var err), err);
        return loc!;
    }

    private static string BoundId(RunScope scope, string name) =>
        StartupBinder.TargetIdFor(StartupTargetToken.For(scope, name));

    [Fact]
    public void Absent_startup_approved_value_roundtrips_to_exact_absence_on_undo()
    {
        var backend = new InMemoryStartupRegistryBackend();
        var loc = MustResolve(RunScope.CurrentUser, UserASid);
        const string name = "AcmeUpdater";
        const string cmd = "\"C:\\Program Files\\Acme\\updater.exe\" --tray";
        backend.SeedRun(loc, name, cmd);
        // Deliberately NO StartupApproved value seeded (absent).

        var store = new WindowsStartupEntryStore(backend, targetUserSid: UserASid, engineUserSid: UserASid);
        var adapter = new WindowsSystemAdapter(startup: store, callerIsEngineUser: true);
        var op = new DisableStartupEntry { Entry = new EngineTargetId(BoundId(RunScope.CurrentUser, name)), State = EnabledState.Disabled };

        var initialObs = store.Probe(RunScope.CurrentUser, name);
        Assert.NotNull(initialObs);
        Assert.Equal(EnabledState.Enabled, initialObs.State);
        Assert.Equal(StartupRecoveryFidelity.ExactRawBytes, initialObs.Fidelity);
        Assert.False(initialObs.RawApproval!.Exists);

        using var dir = new TempJournalDir();
        using var journal = ChangeJournal.Open(new AdminDataDirectory(dir.Path, enforceAdminAcl: false));
        var runner = new ChangeRunner(journal, adapter);
        var batch = runner.Run("b-absent", [new ChangeSpec("disable-discovered-startup-item", 0, op, Reversibility.Reversible)]);
        var row = Assert.Single(batch.Changes);
        Assert.Equal(ChangeState.Verified, row.State);
        Assert.Equal("enabled:Enabled;raw=absent", row.Original!.Value);

        // Apply wrote 12-byte 0x03 REG_BINARY and kept Run command untouched.
        var afterApplyRaw = backend.ReadApprovedRaw(loc, name);
        Assert.True(afterApplyRaw.Exists);
        Assert.Equal(RegistryValueKind.Binary, afterApplyRaw.Kind);
        Assert.Equal(12, afterApplyRaw.Bytes!.Length);
        Assert.Equal(0x03, afterApplyRaw.Bytes[0]);
        Assert.Equal(cmd, backend.ReadRunCommand(loc, name));

        // Undo MUST delete the StartupApproved value back to exact absence (never synthetic 0x02).
        var undo = new UndoService(journal, adapter, targets: adapter);
        var res = undo.Undo(row.ChangeId, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Restore, res.Verdict);
        Assert.Equal(ChangeState.Reverted, res.State);

        var afterUndoRaw = backend.ReadApprovedRaw(loc, name);
        Assert.False(afterUndoRaw.Exists);
        Assert.Equal(cmd, backend.ReadRunCommand(loc, name));
    }

    [Fact]
    public void Present_startup_approved_value_restores_exact_native_type_and_raw_bytes()
    {
        var backend = new InMemoryStartupRegistryBackend();
        var loc = MustResolve(RunScope.Machine64);
        const string name = "CustomTrayApp";
        const string cmd = "\"C:\\Apps\\CustomTray\\tray.exe\"";
        byte[] customOriginal = [0x06, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
        backend.SeedRun(loc, name, cmd);
        backend.SeedApproved(loc, name, RegistryValueKind.Binary, customOriginal);

        var store = new WindowsStartupEntryStore(backend, targetUserSid: UserASid, engineUserSid: UserASid);
        var adapter = new WindowsSystemAdapter(startup: store, callerIsEngineUser: true);
        var op = new DisableStartupEntry { Entry = new EngineTargetId(BoundId(RunScope.Machine64, name)), State = EnabledState.Disabled };

        using var dir = new TempJournalDir();
        using var journal = ChangeJournal.Open(new AdminDataDirectory(dir.Path, enforceAdminAcl: false));
        var batch = new ChangeRunner(journal, adapter).Run("b-present", [new ChangeSpec("disable-discovered-startup-item", 0, op, Reversibility.Reversible)]);
        var row = Assert.Single(batch.Changes);
        Assert.Equal(ChangeState.Verified, row.State);
        Assert.Equal("enabled:Enabled;raw=3:06000000deadbeefcafebabe", row.Original!.Value);

        var afterApplyRaw = backend.ReadApprovedRaw(loc, name);
        Assert.True(afterApplyRaw.Exists);
        Assert.Equal(0x03, afterApplyRaw.Bytes![0]);

        var undo = new UndoService(journal, adapter, targets: adapter);
        var res = undo.Undo(row.ChangeId, UndoOptions.Live);
        Assert.Equal(UndoVerdict.Restore, res.Verdict);
        Assert.Equal(ChangeState.Reverted, res.State);

        var afterUndoRaw = backend.ReadApprovedRaw(loc, name);
        Assert.True(afterUndoRaw.Exists);
        Assert.Equal(RegistryValueKind.Binary, afterUndoRaw.Kind);
        Assert.Equal(customOriginal, afterUndoRaw.Bytes);
        Assert.Equal(cmd, backend.ReadRunCommand(loc, name));
    }

    [Fact]
    public void Wrong_account_mismatched_sid_and_wrong_view_are_refused()
    {
        // Null or malformed SID for CurrentUser is rejected.
        Assert.False(StartupTargetToken.TryResolveLocation(RunScope.CurrentUser, null, out _, out _));
        Assert.False(StartupTargetToken.TryResolveLocation(RunScope.CurrentUser, "not-a-sid", out _, out _));

        var backend = new InMemoryStartupRegistryBackend();
        var locUserA = MustResolve(RunScope.CurrentUser, UserASid);
        var locUserB = MustResolve(RunScope.CurrentUser, UserBSid);
        var locM32 = MustResolve(RunScope.Machine32);
        var locM64 = MustResolve(RunScope.Machine64);

        backend.SeedRun(locUserA, "SharedName", "\"C:\\Apps\\a.exe\"");
        backend.SeedRun(locUserB, "SharedName", "\"C:\\Apps\\b.exe\"");
        backend.SeedRun(locM32, "ViewApp", "\"C:\\Apps32\\v.exe\"");
        backend.SeedRun(locM64, "ViewApp", "\"C:\\Apps64\\v.exe\"");

        var storeA = new WindowsStartupEntryStore(backend, targetUserSid: UserASid, engineUserSid: UserASid);
        var storeB = new WindowsStartupEntryStore(backend, targetUserSid: UserBSid, engineUserSid: UserBSid);

        // Disabling User A's CurrentUser item never writes User B's hive.
        var obsA = storeA.Probe(RunScope.CurrentUser, "SharedName")!;
        Assert.Equal(AdapterOutcome.Ok, storeA.SetEnabled(RunScope.CurrentUser, "SharedName", EnabledState.Disabled).Outcome);
        Assert.True(backend.ReadApprovedRaw(locUserA, "SharedName").Exists);
        Assert.False(backend.ReadApprovedRaw(locUserB, "SharedName").Exists);

        // Restoring User A's raw snapshot through User B's store is refused.
        var crossSid = storeB.RestoreRawApproval(RunScope.CurrentUser, "SharedName", obsA.RawApproval!);
        Assert.Equal(AdapterOutcome.Failed, crossSid.Outcome);
        Assert.Contains("different account", crossSid.Reason);
        Assert.False(backend.ReadApprovedRaw(locUserB, "SharedName").Exists);

        // Restoring a Machine32 snapshot against Machine64 (32-vs-64 view mismatch) is refused.
        var obsM32 = storeA.Probe(RunScope.Machine32, "ViewApp")!;
        var crossView = storeA.RestoreRawApproval(RunScope.Machine64, "ViewApp", obsM32.RawApproval!);
        Assert.Equal(AdapterOutcome.Failed, crossView.Outcome);
        Assert.Contains("different account, hive, or registry view", crossView.Reason);
    }

    [Theory]
    [InlineData(RegistryValueKind.String, new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 })]
    [InlineData(RegistryValueKind.DWord, new byte[] { 0x02, 0x00, 0x00, 0x00 })]
    [InlineData(RegistryValueKind.Binary, new byte[] { 0x02, 0x00, 0x00 })] // < 12 bytes
    [InlineData(RegistryValueKind.Binary, new byte[] { 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 })] // unknown flag byte
    public void Ambiguous_or_unsupported_startup_approved_formats_are_diagnostic_only_and_refused(RegistryValueKind kind, byte[] rawBytes)
    {
        var backend = new InMemoryStartupRegistryBackend();
        var loc = MustResolve(RunScope.Machine64);
        backend.SeedRun(loc, "WeirdApp", "\"C:\\Apps\\weird.exe\"");
        backend.SeedApproved(loc, "WeirdApp", kind, rawBytes);

        var store = new WindowsStartupEntryStore(backend, targetUserSid: UserASid, engineUserSid: UserASid);
        var obs = store.Probe(RunScope.Machine64, "WeirdApp");
        Assert.NotNull(obs);
        Assert.Null(obs.State); // diagnostic-only

        var set = store.SetEnabled(RunScope.Machine64, "WeirdApp", EnabledState.Disabled);
        Assert.Equal(AdapterOutcome.Failed, set.Outcome);
        Assert.Contains("diagnostic-only", set.Reason);

        // Original weird value was never modified.
        var after = backend.ReadApprovedRaw(loc, "WeirdApp");
        Assert.Equal(kind, after.Kind);
        Assert.Equal(rawBytes, after.Bytes);
    }

    [Fact]
    public void Protected_targets_and_external_edits_to_run_or_approval_are_refused()
    {
        var backend = new InMemoryStartupRegistryBackend();
        var loc = MustResolve(RunScope.Machine64);
        backend.SeedRun(loc, "SecurityHealth", "\"C:\\Windows\\System32\\SecurityHealthSystray.exe\"");
        backend.SeedRun(loc, "DefenderFakeName", "\"%ProgramFiles%\\Windows Defender\\MSASCuiL.exe\"");
        backend.SeedRun(loc, "NormalApp", "\"C:\\Apps\\normal.exe\"");

        var store = new WindowsStartupEntryStore(backend, targetUserSid: UserASid, engineUserSid: UserASid);

        // Protected name and Windows Defender command are completely hidden/refused.
        Assert.Null(store.Probe(RunScope.Machine64, "SecurityHealth"));
        Assert.Null(store.Probe(RunScope.Machine64, "DefenderFakeName"));
        Assert.Equal(AdapterOutcome.Failed, store.SetEnabled(RunScope.Machine64, "SecurityHealth", EnabledState.Disabled).Outcome);

        // Capture NormalApp original, disable it, then simulate external edits.
        var originalObs = store.Probe(RunScope.Machine64, "NormalApp")!;
        Assert.Equal(AdapterOutcome.Ok, store.SetEnabled(RunScope.Machine64, "NormalApp", EnabledState.Disabled).Outcome);
        var disabledObs = store.Probe(RunScope.Machine64, "NormalApp")!;

        // 1. External edit to StartupApproved bytes -> restore refused & external edit preserved.
        byte[] externalApproved = [0x03, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        backend.SeedApproved(loc, "NormalApp", RegistryValueKind.Binary, externalApproved);
        var extApprovedRes = store.RestoreRawApproval(RunScope.Machine64, "NormalApp", originalObs.RawApproval!, expectedCurrentRaw: disabledObs.RawApproval);
        Assert.Equal(AdapterOutcome.PreconditionFailed, extApprovedRes.Outcome);
        Assert.Equal(externalApproved, backend.ReadApprovedRaw(loc, "NormalApp").Bytes);

        // 2. External edit to Run command -> restore refused & approval untouched.
        backend.SeedApproved(loc, "NormalApp", RegistryValueKind.Binary, disabledObs.RawApproval!.RawBytes!);
        backend.SeedRun(loc, "NormalApp", "\"C:\\Apps\\normal-v2.exe\"");
        var extCmdRes = store.RestoreRawApproval(RunScope.Machine64, "NormalApp", originalObs.RawApproval!, expectedCurrentRaw: disabledObs.RawApproval);
        Assert.Equal(AdapterOutcome.PreconditionFailed, extCmdRes.Outcome);
        Assert.Contains("Run command changed", extCmdRes.Reason);
        Assert.Equal(disabledObs.RawApproval.RawBytes, backend.ReadApprovedRaw(loc, "NormalApp").Bytes);
    }

    [Fact]
    public void Legacy_logical_only_journal_restore_stays_distinct_from_exact_raw_bytes()
    {
        var backend = new InMemoryStartupRegistryBackend();
        var loc = MustResolve(RunScope.Machine64);
        backend.SeedRun(loc, "LegacyApp", "\"C:\\Apps\\legacy.exe\"");

        var store = new WindowsStartupEntryStore(backend, targetUserSid: UserASid, engineUserSid: UserASid);
        var adapter = new WindowsSystemAdapter(startup: store, callerIsEngineUser: true);
        var op = new DisableStartupEntry { Entry = new EngineTargetId(BoundId(RunScope.Machine64, "LegacyApp")), State = EnabledState.Disabled };

        // Exact raw fidelity vs legacy logical-only fidelity distinction:
        var legacyObs = new StartupEntryObservation(true, EnabledState.Enabled, "x.exe", false, false, "image:abc,policy:none");
        var exactObs = store.Probe(RunScope.Machine64, "LegacyApp")!;
        Assert.Equal(StartupRecoveryFidelity.LegacyLogicalOnly, legacyObs.Fidelity);
        Assert.Equal(StartupRecoveryFidelity.ExactRawBytes, exactObs.Fidelity);

        // Disable the entry, then verify legacy logical-only restore snapshot ("enabled:Enabled") still succeeds and matches.
        var before = adapter.Detect(op);
        Assert.Equal(AdapterOutcome.Ok, adapter.Apply(op, MutationPrecondition.Expecting(before)).Outcome);
        var afterApply = adapter.Detect(op);
        var legacyRestore = new StateSnapshot(OperationKind.DisableStartupEntry, op.Entry.Value, "enabled:Enabled", afterApply.Fingerprint);
        Assert.Equal(AdapterOutcome.Ok, adapter.Undo(op, legacyRestore, MutationPrecondition.Expecting(afterApply)).Outcome);
        var afterUndo = adapter.Detect(op);
        Assert.True(Vocabulary.MatchesStartupRestore(afterUndo, legacyRestore));
        // Whereas an exact-raw absent restore does NOT match a synthetic 0x02 present value:
        var exactAbsent = new StateSnapshot(OperationKind.DisableStartupEntry, op.Entry.Value, "enabled:Enabled;raw=absent", afterApply.Fingerprint);
        Assert.False(Vocabulary.MatchesStartupRestore(afterUndo, exactAbsent));
    }

    [Fact]
    public void Dependency_probe_never_reads_alternate_admin_hkcu_and_fails_closed_when_caller_hive_unavailable()
    {
        // A04: Admin (UserBSid) runs elevated on behalf of caller (UserASid).
        // Admin's HKCU has NO Outlook profiles, while caller's HKU\<UserASid> is NOT mounted (or has profiles).
        var fakeReg = new FakeRegistryReader();
        fakeReg.SetSubKeys(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\16.0\Outlook\Profiles", []);

        // 1. Caller's HKU hive is not mounted -> MUST return Unknown (fail closed), NOT Absent from admin's HKCU!
        var probeUnmounted = new WindowsDependencyProbe(fakeReg, callerUserSid: UserASid, engineUserSid: UserBSid);
        Assert.Equal(DependencyPresence.Unknown, probeUnmounted.Probe(DependencyCheck.SearchDependents));

        // 2. Caller SID unknown while engine SID is known -> MUST return Unknown (fail closed).
        var probeUnknownCaller = new WindowsDependencyProbe(fakeReg, callerUserSid: null, engineUserSid: UserBSid);
        Assert.Equal(DependencyPresence.Unknown, probeUnknownCaller.Probe(DependencyCheck.SearchDependents));

        // 3. Caller's HKU\<UserASid> IS mounted and has an Outlook profile -> returns Present (from HKU\<UserASid>, not admin HKCU).
        fakeReg.SetSubKeys(RegistryHive.Users, UserASid, ["SOFTWARE"]);
        fakeReg.SetSubKeys(RegistryHive.Users, $@"{UserASid}\SOFTWARE\Microsoft\Office\16.0\Outlook\Profiles", ["DefaultProfile"]);
        var probeMounted = new WindowsDependencyProbe(fakeReg, callerUserSid: UserASid, engineUserSid: UserBSid);
        Assert.Equal(DependencyPresence.Present, probeMounted.Probe(DependencyCheck.SearchDependents));
    }

    private sealed class FakeRegistryReader : IRegistryReader
    {
        private readonly Dictionary<(RegistryHive Hive, string SubKey), IReadOnlyList<string>> _subKeys = new();

        public void SetSubKeys(RegistryHive hive, string subKey, IReadOnlyList<string> names) =>
            _subKeys[(hive, subKey.ToUpperInvariant())] = names;

        public ReaderResult<IReadOnlyList<string>> SubKeyNames(RegistryHive hive, RegistryView view, string subKey) =>
            _subKeys.TryGetValue((hive, subKey.ToUpperInvariant()), out var list)
                ? ReaderResult<IReadOnlyList<string>>.Ok(list)
                : ReaderResult<IReadOnlyList<string>>.NotAvailable();

        public ReaderResult<string?> ReadString(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
            ReaderResult<string?>.NotAvailable();

        public ReaderResult<long?> ReadNumber(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
            ReaderResult<long?>.NotAvailable();

        public ReaderResult<byte[]?> ReadBytes(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
            ReaderResult<byte[]?>.NotAvailable();

        public ReaderResult<IReadOnlyList<string>> ValueNames(RegistryHive hive, RegistryView view, string subKey) =>
            ReaderResult<IReadOnlyList<string>>.NotAvailable();
    }

    private sealed class TempJournalDir : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "revifox-exec02-" + Guid.NewGuid().ToString("N")[..10]);
        public TempJournalDir() => Directory.CreateDirectory(Path);
        public void Dispose() { try { Directory.Delete(Path, recursive: true); } catch { } }
    }
}
