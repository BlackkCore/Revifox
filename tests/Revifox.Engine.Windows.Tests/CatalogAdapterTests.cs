using Revifox.Catalog;
using Revifox.Engine;
using Revifox.Engine.Windows;

namespace Revifox.Engine.Windows.Tests;

/// <summary>
/// Targeted catalog adapter regression tests for (services) and (scheduled tasks)
/// exercised through <see cref="WindowsSystemAdapter"/>.
/// </summary>
public sealed class CatalogAdapterTests
{
    // ---- Windows Services ----

    [Fact]
    public void Cat01A_AutomaticDelayed_applies_to_Manual_and_restores_exact_AutomaticDelayed()
    {
        var store = new InMemoryServiceStore();
        store.Seed("VendorUpdaterSvc", ServiceStartType.AutomaticDelayed, @"C:\Program Files\Vendor\updater.exe", isMicrosoft: false);
        var adapter = new WindowsSystemAdapter(services: store);
        var op = new SetServiceStartType { Service = new EngineTargetId("VendorUpdaterSvc"), StartType = ServiceStartType.Manual };

        var before = adapter.Detect(op);
        Assert.Equal("start:AutomaticDelayed", before.Value);

        var apply = adapter.Apply(op, new MutationPrecondition(before));
        Assert.Equal(AdapterOutcome.Ok, apply.Outcome);
        Assert.Equal(ServiceStartType.Manual, store.CurrentStartType("VendorUpdaterSvc"));

        var afterApply = adapter.Detect(op);
        Assert.Equal("start:Manual", afterApply.Value);

        var restore = adapter.Undo(op, before, new MutationPrecondition(afterApply));
        Assert.Equal(AdapterOutcome.Ok, restore.Outcome);
        Assert.Equal(ServiceStartType.AutomaticDelayed, store.CurrentStartType("VendorUpdaterSvc"));
    }

    [Fact]
    public void Cat01A_binary_path_drift_between_detect_and_apply_is_rejected_as_precondition_failed()
    {
        var store = new InMemoryServiceStore();
        store.Seed("VendorUpdaterSvc", ServiceStartType.Automatic, @"C:\Program Files\Vendor\v1\updater.exe", isMicrosoft: false);
        var adapter = new WindowsSystemAdapter(services: store);
        var op = new SetServiceStartType { Service = new EngineTargetId("VendorUpdaterSvc"), StartType = ServiceStartType.Manual };

        var before = adapter.Detect(op);
        // Simulate external binary path replacement between Detect and Apply.
        store.Seed("VendorUpdaterSvc", ServiceStartType.Automatic, @"C:\Program Files\Vendor\v2\updater.exe", isMicrosoft: false);

        var apply = adapter.Apply(op, new MutationPrecondition(before));
        Assert.Equal(AdapterOutcome.PreconditionFailed, apply.Outcome);
        Assert.Equal(ServiceStartType.Automatic, store.CurrentStartType("VendorUpdaterSvc"));
    }

    [Theory]
    [InlineData("WinDefend")]
    [InlineData("SecurityHealthService")]
    [InlineData("mpssvc")]
    [InlineData("BFE")]
    [InlineData("wuauserv")]
    [InlineData("UsoSvc")]
    [InlineData("TrustedInstaller")]
    [InlineData("BDESVC")]
    public void Cat01A_protected_security_services_are_never_enumerated_or_mutated(string serviceName)
    {
        var nativeStore = new WindowsServiceControlStore();
        Assert.Null(nativeStore.Probe(serviceName));
        Assert.Null(nativeStore.OpenForWrite(serviceName, out var err));
        Assert.Contains("protected", err, StringComparison.OrdinalIgnoreCase);

        var adapter = new WindowsSystemAdapter(services: nativeStore);
        Assert.Null(adapter.Find(OperationKind.SetServiceStartType, serviceName));
    }

    // ---- Scheduled Tasks ----

    [Fact]
    public void Cat01T_ParseTaskXml_reads_Settings_Enabled_not_trigger_Enabled()
    {
        // Trigger is disabled (<Triggers><LogonTrigger><Enabled>false</Enabled>...),
        // but the task itself is enabled (<Settings><Enabled>true</Enabled>).
        const string xml = """
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers>
                <LogonTrigger>
                  <Enabled>false</Enabled>
                </LogonTrigger>
              </Triggers>
              <Settings>
                <Enabled>true</Enabled>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>C:\Program Files\Vendor\helper.exe</Command>
                  <Arguments>--background</Arguments>
                </Exec>
              </Actions>
            </Task>
            """;

        var obs = WindowsScheduledTaskStore.ParseTaskXml(@"\VendorHelperTask", xml);
        Assert.NotNull(obs);
        Assert.Equal(EnabledState.Enabled, obs.State);
        Assert.False(obs.PublisherIsMicrosoft);
    }

    [Fact]
    public void Cat01T_ParseTaskXml_fingerprint_detects_argument_and_trigger_drift()
    {
        const string xmlBase = """
            <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
              <Settings><Enabled>true</Enabled></Settings>
              <Actions><Exec><Command>C:\Vendor\app.exe</Command><Arguments>--quiet</Arguments></Exec></Actions>
            </Task>
            """;
        const string xmlArgChanged = """
            <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
              <Settings><Enabled>true</Enabled></Settings>
              <Actions><Exec><Command>C:\Vendor\app.exe</Command><Arguments>--elevated</Arguments></Exec></Actions>
            </Task>
            """;
        const string xmlTriggerChanged = """
            <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
              <Settings><Enabled>true</Enabled></Settings>
              <Actions><Exec><Command>C:\Vendor\app.exe</Command><Arguments>--quiet</Arguments></Exec></Actions>
            </Task>
            """;

        var baseObs = WindowsScheduledTaskStore.ParseTaskXml(@"\VendorApp", xmlBase)!;
        var argObs = WindowsScheduledTaskStore.ParseTaskXml(@"\VendorApp", xmlArgChanged)!;
        var trigObs = WindowsScheduledTaskStore.ParseTaskXml(@"\VendorApp", xmlTriggerChanged)!;

        Assert.NotEqual(baseObs.Fingerprint, argObs.Fingerprint);
        Assert.NotEqual(baseObs.Fingerprint, trigObs.Fingerprint);
    }

    [Theory]
    [InlineData(@"\Revifox\Guard")]
    [InlineData(@"\Microsoft\Windows\Servicing\StartComponentCleanup")]
    [InlineData(@"\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan")]
    [InlineData(@"\Microsoft\Windows\WindowsUpdate\Scheduled Start")]
    [InlineData(@"\Microsoft\Windows\BitLocker\BitLocker MDM policy Refresh")]
    public void Cat01T_protected_task_paths_are_refused_in_store_and_parser(string taskPath)
    {
        Assert.True(WindowsScheduledTaskStore.IsProtectedTaskPath(taskPath));
        Assert.Null(WindowsScheduledTaskStore.ParseTaskXml(taskPath, "<Task><Settings><Enabled>true</Enabled></Settings></Task>"));

        var store = new WindowsScheduledTaskStore(new Dictionary<string, string> { ["CustomAlias"] = taskPath });
        Assert.Null(store.Probe("CustomAlias"));
        Assert.Equal(AdapterOutcome.NotApplicable, store.SetEnabled("CustomAlias", EnabledState.Disabled).Outcome);
    }

    [Fact]
    public void Cat01T_disable_and_exact_restore_roundtrip_and_definition_drift_conflict()
    {
        var store = new InMemoryScheduledTaskStore();
        store.Seed("VendorUpdateTask", EnabledState.Enabled, @"C:\Vendor\updater.exe", "fp:v1");
        var adapter = new WindowsSystemAdapter(tasks: store);
        var op = new DisableScheduledTask { Task = new EngineTargetId("VendorUpdateTask"), State = EnabledState.Disabled };

        var before = adapter.Detect(op);
        Assert.Equal("enabled:Enabled", before.Value);

        var apply = adapter.Apply(op, new MutationPrecondition(before));
        Assert.Equal(AdapterOutcome.Ok, apply.Outcome);
        Assert.Equal(EnabledState.Disabled, store.CurrentState("VendorUpdateTask"));

        // External definition drift blocks Undo with PreconditionFailed instead of blindly re-enabling a modified task.
        var afterApply = adapter.Detect(op);
        store.Seed("VendorUpdateTask", EnabledState.Disabled, @"C:\Vendor\updater.exe", "fp:v2-changed");
        var driftedUndo = adapter.Undo(op, before, new MutationPrecondition(afterApply));
        Assert.Equal(AdapterOutcome.PreconditionFailed, driftedUndo.Outcome);
        Assert.Equal(EnabledState.Disabled, store.CurrentState("VendorUpdateTask"));

        // Matching fingerprint restores exact Enabled state.
        store.Seed("VendorUpdateTask", EnabledState.Disabled, @"C:\Vendor\updater.exe", "fp:v1");
        var undo = adapter.Undo(op, before, new MutationPrecondition(afterApply));
        Assert.Equal(AdapterOutcome.Ok, undo.Outcome);
        Assert.Equal(EnabledState.Enabled, store.CurrentState("VendorUpdateTask"));
    }

    // ---- Registry Optimization ----

    [Fact]
    public void Cat01B_absent_value_roundtrips_back_to_absent_on_undo_and_refuses_external_edit_conflict()
    {
        var store = new FakeRegistryHandleStore()
            .SeedKey(Microsoft.Win32.RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR");
        var adapter = new WindowsSystemAdapter(store: store);
        var op = new SetRegistryValue
        {
            Setting = new EngineTargetId(RegistrySettingMap.GameDvrAppCaptureKey),
            Value = 0,
        };

        var before = adapter.Detect(op);
        Assert.Equal("absent", before.Value);

        var apply = adapter.Apply(op, new MutationPrecondition(before));
        Assert.Equal(AdapterOutcome.Ok, apply.Outcome);
        Assert.Equal(0u, store.CurrentDword(Microsoft.Win32.RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled"));

        var afterApply = adapter.Detect(op);
        Assert.Equal("dword:0", afterApply.Value);

        // External edit between Apply and Undo must be preserved (PreconditionFailed).
        store.SeedDword(Microsoft.Win32.RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 1);
        var conflictUndo = adapter.Undo(op, before, new MutationPrecondition(afterApply));
        Assert.Equal(AdapterOutcome.PreconditionFailed, conflictUndo.Outcome);
        Assert.Equal(1u, store.CurrentDword(Microsoft.Win32.RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled"));

        // Matching state deletes the value back to exact absence.
        store.SeedDword(Microsoft.Win32.RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 0);
        var undo = adapter.Undo(op, before, new MutationPrecondition(afterApply));
        Assert.Equal(AdapterOutcome.Ok, undo.Outcome);
        Assert.False(store.HasValue(Microsoft.Win32.RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled"));
    }

    [Fact]
    public void Cat01B_policy_controlled_GameDVR_refuses_apply_without_writing()
    {
        var store = new FakeRegistryHandleStore()
            .SeedDword(Microsoft.Win32.RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 1)
            .SetPolicy(Microsoft.Win32.RegistryHive.LocalMachine, @"Microsoft\Windows\GameDVR", "AllowGameDVR", 0);
        var adapter = new WindowsSystemAdapter(store: store);
        var op = new SetRegistryValue
        {
            Setting = new EngineTargetId(RegistrySettingMap.GameDvrAppCaptureKey),
            Value = 0,
        };

        var found = adapter.Find(OperationKind.SetRegistryValue, RegistrySettingMap.GameDvrAppCaptureKey);
        Assert.NotNull(found);
        Assert.True(found.PolicyControlled);

        var before = adapter.Detect(op);
        var apply = adapter.Apply(op, new MutationPrecondition(before));
        Assert.Equal(AdapterOutcome.PreconditionFailed, apply.Outcome);
        Assert.Equal(0, store.WriteCount);
    }

    // ---- Power Settings ----

    [Fact]
    public void Cat01C_AC_change_isolates_DC_and_restores_exact_prior_index_while_blocking_scheme_switch_and_policy()
    {
        var power = new InMemoryPowerStore(schemeGuid: "381b4222-f694-41f0-9685-ff5bb260df2e");
        power.Seed(PowerSettingKey.ProcessorMinState, PowerSource.Ac, 5);
        power.Seed(PowerSettingKey.ProcessorMinState, PowerSource.Dc, 5);
        var adapter = new WindowsSystemAdapter(power: power);
        var op = new SetPowerSetting
        {
            Setting = PowerSettingKey.ProcessorMinState,
            Source = PowerSource.Ac,
            Value = 20,
        };

        var before = adapter.Detect(op);
        Assert.Equal("dword:5", before.Value);

        var apply = adapter.Apply(op, new MutationPrecondition(before));
        Assert.Equal(AdapterOutcome.Ok, apply.Outcome);
        Assert.Equal(20u, power.Current(PowerSettingKey.ProcessorMinState, PowerSource.Ac));
        Assert.Equal(5u, power.Current(PowerSettingKey.ProcessorMinState, PowerSource.Dc));

        var afterApply = adapter.Detect(op);

        // Switching the active power scheme invalidates the fingerprint and blocks Undo.
        power.SchemeGuid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
        var schemeConflict = adapter.Undo(op, before, new MutationPrecondition(afterApply));
        Assert.Equal(AdapterOutcome.PreconditionFailed, schemeConflict.Outcome);
        Assert.Equal(20u, power.Current(PowerSettingKey.ProcessorMinState, PowerSource.Ac));

        // Restoring the original active scheme allows exact prior index restore.
        power.SchemeGuid = "381b4222-f694-41f0-9685-ff5bb260df2e";
        var undo = adapter.Undo(op, before, new MutationPrecondition(afterApply));
        Assert.Equal(AdapterOutcome.Ok, undo.Outcome);
        Assert.Equal(5u, power.Current(PowerSettingKey.ProcessorMinState, PowerSource.Ac));

        // Policy-controlled power setting is refused without writing.
        power.PolicyControlled = true;
        var blocked = adapter.Apply(op, new MutationPrecondition(before));
        Assert.Equal(AdapterOutcome.PreconditionFailed, blocked.Outcome);
        Assert.Equal(5u, power.Current(PowerSettingKey.ProcessorMinState, PowerSource.Ac));
    }

    // ---- In-memory store fakes ----

    private sealed class InMemoryPowerStore(string schemeGuid) : IPowerSettingStore
    {
        private readonly Dictionary<(PowerSettingKey, PowerSource), uint> _values = new();
        public string SchemeGuid { get; set; } = schemeGuid;
        public bool PolicyControlled { get; set; }

        public void Seed(PowerSettingKey key, PowerSource source, uint value) => _values[(key, source)] = value;
        public uint Current(PowerSettingKey key, PowerSource source) => _values[(key, source)];

        public PowerSettingObservation Read(PowerSettingKey setting, PowerSource source)
        {
            if (!_values.TryGetValue((setting, source), out var v))
                return new(false, 0, PolicyControlled, StateSnapshot.NoFingerprint, "missing");
            return new(true, v, PolicyControlled, $"scheme:{SchemeGuid},policy:{(PolicyControlled ? "gpo" : "none")}");
        }

        public AdapterResult Write(PowerSettingKey setting, PowerSource source, uint value)
        {
            _values[(setting, source)] = value;
            return AdapterResult.Ok;
        }
    }

    private sealed class InMemoryServiceStore : IServiceControlStore
    {
        private sealed record Entry(ServiceStartType StartType, string BinaryPath, bool IsMicrosoft, bool PolicyControlled);
        private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);

        public void Seed(string name, ServiceStartType startType, string binaryPath, bool isMicrosoft, bool policyControlled = false) =>
            _entries[name] = new(startType, binaryPath, isMicrosoft, policyControlled);

        public ServiceStartType CurrentStartType(string name) => _entries[name].StartType;

        public ServiceObservation? Probe(string serviceName)
        {
            if (!_entries.TryGetValue(serviceName, out var e)) return null;
            return new(true, e.StartType, e.BinaryPath, e.IsMicrosoft, e.PolicyControlled,
                $"image:{WindowsServiceControlStore.HashToken(e.BinaryPath)},policy:{(e.PolicyControlled ? "set" : "none")}");
        }

        public IServiceHandle? OpenForWrite(string serviceName, out string error)
        {
            error = "";
            if (!_entries.ContainsKey(serviceName)) { error = "missing"; return null; }
            return new Handle(this, serviceName);
        }

        private sealed class Handle(InMemoryServiceStore owner, string name) : IServiceHandle
        {
            public ServiceObservation Query() => owner.Probe(name)!;
            public AdapterResult SetStartType(ServiceStartType startType)
            {
                var cur = owner._entries[name];
                owner._entries[name] = cur with { StartType = startType };
                return AdapterResult.Ok;
            }
            public void Dispose() { }
        }
    }

    private sealed class InMemoryScheduledTaskStore : IScheduledTaskStore
    {
        private sealed record Entry(EnabledState State, string Command, string Fingerprint, bool IsMicrosoft, bool PolicyControlled);
        private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);

        public void Seed(string id, EnabledState state, string command, string fingerprint, bool isMicrosoft = false, bool policyControlled = false) =>
            _entries[id] = new(state, command, fingerprint, isMicrosoft, policyControlled);

        public EnabledState CurrentState(string id) => _entries[id].State;

        public ScheduledTaskObservation? Probe(string taskId)
        {
            if (!_entries.TryGetValue(taskId, out var e)) return null;
            return new(true, e.State, e.Command, e.IsMicrosoft, e.PolicyControlled, e.Fingerprint);
        }

        public AdapterResult SetEnabled(string taskId, EnabledState state)
        {
            if (!_entries.TryGetValue(taskId, out var cur)) return AdapterResult.NotApplicable("missing");
            _entries[taskId] = cur with { State = state };
            return AdapterResult.Ok;
        }
    }
}
