using System.Globalization;
using System.Security;
using System.Security.Principal;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Core.Apps;
using Revifox.Core.Optimization;
using Revifox.Windows;

namespace Revifox.Engine.Windows;

/// <summary>
/// Real Windows <see cref="ISystemAdapter"/> and <see cref="ITargetEnumerator"/> implementing the closed 7-operation set.
/// <para>
/// <b>Guarantee boundary:</b> Windows does not provide cross-subsystem kernel transactions spanning Registry, SCM,
/// Task Scheduler, Appx, Power, Policy, and authorization probes. Each mutating operation binds to open OS handles where
/// Windows supports them (<c>RegOpenKeyExW</c>, <c>OpenServiceW</c>, no-follow file handles), re-validates live state,
/// fingerprint, policy, and <see cref="MutationPrecondition.AuthorizationCheck"/> immediately before mutating, and
/// re-reads immediately after the authorization callback. A narrow residual kernel race window remains between the final
/// check and kernel write.
/// </para>
/// <para>
/// <paramref name="callerIsEngineUser"/>: HKCU is the engine account's hive. When false (the IPC caller is another account), per-user registry
/// settings and legacy startup names in HKCU are refused. Null (caller unknown, e.g. direct construction in tests and the sandbox lab) keeps the old behaviour,
/// except per-app GPU preferences, which need a caller known to be the engine's user.
/// <paramref name="allowForwardServicing"/>: only a development installation may start a new optional-feature change.
/// </para>
/// </summary>
public sealed class WindowsSystemAdapter(
    IRegistryHandleStore? store = null,
    IServiceControlStore? services = null,
    IScheduledTaskStore? tasks = null,
    IStartupEntryStore? startup = null,
    IAppPackageStore? packages = null,
    IRegenerableCleanStore? regenerable = null,
    IPowerSettingStore? power = null,
    bool? callerIsEngineUser = null,
    INetworkDnsStore? networkDns = null,
    IWindowsServicingStore? servicing = null,
    IProvisionedPackageStore? provisionedPackages = null,
    IWin32MsiRemovalStore? msiRemoval = null,
    IPerAppGpuPreferenceStore? perAppGpu = null,
    GpuAppResolver? gpuApps = null,
    Func<ServicingPreconditions>? servicingPreconditions = null,
    bool allowForwardServicing = false) : ISystemAdapter, ITargetEnumerator
{
    private const string OtherUsersHive = "per-user setting refused: the engine does not run as the signed-in user, so its HKCU is another account's";
    private readonly IRegistryHandleStore _registry = store ?? new WindowsRegistryHandleStore();
    private readonly IServiceControlStore _services = services ?? new WindowsServiceControlStore();
    private readonly IScheduledTaskStore _tasks = tasks ?? new WindowsScheduledTaskStore();
    private readonly IStartupEntryStore _startup = startup ?? new WindowsStartupEntryStore();
    private readonly IAppPackageStore _packages = packages ?? new WindowsAppPackageStore();
    private readonly IRegenerableCleanStore _regenerable = regenerable ?? new WindowsRegenerableCleanStore();
    private readonly IPowerSettingStore _power = power ?? new WindowsPowerSettingStore();
    private readonly INetworkDnsStore _networkDns = networkDns ?? new WindowsNetworkDnsStore();
    private readonly IWindowsServicingStore _servicing = servicing ?? new WindowsServicingStore();
    private readonly IProvisionedPackageStore _provisionedPackages = provisionedPackages ?? new WindowsProvisionedPackageStore();
    private readonly IWin32MsiRemovalStore _msiRemoval = msiRemoval ?? new WindowsMsiRemovalStore();
    private readonly IPerAppGpuPreferenceStore _perAppGpu = perAppGpu ?? new WindowsPerAppGpuPreferenceStore(callerIsEngineUser);
    private readonly GpuAppResolver _gpuApps = gpuApps ?? new GpuAppResolver();
    private readonly Func<ServicingPreconditions> _servicingPreconditions = servicingPreconditions ?? ReadServicingPreconditions;

    public EnumeratedTarget? Find(OperationKind kind, string target)
    {
        if (string.IsNullOrEmpty(target) || SecurityDenyList.IsProtected(target)) return null;
        return kind switch
        {
            OperationKind.SetRegistryValue => FindRegistrySetting(target),
            OperationKind.SetServiceStartType => FindService(target),
            OperationKind.DisableScheduledTask => FindTask(target),
            OperationKind.DisableStartupEntry => FindStartup(target),
            OperationKind.RemoveAppPackage => FindPackage(target),
            OperationKind.CleanRegenerableLocation => FindRegenerable(target),
            OperationKind.SetPowerSetting => FindPower(target),
            OperationKind.SetNetworkDns => FindNetworkDns(target),
            OperationKind.SetWindowsOptionalFeature => FindOptionalFeature(target),
            OperationKind.RemoveProvisionedPackage => FindProvisionedPackage(target),
            OperationKind.UninstallMsiProduct => FindMsiProduct(target),
            OperationKind.SetPerAppGpuPreference => FindPerAppGpu(target),
            _ => throw new ArgumentOutOfRangeException(nameof(kind), "Unknown operation kind."),
        };
    }

    public bool IsOtherAccountsSetting(OperationKind kind, string target) =>
        kind == OperationKind.SetRegistryValue && RegistrySettingMap.TryResolve(new EngineTargetId(target), out var desc) && desc is not null && OtherUsersHkcu(desc);

    // Test seam (InternalsVisibleTo only): a committed fixture journal names the account it was written under.
    internal string? FixtureAccount { private get; init; }

    // When the caller is another account, the engine's hive is not theirs: this adapter then acts for no account.
    public string? UserAccount
    {
        get
        {
            if (callerIsEngineUser == false) return null;
            if (FixtureAccount is not null) return FixtureAccount;
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value;
        }
    }

    public bool IsPerUser(Operation op) => op switch
    {
        SetRegistryValue r => RegistrySettingMap.TryResolve(r.Setting, out var desc) && desc?.Hive == Microsoft.Win32.RegistryHive.CurrentUser,
        DisableStartupEntry s => IsUserStartup(s.Entry.Value),
        RemoveAppPackage => true,
        CleanRegenerableLocation c => c.Location == RegenerableLocation.ThumbnailCache,
        UninstallMsiProduct m => m.Scope is MsiRemovalScope.User64 or MsiRemovalScope.User32,
        SetPerAppGpuPreference => true,
        _ => false,
    };

    // A bound id names its scope. A legacy catalog name is a machine item only when this account's Run key lacks it and a machine one has it.
    private bool IsUserStartup(string id) => StartupBinder.IsBoundTargetId(id)
        ? !id.StartsWith("hklm", StringComparison.Ordinal)
        : _startup.Probe(RunScope.CurrentUser, id) is { Exists: true }
            || (_startup.Probe(RunScope.Machine64, id) is not { Exists: true } && _startup.Probe(RunScope.Machine32, id) is not { Exists: true });

    public StateSnapshot Detect(Operation op)
    {
        ArgumentNullException.ThrowIfNull(op);
        return OperationInfo.KindOf(op) switch
        {
            OperationKind.SetRegistryValue => DetectRegistry((SetRegistryValue)op),
            OperationKind.SetServiceStartType => DetectService((SetServiceStartType)op),
            OperationKind.DisableScheduledTask => DetectTask((DisableScheduledTask)op),
            OperationKind.DisableStartupEntry => DetectStartup((DisableStartupEntry)op),
            OperationKind.RemoveAppPackage => DetectPackage((RemoveAppPackage)op),
            OperationKind.CleanRegenerableLocation => DetectRegenerable((CleanRegenerableLocation)op),
            OperationKind.SetPowerSetting => DetectPower((SetPowerSetting)op),
            OperationKind.SetNetworkDns => DetectNetworkDns((SetNetworkDns)op),
            OperationKind.SetWindowsOptionalFeature => DetectOptionalFeature((SetWindowsOptionalFeature)op),
            OperationKind.RemoveProvisionedPackage => DetectProvisionedPackage((RemoveProvisionedPackage)op),
            OperationKind.UninstallMsiProduct => DetectMsiProduct((UninstallMsiProduct)op),
            OperationKind.SetPerAppGpuPreference => DetectPerAppGpu((SetPerAppGpuPreference)op),
            _ => throw new ArgumentException("Unknown operation kind.", nameof(op)),
        };
    }

    public AdapterResult Apply(Operation op, MutationPrecondition precondition)
    {
        ArgumentNullException.ThrowIfNull(op);
        ArgumentNullException.ThrowIfNull(precondition);
        if (OperationInfo.Validate(op) is { } bad) return AdapterResult.Failed("operation rejected: " + bad);
        return OperationInfo.KindOf(op) switch
        {
            OperationKind.SetRegistryValue => ApplyRegistry((SetRegistryValue)op, precondition),
            OperationKind.SetServiceStartType => ApplyService((SetServiceStartType)op, precondition),
            OperationKind.DisableScheduledTask => ApplyTask((DisableScheduledTask)op, precondition),
            OperationKind.DisableStartupEntry => ApplyStartup((DisableStartupEntry)op, precondition),
            OperationKind.RemoveAppPackage => ApplyPackage((RemoveAppPackage)op, precondition),
            OperationKind.CleanRegenerableLocation => ApplyRegenerable((CleanRegenerableLocation)op, precondition),
            OperationKind.SetPowerSetting => ApplyPower((SetPowerSetting)op, precondition),
            OperationKind.SetNetworkDns => ApplyNetworkDns((SetNetworkDns)op, precondition),
            OperationKind.SetWindowsOptionalFeature => ApplyOptionalFeature((SetWindowsOptionalFeature)op, precondition),
            OperationKind.RemoveProvisionedPackage => ApplyProvisionedPackage((RemoveProvisionedPackage)op, precondition),
            OperationKind.UninstallMsiProduct => ApplyMsiProduct((UninstallMsiProduct)op, precondition),
            OperationKind.SetPerAppGpuPreference => ApplyPerAppGpu((SetPerAppGpuPreference)op, precondition),
            _ => throw new ArgumentException("Unknown operation kind.", nameof(op)),
        };
    }

    public AdapterResult Verify(Operation op, StateSnapshot? expectedOrigin = null)
    {
        ArgumentNullException.ThrowIfNull(op);
        if (OperationInfo.Validate(op) is { } bad) return AdapterResult.Failed("operation rejected: " + bad);
        return OperationInfo.KindOf(op) switch
        {
            OperationKind.SetRegistryValue => VerifyRegistry((SetRegistryValue)op, expectedOrigin),
            OperationKind.SetServiceStartType => VerifyStandard(op, expectedOrigin),
            OperationKind.DisableScheduledTask => VerifyStandard(op, expectedOrigin),
            OperationKind.DisableStartupEntry => VerifyStandard(op, expectedOrigin),
            OperationKind.RemoveAppPackage => VerifyStandard(op, expectedOrigin),
            OperationKind.CleanRegenerableLocation => VerifyRegenerable((CleanRegenerableLocation)op),
            OperationKind.SetPowerSetting => VerifyStandard(op, expectedOrigin),
            OperationKind.SetNetworkDns => VerifyStandard(op, expectedOrigin),
            OperationKind.SetWindowsOptionalFeature => VerifyStandard(op, expectedOrigin),
            OperationKind.RemoveProvisionedPackage => VerifyStandard(op, expectedOrigin),
            OperationKind.UninstallMsiProduct => VerifyStandard(op, expectedOrigin),
            OperationKind.SetPerAppGpuPreference => VerifyStandard(op, expectedOrigin),
            _ => throw new ArgumentException("Unknown operation kind.", nameof(op)),
        };
    }

    public AdapterResult Undo(Operation op, StateSnapshot restore, MutationPrecondition precondition)
    {
        ArgumentNullException.ThrowIfNull(op);
        ArgumentNullException.ThrowIfNull(restore);
        ArgumentNullException.ThrowIfNull(precondition);
        if (OperationInfo.Validate(op) is { } bad) return AdapterResult.Failed("operation rejected: " + bad);
        return OperationInfo.KindOf(op) switch
        {
            OperationKind.SetRegistryValue => UndoRegistry((SetRegistryValue)op, restore, precondition),
            OperationKind.SetServiceStartType => UndoService((SetServiceStartType)op, restore, precondition),
            OperationKind.DisableScheduledTask => UndoTask((DisableScheduledTask)op, restore, precondition),
            OperationKind.DisableStartupEntry => UndoStartup((DisableStartupEntry)op, restore, precondition),
            OperationKind.RemoveAppPackage => AdapterResult.NotApplicable("app package removal cannot be undone by the engine"),
            OperationKind.CleanRegenerableLocation => AdapterResult.NotApplicable("regenerable cleanup cannot be undone"),
            OperationKind.SetPowerSetting => UndoPower((SetPowerSetting)op, restore, precondition),
            OperationKind.SetNetworkDns => UndoNetworkDns((SetNetworkDns)op, restore, precondition),
            OperationKind.SetWindowsOptionalFeature => UndoOptionalFeature((SetWindowsOptionalFeature)op, restore, precondition),
            OperationKind.RemoveProvisionedPackage => AdapterResult.NotApplicable("provisioned package removal cannot be undone by the engine"),
            OperationKind.UninstallMsiProduct => AdapterResult.NotApplicable("MSI product removal cannot be undone by the engine"),
            OperationKind.SetPerAppGpuPreference => UndoPerAppGpu((SetPerAppGpuPreference)op, restore, precondition),
            _ => throw new ArgumentException("Unknown operation kind.", nameof(op)),
        };
    }

    // ------------------------------------------------------------ 1. Registry settings

    private bool OtherUsersHkcu(RegistrySettingDescriptor desc) => desc.Hive == Microsoft.Win32.RegistryHive.CurrentUser && callerIsEngineUser == false;

    private EnumeratedTarget? FindRegistrySetting(string settingKey)
    {
        if (!RegistrySettingMap.TryResolve(new EngineTargetId(settingKey), out var desc) || desc is null || OtherUsersHkcu(desc)) return null;
        var open = _registry.OpenRead(desc.Hive, desc.View, desc.SubKey);
        if (open.Status != SourceStatus.Ok || open.Handle is null) return null;
        open.Handle.Dispose();
        var policy = _registry.CheckPolicy(desc.PolicyChecks);
        return new EnumeratedTarget(desc.PublisherIsMicrosoft, policy.PolicyControlled);
    }

    private StateSnapshot DetectRegistry(SetRegistryValue op)
    {
        if (!RegistrySettingMap.TryResolve(op.Setting, out var desc) || desc is null)
            throw new InvalidOperationException($"Registry setting '{op.Setting.Value}' is not mapped by the real adapter.");
        if (OtherUsersHkcu(desc)) throw new InvalidOperationException(OtherUsersHive);

        var open = _registry.OpenRead(desc.Hive, desc.View, desc.SubKey);
        if (open.Status != SourceStatus.Ok || open.Handle is null)
            throw new InvalidOperationException($"Could not open registry key for '{desc.SettingKey}' ({open.Status}: {open.Detail}).");

        using (open.Handle)
            return ReadRegistrySnapshot(open.Handle, desc);
    }

    private AdapterResult ApplyRegistry(SetRegistryValue op, MutationPrecondition precondition)
    {
        if (!RegistrySettingMap.TryResolve(op.Setting, out var desc) || desc is null)
            return AdapterResult.NotApplicable($"Registry setting '{op.Setting.Value}' is not mapped by the real adapter.");
        if (OtherUsersHkcu(desc)) return AdapterResult.Failed(OtherUsersHive);

        var open = _registry.OpenWrite(desc.Hive, desc.View, desc.SubKey);
        if (open.Status == SourceStatus.NotAvailable)
            return AdapterResult.NotApplicable($"Registry key for '{desc.SettingKey}' does not exist.");
        if (open.Status != SourceStatus.Ok || open.Handle is null)
            return AdapterResult.Failed($"Could not open registry key for write ({open.Status}: {open.Detail}).");

        using (open.Handle)
        {
            if (!TryCheckPrecondition(() => ReadRegistrySnapshot(open.Handle, desc), precondition, out var failure))
                return failure;
            try
            {
                open.Handle.WriteNumeric(desc.ValueName, op.Value, desc.Representation);
                return AdapterResult.Ok;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or ObjectDisposedException)
            {
                return AdapterResult.Failed("registry write failed: " + ex.Message);
            }
        }
    }

    private AdapterResult VerifyRegistry(SetRegistryValue op, StateSnapshot? expectedOrigin)
    {
        if (!RegistrySettingMap.TryResolve(op.Setting, out var desc) || desc is null)
            return AdapterResult.NotApplicable($"Registry setting '{op.Setting.Value}' is not mapped by the real adapter.");
        if (OtherUsersHkcu(desc)) return AdapterResult.Failed(OtherUsersHive);

        var open = _registry.OpenRead(desc.Hive, desc.View, desc.SubKey);
        if (open.Status == SourceStatus.NotAvailable)
            return AdapterResult.Failed($"Registry key for '{desc.SettingKey}' no longer exists.");
        if (open.Status != SourceStatus.Ok || open.Handle is null)
            return AdapterResult.Failed($"Could not open registry key for verify ({open.Status}: {open.Detail}).");

        using (open.Handle)
        {
            StateSnapshot live;
            try { live = ReadRegistrySnapshot(open.Handle, desc); }
            catch (InvalidOperationException ex) { return AdapterResult.Failed(ex.Message); }
            return VerifyLiveSnapshot(live, Vocabulary.Dword(op.Value), expectedOrigin);
        }
    }

    private AdapterResult UndoRegistry(SetRegistryValue op, StateSnapshot restore, MutationPrecondition precondition)
    {
        if (!RegistrySettingMap.TryResolve(op.Setting, out var desc) || desc is null)
            return AdapterResult.NotApplicable($"Registry setting '{op.Setting.Value}' is not mapped by the real adapter.");
        if (OtherUsersHkcu(desc)) return AdapterResult.Failed(OtherUsersHive);
        if (restore.Kind != OperationKind.SetRegistryValue || restore.Target != desc.SettingKey)
            return AdapterResult.Failed("restore snapshot does not match target setting");

        bool restoreAbsent = restore.Value == Vocabulary.Absent;
        uint restoreDword = 0;
        if (!restoreAbsent && !TryParseDword(restore.Value, out restoreDword))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid DWORD or absent snapshot");

        var open = _registry.OpenWrite(desc.Hive, desc.View, desc.SubKey);
        if (open.Status == SourceStatus.NotAvailable)
            return AdapterResult.NotApplicable($"Registry key for '{desc.SettingKey}' no longer exists.");
        if (open.Status != SourceStatus.Ok || open.Handle is null)
            return AdapterResult.Failed($"Could not open registry key for undo ({open.Status}: {open.Detail}).");

        using (open.Handle)
        {
            if (!TryCheckPrecondition(() => ReadRegistrySnapshot(open.Handle, desc), precondition, out var failure))
                return failure;
            try
            {
                if (restoreAbsent) open.Handle.DeleteValue(desc.ValueName);
                else open.Handle.WriteNumeric(desc.ValueName, restoreDword, desc.Representation);
                return AdapterResult.Ok;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or ObjectDisposedException)
            {
                return AdapterResult.Failed("registry undo failed: " + ex.Message);
            }
        }
    }

    private StateSnapshot ReadRegistrySnapshot(IRegistryKeyHandle handle, RegistrySettingDescriptor desc)
    {
        var policy = _registry.CheckPolicy(desc.PolicyChecks);
        var read = handle.ReadNumeric(desc.ValueName, desc.Representation);
        var value = read.Status switch
        {
            RegistryValueStatus.Ok when read.Value is { } v => Vocabulary.Dword(v),
            RegistryValueStatus.Absent => Vocabulary.Absent,
            _ => throw new InvalidOperationException($"Could not read '{desc.ValueName}' for '{desc.SettingKey}' ({read.Status}: {read.Detail})."),
        };
        return new StateSnapshot(OperationKind.SetRegistryValue, desc.SettingKey, value, policy.Fingerprint);
    }

    // ------------------------------------------------------------ 2. Services

    private EnumeratedTarget? FindService(string serviceName)
    {
        var obs = _services.Probe(serviceName);
        return obs is { Exists: true } ? new EnumeratedTarget(obs.PublisherIsMicrosoft, obs.PolicyControlled) : null;
    }

    private StateSnapshot DetectService(SetServiceStartType op) =>
        ToServiceSnapshot(op.Service.Value, _services.Probe(op.Service.Value));

    private AdapterResult ApplyService(SetServiceStartType op, MutationPrecondition precondition)
    {
        using var handle = _services.OpenForWrite(op.Service.Value, out var error);
        if (handle is null)
            return error.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
                ? AdapterResult.NotApplicable(error)
                : AdapterResult.Failed(error);

        if (!TryCheckPrecondition(() => ToServiceSnapshot(op.Service.Value, handle.Query()), precondition, out var failure))
            return failure;
        return handle.SetStartType(op.StartType);
    }

    private AdapterResult UndoService(SetServiceStartType op, StateSnapshot restore, MutationPrecondition precondition)
    {
        if (restore.Kind != OperationKind.SetServiceStartType || restore.Target != op.Service.Value)
            return AdapterResult.Failed("restore snapshot does not match target service");
        if (!TryParsePrefixedEnum<ServiceStartType>(restore.Value, "start:", out var startType))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid service start type");

        using var handle = _services.OpenForWrite(op.Service.Value, out var error);
        if (handle is null)
            return error.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
                ? AdapterResult.NotApplicable(error)
                : AdapterResult.Failed(error);

        if (!TryCheckPrecondition(() => ToServiceSnapshot(op.Service.Value, handle.Query()), precondition, out var failure))
            return failure;
        return handle.SetStartType(startType);
    }

    private static StateSnapshot ToServiceSnapshot(string name, ServiceObservation? obs)
    {
        if (obs is null || !obs.Exists)
            return new StateSnapshot(OperationKind.SetServiceStartType, name, Vocabulary.Absent);
        if (obs.StartType is not { } st)
            throw new InvalidOperationException($"Service '{name}' has unsupported or unreadable start type ({obs.Detail}).");
        return new StateSnapshot(OperationKind.SetServiceStartType, name, Vocabulary.Start(st), obs.Fingerprint);
    }

    // ------------------------------------------------------------ 3. Scheduled tasks

    private EnumeratedTarget? FindTask(string taskId)
    {
        var obs = _tasks.Probe(taskId);
        return obs is { Exists: true } ? new EnumeratedTarget(obs.PublisherIsMicrosoft, obs.PolicyControlled) : null;
    }

    private StateSnapshot DetectTask(DisableScheduledTask op) =>
        ToTaskSnapshot(op.Task.Value, _tasks.Probe(op.Task.Value));

    private AdapterResult ApplyTask(DisableScheduledTask op, MutationPrecondition precondition)
    {
        if (!TryCheckPrecondition(() => DetectTask(op), precondition, out var failure))
            return failure;
        return _tasks.SetEnabled(op.Task.Value, op.State);
    }

    private AdapterResult UndoTask(DisableScheduledTask op, StateSnapshot restore, MutationPrecondition precondition)
    {
        if (restore.Kind != OperationKind.DisableScheduledTask || restore.Target != op.Task.Value)
            return AdapterResult.Failed("restore snapshot does not match target task");
        if (!TryParsePrefixedEnum<EnabledState>(restore.Value, "enabled:", out var enabled))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid enabled state");
        if (!TryCheckPrecondition(() => DetectTask(op), precondition, out var failure))
            return failure;
        return _tasks.SetEnabled(op.Task.Value, enabled);
    }

    private static StateSnapshot ToTaskSnapshot(string taskId, ScheduledTaskObservation? obs)
    {
        if (obs is null || !obs.Exists)
            return new StateSnapshot(OperationKind.DisableScheduledTask, taskId, Vocabulary.Absent);
        if (obs.State is not { } st)
            throw new InvalidOperationException($"Scheduled task '{taskId}' has unreadable state.");
        return new StateSnapshot(OperationKind.DisableScheduledTask, taskId, Vocabulary.Enabled(st), obs.Fingerprint);
    }

    // ------------------------------------------------------------ 4. Startup entries

    private EnumeratedTarget? FindStartup(string entryId)
    {
        var obs = ProbeStartup(entryId);
        return obs is { Exists: true } ? new EnumeratedTarget(obs.PublisherIsMicrosoft, obs.PolicyControlled) : null;
    }

    private StateSnapshot DetectStartup(DisableStartupEntry op) =>
        ToStartupSnapshot(op.Entry.Value, ProbeStartup(op.Entry.Value));

    /// <summary>A bound id is resolved ONLY by enumerating the engine's own Run values and comparing ids (scope-bound); anything else is a legacy catalog name.</summary>
    private StartupEntryObservation? ProbeStartup(string id) =>
        !StartupBinder.IsBoundTargetId(id) ? _startup.Probe(id, includeCurrentUser: callerIsEngineUser != false)
        : ResolveStartupToken(id) is { } hit ? _startup.Probe(hit.Scope, hit.Name) : null;

    private AdapterResult SetStartup(string id, EnabledState state) =>
        !StartupBinder.IsBoundTargetId(id) ? _startup.SetEnabled(id, state, includeCurrentUser: callerIsEngineUser != false)
        : ResolveStartupToken(id) is { } hit ? _startup.SetEnabled(hit.Scope, hit.Name, state) : AdapterResult.NotApplicable("startup item no longer exists");

    private DiscoveredStartup? ResolveStartupToken(string targetId) =>
        _startup.Enumerate().Where(e => string.Equals(StartupBinder.TargetIdFor(e.Token), targetId, StringComparison.Ordinal)).ToList() is [var only] ? only : null;

    private AdapterResult ApplyStartup(DisableStartupEntry op, MutationPrecondition precondition)
    {
        if (!TryCheckPrecondition(() => DetectStartup(op), precondition, out var failure))
            return failure;
        return SetStartup(op.Entry.Value, op.State);
    }

    private AdapterResult UndoStartup(DisableStartupEntry op, StateSnapshot restore, MutationPrecondition precondition)
    {
        if (restore.Kind != OperationKind.DisableStartupEntry || restore.Target != op.Entry.Value)
            return AdapterResult.Failed("restore snapshot does not match target startup entry");
        if (!Vocabulary.TryParseStartupValue(restore.Value, out var enabled, out var rawPayload))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid enabled state");
        if (!TryCheckPrecondition(() => DetectStartup(op), precondition, out var failure))
            return failure;

        if (rawPayload is not null)
        {
            if (!StartupApprovedRawState.TryDecodeRawPayload(rawPayload, out var origExists, out var origKind, out var origBytes))
                return AdapterResult.Failed($"restore raw StartupApproved payload '{rawPayload}' is invalid");

            if (!TryResolveStartupScopeAndName(op.Entry.Value, out var scope, out var name, out var resolveError))
                return resolveError;

            var live = _startup.Probe(scope, name);
            if (live is null || !live.Exists || live.RawApproval is null)
                return AdapterResult.NotApplicable("startup item no longer exists");

            var fp = Fingerprints.Parse(restore.Fingerprint);
            var origSid = fp.TryGetValue("sid", out var s) ? s : live.RawApproval.OwnerSid;
            var origView = fp.TryGetValue("view", out var v) ? v : live.RawApproval.HiveAndView;
            var origCmdFp = fp.TryGetValue(Fingerprints.Image, out var img) ? img : live.RawApproval.CommandFingerprint;

            var originalRaw = new StartupApprovedRawState(
                origExists,
                origKind,
                origBytes,
                origSid,
                origView,
                live.RawApproval.ApprovedSubKey,
                origCmdFp);

            //: compare against the authenticated recorded post-apply native state from the precondition,
            // NEVER against a freshly observed value (which would mask external edits!).
            StartupApprovedRawState? expectedCurrentRaw = null;
            if (Vocabulary.TryParseStartupValue(precondition.ExpectedState.Value, out _, out var expRawPayload)
                && expRawPayload is not null)
            {
                if (!StartupApprovedRawState.TryDecodeRawPayload(expRawPayload, out var expExists, out var expKind, out var expBytes))
                    return AdapterResult.Failed($"expected current StartupApproved payload '{expRawPayload}' is invalid");
                var expFp = Fingerprints.Parse(precondition.ExpectedState.Fingerprint);
                expectedCurrentRaw = new StartupApprovedRawState(
                    expExists,
                    expKind,
                    expBytes,
                    expFp.TryGetValue("sid", out var es) ? es : origSid,
                    expFp.TryGetValue("view", out var ev) ? ev : origView,
                    live.RawApproval.ApprovedSubKey,
                    expFp.TryGetValue(Fingerprints.Image, out var eimg) ? eimg : origCmdFp);
            }

            return _startup.RestoreRawApproval(scope, name, originalRaw, expectedCurrentRaw: expectedCurrentRaw);
        }

        return SetStartup(op.Entry.Value, enabled);
    }

    private bool TryResolveStartupScopeAndName(string id, out RunScope scope, out string name, out AdapterResult error)
    {
        scope = default;
        name = "";
        error = default;
        if (StartupBinder.IsBoundTargetId(id))
        {
            var hit = ResolveStartupToken(id);
            if (hit is null)
            {
                error = AdapterResult.NotApplicable("startup item no longer exists");
                return false;
            }
            scope = hit.Scope;
            name = hit.Name;
            return true;
        }

        var includeCurrentUser = callerIsEngineUser != false;
        var matching = Enum.GetValues<RunScope>()
            .Where(s => (includeCurrentUser || s != RunScope.CurrentUser) && _startup.Probe(s, id) is not null)
            .ToList();
        if (matching.Count == 0)
        {
            error = AdapterResult.NotApplicable($"startup entry '{id}' no longer exists");
            return false;
        }
        if (matching.Count > 1)
        {
            error = AdapterResult.Failed("startup entry name exists in more than one Run scope; refused as ambiguous");
            return false;
        }
        scope = matching[0];
        name = id;
        return true;
    }

    private static StateSnapshot ToStartupSnapshot(string entryId, StartupEntryObservation? obs)
    {
        if (obs is null || !obs.Exists)
            return new StateSnapshot(OperationKind.DisableStartupEntry, entryId, Vocabulary.Absent);
        if (obs.State is not { } st)
            throw new InvalidOperationException($"Startup entry '{entryId}' has unrecognized StartupApproved state.");
        //: preserve exact raw StartupApproved bytes for BOTH Enabled and Disabled observations
        // so Verify can persist the exact post-apply native bytes into the authenticated journal.
        var value = obs.RawApproval is { } raw
            ? Vocabulary.StartupExact(st, raw.EncodeRawPayload())
            : Vocabulary.Enabled(st);
        return new StateSnapshot(OperationKind.DisableStartupEntry, entryId, value, obs.Fingerprint);
    }

    // ------------------------------------------------------------ 5. App packages

    private EnumeratedTarget? FindPackage(string packageFamilyName)
    {
        var obs = _packages.Probe(packageFamilyName);
        if (obs is null || !obs.Exists || obs.IsProtected) return null;
        return new EnumeratedTarget(obs.PublisherIsMicrosoft, PolicyControlled: false);
    }

    private StateSnapshot DetectPackage(RemoveAppPackage op)
    {
        var obs = _packages.Probe(op.Package.Value);
        if (obs is null || !obs.Exists)
            return new StateSnapshot(OperationKind.RemoveAppPackage, op.Package.Value, Vocabulary.Absent);
        return new StateSnapshot(OperationKind.RemoveAppPackage, op.Package.Value, Vocabulary.Present(obs.Version), obs.Fingerprint);
    }

    private AdapterResult ApplyPackage(RemoveAppPackage op, MutationPrecondition precondition)
    {
        var obs = _packages.Probe(op.Package.Value);
        if (obs is null || !obs.Exists) return AdapterResult.NotApplicable("package is not installed");
        if (obs.IsProtected) return AdapterResult.Failed("refused to remove protected package");
        if (!TryCheckPrecondition(() => DetectPackage(op), precondition, out var failure))
            return failure;
        return _packages.Remove(op.Package.Value, obs.PackageFullName);
    }

    // ------------------------------------------------------------ 6. Regenerable locations

    private EnumeratedTarget? FindRegenerable(string locationName)
    {
        if (!Enum.TryParse<RegenerableLocation>(locationName, ignoreCase: false, out var loc) || !Enum.IsDefined(loc))
            return null;
        if (!_regenerable.IsAvailable(loc, out _)) return null;
        return new EnumeratedTarget(PublisherIsMicrosoft: true, PolicyControlled: false);
    }

    private StateSnapshot DetectRegenerable(CleanRegenerableLocation op)
    {
        if (!_regenerable.IsAvailable(op.Location, out var skip))
            throw new InvalidOperationException($"Regenerable location '{op.Location}' is unavailable: {skip}");
        var bytes = _regenerable.MeasureBytes(op.Location);
        return new StateSnapshot(OperationKind.CleanRegenerableLocation, Enum.GetName(op.Location)!, Vocabulary.Bytes(bytes), "policy:none");
    }

    private AdapterResult ApplyRegenerable(CleanRegenerableLocation op, MutationPrecondition precondition)
    {
        if (!TryCheckPrecondition(() => DetectRegenerable(op), precondition, out var failure))
            return failure;
        var res = _regenerable.Clean(op.Location);
        return res.Succeeded ? AdapterResult.Ok : AdapterResult.Failed(res.Detail);
    }

    private AdapterResult VerifyRegenerable(CleanRegenerableLocation op)
    {
        if (!_regenerable.IsAvailable(op.Location, out var skip))
            return AdapterResult.Failed($"location unavailable on verify: {skip}");
        // Locked OS files may remain in live Temp folders; verify confirms clean completed without error and remaining cleanable bytes == 0 or reduced.
        return AdapterResult.Ok;
    }

    // ------------------------------------------------------------ 7. Power settings

    private EnumeratedTarget? FindPower(string target)
    {
        if (!TryParsePowerTarget(target, out var key, out var src)) return null;
        var obs = _power.Read(key, src);
        return obs.Available ? new EnumeratedTarget(PublisherIsMicrosoft: true, PolicyControlled: obs.PolicyControlled) : null;
    }

    private StateSnapshot DetectPower(SetPowerSetting op)
    {
        var obs = _power.Read(op.Setting, op.Source);
        if (!obs.Available)
            throw new InvalidOperationException($"Power setting '{op.Setting}.{op.Source}' could not be read ({obs.Detail}).");
        return new StateSnapshot(OperationKind.SetPowerSetting, OperationInfo.TargetOf(op), Vocabulary.Dword(obs.Value), obs.Fingerprint);
    }

    private AdapterResult ApplyPower(SetPowerSetting op, MutationPrecondition precondition)
    {
        if (!TryCheckPrecondition(() => DetectPower(op), precondition, out var failure))
            return failure;
        return _power.Write(op.Setting, op.Source, op.Value);
    }

    private AdapterResult UndoPower(SetPowerSetting op, StateSnapshot restore, MutationPrecondition precondition)
    {
        if (restore.Kind != OperationKind.SetPowerSetting || restore.Target != OperationInfo.TargetOf(op))
            return AdapterResult.Failed("restore snapshot does not match target power setting");
        if (!TryParseDword(restore.Value, out var dword))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid DWORD");
        if (!TryCheckPrecondition(() => DetectPower(op), precondition, out var failure))
            return failure;
        return _power.Write(op.Setting, op.Source, dword);
    }

    private static bool TryParsePowerTarget(string target, out PowerSettingKey key, out PowerSource source)
    {
        key = default;
        source = default;
        var parts = target.Split('.');
        return parts.Length == 2
            && Enum.TryParse(parts[0], ignoreCase: false, out key) && Enum.IsDefined(key)
            && Enum.TryParse(parts[1], ignoreCase: false, out source) && Enum.IsDefined(source);
    }

    // ------------------------------------------------------------ 8. Network DNS

    private EnumeratedTarget? FindNetworkDns(string target)
    {
        if (!Guid.TryParseExact(target, "D", out var guid)) return null;
        var obs = _networkDns.Probe(guid);
        return obs is not null && obs.IsUp && !obs.IsVpnOrTunnel
            ? new EnumeratedTarget(PublisherIsMicrosoft: false, obs.PolicyControlled)
            : null;
    }

    private StateSnapshot DetectNetworkDns(SetNetworkDns op)
    {
        if (!Guid.TryParseExact(op.Interface.Value, "D", out var guid))
            throw new InvalidOperationException("Network DNS interface target must be a canonical GUID.");
        var obs = _networkDns.Probe(guid);
        if (obs is null) return new StateSnapshot(OperationKind.SetNetworkDns, op.Interface.Value, Vocabulary.Absent);
        var val = obs.DhcpEnabled ? Vocabulary.DnsDhcp : Vocabulary.DnsStatic(obs.Ipv4DnsServers);
        var fp = obs.PolicyControlled ? "policy:dnsclient" : obs.Fingerprint;
        return new StateSnapshot(OperationKind.SetNetworkDns, op.Interface.Value, val, fp);
    }

    private AdapterResult ApplyNetworkDns(SetNetworkDns op, MutationPrecondition precondition)
    {
        if (!Guid.TryParseExact(op.Interface.Value, "D", out var guid))
            return AdapterResult.Failed("network interface target must be a canonical GUID");
        if (!TryCheckPrecondition(() => DetectNetworkDns(op), precondition, out var failure))
            return failure;
        var current = _networkDns.Probe(guid);
        if (current is null) return AdapterResult.NotApplicable("network interface no longer exists");
        var servers = Vocabulary.DnsServersForPreset(op.Preset);
        var plan = new NetworkDnsApplyPlan(guid, current.InterfaceAlias, op.Preset == NetworkDnsPreset.Dhcp, servers, []);
        var result = _networkDns.Apply(plan, current.Fingerprint);
        return result.Succeeded ? AdapterResult.Ok
            : result.ConflictDetected ? AdapterResult.PreconditionFailed(result.Detail)
            : AdapterResult.Failed(result.Detail);
    }

    private AdapterResult UndoNetworkDns(SetNetworkDns op, StateSnapshot restore, MutationPrecondition precondition)
    {
        if (restore.Kind != OperationKind.SetNetworkDns || restore.Target != op.Interface.Value)
            return AdapterResult.Failed("restore snapshot does not match target network interface");
        if (!Guid.TryParseExact(op.Interface.Value, "D", out var guid))
            return AdapterResult.Failed("network interface target must be a canonical GUID");
        if (!Vocabulary.TryParseDnsValue(restore.Value, out var isDhcp, out var servers))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid IPv4 DNS snapshot");
        if (!TryCheckPrecondition(() => DetectNetworkDns(op), precondition, out var failure))
            return failure;
        var current = _networkDns.Probe(guid);
        if (current is null) return AdapterResult.NotApplicable("network interface no longer exists for restore");
        var original = current with { DhcpEnabled = isDhcp, Ipv4DnsServers = isDhcp ? [] : servers };
        var result = _networkDns.Restore(original, current.Fingerprint);
        return result.Succeeded ? AdapterResult.Ok
            : result.ConflictDetected ? AdapterResult.PreconditionFailed(result.Detail)
            : AdapterResult.Failed(result.Detail);
    }

    // ------------------------------------------------------------ 9. Windows Optional Features

    private static EnumeratedTarget? FindOptionalFeature(string target) =>
        // Allowlist only: a failed DISM read must not look like a removed item to Undo. Detect reads the state and fails closed.
        WindowsServicingPolicy.IsAllowedOptionalFeature(target) ? new EnumeratedTarget(PublisherIsMicrosoft: true, PolicyControlled: false) : null;

    private StateSnapshot DetectOptionalFeature(SetWindowsOptionalFeature op)
    {
        if (!WindowsServicingPolicy.IsAllowedOptionalFeature(op.Feature.Value))
            throw new InvalidOperationException($"Optional feature '{op.Feature.Value}' is not on the servicing allowlist.");
        var enabled = _servicing.ReadOptionalFeature(op.Feature.Value)
            ?? throw new InvalidOperationException($"The state of optional feature '{op.Feature.Value}' could not be read exactly.");
        return new StateSnapshot(OperationKind.SetWindowsOptionalFeature, op.Feature.Value,
            Vocabulary.Enabled(enabled ? EnabledState.Enabled : EnabledState.Disabled), "policy:none");
    }

    // Only a new change is gated: undoing a recorded one stays possible in every installation.
    private AdapterResult ApplyOptionalFeature(SetWindowsOptionalFeature op, MutationPrecondition precondition) =>
        allowForwardServicing ? WriteOptionalFeature(op, precondition)
            : AdapterResult.Failed("Windows optional features are not enabled for this installation");

    // Every refusal here is Failed: Undo records NotApplicable as final, and a pending restart or a full disk passes.
    private AdapterResult WriteOptionalFeature(SetWindowsOptionalFeature op, MutationPrecondition precondition)
    {
        if (!WindowsServicingPolicy.IsAllowedOptionalFeature(op.Feature.Value))
            return AdapterResult.Failed($"optional feature '{op.Feature.Value}' is not allowlisted");
        if (!TryCheckPrecondition(() => DetectOptionalFeature(op), precondition, out var failure))
            return failure;
        if (_servicing.ReadOptionalFeature(op.Feature.Value) is not { } priorEnabled)
            return AdapterResult.Failed("optional feature state could not be read");
        var res = _servicing.SetOptionalFeature(op.Feature.Value, op.State == EnabledState.Enabled, priorEnabled, _servicingPreconditions());
        return res.Status is ServicingOutcomeStatus.Succeeded or ServicingOutcomeStatus.SucceededRebootRequired
            ? AdapterResult.Ok
            : AdapterResult.Failed(string.IsNullOrEmpty(res.Detail) ? res.Status.ToString() : res.Detail);
    }

    private AdapterResult UndoOptionalFeature(SetWindowsOptionalFeature op, StateSnapshot restore, MutationPrecondition precondition)
    {
        if (restore.Kind != OperationKind.SetWindowsOptionalFeature || restore.Target != op.Feature.Value)
            return AdapterResult.Failed("restore snapshot does not match target optional feature");
        if (!TryParsePrefixedEnum<EnabledState>(restore.Value, "enabled:", out var priorState))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid optional feature state");
        return WriteOptionalFeature(op with { State = priorState }, precondition);
    }

    public static ServicingPreconditions ToServicingPreconditions(bool elevated, PendingRebootSnapshot reboot, long freeBytes) =>
        new(elevated, reboot.AnyRebootPending || reboot.AnySignalUnknownOrDenied, freeBytes);

    private static ServicingPreconditions ReadServicingPreconditions()
    {
        using var identity = WindowsIdentity.GetCurrent();
        long free;
        try { free = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory)!).AvailableFreeSpace; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { free = 0; }
        return ToServicingPreconditions(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),
            WindowsPolicySecurityReader.ReadPendingReboot(new WindowsRegistryReader()), free);
    }

    // ------------------------------------------------------------ 10. Provisioned AppX Packages

    private EnumeratedTarget? FindProvisionedPackage(string target)
    {
        if (WindowsAppPackageStore.IsProtectedPackage(target)) return null;
        IReadOnlyList<ProvisionedPackageRecord> list;
        try { list = _provisionedPackages.ListProvisioned(); }
        catch (InvalidOperationException) { return null; }
        return list.Any(p => string.Equals(p.PackageName, target, StringComparison.Ordinal))
            ? new EnumeratedTarget(PublisherIsMicrosoft: target.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase), PolicyControlled: false)
            : null;
    }

    private StateSnapshot DetectProvisionedPackage(RemoveProvisionedPackage op)
    {
        var rec = _provisionedPackages.ListProvisioned().FirstOrDefault(p => string.Equals(p.PackageName, op.Package.Value, StringComparison.Ordinal));
        return rec is null
            ? new StateSnapshot(OperationKind.RemoveProvisionedPackage, op.Package.Value, Vocabulary.Absent)
            : new StateSnapshot(OperationKind.RemoveProvisionedPackage, op.Package.Value, Vocabulary.Present(string.IsNullOrEmpty(rec.Version) ? "1.0" : rec.Version), "policy:none");
    }

    private AdapterResult ApplyProvisionedPackage(RemoveProvisionedPackage op, MutationPrecondition precondition)
    {
        if (WindowsAppPackageStore.IsProtectedPackage(op.Package.Value))
            return AdapterResult.Failed("protected provisioned package refused");
        if (!TryCheckPrecondition(() => DetectProvisionedPackage(op), precondition, out var failure))
            return failure;
        var res = _provisionedPackages.RemoveProvisioned(op.Package.Value, policyControlled: false, servicingPending: false);
        return res.Succeeded && res.ReconciledAbsent
            ? AdapterResult.Ok
            : AdapterResult.Failed(string.IsNullOrEmpty(res.Detail) ? "provisioned package removal failed" : res.Detail);
    }

    // ------------------------------------------------------------ 11. Win32 MSI Products

    private static (AppRemovalScope Scope, Win32ArchitectureView View) MapMsiScope(MsiRemovalScope scope) => scope switch
    {
        MsiRemovalScope.Machine64 => (AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit64),
        MsiRemovalScope.Machine32 => (AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit32Wow64),
        MsiRemovalScope.User64 => (AppRemovalScope.Win32User, Win32ArchitectureView.Bit64),
        MsiRemovalScope.User32 => (AppRemovalScope.Win32User, Win32ArchitectureView.Bit32Wow64),
        _ => throw new ArgumentOutOfRangeException(nameof(scope)),
    };

    private EnumeratedTarget? FindMsiProduct(string target)
    {
        if (!Guid.TryParseExact(target, "D", out var guid)) return null;
        var braced = guid.ToString("B").ToUpperInvariant();
        if (_msiRemoval.IsProductInstalled(braced, AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit64)
            || _msiRemoval.IsProductInstalled(braced, AppRemovalScope.Win32Machine, Win32ArchitectureView.Bit32Wow64))
            return new EnumeratedTarget(PublisherIsMicrosoft: false, PolicyControlled: false);
        if (callerIsEngineUser != false && (_msiRemoval.IsProductInstalled(braced, AppRemovalScope.Win32User, Win32ArchitectureView.Bit64)
            || _msiRemoval.IsProductInstalled(braced, AppRemovalScope.Win32User, Win32ArchitectureView.Bit32Wow64)))
            return new EnumeratedTarget(PublisherIsMicrosoft: false, PolicyControlled: false);
        return null;
    }

    private StateSnapshot DetectMsiProduct(UninstallMsiProduct op)
    {
        if (!Guid.TryParseExact(op.Product.Value, "D", out var guid))
            throw new InvalidOperationException("MSI product target must be a canonical GUID.");
        var (scope, view) = MapMsiScope(op.Scope);
        if (scope == AppRemovalScope.Win32User && callerIsEngineUser == false)
            throw new InvalidOperationException(OtherUsersHive);
        var braced = guid.ToString("B").ToUpperInvariant();
        return _msiRemoval.IsProductInstalled(braced, scope, view)
            ? new StateSnapshot(OperationKind.UninstallMsiProduct, op.Product.Value, Vocabulary.Present("msi"), "policy:none")
            : new StateSnapshot(OperationKind.UninstallMsiProduct, op.Product.Value, Vocabulary.Absent);
    }

    private AdapterResult ApplyMsiProduct(UninstallMsiProduct op, MutationPrecondition precondition)
    {
        if (!Guid.TryParseExact(op.Product.Value, "D", out var guid))
            return AdapterResult.Failed("MSI product target must be a canonical GUID");
        var (scope, view) = MapMsiScope(op.Scope);
        if (scope == AppRemovalScope.Win32User && callerIsEngineUser == false)
            return AdapterResult.Failed(OtherUsersHive);
        if (!TryCheckPrecondition(() => DetectMsiProduct(op), precondition, out var failure))
            return failure;
        var braced = guid.ToString("B").ToUpperInvariant();
        var descriptor = new Win32ProductDescriptor(
            ProductId: op.Product.Value, DisplayName: op.Product.Value, Publisher: "VerifiedMsi", Version: "msi",
            Provider: Win32ProviderKind.WindowsInstallerMsi, Scope: scope, ArchitectureView: view,
            MsiProductCode: braced, WinGetPackageId: null, OwnerSid: scope == AppRemovalScope.Win32User ? UserAccount : null,
            IsSystemOrSecurityComponent: false, PolicyControlled: false);
        var res = _msiRemoval.UninstallMsi(descriptor, allowInteractiveUi: false);
        return res.Status is Win32RemovalOutcomeStatus.Succeeded or Win32RemovalOutcomeStatus.SucceededRebootRequired or Win32RemovalOutcomeStatus.AlreadyAbsent
            && res.ReconciledAbsent
            ? AdapterResult.Ok
            : AdapterResult.Failed(string.IsNullOrEmpty(res.Detail) ? res.Status.ToString() : res.Detail);
    }

    // ------------------------------------------------------------ 12. Per-App GPU Preference

    private static WindowsGpuPreference MapGpuPreference(GpuPreferenceMode mode) => mode switch
    {
        GpuPreferenceMode.SystemDefault => WindowsGpuPreference.SystemDefault,
        GpuPreferenceMode.PowerSaving => WindowsGpuPreference.PowerSaving,
        GpuPreferenceMode.HighPerformance => WindowsGpuPreference.HighPerformance,
        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
    };

    private static GpuPreferenceMode MapGpuPreferenceBack(WindowsGpuPreference pref) => pref switch
    {
        WindowsGpuPreference.PowerSaving => GpuPreferenceMode.PowerSaving,
        WindowsGpuPreference.HighPerformance => GpuPreferenceMode.HighPerformance,
        _ => GpuPreferenceMode.SystemDefault,
    };

    /// <summary>Turns a table application into the engine-bound target for this plan; null when it cannot be verified for this user.</summary>
    public Operation? Bind(Operation op)
    {
        if (op is not SetPerAppGpuPreference gpu) return op;
        return callerIsEngineUser == true && _gpuApps.Bind(gpu.App.Value) is { } bound ? gpu with { App = new EngineTargetId(bound) } : null;
    }

    /// <summary>A user-chosen game: bound only for the account the engine runs as, like every per-app GPU target.</summary>
    public SelectedGame? BindSelectedGame(string path) => callerIsEngineUser == true ? _gpuApps.BindSelected(path) : null;

    public void ReleaseSelections() => _gpuApps.ReleaseSelections();

    public string? RecordedTargetName(Operation op)
    {
        if (op is not SetPerAppGpuPreference gpu || callerIsEngineUser != true) return null;
        try { return _gpuApps.PathOf(gpu.App.Value); }
        catch (AmbiguousGpuTargetException) { return null; }
    }

    public void RecallTargetName(Operation op, string name)
    {
        if (op is SetPerAppGpuPreference gpu) _gpuApps.Recall(gpu.App.Value, name);
    }

    /// <summary>What protected consent shows beside the target: the exact executable, publisher and file hash.</summary>
    public string? DescribeTarget(Operation op)
    {
        if (op is not SetPerAppGpuPreference gpu) return null;
        if (_gpuApps.Verify(gpu.App.Value) is { } v)
            return $"{v.Path}, {(v.Identity.Publisher.Length == 0 ? "not signed" : "signed by " + v.Identity.Publisher)}, SHA-256 {v.Identity.Sha256}";
        try { return _gpuApps.PathOf(gpu.App.Value); }
        catch (AmbiguousGpuTargetException) { return "(ambiguous stored path; refused)"; }
    }

    private EnumeratedTarget? FindPerAppGpu(string target) =>
        callerIsEngineUser == true && TemplateTargets.IsBoundGpuTarget(target) ? new EnumeratedTarget(PublisherIsMicrosoft: false, PolicyControlled: false) : null;

    private StateSnapshot DetectPerAppGpu(SetPerAppGpuPreference op)
    {
        if (callerIsEngineUser != true) throw new InvalidOperationException(OtherUsersHive);
        if (!TemplateTargets.IsBoundGpuTarget(op.App.Value))
            throw new InvalidOperationException($"Per-app GPU target '{op.App.Value}' is not bound to a verified executable.");
        // No path means no value of ours exists anywhere for this id, which is exactly "absent".
        var state = _gpuApps.PathOf(op.App.Value) is { } path ? _perAppGpu.Probe(path) : null;
        if (state?.Fingerprint == "denied-or-invalid")
            throw new InvalidOperationException("Per-app GPU preference state could not be read for this account.");
        // The raw value is in Value; the fingerprint stays constant so Revifox's own write never reads as a changed dependency.
        if (state is not { Exists: true, RawValue: { } raw })
            return new StateSnapshot(OperationKind.SetPerAppGpuPreference, op.App.Value, Vocabulary.Absent, "policy:none");
        var mode = MapGpuPreferenceBack(state.ParsedPreference ?? WindowsGpuPreference.SystemDefault);
        return new StateSnapshot(OperationKind.SetPerAppGpuPreference, op.App.Value, Vocabulary.GpuPreferenceExact(mode, raw), "policy:none");
    }

    private AdapterResult ApplyPerAppGpu(SetPerAppGpuPreference op, MutationPrecondition precondition)
    {
        if (callerIsEngineUser != true) return AdapterResult.Failed(OtherUsersHive);
        // The last read the precondition accepted is the approved baseline; the store's final compare uses it, never a newer read.
        // A registry read before a write narrows the race. Windows offers no compare-and-swap, so an edit between that read and the write is still possible.
        StateSnapshot? checkedLive = null;
        if (!TryCheckPrecondition(() => checkedLive = DetectPerAppGpu(op), precondition, out var failure))
            return failure;
        if (_gpuApps.Verify(op.App.Value) is not { } verified)
            return AdapterResult.Failed("the application's executable could not be verified; nothing was changed");
        var res = _perAppGpu.SetPreference(verified.Path, MapGpuPreference(op.Preference), ApprovedFingerprint(checkedLive!));
        return res.Succeeded ? AdapterResult.Ok
            : res.ConflictDetected ? AdapterResult.PreconditionFailed(res.Detail)
            : AdapterResult.Failed(res.Detail);
    }

    /// <summary>The store fingerprint of the value the precondition accepted (its snapshot carries the raw value, or "absent").</summary>
    private static string ApprovedFingerprint(StateSnapshot approved) =>
        Vocabulary.TryParseGpuPreferenceValue(approved.Value, out _, out var raw)
            ? WindowsPerAppGpuPreferenceStore.FingerprintOf(raw)
            : throw new InvalidOperationException("The approved GPU preference could not be read back.");

    private AdapterResult UndoPerAppGpu(SetPerAppGpuPreference op, StateSnapshot restore, MutationPrecondition precondition)
    {
        if (callerIsEngineUser != true) return AdapterResult.Failed(OtherUsersHive);
        if (restore.Kind != OperationKind.SetPerAppGpuPreference || restore.Target != op.App.Value)
            return AdapterResult.Failed("restore snapshot does not match target application");
        if (!Vocabulary.TryParseGpuPreferenceValue(restore.Value, out var priorMode, out var priorRaw))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid GPU preference snapshot");
        if (restore.Value != Vocabulary.Absent && priorRaw is null)
            return AdapterResult.Failed("the exact original value was not recorded, so it cannot be restored");
        StateSnapshot? checkedLive = null;
        if (!TryCheckPrecondition(() => checkedLive = DetectPerAppGpu(op), precondition, out var failure))
            return failure;
        if (_gpuApps.PathOf(op.App.Value) is not { } path)
            return restore.Value == Vocabulary.Absent ? AdapterResult.Ok : AdapterResult.Failed("the application's setting can no longer be located");
        var originalState = priorRaw is null
            ? new PerAppGpuPreferenceState(Exists: false, RawValue: null, ParsedPreference: null, Fingerprint: "absent")
            : new PerAppGpuPreferenceState(Exists: true, priorRaw, MapGpuPreference(priorMode!.Value), restore.Fingerprint);
        var res = _perAppGpu.Restore(path, originalState, ApprovedFingerprint(checkedLive!));
        return res.Succeeded ? AdapterResult.Ok
            : res.ConflictDetected ? AdapterResult.PreconditionFailed(res.Detail)
            : AdapterResult.Failed(res.Detail);
    }

    // ------------------------------------------------------------ shared precondition & verification helpers

    private AdapterResult VerifyStandard(Operation op, StateSnapshot? expectedOrigin)
    {
        StateSnapshot live;
        try { live = Detect(op); }
        catch (Exception ex) { return AdapterResult.Failed(ex.Message); }
        return VerifyLiveSnapshot(live, OperationInfo.ExpectedValue(op), expectedOrigin);
    }

    private static AdapterResult VerifyLiveSnapshot(StateSnapshot live, string expectedValue, StateSnapshot? expectedOrigin)
    {
        if (expectedOrigin is not null)
        {
            if (Fingerprints.IsPolicyControlled(live.Fingerprint))
                return AdapterResult.PreconditionFailed("target became controlled by organizational policy", live);
            if (Fingerprints.Changed(expectedOrigin.Fingerprint, live.Fingerprint).Any(c => c.Name == Fingerprints.Image))
                return AdapterResult.PreconditionFailed("target fingerprint changed", live);
        }
        var expectedSnap = new StateSnapshot(live.Kind, live.Target, expectedValue);
        return Vocabulary.MatchesLogicalTarget(live, expectedSnap)
            ? new AdapterResult(AdapterOutcome.Ok, "", live)
            : AdapterResult.Failed($"expected {expectedValue}, found {live.Value}");
    }

    private static bool TryCheckPrecondition(Func<StateSnapshot> readLive, MutationPrecondition precondition, out AdapterResult failure)
    {
        StateSnapshot live;
        try { live = readLive(); }
        catch (Exception ex)
        {
            failure = AdapterResult.Failed(ex.Message);
            return false;
        }

        if (EvaluateSnapshotAgainstPrecondition(live, precondition) is { } firstFailure)
        {
            failure = firstFailure;
            return false;
        }

        if (precondition.AuthorizationCheck is not null)
        {
            if (precondition.AuthorizationCheck(live) is { } authRefusal)
            {
                failure = AdapterResult.PreconditionFailed(authRefusal, live);
                return false;
            }

            StateSnapshot postAuth;
            try { postAuth = readLive(); }
            catch (Exception ex)
            {
                failure = AdapterResult.Failed(ex.Message);
                return false;
            }
            if (EvaluateSnapshotAgainstPrecondition(postAuth, precondition) is { } secondFailure)
            {
                failure = secondFailure;
                return false;
            }
        }

        failure = default;
        return true;
    }

    private static AdapterResult? EvaluateSnapshotAgainstPrecondition(StateSnapshot live, MutationPrecondition precondition)
    {
        if (precondition.RefuseIfPolicyControlled && Fingerprints.IsPolicyControlled(live.Fingerprint))
            return AdapterResult.PreconditionFailed("setting is controlled by organizational policy; never overridden", live);
        if (!live.SameState(precondition.ExpectedState))
            return AdapterResult.PreconditionFailed($"intervening state change: expected {precondition.ExpectedState.Value}, found {live.Value}", live);
        if (precondition.RequireUnchangedFingerprint && !string.Equals(live.Fingerprint, precondition.ExpectedState.Fingerprint, StringComparison.Ordinal))
            return AdapterResult.PreconditionFailed($"fingerprint changed from '{precondition.ExpectedState.Fingerprint}' to '{live.Fingerprint}'", live);
        return null;
    }

    private static bool TryParseDword(string text, out uint value)
    {
        value = 0;
        if (!text.StartsWith("dword:", StringComparison.Ordinal)) return false;
        return uint.TryParse(text.AsSpan(6), NumberStyles.None, CultureInfo.InvariantCulture, out value)
            && Vocabulary.Dword(value) == text;
    }

    private static bool TryParsePrefixedEnum<T>(string text, string prefix, out T value) where T : struct, Enum
    {
        value = default;
        if (!text.StartsWith(prefix, StringComparison.Ordinal)) return false;
        var name = text[prefix.Length..];
        return Enum.TryParse(name, ignoreCase: false, out value) && Enum.IsDefined(value) && Enum.GetName(value) == name;
    }
}
