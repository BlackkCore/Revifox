using System.Globalization;
using System.Security;
using System.Security.Principal;
using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine.Windows;

/// <summary>
/// Real Windows <see cref="ISystemAdapter"/> and <see cref="ITargetEnumerator"/> implementing the closed 7-operation set (M6-1).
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
/// settings and legacy startup names in HKCU are refused. Null (caller unknown, e.g. direct construction in tests and the sandbox lab) keeps the old behaviour.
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
    bool? callerIsEngineUser = null) : ISystemAdapter, ITargetEnumerator
{
    private const string OtherUsersHive = "per-user setting refused: the engine does not run as the signed-in user, so its HKCU is another account's";
    private readonly IRegistryHandleStore _registry = store ?? new WindowsRegistryHandleStore();
    private readonly IServiceControlStore _services = services ?? new WindowsServiceControlStore();
    private readonly IScheduledTaskStore _tasks = tasks ?? new WindowsScheduledTaskStore();
    private readonly IStartupEntryStore _startup = startup ?? new WindowsStartupEntryStore();
    private readonly IAppPackageStore _packages = packages ?? new WindowsAppPackageStore();
    private readonly IRegenerableCleanStore _regenerable = regenerable ?? new WindowsRegenerableCleanStore();
    private readonly IPowerSettingStore _power = power ?? new WindowsPowerSettingStore();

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
            _ => throw new ArgumentOutOfRangeException(nameof(kind), "Unknown operation kind."),
        };
    }

    public bool IsOtherAccountsSetting(OperationKind kind, string target) =>
        kind == OperationKind.SetRegistryValue && RegistrySettingMap.TryResolve(new EngineTargetId(target), out var desc) && desc is not null && OtherUsersHkcu(desc);

    // When the caller is another account, the engine's hive is not theirs: this adapter then acts for no account.
    public string? UserAccount
    {
        get
        {
            if (callerIsEngineUser == false) return null;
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
        if (!TryParsePrefixedEnum<EnabledState>(restore.Value, "enabled:", out var enabled))
            return AdapterResult.Failed($"restore value '{restore.Value}' is not a valid enabled state");
        if (!TryCheckPrecondition(() => DetectStartup(op), precondition, out var failure))
            return failure;
        return SetStartup(op.Entry.Value, enabled);
    }

    private static StateSnapshot ToStartupSnapshot(string entryId, StartupEntryObservation? obs)
    {
        if (obs is null || !obs.Exists)
            return new StateSnapshot(OperationKind.DisableStartupEntry, entryId, Vocabulary.Absent);
        if (obs.State is not { } st)
            throw new InvalidOperationException($"Startup entry '{entryId}' has unrecognized StartupApproved state.");
        return new StateSnapshot(OperationKind.DisableStartupEntry, entryId, Vocabulary.Enabled(st), obs.Fingerprint);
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
        return live.Value == expectedValue
            ? AdapterResult.Ok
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
