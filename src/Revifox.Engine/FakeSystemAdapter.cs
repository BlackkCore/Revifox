using Revifox.Catalog;

namespace Revifox.Engine;

public enum AdapterCall { Detect, Apply, Verify, Undo }

/// <summary>Throw = the adapter throws; ReturnFailed = it returns <see cref="AdapterOutcome.Failed"/>.</summary>
public enum FaultMode { Throw, ReturnFailed }

/// <summary>One recorded adapter call. <see cref="Sequence"/> is global across call kinds (1-based).</summary>
public sealed record RecordedCall(int Sequence, AdapterCall Call, Operation Operation, StateSnapshot? Returned);

/// <summary>
/// In-memory world for the engine to act on (the ONLY active <see cref="ISystemAdapter"/>, it touches nothing real). Models registry
/// settings, services, scheduled tasks, startup entries, app packages, regenerable locations (byte counts) and power settings as one
/// keyed store of canonical values. Evaluates <see cref="MutationPrecondition"/> atomically under a lock before any Apply or Undo mutation,
/// tracks a monotonic world revision across authorization callbacks so reentrant mutations invalidate the snapshot and are refused without
/// writing, and rejects reentrant Apply/Undo calls from inside authorization callbacks.
/// </summary>
public sealed class FakeSystemAdapter : ISystemAdapter, ITargetEnumerator
{
    private readonly object _gate = new();
    private readonly Dictionary<string, (string Value, string Fingerprint)> _world = new(StringComparer.Ordinal);
    private readonly HashSet<string> _microsoft = new(StringComparer.Ordinal);
    private readonly HashSet<string> _policy = new(StringComparer.Ordinal);
    private readonly List<RecordedCall> _calls = [];
    private readonly Dictionary<AdapterCall, int> _counts = [];
    private readonly List<(AdapterCall Call, int Nth, FaultMode Mode, string Reason)> _faults = [];
    private readonly List<(AdapterCall Call, int Nth, Action<FakeSystemAdapter> Change)> _externals = [];
    private long _worldRevision;
    private bool _inAuthorizationCallback;

    private static string Key(OperationKind kind, string target) => Strict.Name(kind) + ":" + target;

    // ---- world setup and direct mutation (tests act as "Windows / the user") ----
    public FakeSystemAdapter SeedRegistry(string setting, uint? value, string fingerprint = "policy:none") => Put(OperationKind.SetRegistryValue, setting, value is null ? Vocabulary.Absent : Vocabulary.Dword(value.Value), fingerprint);
    public FakeSystemAdapter SeedService(string name, ServiceStartType start, string image = "image:a1") => Put(OperationKind.SetServiceStartType, name, Vocabulary.Start(start), image);
    public FakeSystemAdapter SeedTask(string id, EnabledState state) => Put(OperationKind.DisableScheduledTask, id, Vocabulary.Enabled(state));
    public FakeSystemAdapter SeedStartup(string id, EnabledState state) => Put(OperationKind.DisableStartupEntry, id, Vocabulary.Enabled(state));
    public FakeSystemAdapter SeedPackage(string family, string version = "1.0") => Put(OperationKind.RemoveAppPackage, family, Vocabulary.Present(version));
    public FakeSystemAdapter SeedLocation(RegenerableLocation location, long bytes) => Put(OperationKind.CleanRegenerableLocation, Strict.Name(location), Vocabulary.Bytes(bytes));
    public FakeSystemAdapter SeedPower(PowerSettingKey key, PowerSource source, uint value) => Put(OperationKind.SetPowerSetting, Strict.Name(key) + "." + Strict.Name(source), Vocabulary.Dword(value));
    public FakeSystemAdapter SeedNetworkDns(Guid interfaceGuid, string dnsValue = Vocabulary.DnsDhcp, string fingerprint = "policy:none") => Put(OperationKind.SetNetworkDns, interfaceGuid.ToString("D"), dnsValue, fingerprint);
    public FakeSystemAdapter SeedOptionalFeature(string featureName, EnabledState state, string fingerprint = "policy:none") => Put(OperationKind.SetWindowsOptionalFeature, featureName, Vocabulary.Enabled(state), fingerprint);
    public FakeSystemAdapter SeedProvisionedPackage(string packageName, string version = "1.0") => Put(OperationKind.RemoveProvisionedPackage, packageName, Vocabulary.Present(version));
    public FakeSystemAdapter SeedMsiProduct(Guid productGuid, string version = "1.0") => Put(OperationKind.UninstallMsiProduct, productGuid.ToString("D"), Vocabulary.Present(version));
    public FakeSystemAdapter SeedPerAppGpuPreference(string appToken, string gpuValue = Vocabulary.Absent, string fingerprint = "policy:none") => Put(OperationKind.SetPerAppGpuPreference, appToken, gpuValue, fingerprint);

    /// <summary>Raw external change: set the canonical value of a target (creating it if needed).</summary>
    public FakeSystemAdapter Put(OperationKind kind, string target, string value, string fingerprint = StateSnapshot.NoFingerprint)
    {
        lock (_gate)
        {
            _world[Key(kind, target)] = (value, fingerprint);
            _worldRevision++;
        }
        return this;
    }

    /// <summary>External removal (the service/package was uninstalled, the value deleted).</summary>
    public FakeSystemAdapter Remove(OperationKind kind, string target)
    {
        lock (_gate)
        {
            _world.Remove(Key(kind, target));
            _worldRevision++;
        }
        return this;
    }

    /// <summary>Current canonical value of the operation's target (test oracle; not an adapter call, not recorded).</summary>
    public string ValueOf(Operation op)
    {
        lock (_gate) return _world.TryGetValue(Key(OperationInfo.KindOf(op), OperationInfo.TargetOf(op)), out var item) ? item.Value : Vocabulary.Absent;
    }

    /// <summary>Marks an existing target as Microsoft-published (what a real enumeration would learn from the signer / image location).</summary>
    public FakeSystemAdapter MarkMicrosoft(OperationKind kind, string target)
    {
        lock (_gate)
        {
            _microsoft.Add(Key(kind, target));
            _worldRevision++;
        }
        return this;
    }

    /// <summary>Marks a target as policy-controlled even where the world holds no fingerprint (a registry setting that does not exist yet): what PolicyProbe would report.</summary>
    public FakeSystemAdapter MarkPolicyControlled(OperationKind kind, string target)
    {
        lock (_gate)
        {
            _policy.Add(Key(kind, target));
            _worldRevision++;
        }
        return this;
    }

    /// <summary>
    /// ITargetEnumerator: engine-defined things (registry setting keys, power settings, locations) are always enumerated; services, tasks,
    /// startup entries and packages only when they exist in this world. Protected ids are never emitted.
    /// </summary>
    public EnumeratedTarget? Find(OperationKind kind, string target)
    {
        if (SecurityDenyList.IsProtected(target)) return null;
        var key = Key(kind, target);
        lock (_gate)
        {
            var engineDefined = kind is OperationKind.SetRegistryValue or OperationKind.SetPowerSetting or OperationKind.CleanRegenerableLocation;
            if (!engineDefined && !_world.ContainsKey(key)) return null;
            var policy = _policy.Contains(key) || (_world.TryGetValue(key, out var item) && Fingerprints.IsPolicyControlled(item.Fingerprint));
            return new EnumeratedTarget(_microsoft.Contains(key), policy);
        }
    }

    // ---- fault / external-change injection and recording ----

    /// <summary>The <paramref name="nth"/> (1-based, cumulative on this instance) call of kind <paramref name="call"/> faults.</summary>
    public FakeSystemAdapter FailOn(AdapterCall call, int nth, FaultMode mode = FaultMode.ReturnFailed, string reason = "injected fault")
    {
        lock (_gate) _faults.Add((call, nth, mode, reason));
        return this;
    }

    /// <summary>Just before the <paramref name="nth"/> call of kind <paramref name="call"/> runs, <paramref name="change"/> mutates the world.</summary>
    public FakeSystemAdapter ChangeBefore(AdapterCall call, int nth, Action<FakeSystemAdapter> change)
    {
        lock (_gate) _externals.Add((call, nth, change));
        return this;
    }

    /// <summary>Clears fault and external-change plans (a restart keeps the world and the recorded calls but not the test's fault plan).</summary>
    public void ClearInjections()
    {
        lock (_gate)
        {
            _faults.Clear();
            _externals.Clear();
        }
    }

    public IReadOnlyList<RecordedCall> Calls
    {
        get { lock (_gate) return _calls.ToList(); }
    }

    public int CallCount(AdapterCall call)
    {
        lock (_gate) return _counts.GetValueOrDefault(call);
    }

    // ---- ISystemAdapter ----

    public StateSnapshot Detect(Operation op)
    {
        lock (_gate)
        {
            Enter(AdapterCall.Detect, op, out var fault);
            if (fault is { } f)
            {
                Record(AdapterCall.Detect, op, null);
                return FailDetect(f);
            }
            var snapshot = ReadUnlocked(op);
            Record(AdapterCall.Detect, op, snapshot);
            return snapshot;
        }
    }

    public AdapterResult Apply(Operation op, MutationPrecondition precondition)
    {
        ArgumentNullException.ThrowIfNull(precondition);
        lock (_gate)
        {
            if (_inAuthorizationCallback)
                return AdapterResult.PreconditionFailed("Reentrant Apply during an authorization callback is forbidden.", ReadUnlocked(op));

            Enter(AdapterCall.Apply, op, out var fault);
            if (fault is { } f) return AdapterResult.Failed(f.Reason);
            var kind = OperationInfo.KindOf(op);
            var target = OperationInfo.TargetOf(op);
            var key = Key(kind, target);
            var exists = _world.TryGetValue(key, out _);

            // Non-creatable targets that vanished return NotApplicable (never recreated).
            if (!exists && kind is not (OperationKind.SetRegistryValue or OperationKind.SetPowerSetting))
                return AdapterResult.NotApplicable("The target no longer exists.");

            if (EvaluatePreconditionAndCallbackUnlocked(op, kind, target, key, precondition) is { } failed)
                return failed;

            // Fresh post-callback read: never write using a pre-callback snapshot or dictionary item.
            exists = _world.TryGetValue(key, out var item);
            if (!exists && kind is not (OperationKind.SetRegistryValue or OperationKind.SetPowerSetting))
                return AdapterResult.NotApplicable("The target no longer exists.");

            if (op is RemoveAppPackage) _world.Remove(key);
            else _world[key] = (OperationInfo.ExpectedValue(op), exists ? item.Fingerprint : StateSnapshot.NoFingerprint);
            _worldRevision++;
            return AdapterResult.Ok;
        }
    }

    public AdapterResult Verify(Operation op, StateSnapshot? expectedOrigin = null)
    {
        lock (_gate)
        {
            Enter(AdapterCall.Verify, op, out var fault);
            if (fault is { } f) return AdapterResult.Failed(f.Reason);
            var kind = OperationInfo.KindOf(op);
            var target = OperationInfo.TargetOf(op);
            var key = Key(kind, target);
            var expected = OperationInfo.ExpectedValue(op);
            var live = ReadUnlocked(op);

            if (expectedOrigin is not null)
            {
                if (Fingerprints.Changed(expectedOrigin.Fingerprint, live.Fingerprint).Any(c => c.Name == Fingerprints.Image))
                    return AdapterResult.PreconditionFailed("Target was replaced before verification (image fingerprint changed).", live);
                if (!Fingerprints.IsPolicyControlled(expectedOrigin.Fingerprint)
                    && (Fingerprints.IsPolicyControlled(live.Fingerprint) || _policy.Contains(key)))
                    return AdapterResult.PreconditionFailed("Target became controlled by organizational policy before verification.", live);
            }

            return live.Value == expected ? AdapterResult.Ok : AdapterResult.Failed($"expected {expected}, found {live.Value}");
        }
    }

    public AdapterResult Undo(Operation op, StateSnapshot restore, MutationPrecondition precondition)
    {
        ArgumentNullException.ThrowIfNull(restore);
        ArgumentNullException.ThrowIfNull(precondition);
        lock (_gate)
        {
            if (_inAuthorizationCallback)
                return AdapterResult.PreconditionFailed("Reentrant Undo during an authorization callback is forbidden.", ReadUnlocked(op));

            Enter(AdapterCall.Undo, op, out var fault);
            if (fault is { } f) return AdapterResult.Failed(f.Reason);
            var kind = OperationInfo.KindOf(op);
            var target = OperationInfo.TargetOf(op);
            if (restore.Kind != kind || restore.Target != target)
                return AdapterResult.Failed("The snapshot does not belong to this operation.");
            if (op is RemoveAppPackage or CleanRegenerableLocation)
                return AdapterResult.NotApplicable("Not reversible by the engine.");
            var key = Key(kind, target);
            if (!_world.TryGetValue(key, out _))
            {
                // a deleted registry/power value may be restored; a vanished service/task/startup entry is never recreated
                if (kind is not (OperationKind.SetRegistryValue or OperationKind.SetPowerSetting))
                    return AdapterResult.NotApplicable("The target no longer exists.");
            }

            if (EvaluatePreconditionAndCallbackUnlocked(op, kind, target, key, precondition) is { } failed)
                return failed;

            // Fresh post-callback read: never write using a pre-callback snapshot or dictionary item.
            if (!_world.TryGetValue(key, out var item))
            {
                if (kind is not (OperationKind.SetRegistryValue or OperationKind.SetPowerSetting))
                    return AdapterResult.NotApplicable("The target no longer exists.");
                item = (Vocabulary.Absent, StateSnapshot.NoFingerprint);
            }

            if (restore.Value == Vocabulary.Absent) _world.Remove(key);
            else _world[key] = (restore.Value, item.Fingerprint);
            _worldRevision++;
            return AdapterResult.Ok;
        }
    }

    // ---- internals ----

    /// <summary>
    /// Evaluates target preconditions BEFORE invoking <see cref="MutationPrecondition.AuthorizationCheck"/>, runs the callback
    /// under a reentrancy guard, and verifies BOTH that the adapter world revision did not advance during the callback AND that
    /// every target precondition still holds on a freshly read snapshot afterward.
    /// </summary>
    private AdapterResult? EvaluatePreconditionAndCallbackUnlocked(
        Operation op,
        OperationKind kind,
        string target,
        string key,
        MutationPrecondition precondition)
    {
        var liveBefore = ReadUnlocked(op);
        if (CheckTargetPreconditionsUnlocked(kind, target, key, liveBefore, precondition) is { } preFail)
            return preFail;

        if (precondition.AuthorizationCheck is { } auth)
        {
            var revisionBefore = _worldRevision;
            string? authRefusal;
            _inAuthorizationCallback = true;
            try
            {
                authRefusal = auth(liveBefore);
            }
            finally
            {
                _inAuthorizationCallback = false;
            }

            var liveAfter = ReadUnlocked(op);
            if (authRefusal is not null)
                return AdapterResult.PreconditionFailed(authRefusal, liveAfter);

            // Reentrant mutation check: even if the callback returned approval, any state/policy/publisher mutation
            // during the callback invalidates the checked snapshot and refuses the write.
            if (_worldRevision != revisionBefore)
            {
                if (CheckTargetPreconditionsUnlocked(kind, target, key, liveAfter, precondition) is { } postDetail)
                    return postDetail;
                return AdapterResult.PreconditionFailed(
                    "Target or adapter state was modified reentrantly during authorization callback; mutation refused.",
                    liveAfter);
            }

            if (CheckTargetPreconditionsUnlocked(kind, target, key, liveAfter, precondition) is { } postFail)
                return postFail;
        }

        return null;
    }

    private AdapterResult? CheckTargetPreconditionsUnlocked(
        OperationKind kind,
        string target,
        string key,
        StateSnapshot live,
        MutationPrecondition precondition)
    {
        if (precondition.ExpectedState.Kind != kind || precondition.ExpectedState.Target != target)
            return AdapterResult.PreconditionFailed("Precondition target does not match the operation.", live);
        if (SecurityDenyList.IsProtected(target))
            return AdapterResult.PreconditionFailed("Protected security target.", live);

        if (precondition.RefuseIfPolicyControlled
            && (Fingerprints.IsPolicyControlled(live.Fingerprint) || _policy.Contains(key)))
            return AdapterResult.PreconditionFailed("Target is controlled by organizational policy; mutation refused.", live);

        var fpChanges = Fingerprints.Changed(precondition.ExpectedState.Fingerprint, live.Fingerprint);
        if (fpChanges.Any(c => c.Name == Fingerprints.Image))
            return AdapterResult.PreconditionFailed("Target was replaced before mutation (image fingerprint changed).", live);
        if (precondition.RequireUnchangedFingerprint && fpChanges.Count > 0)
            return AdapterResult.PreconditionFailed(
                "Target fingerprint changed before mutation (" + string.Join(", ", fpChanges.Select(c => c.Name)) + ").", live);

        if (!live.SameState(precondition.ExpectedState))
            return AdapterResult.PreconditionFailed(
                $"Target state changed before mutation: expected {precondition.ExpectedState.Value}, found {live.Value}.", live);

        return null;
    }

    private StateSnapshot ReadUnlocked(Operation op)
    {
        var kind = OperationInfo.KindOf(op);
        var target = OperationInfo.TargetOf(op);
        return _world.TryGetValue(Key(kind, target), out var item)
            ? new StateSnapshot(kind, target, item.Value, item.Fingerprint)
            : new StateSnapshot(kind, target, Vocabulary.Absent);
    }

    private void Record(AdapterCall call, Operation op, StateSnapshot? returned) => _calls.Add(new RecordedCall(_calls.Count + 1, call, op, returned));

    /// <summary>Counts and records the call, runs scheduled external changes, then either throws (Throw faults) or reports a ReturnFailed fault.</summary>
    private void Enter(AdapterCall call, Operation op, out (FaultMode Mode, string Reason)? fault)
    {
        var nth = _counts[call] = _counts.GetValueOrDefault(call) + 1;
        if (call != AdapterCall.Detect) Record(call, op, null);
        foreach (var e in _externals.Where(e => e.Call == call && e.Nth == nth).ToList()) e.Change(this);
        fault = null;
        foreach (var f in _faults.Where(f => f.Call == call && f.Nth == nth))
        {
            if (f.Mode == FaultMode.Throw)
            {
                if (call == AdapterCall.Detect) Record(call, op, null);
                throw new InvalidOperationException(f.Reason);
            }
            fault = (f.Mode, f.Reason);
        }
    }

    // A ReturnFailed fault on Detect has no typed channel (Detect returns a snapshot): it behaves like a throw.
    private static StateSnapshot FailDetect((FaultMode Mode, string Reason) f) => throw new InvalidOperationException(f.Reason);
}
