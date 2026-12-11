using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

/// <summary>
/// What the engine does on a managed PC. The DEFAULT is the conservative one: a Managed or PossiblyManaged PC (or one that was never
/// assessed) is diagnosis-only, nothing is applied. <see cref="AllowFixesNotControlledByPolicy"/> is the explicit opt-in that implements 
/// literally (other fixes stay available under the managed banner); settings controlled by policy are diagnosis-only in BOTH modes.
/// </summary>
public enum ManagedPcMode { DiagnosisOnly, AllowFixesNotControlledByPolicy }

/// <summary>
/// Facts about THIS PC that gate an entry, besides the feature version: edition, architecture and the managed-PC assessment. A null member
/// means "unknown" and fails closed (diagnosis-only), never "fine". Built from the readers by <see cref="From"/>.
/// </summary>
public sealed record PcProfile(WindowsEdition? Edition, CpuArchitecture? Architecture, ManagedPcAssessment? Managed, ManagedPcMode ManagedMode = ManagedPcMode.DiagnosisOnly)
{
    public const string ManagedBannerText = "This PC is managed by your organization";

    /// <summary>A desktop Windows edition the catalog has no name for (LTSC, IoT, Workstation...). False for Server and for an unreadable edition.</summary>
    public bool OtherClientEdition { get; init; }

    /// <summary>A PC that was never assessed counts as possibly managed (fail closed).</summary>
    public ManagedPcState ManagedState => Managed?.State ?? ManagedPcState.PossiblyManaged;

    /// <summary>The persistent "managed by your organization" banner: shown for Managed and PossiblyManaged.</summary>
    public bool ManagedBanner => ManagedState != ManagedPcState.Unmanaged;

    /// <summary>Reason all apply is blocked on this PC, or null when managed state does not block.</summary>
    public string? ManagedBlock => ManagedBanner && ManagedMode == ManagedPcMode.DiagnosisOnly
        ? $"diagnosis-only: this PC is {(ManagedState == ManagedPcState.Managed ? "managed" : "possibly managed (or was not assessed)")} by an organization; no fix is applied"
        : null;

    /// <summary>Feature version, edition AND architecture must all be inside the entry's tested range. Returns the reason or null.</summary>
    public string? CompatibilityProblem(CatalogEntry entry, string featureVersion) => ValidationGate.CompatibilityProblem(entry, featureVersion, Edition, Architecture);

    /// <summary>Maps the readers' OS facts; an edition or architecture the catalog has no value for stays null (unknown, so diagnosis-only).</summary>
    public static PcProfile From(OsInfo os, ManagedPcAssessment? managed, ManagedPcMode mode = ManagedPcMode.DiagnosisOnly)
    {
        ArgumentNullException.ThrowIfNull(os);
        var edition = ValidationGate.EditionOf(os.Edition);
        var arch = ValidationGate.ArchitectureOf(os.Architecture);
        return new PcProfile(edition, arch, managed, mode) { OtherClientEdition = ValidationGate.IsOtherClientEdition(os.Edition) };
    }

    /// <summary><see cref="ValidationGate.OpenByAcceptance"/> on THIS PC: unmanaged only, whatever the managed mode.</summary>
    public bool OpenByAcceptance(CatalogEntry entry, string featureVersion) =>
        ManagedState == ManagedPcState.Unmanaged && ValidationGate.OpenByAcceptance(entry, featureVersion, Edition, Architecture, OtherClientEdition);
}

public enum DependencyPresence { Absent, Present, Unknown }

/// <summary>
/// Injectable dependency detector (printers for Print Spooler, a Bluetooth adapter for the Bluetooth services, apps relying on
/// Windows Search, a battery). Pure interface here; the Windows implementation is. Throwing or returning Unknown never counts as Absent.
/// </summary>
public interface IDependencyProbe
{
    DependencyPresence Probe(DependencyCheck check);
}

/// <summary>Test double: every check is Absent unless set; <see cref="Unreadable"/> makes a check throw.</summary>
public sealed class FakeDependencyProbe : IDependencyProbe
{
    private readonly Dictionary<DependencyCheck, DependencyPresence> _presence = [];
    private readonly HashSet<DependencyCheck> _throws = [];
    private readonly List<DependencyCheck> _asked = [];

    public FakeDependencyProbe Set(DependencyCheck check, DependencyPresence presence)
    {
        _presence[check] = presence;
        return this;
    }

    public FakeDependencyProbe Unreadable(DependencyCheck check)
    {
        _throws.Add(check);
        return this;
    }

    public IReadOnlyList<DependencyCheck> Asked => _asked;

    public DependencyPresence Probe(DependencyCheck check)
    {
        _asked.Add(check);
        if (_throws.Contains(check)) throw new InvalidOperationException("injected dependency probe failure");
        return _presence.GetValueOrDefault(check, DependencyPresence.Absent);
    }
}

public enum DependencyVerdict { Ok, Block, NeedsOk }

public readonly record struct DependencyDecision(DependencyVerdict Verdict, string Reason);

/// <summary>
/// Dependency rule. Only an entry with a DISABLING operation (service Disabled, task/startup entry Disabled, package removal)
/// is checked, against the checks it declares (the linter forces the declaration for Print Spooler, Bluetooth and Windows Search, and the
/// engine re-lints at plan time). Present = Block (never offered: it would break something in use). Unknown or no probe = NeedsOk with the reason
/// (a Safe entry is blocked instead: "if the app cannot be confident, it requires explicit approval or does not offer it"). BatteryPresent
/// follows the same rule as the others: the entry declared it, and a battery being present means the entry would change something the PC relies on.
/// </summary>
public static class Dependencies
{
    public static bool IsDisabling(Operation op) => op switch
    {
        SetServiceStartType s => s.StartType == ServiceStartType.Disabled,
        DisableScheduledTask t => t.State == EnabledState.Disabled,
        DisableStartupEntry e => e.State == EnabledState.Disabled,
        SetWindowsOptionalFeature f => f.State == EnabledState.Disabled,
        RemoveAppPackage or RemoveProvisionedPackage or UninstallMsiProduct => true,
        _ => false,
    };

    /// <summary>
    /// True when writing <paramref name="state"/> disables a service/task/startup entry or removes an app package.
    /// Used to evaluate dependency safety in the RESTORE/ROLLBACK/UNDO direction against the effective state being written.
    /// </summary>
    public static bool IsDisablingState(StateSnapshot state)
    {
        ArgumentNullException.ThrowIfNull(state);
        return state.Kind switch
        {
            OperationKind.SetServiceStartType => state.Value == Vocabulary.Start(ServiceStartType.Disabled),
            OperationKind.DisableScheduledTask => state.Value == Vocabulary.Enabled(EnabledState.Disabled),
            OperationKind.DisableStartupEntry => Vocabulary.TryParseStartupValue(state.Value, out var startupState, out _) && startupState == EnabledState.Disabled,
            OperationKind.SetWindowsOptionalFeature => state.Value == Vocabulary.Enabled(EnabledState.Disabled),
            OperationKind.RemoveAppPackage or OperationKind.RemoveProvisionedPackage or OperationKind.UninstallMsiProduct => state.Value == Vocabulary.Absent,
            _ => false,
        };
    }

    /// <summary>
    /// Returns all dependency checks that apply to <paramref name="effectiveState"/>: the engine-enforced service dependency
    /// from <see cref="TargetPolicy.RequiredDependencyForService"/> (if any) unioned with any catalog-declared checks.
    /// </summary>
    public static IReadOnlyList<DependencyCheck> RequiredChecksFor(
        StateSnapshot effectiveState,
        IReadOnlyList<DependencyCheck>? declaredChecks = null)
    {
        ArgumentNullException.ThrowIfNull(effectiveState);
        var checks = new List<DependencyCheck>();
        if (effectiveState.Kind == OperationKind.SetServiceStartType
            && TargetPolicy.RequiredDependencyForService(effectiveState.Target) is { } serviceCheck)
        {
            checks.Add(serviceCheck);
        }
        if (declaredChecks is not null)
        {
            foreach (var c in declaredChecks)
            {
                if (!checks.Contains(c)) checks.Add(c);
            }
        }
        return checks;
    }

    private static string What(DependencyCheck check) => check switch
    {
        DependencyCheck.PrintersInstalled => "a printer is installed (it needs the Print Spooler)",
        DependencyCheck.BluetoothAdapter => "a Bluetooth adapter is present",
        DependencyCheck.SearchDependents => "an app relies on Windows Search",
        DependencyCheck.BatteryPresent => "this PC has a battery",
        _ => throw new ArgumentOutOfRangeException(nameof(check), "Unknown dependency check."),
    };

    public static DependencyDecision Evaluate(CatalogEntry entry, IDependencyProbe? probe)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return EvaluateForOperations(entry.Apply ?? [], DependencyPolicy.From(entry.DependencyChecks), probe);
    }

    /// <summary>
    /// Evaluates <paramref name="policy"/> (plus any mandatory service checks from <see cref="TargetPolicy.RequiredDependencyForService"/>)
    /// against all disabling operations in <paramref name="operations"/>.
    /// </summary>
    public static DependencyDecision EvaluateForOperations(
        IReadOnlyList<Operation> operations,
        DependencyPolicy policy,
        IDependencyProbe? probe)
    {
        ArgumentNullException.ThrowIfNull(operations);
        var checks = new List<DependencyCheck>();
        var anyDisabling = false;
        foreach (var op in operations)
        {
            if (op is null || !IsDisabling(op)) continue;
            anyDisabling = true;
            var targetState = OperationInfo.TargetSnapshot(op);
            foreach (var c in RequiredChecksFor(targetState, policy.Checks))
            {
                if (!checks.Contains(c)) checks.Add(c);
            }
        }
        if (!anyDisabling) return new(DependencyVerdict.Ok, "");
        return EvaluateChecks(
            checks,
            probe,
            blockReason: what => $"not offered: {what}, so turning this off would break something in use",
            unknownReason: joined => $"could not confirm that nothing depends on it ({joined})");
    }

    /// <summary>Unions two dependency check lists without removing or weakening any check.</summary>
    public static IReadOnlyList<DependencyCheck> MergeChecks(
        IReadOnlyList<DependencyCheck>? first,
        IReadOnlyList<DependencyCheck>? second)
    {
        var merged = new List<DependencyCheck>();
        if (first is not null)
        {
            foreach (var c in first)
            {
                if (!merged.Contains(c)) merged.Add(c);
            }
        }
        if (second is not null)
        {
            foreach (var c in second)
            {
                if (!merged.Contains(c)) merged.Add(c);
            }
        }
        return merged;
    }

    /// <summary>
    /// Evaluates dependency safety against the EFFECTIVE STATE THAT ROLLBACK OR UNDO WILL WRITE using an immutable
    /// <see cref="DependencyPolicy"/>. Fails closed on unestablished/legacy policy or any Present/Unknown/null/throwing probe.
    /// </summary>
    public static DependencyDecision EvaluateRestore(
        StateSnapshot effectiveRestore,
        DependencyPolicy policy,
        IDependencyProbe? probe)
    {
        ArgumentNullException.ThrowIfNull(effectiveRestore);
        if (!IsDisablingState(effectiveRestore)) return new(DependencyVerdict.Ok, "");
        if (!policy.IsEstablished)
            return new(DependencyVerdict.Block,
                $"restore refused: required dependency metadata for restoring {effectiveRestore.Value} is missing or unestablished; failing closed");

        var checks = RequiredChecksFor(effectiveRestore, policy.Checks);
        if (checks.Count == 0) return new(DependencyVerdict.Ok, "");
        return EvaluateChecks(
            checks,
            probe,
            blockReason: what => $"restore refused: {what}, so restoring {effectiveRestore.Value} would break something in use",
            unknownReason: joined => $"restore refused: could not confirm that nothing depends on it ({joined})");
    }

    /// <summary>
    /// Evaluates dependency safety against the EFFECTIVE STATE THAT ROLLBACK OR UNDO WILL WRITE.
    /// Persisted/established checks form the un-weakenable minimum; <paramref name="additionalChecks"/> may only strengthen them.
    /// </summary>
    public static DependencyDecision EvaluateRestore(
        StateSnapshot effectiveRestore,
        IReadOnlyList<DependencyCheck>? persistedChecks,
        IDependencyProbe? probe,
        IReadOnlyList<DependencyCheck>? additionalChecks = null,
        bool policyEstablished = true)
    {
        var minimum = DependencyPolicy.From(persistedChecks, isEstablished: policyEstablished && persistedChecks is not null);
        var extra = DependencyPolicy.From(additionalChecks);
        return EvaluateRestore(effectiveRestore, DependencyPolicy.Strengthen(minimum, extra), probe);
    }

    private static DependencyDecision EvaluateChecks(
        IEnumerable<DependencyCheck> checks,
        IDependencyProbe? probe,
        Func<string, string> blockReason,
        Func<string, string> unknownReason)
    {
        var unknown = new List<string>();
        foreach (var check in checks)
        {
            DependencyPresence presence;
            string what;
            try
            {
                what = Enum.IsDefined(check) ? What(check) : throw new ArgumentOutOfRangeException(nameof(check));
                presence = probe is null ? DependencyPresence.Unknown : probe.Probe(check);
            }
            catch (Exception ex) when (ex is not SimulatedCrash)
            {
                what = Enum.IsDefined(check) ? What(check) : "an unknown dependency";
                presence = DependencyPresence.Unknown;
            }
            if (presence == DependencyPresence.Present) return new(DependencyVerdict.Block, blockReason(what));
            if (presence != DependencyPresence.Absent) unknown.Add(what);
        }
        return unknown.Count == 0 ? new(DependencyVerdict.Ok, "")
            : new(DependencyVerdict.NeedsOk, unknownReason(string.Join("; ", unknown)));
    }
}

/// <summary>Is a catalog entry revoked? Checked before a stay-fixed re-apply; the signed revocation list is the real source (later wiring).</summary>
public interface IRevocationCheck
{
    bool IsRevoked(string entryId);
}

/// <summary>Test double.</summary>
public sealed class FakeRevocations(params string[] revoked) : IRevocationCheck
{
    private readonly HashSet<string> _revoked = new(revoked, StringComparer.Ordinal);
    public bool IsRevoked(string entryId) => _revoked.Contains(entryId);
}

/// <summary>
/// Live trusted catalog source for <see cref="UndoService.ReApply"/>: wraps a <see cref="CatalogStore"/>,
/// the expected pinned root public key, and a clock, and re-verifies the stored signed catalog against the pinned root
/// on EVERY call (never trusting caller-constructed <see cref="CatalogEntry"/> instances or stale cached verification results).
/// </summary>
public sealed class VerifiedCatalogProvider
{
    private readonly CatalogStore _store;
    private readonly byte[] _pinnedRootPublicKey;
    private readonly Func<DateTimeOffset> _clock;

    public VerifiedCatalogProvider(CatalogStore store, byte[] pinnedRootPublicKey, Func<DateTimeOffset> clock)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(pinnedRootPublicKey);
        ArgumentNullException.ThrowIfNull(clock);
        if (pinnedRootPublicKey.Length == 0)
            throw new ArgumentException("Pinned root public key must not be empty.", nameof(pinnedRootPublicKey));
        _store = store;
        _pinnedRootPublicKey = (byte[])pinnedRootPublicKey.Clone();
        _clock = clock;
    }

    /// <summary>Re-verifies the stored catalog at the current clock time and checks pinned root provenance. Returns null on any failure.</summary>
    public VerifiedCatalog? LoadVerified()
    {
        try
        {
            var result = _store.Load(_clock());
            if (result is not { IsAccepted: true, VerifiedCatalog: { } verified })
                return null;
            return verified.MatchesPinnedRoot(_pinnedRootPublicKey) ? verified : null;
        }
        catch (Exception ex) when (ex is not SimulatedCrash)
        {
            return null;
        }
    }
}

/// <summary>
/// Everything a stay-fixed re-apply must check, because it applies a change just like the executor:
/// a live <see cref="VerifiedCatalogProvider"/> (proving cryptographic catalog provenance, signatures, freshness, and signed revocations),
/// pre-flight, managed PC, policy, current feature version/compatibility/validation status, explicit opt-in, current NeedsOk approval,
/// and dependency probes. Caller-supplied arbitrary <see cref="CatalogEntry"/> objects are NOT accepted.
/// </summary>
public sealed record ReApplyChecks(
    VerifiedCatalogProvider CatalogSource,
    IPreflight Preflight,
    PcProfile Pc,
    ITargetEnumerator Targets,
    string FeatureVersion,
    bool ExplicitOptIn = false,
    IDependencyProbe? Dependencies = null,
    IReadOnlySet<string>? ApprovedEntryIds = null,
    IRevocationCheck? Revocation = null,
    long MarginBytes = 50L * 1024 * 1024);
