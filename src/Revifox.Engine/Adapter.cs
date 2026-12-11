using Revifox.Catalog;

namespace Revifox.Engine;

/// <summary>
/// Opaque canonical state of one target: what <see cref="ISystemAdapter.Detect"/> returns and what the journal stores as original /
/// target / observed. Compared by (kind, target, value) only: <see cref="Fingerprint"/> (what the change depended on: service image,
/// policy state,...) is stored for conflict-aware undo and is deliberately NOT part of <see cref="SameState"/>,
/// so dependency drift can never turn a recovery into a conflict. Fields are validated so the '|' wire form is unambiguous.
/// </summary>
public sealed record StateSnapshot
{
    public const string NoFingerprint = "-";
    private const int MaxField = 256;

    public OperationKind Kind { get; }
    public string Target { get; }
    public string Value { get; }
    public string Fingerprint { get; }

    public StateSnapshot(OperationKind kind, string target, string value, string fingerprint = NoFingerprint)
    {
        if (!Enum.IsDefined(kind)) throw new ArgumentException("Unknown operation kind.", nameof(kind));
        Kind = kind;
        Target = Check(target, nameof(target));
        Value = Check(value, nameof(value));
        Fingerprint = Check(fingerprint, nameof(fingerprint));
    }

    private static string Check(string s, string what)
    {
        if (string.IsNullOrEmpty(s) || s.Length > MaxField || s.Any(c => c == '|' || char.IsControl(c)))
            throw new ArgumentException("Snapshot fields must be 1-256 characters without '|' or control characters.", what);
        return s;
    }

    public bool SameState(StateSnapshot? other) => other is not null && Kind == other.Kind && Target == other.Target && Value == other.Value;

    public string Serialize() => $"{Strict.Name(Kind)}|{Target}|{Value}|{Fingerprint}";

    /// <summary>Strict inverse of <see cref="Serialize"/>.</summary>
    /// <exception cref="FormatException">Not a canonical snapshot.</exception>
    public static StateSnapshot Parse(string text)
    {
        var f = text.Split('|');
        if (f.Length != 4) throw new FormatException("Malformed snapshot.");
        try { return new StateSnapshot(Strict.Parse<OperationKind>(f[0]), f[1], f[2], f[3]); }
        catch (ArgumentException ex) { throw new FormatException("Malformed snapshot.", ex); }
    }

    public override string ToString() => Serialize();
}

/// <summary>
/// Explicit conditional preconditions evaluated at the adapter mutation boundary before any state change executes.
/// <para>
/// <b>Guarantee boundary (Fake vs. Future Real Windows Adapter):</b>
/// <list type="bullet">
/// <item><b>FakeSystemAdapter:</b> evaluates target identity, expected canonical value, fingerprint/image stability,
/// policy control, and <see cref="AuthorizationCheck"/> (dependencies, revocation, compatibility, approval, enumeration)
/// atomically under a single lock with the state mutation; any failure returns <see cref="AdapterOutcome.PreconditionFailed"/>
/// without modifying the target.</item>
/// <item><b>Future real WindowsSystemAdapter:</b> Windows does not provide cross-subsystem kernel transactions spanning
/// SCM/Registry/TaskScheduler/Policy/Dependencies. A real adapter MUST bind operations to open handles where Windows supports it
/// (e.g., <c>OpenServiceW</c>, <c>RegOpenKeyExW</c>, no-follow file handles), re-validate handle-bound identity, state, policy,
/// dependencies, and authorization immediately before the kernel write, refuse operations when handle-bound verification is unavailable,
/// and explicitly document the residual narrow kernel race window rather than claiming cross-subsystem atomicity.</item>
/// </list>
/// </para>
/// </summary>
public sealed record MutationPrecondition(
    StateSnapshot ExpectedState,
    bool RequireUnchangedFingerprint = true,
    bool RefuseIfPolicyControlled = true,
    Func<StateSnapshot, string?>? AuthorizationCheck = null)
{
    public static MutationPrecondition Expecting(
        StateSnapshot expectedState,
        Func<StateSnapshot, string?>? authorizationCheck = null,
        bool requireUnchangedFingerprint = true,
        bool refuseIfPolicyControlled = true) =>
        new(expectedState, requireUnchangedFingerprint, refuseIfPolicyControlled, authorizationCheck);
}

public enum AdapterOutcome
{
    Ok,
    Failed,
    NotApplicable,
    PreconditionFailed,
}

/// <summary>
/// Typed adapter result.
/// <see cref="AdapterOutcome.NotApplicable"/> = the target is gone or the operation has no meaning here (never recreated, never forced).
/// <see cref="AdapterOutcome.PreconditionFailed"/> = target identity, state, policy, dependency, or authorization precondition failed at the mutation boundary; target was NOT modified.
/// </summary>
public readonly record struct AdapterResult(AdapterOutcome Outcome, string Reason = "", StateSnapshot? Observed = null)
{
    public static AdapterResult Ok { get; } = new(AdapterOutcome.Ok);
    public static AdapterResult Failed(string reason) => new(AdapterOutcome.Failed, reason);
    public static AdapterResult NotApplicable(string reason) => new(AdapterOutcome.NotApplicable, reason);
    public static AdapterResult PreconditionFailed(string reason, StateSnapshot? observed = null) => new(AdapterOutcome.PreconditionFailed, reason, observed);
    public bool IsOk => Outcome == AdapterOutcome.Ok;
}

/// <summary>
/// The only door from the engine to the machine. Every method takes a catalog <see cref="Operation"/> whose targets are engine-enumerated
/// identifiers; implementations dispatch with a closed switch over the seven operation types (see <see cref="OperationInfo"/>).
/// All mutating methods (<see cref="Apply"/>, <see cref="Undo"/>) require an explicit <see cref="MutationPrecondition"/> so mutation
/// depends on target identity, expected current state, policy, dependency state, and applicable authorization at the mutation boundary.
/// has exactly one active implementation, the in-memory <c>FakeSystemAdapter</c>; the real Windows adapter is (currently stubbed as <c>RealAdapterUnavailable</c>).
/// </summary>
public interface ISystemAdapter
{
    /// <summary>Read-only: the current canonical state of the operation's target (<see cref="Vocabulary.Absent"/> when it does not exist).</summary>
    StateSnapshot Detect(Operation op);

    /// <summary>
    /// Conditionally sets the target to the value the operation declares ONLY IF <paramref name="precondition"/> holds at the mutation boundary.
    /// Returns <see cref="AdapterOutcome.PreconditionFailed"/> without modifying the target if any precondition fails.
    /// Never called by dry-run or Recovery.
    /// </summary>
    AdapterResult Apply(Operation op, MutationPrecondition precondition);

    /// <summary>
    /// Read-only: verifies the target holds the value the operation declares and, when <paramref name="expectedOrigin"/> is provided,
    /// that the target was not replaced (image fingerprint) and did not become policy-controlled.
    /// </summary>
    AdapterResult Verify(Operation op, StateSnapshot? expectedOrigin = null);

    /// <summary>
    /// Conditionally restores the target to <paramref name="restore"/> (the JOURNALLED original, 5) ONLY IF
    /// <paramref name="precondition"/> holds at the mutation boundary.
    /// Returns <see cref="AdapterOutcome.PreconditionFailed"/> without modifying the target if any precondition fails.
    /// </summary>
    AdapterResult Undo(Operation op, StateSnapshot restore, MutationPrecondition precondition);

    /// <summary>The exact stored name a change to this operation is about (a per-app GPU preference's value name), to journal with it; null when the operation has none.</summary>
    string? RecordedTargetName(Operation op) => null;

    /// <summary>Hands back an authenticated name from the journal, so a bound id is resolved to the very value that was changed.</summary>
    void RecallTargetName(Operation op, string name) { }

    /// <summary>Hands the adapter the name recorded with this journal row, before it reads or restores that row's target.</summary>
    sealed void Recall(JournalRow row)
    {
        if (row.TargetName is { Length: > 0 } name) RecallTargetName(row.Operation, name);
    }

    /// <summary>The account whose per-user settings this adapter reads and writes for its caller; null when it has none.</summary>
    string? UserAccount => null;

    /// <summary>True when the operation changes one Windows account's setting, so only that account may read, restore or close it.</summary>
    bool IsPerUser(Operation op) => false;

    /// <summary>Extra identity of the target for protected consent (never taken from the caller or the catalog); null when the target id says it all.</summary>
    string? DescribeTarget(Operation op) => null;
}

/// <summary>
/// Whom a journalled change belongs to. The journal is shared by every account on the PC, but a per-user setting read or restored from another
/// account's hive would use that account's value, so such a change is left alone.
/// </summary>
public static class ChangeOwner
{
    public const string Machine = "machine";
    private const string Unknown = "unknown";

    public const string OtherAccountReason =
        "this setting belongs to another Windows account, or an earlier version recorded it without noting the account; it is left as it is";

    public static string Of(ISystemAdapter adapter, Operation op) => adapter.IsPerUser(op) ? adapter.UserAccount ?? Unknown : Machine;

    public static bool IsAnotherAccounts(JournalRow row, ISystemAdapter adapter) => row.Account switch
    {
        Machine => false,
        null => adapter.IsPerUser(row.Operation),   // an earlier release's row: for a per-user setting the owner cannot be known
        var account => account != adapter.UserAccount,
    };
}
