using System.Collections.Frozen;

namespace Revifox.Catalog;

/// <summary>
/// Engine-side truth about WHAT a catalog entry may touch at the Safe tier (spec section 7, threat models T2/T8). The catalog
/// is data written by a contributor and cannot be trusted to say who publishes a service, task or startup entry, so the Safe
/// tier FAILS CLOSED: a service or scheduled task may be Safe only when its id is on <see cref="KnownThirdPartySafeServices"/> / <see cref="KnownThirdPartySafeTasks"/>,
/// and an id that looks Microsoft/Windows is never Safe whatever the entry declares.
///
/// ENGINE-MUST (M4 Task 4 executor and Task 6 IPC, enforced again at catalog load and at plan time), three contracts:
///  ENGINE-MUST: Publisher comes from ENUMERATION, never from the catalog: the engine resolves each target itself (Authenticode signer of
///     the service image / task action / startup command) and treats anything signed by Microsoft or living under the Windows
///     directory as Microsoft whatever <see cref="CatalogEntry.TargetPublisher"/> says. A Safe entry that resolves to a Microsoft
///     publisher is demoted to NeedsOk or refused.
///  ENGINE-MUST: Ids are used VERBATIM: a service id is exactly the SCM short name, a package id exactly the package family name, a task id
///     is the value of a documented, engine-owned mapping table from the full task path (for example "\Vendor\Updater\Nightly")
///     to one id. The engine must not strip prefixes (see <see cref="ReservedNamespacePrefixes"/>), fold punctuation or alias ids.
///  ENGINE-MUST: The engine re-runs <see cref="CatalogLinter"/> on every catalog it loads and on every plan it builds, and the Task 2
///     verifier rejects a catalog that is correctly signed but fails lint (threat model A3: a signed malicious catalog must never pass CI or the engine).
/// </summary>
public static class TargetPolicy
{
    public const string AttackSurface = "Remote access / attack surface";

    /// <summary>
    /// Services that expose the PC to remote logon, remote management or network discovery. Turning one of them on, or relaxing
    /// its start type to Automatic/Manual, is never a performance fix: the linter rejects it in any apply step at any tier.
    /// Tokens are normalized (see <see cref="SecurityDenyList.Normalize"/>). Substring tokens are long enough not to occur inside
    /// unrelated names; the one short name (sshd) must equal the whole identifier.
    /// </summary>
    public static IReadOnlyList<DenyRule> AttackSurfaceServices { get; } =
    [
        new(AttackSurface, "remoteregistry", false), new(AttackSurface, "termservice", false), new(AttackSurface, "umrdpservice", false),
        new(AttackSurface, "sessionenv", false), new(AttackSurface, "remotedesktop", false), new(AttackSurface, "winrm", false),
        new(AttackSurface, "openssh", false), new(AttackSurface, "sshd", true), new(AttackSurface, "telnet", false),
        new(AttackSurface, "tlntsvr", false), new(AttackSurface, "ssdpsrv", false), new(AttackSurface, "upnphost", false),
        new(AttackSurface, "remoteaccess", false), new(AttackSurface, "lanmanserver", false), new(AttackSurface, "rpclocator", false),
        new(AttackSurface, "snmp", true), new(AttackSurface, "snmptrap", false), new(AttackSurface, "ftpsvc", false), new(AttackSurface, "w3svc", false),
    ];

    /// <summary>
    /// Allow-lists, ONE PER ID KIND, of vetted non-security, non-updater third-party helper targets that may be Safe tier.
    /// Third-party security updaters (Google, Adobe, Java, etc.) are intentionally excluded: delaying security patches always
    /// requires explicit user approval (<see cref="Tier.NeedsOk"/>) with a clear warning (M3, threat T2/T8).
    /// Matching is exact on the whole raw id, ignoring case only. Grow these lists only through reviewed changes with evidence.
    /// </summary>
    public static IReadOnlyCollection<string> KnownThirdPartySafeServices { get; } =
        Array.Empty<string>().ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyCollection<string> KnownThirdPartySafeTasks { get; } =
        Array.Empty<string>().ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static bool IsKnownThirdPartySafeService(string? id) => id is not null && KnownThirdPartySafeServices.Contains(id);

    public static bool IsKnownThirdPartySafeTask(string? id) => id is not null && KnownThirdPartySafeTasks.Contains(id);

    /// <summary>
    /// True when a text or target identifier appears to name a software updater component (e.g., Google Update, Adobe ARM,
    /// Java Update). Third-party updaters may delay security patches, so they are never Safe tier and their services must not
    /// be set to Disabled (M3).
    /// </summary>
    public static bool LooksLikeUpdaterText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        var n = SecurityDenyList.Normalize(text);
        return n.Contains("updater", StringComparison.Ordinal)
            || n.Contains("gupdate", StringComparison.Ordinal)
            || n.Contains("adobearm", StringComparison.Ordinal)
            || n.Contains("armservice", StringComparison.Ordinal)
            || n.Contains("updatesched", StringComparison.Ordinal)
            || n.Contains("updateservice", StringComparison.Ordinal)
            || n.Contains("updatetask", StringComparison.Ordinal)
            || System.Text.RegularExpressions.Regex.IsMatch(text, @"\bupdat(?:e|es|er|ing)\b", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    }

    /// <summary>
    /// First dot-separated segment of an id that would look like a namespace ("svc.wuauserv", "task.Foo"). An id is the bare name
    /// of the thing the engine enumerated, never a namespaced alias, so these are rejected (the deny-list matches whole names and
    /// would otherwise be bypassed by a prefix the engine might strip). Not reserved: any segment used by an allow-listed registry key.
    /// </summary>
    public static IReadOnlyList<string> ReservedNamespacePrefixes { get; } =
        ["svc", "service", "services", "task", "tasks", "reg", "registry", "hklm", "hklm32", "hkcu", "hkey", "pkg", "package", "startup", "run", "power", "sched", "appx"];

    public static bool IsAttackSurface(string? id) => Matches(AttackSurfaceServices, id);

    /// <summary>
    /// Mandatory dependency check required whenever the named Windows service is set to Disabled
    /// (whether by forward apply, automatic rollback, or user undo).
    /// Matches the normalized service short name (case- and punctuation-insensitive).
    /// </summary>
    public static DependencyCheck? RequiredDependencyForService(string? id) =>
        SecurityDenyList.Normalize(id) switch
        {
            "spooler" => DependencyCheck.PrintersInstalled,
            "bthserv" => DependencyCheck.BluetoothAdapter,
            "wsearch" => DependencyCheck.SearchDependents,
            _ => null,
        };

    /// <summary>True when the normalized id contains "microsoft" or "windows": never Safe, whatever the entry's declared publisher.</summary>
    public static bool LooksMicrosoftOrWindows(string? id)
    {
        var n = SecurityDenyList.Normalize(id);
        return n.Contains("microsoft", StringComparison.Ordinal) || n.Contains("windows", StringComparison.Ordinal);
    }

    /// <summary>
    /// True when any dot-separated segment before the last is a reserved namespace word ("svc.x", "vendor.task.y"). Safe-side false
    /// positive: a package id such as "Contoso.Power.App" is rejected too; the engine's enumerated ids that need such a word are mapped to a bare id.
    /// </summary>
    public static bool HasReservedNamespace(string? id)
    {
        var segments = id?.Split('.');
        return segments is { Length: > 1 } && segments[..^1].Any(seg => ReservedNamespacePrefixes.Contains(seg, StringComparer.OrdinalIgnoreCase));
    }

    private static bool Matches(IReadOnlyList<DenyRule> rules, string? id)
    {
        return rules.Any(r => r.Matches(id));
    }
}
