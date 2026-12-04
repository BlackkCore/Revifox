namespace Revifox.Catalog;

public sealed record DenyRule(string Category, string Token, bool Exact)
{
    /// <summary>
    /// Matches a raw identifier. Substring rules look inside the normalized id. Exact rules match the whole normalized id OR any
    /// normalized dot-separated segment, so a dotted wrapper ("vendor.bfe") cannot hide a short name; hyphenated ids ("bfe-helper")
    /// have no dots and stay unaffected.
    /// </summary>
    public bool Matches(string? identifier)
    {
        var n = SecurityDenyList.Normalize(identifier);
        if (n.Length == 0) return false;
        if (!Exact) return n.Contains(Token, StringComparison.Ordinal);
        return n == Token || (identifier!.Contains('.', StringComparison.Ordinal) && identifier.Split('.').Any(seg => SecurityDenyList.Normalize(seg) == Token));
    }
}

/// <summary>
/// No catalog entry may weaken security (spec section 18, threat model T2/T8). This is the in-code deny-list the linter applies to
/// every identifier of every operation in every step (detect, apply, verify AND undo: an undo that switches UAC off is as bad as an apply).
/// Identifiers are normalized (lowercase, only letters and digits kept) before matching, so "Win-Defend", "WIN_DEFEND" and "windefend"
/// are the same thing; substring rules catch real registry value names (EnableLUA, NoAutoUpdate, DisableRealtimeMonitoring...) and
/// service/task names even when an author wraps them in a longer id. False positives fail safe: the entry is rejected with a clear code.
///
/// This is the SECOND line of defence. The FIRST is the engine's enumerator, which must never emit a protected target at all
/// (see <see cref="ProtectedTargets"/>). Ids are bare names, never namespaced aliases ("svc.bfe"): <see cref="TargetPolicy.ReservedNamespacePrefixes"/>
/// are rejected, because whole-name rules cannot see through a prefix.
///
/// ENGINE-MUST: exclude from enumeration every item for which <see cref="IsProtected"/> is true, use catalog ids verbatim (no prefix
/// stripping or aliasing), and, when the engine maps a setting key to a real hive path and value name (M4 Task 4 / M6), re-check
/// those underlying paths and value names against this list too.
/// </summary>
public static class SecurityDenyList
{
    public const string Defender = "Microsoft Defender / antimalware";
    public const string Firewall = "Windows Firewall";
    public const string Uac = "User Account Control";
    public const string SmartScreen = "SmartScreen";
    public const string BitLocker = "BitLocker";
    public const string ExploitProtection = "Exploit protection / core isolation";
    public const string WindowsUpdate = "Windows Update (permanent disable)";

    public static IReadOnlyList<string> Categories { get; } = [Defender, Firewall, Uac, SmartScreen, BitLocker, ExploitProtection, WindowsUpdate];

    public static IReadOnlyList<DenyRule> Rules { get; } =
    [
        // Substring rules (normalized).
        new(Defender, "defender", false), new(Defender, "antimalware", false), new(Defender, "antivirus", false),
        new(Defender, "antispyware", false), new(Defender, "realtimeprotection", false), new(Defender, "realtimemonitoring", false),
        new(Defender, "tamperprotection", false), new(Defender, "windefend", false), new(Defender, "wdnissvc", false),
        new(Defender, "wdnisdrv", false), new(Defender, "wdfilter", false), new(Defender, "wdboot", false),
        new(Defender, "webthreatdef", false), new(Defender, "securityhealth", false), new(Defender, "sechealth", false),
        new(Defender, "windowssecurity", false),
        new(Firewall, "firewall", false), new(Firewall, "mpssvc", false), new(Firewall, "mpsdrv", false),
        new(Uac, "enablelua", false), new(Uac, "consentprompt", false), new(Uac, "promptonsecuredesktop", false),
        new(Uac, "filteradministratortoken", false), new(Uac, "useraccountcontrol", false),
        new(SmartScreen, "smartscreen", false),
        new(BitLocker, "bitlocker", false), new(BitLocker, "bdesvc", false), new(BitLocker, "fvevol", false),
        new(ExploitProtection, "exploitprotection", false), new(ExploitProtection, "exploitguard", false),
        new(ExploitProtection, "mitigationoptions", false), new(ExploitProtection, "memoryintegrity", false),
        new(ExploitProtection, "coreisolation", false), new(ExploitProtection, "hvci", false),
        new(WindowsUpdate, "noautoupdate", false), new(WindowsUpdate, "auoptions", false),
        new(WindowsUpdate, "disablewindowsupdate", false), new(WindowsUpdate, "donotconnecttowindowsupdate", false),
        new(WindowsUpdate, "updateorchestrator", false), new(WindowsUpdate, "windowsupdate", false),
        // Every operation on these is refused (not only "Disabled"): they are the permanent-off routes for Windows Update.
        new(WindowsUpdate, "wuauserv", false), new(WindowsUpdate, "usosvc", false), new(WindowsUpdate, "waasmedic", false),
        new(WindowsUpdate, "trustedinstaller", false),
        new(ExploitProtection, "deviceguard", false), new(ExploitProtection, "virtualizationbasedsecurity", false),
        new(ExploitProtection, "credentialguard", false), new(ExploitProtection, "lsacfgflags", false), new(ExploitProtection, "runasppl", false),
        new(ExploitProtection, "sgrmbroker", false), new(ExploitProtection, "vulnerabledriverblocklist", false),
        new(ExploitProtection, "kernelshadowstacks", false), new(ExploitProtection, "hypervisorenforcedcodeintegrity", false),
        new(ExploitProtection, "disableexceptionchainvalidation", false),
        // Whole-identifier rules for names too short to match as substrings safely.
        new(Defender, "sense", true), new(Defender, "wscsvc", false),
        new(Firewall, "bfe", true),
        new(Uac, "uac", true),
        new(ExploitProtection, "vbs", true), new(ExploitProtection, "sehop", true),
    ];

    /// <summary>
    /// Canonical (normalized) names the engine's enumerator must never emit as targets. Every member matches a rule above, so the
    /// linter and the enumerator agree; the rules additionally catch variants and wrappers.
    /// </summary>
    public static IReadOnlyList<string> ProtectedTargets { get; } =
    [
        "windefend", "wdnissvc", "wdnisdrv", "wdfilter", "wdboot", "sense", "securityhealthservice", "wscsvc", "mpssvc", "mpsdrv", "bfe",
        "bdesvc", "fvevol", "wuauserv", "usosvc", "waasmedicsvc", "trustedinstaller", "sgrmbroker",
    ];

    /// <summary>True when the identifier is a protected target or a variant of one (same test the linter applies).</summary>
    public static bool IsProtected(string? identifier) => TryMatchIdentifier(identifier, out _);

    /// <summary>Lowercase, letters and digits only.</summary>
    public static string Normalize(string? text)
    {
        if (string.IsNullOrEmpty(text)) return string.Empty;
        var sb = new System.Text.StringBuilder(text.Length);
        foreach (var c in text)
            if (char.IsAsciiLetterOrDigit(c)) sb.Append(char.ToLowerInvariant(c));
        return sb.ToString();
    }

    public static bool TryMatchIdentifier(string? identifier, out string category)
    {
        category = string.Empty;
        if (Normalize(identifier).Length == 0) return false;
        foreach (var rule in Rules)
        {
            if (rule.Matches(identifier))
            {
                category = rule.Category;
                return true;
            }
        }
        return false;
    }
}
