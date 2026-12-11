using System.Security.Cryptography;
using System.Text;

namespace Revifox.Core;

/// <summary>The three Run-key locations the engine can disable through StartupApproved. Other startup sources are explained, never changed.</summary>
public enum RunScope { CurrentUser, Machine64, Machine32 }

/// <summary>
/// One token for one startup entry, usable as an <c>EngineTargetId</c> (letters, digits, '.', '_', '-'). Run value names contain spaces and other characters
/// an id cannot carry, so the token is scope + sanitized slug + a hash of the exact name; it is never decoded back into a name. The reader and the
/// engine both compute it, and the engine resolves a token only by enumerating its own Run values and comparing tokens (scope-bound, so the same name
/// under two scopes never collides).
/// </summary>
public static class StartupTargetToken
{
    public const int MaxLength = 128;
    public static string BoundTargetId(string token) => token.Replace('.', '-');
    private const int MaxSlug = 60;

    public static string For(RunScope scope, string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        var slug = new StringBuilder();
        foreach (var c in name)
        {
            if (slug.Length >= MaxSlug) break;
            slug.Append(char.IsAsciiLetterOrDigit(c) || c is '_' or '-' ? char.ToLowerInvariant(c) : '-');
        }
        return $"{Prefix(scope)}.{slug}.{NameHash(name)}";
    }

    /// <summary>The last part of every token for a Run value name, whatever its scope or letter case.</summary>
    public static string NameHash(string name) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name.ToLowerInvariant()))).AsSpan(0, 12).ToString().ToLowerInvariant();

    /// <summary>The scope a token was built for, or null when the token has no known scope prefix.</summary>
    public static RunScope? ScopeOf(string token)
    {
        if (string.IsNullOrEmpty(token)) return null;
        foreach (var scope in Enum.GetValues<RunScope>())
            if (token.StartsWith(Prefix(scope) + ".", StringComparison.Ordinal)) return scope;
        return null;
    }

    /// <summary>The Run scope of a discovered startup item, or null for sources the engine cannot change (folders, logon tasks, auto services).</summary>
    public static RunScope? ScopeOf(StartupSource source) => source switch
    {
        StartupSource.RunKeyUser => RunScope.CurrentUser,
        StartupSource.RunKeyMachine => RunScope.Machine64,
        StartupSource.RunKey32 => RunScope.Machine32,
        _ => null,
    };

    private static string Prefix(RunScope scope) => scope switch
    {
        RunScope.CurrentUser => "hkcu",
        RunScope.Machine64 => "hklm",
        RunScope.Machine32 => "hklm32",
        _ => throw new ArgumentOutOfRangeException(nameof(scope)),
    };

    /// <summary>
    /// Resolves the canonical hive, registry view, Run subkey, StartupApproved subkey and owner key for a Run scope.
    /// Fails closed for <see cref="RunScope.CurrentUser"/> when <paramref name="userSid"/> is absent or malformed so elevated HKCU is never assumed.
    /// </summary>
    public static bool TryResolveLocation(RunScope scope, string? userSid, out StartupLocationSpec? spec, out string error)
    {
        spec = null;
        error = "";
        const string RunSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const string ApprovedRunSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        const string ApprovedRun32SubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";

        switch (scope)
        {
            case RunScope.CurrentUser:
                if (string.IsNullOrWhiteSpace(userSid) || !userSid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) || userSid.Any(char.IsWhiteSpace))
                {
                    error = "CurrentUser startup scope requires a valid recorded user SID.";
                    return false;
                }
                spec = new StartupLocationSpec(scope, "HKU", "64", RunSubKey, ApprovedRunSubKey, userSid);
                return true;

            case RunScope.Machine64:
                spec = new StartupLocationSpec(scope, "HKLM", "64", RunSubKey, ApprovedRunSubKey, "MACHINE");
                return true;

            case RunScope.Machine32:
                spec = new StartupLocationSpec(scope, "HKLM", "32", RunSubKey, ApprovedRun32SubKey, "MACHINE");
                return true;

            default:
                error = "Unknown startup RunScope.";
                return false;
        }
    }
}

/// <summary>Canonical registry location and owner binding for one startup Run target.</summary>
public sealed record StartupLocationSpec(
    RunScope Scope,
    string HiveName,
    string ViewName,
    string RunSubKey,
    string ApprovedSubKey,
    string OwnerAccountKey)
{
    public string HiveAndView => Scope == RunScope.CurrentUser
        ? $"{HiveName}/{OwnerAccountKey}/{ViewName}"
        : $"{HiveName}/{ViewName}";
}

public enum StartupEligibility
{
    /// <summary>A Run-key item that is on and not published by Microsoft: can be offered as a "needs your OK" disable (the engine re-checks).</summary>
    EligibleRunEntry,
    AlreadyDisabled,
    /// <summary>Startup folder, logon task or auto service: shown with an explanation, not changeable yet.</summary>
    ExplainedOnly,
    MicrosoftPublisher,
}

public static class StartupEligibilityRules
{
    /// <summary>First-pass UI classification. The engine is the authority: it re-resolves the token, re-checks protection, policy, publisher and fingerprint.</summary>
    public static StartupEligibility Classify(StartupItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (StartupTargetToken.ScopeOf(item.Source) is null) return StartupEligibility.ExplainedOnly;
        if (item.Publisher?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) == true) return StartupEligibility.MicrosoftPublisher;
        return item.Enabled == false ? StartupEligibility.AlreadyDisabled : StartupEligibility.EligibleRunEntry;
    }
}
