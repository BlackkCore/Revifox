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
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name.ToLowerInvariant()))).AsSpan(0, 12).ToString().ToLowerInvariant();
        return $"{Prefix(scope)}.{slug}.{hash}";
    }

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
