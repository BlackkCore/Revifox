using System.Text;
using System.Text.RegularExpressions;

namespace Revifox.Core;

public static partial class PathPrivacy
{
    public const string ProfilePlaceholder = "%USERPROFILE%";
    public const string OtherUserPlaceholder = @"%USERS%\<user>";
    public const string SidPlaceholder = "<sid>";
    public const string Redacted = "<redacted>";

    [GeneratedRegex(@"S-1-5-21(-\d+)+", RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 1000)]
    private static partial Regex SidPattern();

    // Drive + Users + any other account name (also forward slashes and 8.3 short names such as NAME~1); well-known shared folders stay.
    [GeneratedRegex(@"[a-z]:[\\/]+Users[\\/]+(?!(?:Public|Default|All Users)\b)[^\\/""'\s,;\)]+", RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 1000)]
    private static partial Regex OtherUserPattern();

    // UNC paths targeting a remote/local Users share (e.g. \\host\c$\Users\alice or \\host\Users\alice).
    [GeneratedRegex(@"\\\\[^\\/\s]+\\(?:[a-z]\$\\)?Users\\(?!(?:Public|Default|All Users)\b)[^\\/""'\s,;\)]+", RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 1000)]
    private static partial Regex UncUserPattern();

    /// <summary>
    /// Replaces every occurrence of the current user's profile directory (case-insensitive, either slash direction, wherever it appears in the text:
    /// after a quote, a colon as in <c>/dir:C:\...</c>, an option letter ...) that ends at a segment boundary (end, separator or quote) with <c>%USERPROFILE%</c>.
    /// A longer account name (<c>someoneelse</c>) is not this profile. Over-redacting a lookalike is the safe direction.
    /// <paramref name="profileDir"/> defaults to the current user profile.
    /// </summary>
    public static string Normalize(string path, string? profileDir = null)
    {
        var profile = (profileDir ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)).TrimEnd('\\', '/');
        if (profile.Length == 0) return path;
        StringBuilder? sb = null;
        var copied = 0;
        for (var i = 0; i <= path.Length - profile.Length; i++)
        {
            var end = i + profile.Length;
            if (!MatchesAt(path, i, profile) || !(end == path.Length || path[end] is '\\' or '/' or '"' or '\'' or ')' or ',' or ';')) continue;
            sb ??= new StringBuilder(path.Length);
            sb.Append(path, copied, i - copied).Append(ProfilePlaceholder);
            copied = end;
            i = end - 1;
        }
        return sb is null ? path : sb.Append(path, copied, path.Length - copied).ToString();
    }

    /// <summary>
    /// For any text that may leave the machine (ids, names, command lines): the current profile (<see cref="Normalize"/>), then any OTHER account's
    /// <c>X:\Users\name</c> (-> <see cref="OtherUserPlaceholder"/>), then Windows SIDs. A regex timeout fails closed (<see cref="Redacted"/>).
    /// </summary>
    public static string Sanitize(string text, string? profileDir = null)
    {
        try
        {
            var step1 = Normalize(text, profileDir);
            var step2 = OtherUserPattern().Replace(step1, OtherUserPlaceholder);
            var step3 = UncUserPattern().Replace(step2, OtherUserPlaceholder);
            return SidPattern().Replace(step3, SidPlaceholder);
        }
        catch (RegexMatchTimeoutException)
        {
            return Redacted;
        }
    }

    private static bool MatchesAt(string text, int index, string profile)
    {
        for (var k = 0; k < profile.Length; k++)
        {
            char a = text[index + k], b = profile[k];
            if (a == b || (a is '\\' or '/' && b is '\\' or '/') || char.ToUpperInvariant(a) == char.ToUpperInvariant(b)) continue;
            return false;
        }
        return true;
    }
}
