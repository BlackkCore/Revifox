using System.Globalization;
using System.Text.RegularExpressions;

namespace Revifox.Core;

/// <summary>
/// SemVer 2.0 version (<c>1.0.1</c>, <c>1.1.0-beta.1</c>, <c>1.1.0-rc.2</c>), with a leading <c>v</c> accepted for release tags.
/// Precedence is SemVer's: pre-release &lt; stable of the same core, numeric identifiers compare numerically, text identifiers by ASCII order,
/// build metadata is ignored. One rule for the app's updater and the installer, because Windows Installer orders only the numeric core.
/// </summary>
public sealed partial record SemanticVersion(int Major, int Minor, int Patch, string? Prerelease = null) : IComparable<SemanticVersion>
{
    public bool IsPrerelease => !string.IsNullOrEmpty(Prerelease);

    public Version CoreVersion => new(Major, Minor, Patch);

    public static bool TryParse(string? raw, out SemanticVersion? version)
    {
        version = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var s = raw.Trim();
        if (s.StartsWith('v') || s.StartsWith('V')) s = s[1..];

        var m = Shape().Match(s);
        if (!m.Success) return false;
        version = new SemanticVersion(Number(m.Groups[1].Value), Number(m.Groups[2].Value), Number(m.Groups[3].Value), m.Groups[4].Success ? m.Groups[4].Value : null);
        return true;

        static int Number(string digits) => int.Parse(digits, NumberStyles.None, CultureInfo.InvariantCulture);
    }

    public int CompareTo(SemanticVersion? other)
    {
        if (other is null) return 1;
        var c = Major.CompareTo(other.Major);
        if (c != 0) return c;
        c = Minor.CompareTo(other.Minor);
        if (c != 0) return c;
        c = Patch.CompareTo(other.Patch);
        if (c != 0) return c;

        if (!IsPrerelease || !other.IsPrerelease) return other.IsPrerelease.CompareTo(IsPrerelease);

        var left = Prerelease!.Split('.');
        var right = other.Prerelease!.Split('.');
        for (var i = 0; i < Math.Min(left.Length, right.Length); i++)
        {
            var lNum = left[i].All(char.IsAsciiDigit);
            var rNum = right[i].All(char.IsAsciiDigit);
            if (lNum != rNum) return lNum ? -1 : 1;
            // Numeric identifiers have no leading zeros, so the longer one is the larger one, whatever its size.
            c = lNum && left[i].Length != right[i].Length ? left[i].Length.CompareTo(right[i].Length) : string.CompareOrdinal(left[i], right[i]);
            if (c != 0) return Math.Sign(c);
        }
        return left.Length.CompareTo(right.Length);
    }

    public override string ToString() => IsPrerelease ? $"{Major}.{Minor}.{Patch}-{Prerelease}" : $"{Major}.{Minor}.{Patch}";

    [GeneratedRegex(@"^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex Shape();
}
