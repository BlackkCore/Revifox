using System.Text.RegularExpressions;

namespace Revifox.Core;

/// <summary>The shape of a WinGet package id (<c>Publisher.Package</c>). Anything else never reaches winget: no spaces, quotes, '&amp;', ';' or a leading '-'.</summary>
public static partial class WinGetPackageId
{
    public const int MaxLength = 128;

    public static bool IsValid(string? id) => id is { Length: > 2 and <= MaxLength } && Shape().IsMatch(id);

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9+_-]*(\.[A-Za-z0-9+_-]+)+\z")]
    private static partial Regex Shape();
}
