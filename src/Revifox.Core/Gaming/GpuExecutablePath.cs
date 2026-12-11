namespace Revifox.Core;

/// <summary>
/// The shape a user-chosen game executable path must have before the engine host even opens it. The path comes from the unelevated app and is untrusted:
/// this only rejects forms that could name something other than one plain local file; the host then canonicalizes from the opened handle.
/// </summary>
public static class GpuExecutablePath
{
    public const int MaxLength = 260;

    public static bool IsWellFormed(string? path)
    {
        if (path is not { Length: > 7 and <= MaxLength } || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\') return false;
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
        foreach (var c in path)
            if (char.IsControl(c) || c is '<' or '>' or '"' or '|' or '?' or '*' or '/' || IsBidiOrInvisible(c)) return false;
        if (path.IndexOf(':', 2) >= 0) return false; // alternate data stream or device form
        foreach (var part in path[3..].Split('\\'))
            if (part.Length == 0 || part is "." or ".." || part[^1] is ' ' or '.' || part.Trim() != part) return false; // also rejects doubled separators
        return true;
    }

    private static bool IsBidiOrInvisible(char c) =>
        c is '؜' or '​' or '‌' or '‍' or '‎' or '‏' or '⁠' or '﻿' || c is >= '‪' and <= '‮' || c is >= '⁦' and <= '⁩';
}
