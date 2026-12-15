using System.Globalization;

namespace Revifox.Core;

/// <summary>
/// User-facing wording of the in-process engine. Every call carries its English default, so tests and headless runs read English,
/// and the app plugs <see cref="Resolver"/> in to supply the same key in the user's language (the resource files own the translations).
/// </summary>
public static class RuntimeText
{
    /// <summary>Returns the translated template for a key, or null to keep the English default.</summary>
    public static Func<string, string?>? Resolver { get; set; }

    public static string T(string key, string english, params object[] args)
    {
        var template = Resolver?.Invoke(key) ?? english;
        try { return args.Length == 0 ? template : string.Format(CultureInfo.CurrentCulture, template, args); }
        catch (FormatException) { return string.Format(CultureInfo.InvariantCulture, english, args); }
    }
}
