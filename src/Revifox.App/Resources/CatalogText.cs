using System.Globalization;
using System.Text.Json;

namespace Revifox.App.Resources;

/// <summary>
/// Persian presentation text for shipped catalog ids (profiles are "profile:id"). The canonical and signed catalog is untouched, and a translation
/// applies only while the English it translates is unchanged, so a reworded entry is shown in English instead of with an outdated risk or recovery text.
/// </summary>
public static class CatalogText
{
    private sealed record Translation(string[] En, string[] Fa);

    private static readonly Lazy<IReadOnlyDictionary<string, Translation>> Persian = new(() =>
    {
        using var json = typeof(CatalogText).Assembly.GetManifestResourceStream("CatalogText.fa.json")!;
        return JsonSerializer.Deserialize<Dictionary<string, Translation>>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
    });

    public static IEnumerable<string> Keys => Persian.Value.Keys;

    public static (string Title, string Body) For(string key, string title, string body) =>
        Find(key) is { } t && t.En[0] == title && t.En[1] == body ? (t.Fa[0], t.Fa[1]) : (title, body);

    public static string Title(string key, string title) => Find(key) is { } t && t.En[0] == title ? t.Fa[0] : title;

    private static Translation? Find(string key) =>
        CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "fa" ? Persian.Value.GetValueOrDefault(key) : null;
}
