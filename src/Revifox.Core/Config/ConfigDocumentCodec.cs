using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json;

namespace Revifox.Core;

/// <summary>
/// Strict reader and writer of <see cref="ConfigDocument"/> (UTF-8 JSON, at most <see cref="MaxBytes"/>). Ids only: entry ids and profile ids are lowercase slugs, WinGet package ids use a
/// small fixed charset; unknown or duplicate members, nulls inside arrays, wrong types, duplicated ids and over-long lists are all rejected. Reflection-free (AOT-safe).
/// Error texts are fixed phrases: nothing from the input is ever echoed.
/// </summary>
public static class ConfigDocumentCodec
{
    public const int CurrentFormatVersion = 1, MaxBytes = 64 * 1024, MaxEntryIds = 200, MaxWinGetIds = 500, MaxEntryIdLength = 64, MaxWinGetIdLength = 128;

    public static bool IsEntryId(string? s)
    {
        if (s is not { Length: > 0 and <= MaxEntryIdLength } || s[0] == '-' || s[^1] == '-') return false;
        for (var i = 0; i < s.Length; i++)
            if (!(char.IsAsciiLetterLower(s[i]) || char.IsAsciiDigit(s[i]) || (s[i] == '-' && s[i - 1] != '-'))) return false;
        return true;
    }

    // shortcut: ASCII letters, digits and . _ + - only (covers "Notepad++.Notepad++" and "7zip.7zip"); a package id outside it is rejected, not escaped.
    public static bool IsWinGetId(string? s) =>
        s is { Length: > 0 and <= MaxWinGetIdLength } && char.IsAsciiLetterOrDigit(s[0]) && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '+' or '-');

    /// <summary>The first problem with <paramref name="doc"/> as a fixed phrase, or null when it is writable.</summary>
    public static string? Validate(ConfigDocument? doc)
    {
        if (doc is null) return "no document";
        if (doc.FormatVersion != CurrentFormatVersion) return "unsupported format version";
        if (doc.ProfileId is not null && !IsEntryId(doc.ProfileId)) return "invalid profile id";
        if (doc.CatalogVersion is <= 0) return "invalid catalog version";
        if (doc.EntryIds is null || doc.EntryIds.Count > MaxEntryIds) return "too many entry ids";
        if (doc.WinGetPackageIds is null || doc.WinGetPackageIds.Count > MaxWinGetIds) return "too many package ids";
        if (!doc.EntryIds.All(IsEntryId)) return "invalid entry id";
        if (!doc.WinGetPackageIds.All(IsWinGetId)) return "invalid package id";
        if (doc.EntryIds.Distinct(StringComparer.Ordinal).Count() != doc.EntryIds.Count) return "duplicate entry id";
        if (doc.WinGetPackageIds.Distinct(StringComparer.OrdinalIgnoreCase).Count() != doc.WinGetPackageIds.Count) return "duplicate package id";
        return null;
    }

    /// <exception cref="ArgumentException">The document fails <see cref="Validate"/>; nothing is written.</exception>
    public static string Serialize(ConfigDocument doc)
    {
        if (Validate(doc) is { } problem) throw new ArgumentException("Config document is not valid: " + problem + ".", nameof(doc));
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteNumber("formatVersion", doc.FormatVersion);
            if (doc.ProfileId is not null) w.WriteString("profileId", doc.ProfileId);
            if (doc.CatalogVersion is { } v) w.WriteNumber("catalogVersion", v);
            w.WriteStartArray("entryIds");
            foreach (var id in doc.EntryIds) w.WriteStringValue(id);
            w.WriteEndArray();
            w.WriteStartArray("winGetPackageIds");
            foreach (var id in doc.WinGetPackageIds) w.WriteStringValue(id);
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return new UTF8Encoding(false).GetString(stream.ToArray());
    }

    public static bool TryParse(ReadOnlySpan<byte> utf8, [NotNullWhen(true)] out ConfigDocument? document, [NotNullWhen(false)] out string? error)
    {
        document = null;
        error = null;
        if (utf8.Length > MaxBytes) { error = "document is too large"; return false; }
        try
        {
            using var json = JsonDocument.Parse(utf8.ToArray(), new JsonDocumentOptions { MaxDepth = 4, AllowDuplicateProperties = false });
            if (json.RootElement.ValueKind != JsonValueKind.Object) { error = "not a JSON object"; return false; }

            int? version = null;
            string? profile = null;
            long? catalog = null;
            List<string>? entries = null, packages = null;
            foreach (var member in json.RootElement.EnumerateObject())
            {
                var v = member.Value;
                switch (member.Name)
                {
                    case "formatVersion":
                        if (v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out var n)) { error = "invalid format version"; return false; }
                        version = n;
                        break;
                    case "profileId":
                        if (v.ValueKind == JsonValueKind.String) profile = v.GetString();
                        else if (v.ValueKind != JsonValueKind.Null) { error = "invalid profile id"; return false; }
                        break;
                    case "catalogVersion":
                        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var c)) catalog = c;
                        else if (v.ValueKind != JsonValueKind.Null) { error = "invalid catalog version"; return false; }
                        break;
                    case "entryIds": if (!Strings(v, MaxEntryIds, out entries)) { error = "invalid entry ids"; return false; } break;
                    case "winGetPackageIds": if (!Strings(v, MaxWinGetIds, out packages)) { error = "invalid package ids"; return false; } break;
                    default: error = "unknown member"; return false;
                }
            }
            if (version is null || entries is null) { error = "missing required member"; return false; }

            var doc = new ConfigDocument(version.Value, profile, entries, catalog, packages ?? []);
            if (Validate(doc) is { } problem) { error = problem; return false; }
            document = doc;
            return true;
        }
        catch (JsonException) { error = "not valid JSON"; return false; }
    }

    // An array of at most max strings; a null or non-string element, or a longer array, is refused before anything is copied.
    private static bool Strings(JsonElement e, int max, out List<string>? list)
    {
        list = null;
        if (e.ValueKind != JsonValueKind.Array || e.GetArrayLength() > max) return false;
        var items = new List<string>(e.GetArrayLength());
        foreach (var item in e.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String) return false;
            items.Add(item.GetString()!);
        }
        list = items;
        return true;
    }
}
