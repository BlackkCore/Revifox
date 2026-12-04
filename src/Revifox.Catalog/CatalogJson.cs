using System.Collections.Frozen;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revifox.Catalog;

/// <summary>Source-generated (no reflection, AOT-safe) JSON context. Strictness lives here: unmapped members fail, nulls and missing required members fail.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false,
    AllowOutOfOrderMetadataProperties = true)]
[JsonSerializable(typeof(Catalog))]
[JsonSerializable(typeof(CatalogEntry))]
internal sealed partial class CatalogJsonContext : JsonSerializerContext;

/// <summary>A catalog JSON document that is not a well-formed catalog. <see cref="Code"/> is a lint code (CAT-JSON-INVALID or CAT-OP-UNKNOWN).</summary>
public sealed class CatalogFormatException(string code, string message, Exception? inner = null) : Exception(message, inner)
{
    public string Code { get; } = code;
}

public static class CatalogJson
{
    /// <summary>Upper bound on a catalog document; a larger document is rejected unread (resource exhaustion).</summary>
    public const int MaxJsonChars = 4 * 1024 * 1024;

    // RespectNullableAnnotations covers properties but not collection elements, so a "null" inside any array would otherwise reach the engine.
    private static void RejectNullElements(Catalog catalog)
    {
        static void NoNulls<T>(IReadOnlyList<T>? list, string what) where T : class
        {
            if (list is not null && list.Any(x => x is null))
                throw new CatalogFormatException("CAT-JSON-INVALID", $"{what} contains a null element.");
        }

        NoNulls(catalog.Entries, "entries");
        foreach (var e in catalog.Entries)
        {
            NoNulls(e.Operations, "operations");
            NoNulls(e.Detect, "detect");
            NoNulls(e.Apply, "apply");
            NoNulls(e.Verify, "verify");
            NoNulls(e.Undo, "undo");
            NoNulls(e.TestedOn, "testedOn");
            NoNulls(e.Validation, "validation");
            NoNulls(e.Compatibility.FeatureVersions, "featureVersions");
        }

        NoNulls(catalog.Profiles, "profiles");
        foreach (var p in catalog.Profiles ?? [])
            if (p.EntryIds.Any(i => i is null)) throw new CatalogFormatException("CAT-JSON-INVALID", "A profile's entry list contains a null element.");
    }

    private static readonly FrozenSet<string> OperationNames = Enum.GetNames<OperationKind>().ToFrozenSet(StringComparer.Ordinal);

    private static readonly string[] StepNames = ["operations", "detect", "apply", "verify", "undo"];

    /// <summary>
    /// True when any operation object in any step lacks an "op" member, has a non-string one, or carries a value (in any of several
    /// duplicate "op" members) that is not one of the seven <see cref="OperationKind"/> names, compared ordinally.
    /// </summary>
    private static bool HasUnknownOperation(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("entries", out var entries) || entries.ValueKind != JsonValueKind.Array)
                return false;
            foreach (var entry in entries.EnumerateArray())
            {
                if (entry.ValueKind != JsonValueKind.Object) continue;
                foreach (var step in StepNames)
                {
                    if (!entry.TryGetProperty(step, out var ops) || ops.ValueKind != JsonValueKind.Array) continue;
                    foreach (var op in ops.EnumerateArray().Where(o => o.ValueKind == JsonValueKind.Object))
                    {
                        var seen = false;
                        foreach (var member in op.EnumerateObject().Where(m => m.NameEquals("op")))
                        {
                            seen = true;
                            if (member.Value.ValueKind != JsonValueKind.String || !OperationNames.Contains(member.Value.GetString()!)) return true;
                        }
                        if (!seen) return true;
                    }
                }
            }
        }
        catch (JsonException)
        {
            // not even a well-formed document: plain CAT-JSON-INVALID
        }
        return false;
    }

    /// <summary>Serializes a catalog. An operation of a type outside the closed set makes this throw rather than write anything.</summary>
    public static string Serialize(Catalog catalog) => JsonSerializer.Serialize(catalog, CatalogJsonContext.Default.Catalog);

    /// <summary>Parses a catalog, rejecting unknown fields, unknown operation types, bad enum values, nulls, missing required members and duplicate properties.</summary>
    /// <exception cref="CatalogFormatException">The document is not a valid catalog.</exception>
    public static Catalog Deserialize(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (json.Length > MaxJsonChars) throw new CatalogFormatException("CAT-JSON-INVALID", "Catalog document is too large.");
        try
        {
            var catalog = JsonSerializer.Deserialize(json, CatalogJsonContext.Default.Catalog)
                ?? throw new CatalogFormatException("CAT-JSON-INVALID", "Catalog document is null.");
            RejectNullElements(catalog);
            return catalog;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            // STJ exposes no structured reason, so decide the code by re-scanning the document itself (never by message text).
            throw new CatalogFormatException(HasUnknownOperation(json) ? "CAT-OP-UNKNOWN" : "CAT-JSON-INVALID", "Invalid catalog JSON: " + ex.Message, ex);
        }
    }
}
