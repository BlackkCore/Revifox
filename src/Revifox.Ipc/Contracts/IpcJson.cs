using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revifox.Ipc.Contracts;

/// <summary>
/// Source-generated (no reflection, AOT-safe) JSON context. Strictness lives here: unmapped members fail, duplicate keys fail, nulls
/// and missing required members fail, enums are exact names (see StrictEnumConverter).
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false,
    PropertyNameCaseInsensitive = false)]
[JsonSerializable(typeof(IpcRequest))]
[JsonSerializable(typeof(IpcReply))]
internal sealed partial class IpcJsonContext : JsonSerializerContext;

public static class IpcJson
{
    private static readonly JsonReaderOptions Strict = new()
    {
        MaxDepth = IpcLimits.MaxJsonDepth,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
    };

    public static byte[] Serialize(IpcRequest request) => JsonSerializer.SerializeToUtf8Bytes(request, IpcJsonContext.Default.IpcRequest);

    public static byte[] Serialize(IpcReply reply) => JsonSerializer.SerializeToUtf8Bytes(reply, IpcJsonContext.Default.IpcReply);

    /// <summary>Parses one whole request document: any parse problem (including trailing content) is a plain false, never an exception.</summary>
    public static bool TryParseRequest(ReadOnlySpan<byte> utf8, [NotNullWhen(true)] out IpcRequest? request)
    {
        request = null;
        try
        {
            var reader = new Utf8JsonReader(utf8, Strict);
            request = JsonSerializer.Deserialize(ref reader, IpcJsonContext.Default.IpcRequest);
            if (request is null || reader.Read()) { request = null; return false; }   // "null" document or trailing content
            return true;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException or ArgumentException or NotSupportedException)
        {
            request = null;
            return false;
        }
    }

    public static bool TryParseReply(ReadOnlySpan<byte> utf8, [NotNullWhen(true)] out IpcReply? reply)
    {
        reply = null;
        try
        {
            var reader = new Utf8JsonReader(utf8, Strict);
            reply = JsonSerializer.Deserialize(ref reader, IpcJsonContext.Default.IpcReply);
            if (reply is null || reader.Read()) { reply = null; return false; }
            return true;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException or ArgumentException or NotSupportedException)
        {
            reply = null;
            return false;
        }
    }
}
