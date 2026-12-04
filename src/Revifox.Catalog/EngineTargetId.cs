using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Revifox.Catalog;

/// <summary>
/// Opaque identifier of an item the ENGINE enumerated itself: a startup-entry id, a service name from the engine's own service list,
/// a package family id, a scheduled-task id, or an engine-defined setting key.
/// Spec section 9: "targets are identifiers of items the engine enumerated itself ... never a raw path or name supplied by the UI".
/// A catalog therefore cannot point at an arbitrary file, key path or command: the type carries no path, and the linter enforces a
/// strict charset (letters, digits, '.', '_', '-') that cannot spell a drive path, UNC path, URL, registry path or command line.
/// A service id is exactly the SCM short name (max 128 here; the SCM allows 256, a longer name is simply not representable);
/// a task id is the value of the engine's documented mapping from the full task path. Namespaced aliases are rejected by the
/// linter (<see cref="TargetPolicy.ReservedNamespacePrefixes"/>).
/// The constructor is deliberately permissive so adversarial values can be built in tests and rejected by <see cref="CatalogLinter"/>.
/// </summary>
[JsonConverter(typeof(EngineTargetIdConverter))]
public readonly partial record struct EngineTargetId(string Value)
{
    public const int MaxLength = 128;

    public bool IsValid => Value is not null && Value.Length <= MaxLength && IdShape().IsMatch(Value) && !Value.Contains("..", StringComparison.Ordinal);

    public override string ToString() => Value ?? string.Empty;

    // \z, never $: "$" also matches before a trailing newline. No nested quantifiers, so matching is linear.
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex IdShape();
}

internal sealed class EngineTargetIdConverter : JsonConverter<EngineTargetId>
{
    public override EngineTargetId Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String) throw new JsonException("Target identifiers must be JSON strings.");
        return new EngineTargetId(reader.GetString()!);
    }

    public override void Write(Utf8JsonWriter writer, EngineTargetId value, JsonSerializerOptions options) => writer.WriteStringValue(value.Value);
}
