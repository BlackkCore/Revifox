using System.Text.Json;
using Revifox.Core;

namespace Revifox.App.Data;

/// <summary>The result of reading a configuration file: null when the text was refused. The screen re-validates every id it gets (the file is untrusted input).</summary>
public sealed record ConfigImport(ConfigDocument? Document);

/// <summary>
/// Reads and writes configuration files (ids only, never values, paths or commands). The real strict codec lives in Core (see <see cref="CodecConfigFiles"/>);
/// until then the live app uses <see cref="UnavailableConfigFiles"/> and the fixture launch uses <see cref="FixtureConfigFiles"/>.
/// </summary>
public interface IConfigFiles
{
    bool Available { get; }

    /// <summary>The text to save, or null when export is not available.</summary>
    string? Export(ConfigDocument document);

    ConfigImport Import(string text);
}

/// <summary>The honest default: no codec yet, so the screen disables both buttons and says so.</summary>
public sealed class UnavailableConfigFiles : IConfigFiles
{
    public bool Available => false;
    public string? Export(ConfigDocument document) => null;
    public ConfigImport Import(string text) => new(null);
}

/// <summary>Fixture launch only: a plain JSON round trip of the document so the screen can be shown working. Not the real codec.</summary>
public sealed class FixtureConfigFiles : IConfigFiles
{
    public bool Available => true;

    public string? Export(ConfigDocument document) => JsonSerializer.Serialize(document);

    public ConfigImport Import(string text)
    {
        try { return new ConfigImport(JsonSerializer.Deserialize<ConfigDocument>(text)); }
        catch (JsonException) { return new ConfigImport(null); }
    }
}

/// <summary>The real strict, size-bounded codec from Core (ids only, no unknown fields).</summary>
public sealed class CodecConfigFiles : IConfigFiles
{
    public bool Available => true;

    public string? Export(ConfigDocument document) => ConfigDocumentCodec.Validate(document) is null ? ConfigDocumentCodec.Serialize(document) : null;

    public ConfigImport Import(string text) =>
        ConfigDocumentCodec.TryParse(System.Text.Encoding.UTF8.GetBytes(text), out var doc, out _) ? new ConfigImport(doc) : new ConfigImport(null);
}
