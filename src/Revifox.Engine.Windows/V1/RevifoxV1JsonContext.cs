using System.Text.Json.Serialization;

namespace Revifox.Engine.Windows.V1;

public sealed record ScanBoostDetailsPayload(
    IReadOnlyList<string> Completed,
    IReadOnlyList<string> Failed,
    IReadOnlyList<string> AppsRemoved,
    IReadOnlyList<string> ServicesChanged,
    IReadOnlyList<string> StartupsChanged);

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(ActionStateSnapshot))]
[JsonSerializable(typeof(RevifoxConfigBackup))]
[JsonSerializable(typeof(ScanBoostDetailsPayload))]
[JsonSerializable(typeof(PersistedWindowsSnapshot))]
[JsonSerializable(typeof(GamingBenchmarkSnapshot))]
internal partial class RevifoxV1JsonContext : JsonSerializerContext;
