using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revifox.Core;

/// <summary>
/// Minimal, non-sensitive summary of one real committed change exported from the admin-only engine journal
/// into the admin-written export directory (<c>applied-changes.json</c>) so the unelevated UI can compute real
/// before-and-after measurements without requiring UAC. Dry-run operations are never exported.
/// </summary>
public sealed record AppliedChangeExportRecord
{
    public required string ChangeId { get; init; }
    public required string BatchId { get; init; }
    public required string EntryId { get; init; }
    public required string Title { get; init; }
    public required DateTimeOffset AppliedAtUtc { get; init; }
    public required string State { get; init; }
    public bool IsReverted { get; init; }
    public DateTimeOffset? RevertedAtUtc { get; init; }
    public string? TargetRef { get; init; }
}

public sealed record AppliedChangesExportDocument
{
    public const int CurrentSchemaVersion = 1;

    public required int SchemaVersion { get; init; }
    public required DateTimeOffset UpdatedUtc { get; init; }
    public required IReadOnlyList<AppliedChangeExportRecord> Changes { get; init; }
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(AppliedChangesExportDocument))]
public sealed partial class AppliedChangesJsonContext : JsonSerializerContext;
