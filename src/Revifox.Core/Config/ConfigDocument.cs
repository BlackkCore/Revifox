namespace Revifox.Core;

/// <summary>
/// The shape of an exported configuration: ids only, never values, paths or commands. Import re-validates every id against the catalog and runs the
/// same planner as the UI (dry-run). Parsing and writing (strict, size-bounded) belong to the CLI track.
/// </summary>
public sealed record ConfigDocument(int FormatVersion, string? ProfileId, IReadOnlyList<string> EntryIds, long? CatalogVersion, IReadOnlyList<string> WinGetPackageIds);
