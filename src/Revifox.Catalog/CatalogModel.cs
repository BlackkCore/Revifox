namespace Revifox.Catalog;

/// <summary>
/// A signed, declarative catalog ("Catalog as data"). Signing/verification is a later task; this is the payload shape.
/// </summary>
public sealed record Catalog
{
    /// <summary>Layout version of this JSON. The linter accepts exactly <see cref="CatalogSchema.CurrentVersion"/>.</summary>
    public required int SchemaVersion { get; init; }

    /// <summary>Oldest engine that may use this catalog, "major.minor.patch".</summary>
    public required string MinEngineVersion { get; init; }

    /// <summary>Monotonic catalog version, &gt; 0. Downgrade/replay checks belong to the verifier (a later task); lint only checks shape and, given a previous catalog, increase.</summary>
    public required long Version { get; init; }

    public required IReadOnlyList<CatalogEntry> Entries { get; init; }

    /// <summary>Named bundles of existing entry ids (Gaming, Laptop battery, ...). Null = none. Schema v2 and later; the linter checks them against the combined entry list.</summary>
    public IReadOnlyList<Profile>? Profiles { get; init; }
}

/// <summary>
/// A named list of existing entries. Never carries operations of its own; lint checks that every id exists, that no entry is above <see cref="Tier"/>
/// (a Safe bundle lists Safe entries only) and that no TargetTemplate entry is listed.
/// </summary>
public sealed record Profile
{
    public required string Id { get; init; }

    /// <summary>The highest tier the bundle may contain: Safe = Safe entries only; NeedsOk = Safe and NeedsOk entries (each still needs the user's OK).</summary>
    public required Tier Tier { get; init; }
    public required string Title { get; init; }
    public required string Explanation { get; init; }
    public required IReadOnlyList<string> EntryIds { get; init; }
}

public static class CatalogSchema
{
    public const int CurrentVersion = 2;
}

/// <summary>
/// One fix. <see cref="Operations"/> is the declared change surface (what "Advanced mode" shows and what lint scans for compatibility
/// and dependencies); <see cref="Detect"/>, <see cref="Apply"/>, <see cref="Verify"/> and <see cref="Undo"/> are steps over the same
/// closed operation set, and every step operation must target something declared in <see cref="Operations"/>.
/// Step semantics: Detect and Verify list the operations whose target state means "applied" (the engine reads each target and
/// compares it with the operation's parameters); Apply lists what the engine sets; Undo lists the restoring operations
/// (e.g. a startup entry back to Enabled) and is absent for NotReversible entries.
/// </summary>
public sealed record CatalogEntry
{
    /// <summary>Stable lowercase slug, e.g. "disable-foo-updater-startup".</summary>
    public required string Id { get; init; }

    /// <summary>Plain text only: the linter rejects markup characters, control and format characters.</summary>
    public required string Title { get; init; }

    /// <summary>Plain text only, see <see cref="Title"/>.</summary>
    public required string Explanation { get; init; }

    public required Tier Tier { get; init; }
    public required Reversibility Reversibility { get; init; }
    public required TargetPublisher TargetPublisher { get; init; }
    public required OemRole OemRole { get; init; }
    public required Compatibility Compatibility { get; init; }
    public required IReadOnlyList<DependencyCheck> DependencyChecks { get; init; }
    /// <summary>Other signed entries that must be selected and complete in this batch, in addition to live dependency probes.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? PrerequisiteEntryIds { get; init; }
    public required IReadOnlyList<TestedBuild> TestedOn { get; init; }

    /// <summary>Per feature version (an array, not a map, so the schema can forbid additional properties).</summary>
    public required IReadOnlyList<ValidationRecord> Validation { get; init; }

    public required IReadOnlyList<Operation> Operations { get; init; }
    public required IReadOnlyList<Operation> Detect { get; init; }
    public required IReadOnlyList<Operation> Apply { get; init; }
    public required IReadOnlyList<Operation> Verify { get; init; }
    public IReadOnlyList<Operation>? Undo { get; init; }

    /// <summary>
    /// Null for every normal entry. <see cref="Catalog.TargetTemplate.DiscoveredRunEntry"/> marks the one NeedsOk template whose startup target is bound at plan
    /// time from the engine's own Run-key enumeration (see StartupTargetToken). Lint: DisableStartupEntry only, NeedsOk, Reversible, never in a profile or "Fix safe issues";
    /// any code path that meets an unbound template fails closed. Its one target is the reserved placeholder (see <see cref="TemplateTargets"/>) in a shipped catalog.
    /// </summary>
    public TargetTemplate? TargetTemplate { get; init; }
}

public sealed record Compatibility
{
    /// <summary>Feature versions such as "11-24H2", "11-26H2", "10-22H2" (not monthly cumulative updates).</summary>
    public required IReadOnlyList<string> FeatureVersions { get; init; }
    public required IReadOnlyList<WindowsEdition> Editions { get; init; }
    public required IReadOnlyList<CpuArchitecture> Architectures { get; init; }
}

public sealed record TestedBuild
{
    public required string FeatureVersion { get; init; }

    /// <summary>OS build number, e.g. 26300.</summary>
    public required int Build { get; init; }
}

public sealed record ValidationRecord
{
    public required string FeatureVersion { get; init; }
    public required ValidationStatus Status { get; init; }

    /// <summary>
    /// Editions the validation actually ran on. Required (non-empty, subset of compatibility.editions) for DevPcValidated and above; the engine
    /// counts such a record only for a PC whose edition is listed. Added without a schema/minEngineVersion bump on purpose: every engine
    /// parses with UnmappedMemberHandling.Disallow (CatalogJsonContext), so an older engine rejects a catalog carrying "editions" instead of
    /// ignoring it and re-opening the gate for every edition.
    /// </summary>
    public IReadOnlyList<WindowsEdition>? Editions { get; init; }
}
