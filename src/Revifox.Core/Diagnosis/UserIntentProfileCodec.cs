using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revifox.Core;

/// <summary>
/// Declarative, portable user intent and optimization profile document.
/// Contains ONLY stable declarative IDs, profile level, independent objectives, protections, and dismissals —
/// never executable commands, scripts, file paths, or credentials.
/// </summary>
public sealed record UserIntentProfileV1
{
    public const int CurrentSchemaVersion = 1;
    public const int MaxListItems = 256;
    public const int MaxIdentifierLength = 160;

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;
    public OptimizationProfileLevel ProfileLevel { get; init; } = OptimizationProfileLevel.Conservative;

    // Independent objective preferences
    public bool PrioritizeGaming { get; init; }
    public bool PrioritizeResponsiveness { get; init; } = true;
    public bool PrioritizeProductivity { get; init; }
    public bool PrioritizeBattery { get; init; }

    // Explicit opt-in preference categories
    public bool AllowAppearanceChanges { get; init; }
    public bool AllowPrivacyChanges { get; init; }
    public bool AllowPointerChanges { get; init; }
    public bool UsesScreenRecordingOrStreaming { get; init; }

    /// <summary>Explicitly protected catalog entry IDs (kept visible; never silently removed on import).</summary>
    public IReadOnlyList<string> ProtectedEntryIds { get; init; } = [];

    /// <summary>Explicitly protected target refs (e.g. startup tokens).</summary>
    public IReadOnlyList<string> ProtectedTargetRefs { get; init; } = [];

    /// <summary>True when the user protected this catalog entry, or this discovered registration by its token.</summary>
    public bool IsProtected(string? entryId, string? targetRef) =>
        (entryId is not null && ProtectedEntryIds.Contains(entryId, StringComparer.OrdinalIgnoreCase))
        || (targetRef is not null && ProtectedTargetRefs.Contains(targetRef, StringComparer.OrdinalIgnoreCase));

    /// <summary>Dismissed automatic recommendations (distinct from protections; manual selection stays eligible).</summary>
    public IReadOnlyList<string> DismissedRecommendationKeys { get; init; } = [];

    /// <summary>Declarative preferred manual entry IDs to preview on import (NEVER auto-applied without consent).</summary>
    public IReadOnlyList<string> ExplicitSelectionEntryIds { get; init; } = [];
}

public enum ProfileImportIssueKind
{
    InvalidFormat = 0,
    UnknownEntrySkipped = 1,
    PolicyBlockedSkipped = 2,
    ProtectionConflictHeld = 3,
}

public sealed record ProfileImportIssue(ProfileImportIssueKind Kind, string Identifier, string Reason);

public sealed record ProfileImportResult(
    bool Valid,
    UserIntentPreferences? Preferences,
    IReadOnlyList<string> ValidatedExplicitSelections,
    IReadOnlyList<ProfileImportIssue> Issues,
    string Error = "");

/// <summary>
/// Safe local serializer and validator for declarative <see cref="UserIntentProfileV1"/> exports/imports.
/// Rejects unknown JSON members, unsafe characters/paths/scripts, unsupported schema versions, and oversized lists,
/// and surfaces explicit conflicts (e.g. protected vs selected) and skipped/unknown IDs before any selection occurs.
/// </summary>
public static class UserIntentProfileCodec
{
    public static UserIntentProfileV1 FromPreferences(
        UserIntentPreferences preferences,
        IEnumerable<string>? explicitSelections = null)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        return new UserIntentProfileV1
        {
            SchemaVersion = UserIntentProfileV1.CurrentSchemaVersion,
            ProfileLevel = preferences.ProfileLevel,
            PrioritizeGaming = preferences.PrioritizeGaming,
            PrioritizeResponsiveness = preferences.PrioritizeResponsiveness,
            PrioritizeProductivity = preferences.PrioritizeProductivity,
            PrioritizeBattery = preferences.PrioritizeBattery,
            AllowAppearanceChanges = preferences.AllowAppearanceChanges,
            AllowPrivacyChanges = preferences.AllowPrivacyChanges,
            AllowPointerChanges = preferences.AllowPointerChanges,
            UsesScreenRecordingOrStreaming = preferences.UsesScreenRecordingOrStreaming,
            ProtectedEntryIds = preferences.ProtectedEntryIds.Order(StringComparer.OrdinalIgnoreCase).ToArray(),
            ProtectedTargetRefs = preferences.ProtectedTargetRefs.Order(StringComparer.OrdinalIgnoreCase).ToArray(),
            DismissedRecommendationKeys = preferences.DismissedRecommendationKeys.Order(StringComparer.OrdinalIgnoreCase).ToArray(),
            ExplicitSelectionEntryIds = (explicitSelections ?? []).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToArray(),
        };
    }

    public static string ExportJson(UserIntentProfileV1 profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return JsonSerializer.Serialize(profile, UserIntentProfileJsonContext.Default.UserIntentProfileV1);
    }

    public static ProfileImportResult ValidateAndImport(
        string json,
        IReadOnlySet<string> knownCatalogEntryIds,
        IReadOnlySet<string>? policyBlockedEntryIds = null,
        UserIntentPreferences? existingProtectionsToPreserve = null)
    {
        ArgumentNullException.ThrowIfNull(knownCatalogEntryIds);
        if (string.IsNullOrWhiteSpace(json) || json.Length > 256 * 1024)
            return Fail("Profile JSON is empty or exceeds maximum allowed size.");

        UserIntentProfileV1? doc;
        try
        {
            doc = JsonSerializer.Deserialize(json, UserIntentProfileJsonContext.Default.UserIntentProfileV1);
        }
        catch (JsonException ex)
        {
            return Fail("Profile JSON failed strict schema validation: " + ex.Message);
        }

        if (doc is null)
            return Fail("Profile JSON deserialized to null.");
        if (doc.SchemaVersion != UserIntentProfileV1.CurrentSchemaVersion)
            return Fail($"Unsupported profile schema version {doc.SchemaVersion} (expected {UserIntentProfileV1.CurrentSchemaVersion}).");
        if (!Enum.IsDefined(doc.ProfileLevel))
            return Fail("Unsupported optimization profile level.");

        var issues = new List<ProfileImportIssue>();

        if (!ValidateIdentifierList(doc.ProtectedEntryIds, "protectedEntryIds", out var err)
            || !ValidateIdentifierList(doc.ProtectedTargetRefs, "protectedTargetRefs", out err)
            || !ValidateIdentifierList(doc.DismissedRecommendationKeys, "dismissedRecommendationKeys", out err)
            || !ValidateIdentifierList(doc.ExplicitSelectionEntryIds, "explicitSelectionEntryIds", out err))
        {
            return Fail(err);
        }

        // Preserve any existing local user protections (an imported file never silently strips local protections!).
        var protectedEntries = new HashSet<string>(existingProtectionsToPreserve?.ProtectedEntryIds ?? Enumerable.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        foreach (var id in doc.ProtectedEntryIds)
            protectedEntries.Add(id);

        var protectedTargets = new HashSet<string>(existingProtectionsToPreserve?.ProtectedTargetRefs ?? Enumerable.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        foreach (var t in doc.ProtectedTargetRefs)
            protectedTargets.Add(t);

        var dismissed = new HashSet<string>(doc.DismissedRecommendationKeys, StringComparer.OrdinalIgnoreCase);

        var validSelections = new List<string>();
        foreach (var id in doc.ExplicitSelectionEntryIds.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!knownCatalogEntryIds.Contains(id))
            {
                issues.Add(new ProfileImportIssue(ProfileImportIssueKind.UnknownEntrySkipped, id, "Entry ID does not exist in the local verified catalog; skipped."));
                continue;
            }
            if (policyBlockedEntryIds is not null && policyBlockedEntryIds.Contains(id))
            {
                issues.Add(new ProfileImportIssue(ProfileImportIssueKind.PolicyBlockedSkipped, id, "Entry is blocked by local organizational policy; skipped."));
                continue;
            }
            if (protectedEntries.Contains(id))
            {
                issues.Add(new ProfileImportIssue(ProfileImportIssueKind.ProtectionConflictHeld, id, "Entry is marked protected; selection held until protections are explicitly changed."));
                continue;
            }
            validSelections.Add(id);
        }

        var prefs = new UserIntentPreferences
        {
            ProfileLevel = doc.ProfileLevel,
            PrioritizeGaming = doc.PrioritizeGaming,
            PrioritizeResponsiveness = doc.PrioritizeResponsiveness,
            PrioritizeProductivity = doc.PrioritizeProductivity,
            PrioritizeBattery = doc.PrioritizeBattery,
            AllowAppearanceChanges = doc.AllowAppearanceChanges,
            AllowPrivacyChanges = doc.AllowPrivacyChanges,
            AllowPointerChanges = doc.AllowPointerChanges,
            UsesScreenRecordingOrStreaming = doc.UsesScreenRecordingOrStreaming,
            ProtectedEntryIds = protectedEntries,
            ProtectedTargetRefs = protectedTargets,
            DismissedRecommendationKeys = dismissed,
        };

        return new ProfileImportResult(true, prefs, validSelections, issues);

        static ProfileImportResult Fail(string reason) =>
            new(false, null, [], [new ProfileImportIssue(ProfileImportIssueKind.InvalidFormat, "", reason)], reason);
    }

    private static bool ValidateIdentifierList(IReadOnlyList<string>? list, string fieldName, out string error)
    {
        error = "";
        if (list is null)
        {
            error = $"Field '{fieldName}' cannot be null.";
            return false;
        }
        if (list.Count > UserIntentProfileV1.MaxListItems)
        {
            error = $"Field '{fieldName}' exceeds maximum item count ({UserIntentProfileV1.MaxListItems}).";
            return false;
        }

        foreach (var item in list)
        {
            if (string.IsNullOrWhiteSpace(item) || item.Length > UserIntentProfileV1.MaxIdentifierLength)
            {
                error = $"Field '{fieldName}' contains an empty or overly long identifier.";
                return false;
            }
            if (item.Any(c => char.IsControl(c) || c is '\\' or '/' or ';' or '|' or '<' or '>' or '"' or '\''))
            {
                error = $"Field '{fieldName}' contains disallowed path/script/control characters in '{item}'.";
                return false;
            }
        }
        return true;
    }
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(UserIntentProfileV1))]
internal sealed partial class UserIntentProfileJsonContext : JsonSerializerContext;
