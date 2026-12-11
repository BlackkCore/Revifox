using Revifox.Core;
using Xunit;

namespace Revifox.Core.Tests;

/// <summary>
/// T- (Core): Safe declarative profile export/import, default Conservative level,
/// unmapped-member &amp; path/script injection refusal, preservation of existing local protections,
/// and conflict/skip reporting before selection.
/// </summary>
public sealed class UserIntentProfileCodecTests
{
    [Fact]
    public void Export_and_import_preserves_preferences_local_protections_and_reports_unknown_policy_and_protection_conflicts()
    {
        Assert.Equal(OptimizationProfileLevel.Conservative, UserIntentPreferences.Default.ProfileLevel);

        var prefs = new UserIntentPreferences
        {
            ProfileLevel = OptimizationProfileLevel.Balanced,
            PrioritizeGaming = true,
            PrioritizeBattery = true,
            AllowAppearanceChanges = true,
            UsesScreenRecordingOrStreaming = true,
            ProtectedEntryIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "entry-protected" },
            ProtectedTargetRefs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "hkcu.important.0123456789ab" },
            DismissedRecommendationKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "BOOT.STARTUP:hkcu.app.abcdef012345" },
        };

        var profile = UserIntentProfileCodec.FromPreferences(
            prefs,
            explicitSelections: ["entry-valid", "entry-unknown", "entry-policy", "entry-protected", "entry-local-prot"]);
        var json = UserIntentProfileCodec.ExportJson(profile);

        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "entry-valid", "entry-policy", "entry-protected", "entry-local-prot" };
        var policyBlocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "entry-policy" };
        var existingLocal = new UserIntentPreferences
        {
            ProtectedEntryIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "entry-local-prot" },
        };

        var imported = UserIntentProfileCodec.ValidateAndImport(json, known, policyBlocked, existingLocal);
        Assert.True(imported.Valid);
        Assert.Equal(OptimizationProfileLevel.Balanced, imported.Preferences!.ProfileLevel);
        Assert.True(imported.Preferences.PrioritizeGaming);
        Assert.True(imported.Preferences.UsesScreenRecordingOrStreaming);
        // Existing local protection was preserved even though the exported profile didn't list it!
        Assert.Contains("entry-local-prot", imported.Preferences.ProtectedEntryIds);

        // Only entry-valid survived into ValidatedExplicitSelections; the other 4 produced explicit issues!
        Assert.Equal(["entry-valid"], imported.ValidatedExplicitSelections);
        Assert.Contains(imported.Issues, i => i.Kind == ProfileImportIssueKind.UnknownEntrySkipped && i.Identifier == "entry-unknown");
        Assert.Contains(imported.Issues, i => i.Kind == ProfileImportIssueKind.PolicyBlockedSkipped && i.Identifier == "entry-policy");
        Assert.Contains(imported.Issues, i => i.Kind == ProfileImportIssueKind.ProtectionConflictHeld && i.Identifier == "entry-protected");
        Assert.Contains(imported.Issues, i => i.Kind == ProfileImportIssueKind.ProtectionConflictHeld && i.Identifier == "entry-local-prot");
    }

    [Fact]
    public void Rejects_unmapped_fields_unsupported_schema_and_path_or_script_injection_in_identifiers()
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "entry-valid" };

        // Unmapped member rejected
        var extraField = """{"schemaVersion":1,"profileLevel":"Conservative","evilScript":"powershell -c whoami"}""";
        Assert.False(UserIntentProfileCodec.ValidateAndImport(extraField, known).Valid);

        // Unsupported schema version rejected
        var badVersion = """{"schemaVersion":99,"profileLevel":"Conservative"}""";
        Assert.False(UserIntentProfileCodec.ValidateAndImport(badVersion, known).Valid);

        // Path / script characters inside identifier rejected
        var pathInjection = """{"schemaVersion":1,"profileLevel":"Conservative","protectedTargetRefs":["C:\\Windows\\System32\\cmd.exe"]}""";
        Assert.False(UserIntentProfileCodec.ValidateAndImport(pathInjection, known).Valid);

        // Explicit null list rejected cleanly without throwing
        var nullList = """{"schemaVersion":1,"profileLevel":"Conservative","protectedEntryIds":null}""";
        Assert.False(UserIntentProfileCodec.ValidateAndImport(nullList, known).Valid);
    }
}
