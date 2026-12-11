namespace Revifox.Windows.Security;

/// <summary>
/// MSI input allowlist of the legacy update handoff.
/// Rejects unapproved transforms, patches, external source lists, advertised installs, and unknown features.
/// </summary>
public static class SetupInputPolicy
{
    public const string MainFeatureName = "MainFeature";
    public const string MinimalHelperFeatureName = "MinimalHelperFeature";

    public static readonly IReadOnlySet<string> AllowedFeatureNames = new HashSet<string>(StringComparer.Ordinal)
    {
        "ALL",
        MainFeatureName,
        MinimalHelperFeatureName,
    };

    /// <summary>
    /// Validates MSI properties passed into an installation transaction.
    /// Returns null when all inputs comply with the allowlist, or a plain refusal reason.
    /// </summary>
    public static string? ValidateMsiInputs(
        string? transforms,
        string? patch,
        string? msiPatchRemove,
        string? sourceList,
        string? advertise,
        string? adminProperties,
        string? addLocal)
    {
        if (!string.IsNullOrWhiteSpace(transforms))
            return "Unapproved MSI TRANSFORMS are forbidden.";
        if (!string.IsNullOrWhiteSpace(patch))
            return "Unapproved MSI PATCH inputs are forbidden.";
        if (!string.IsNullOrWhiteSpace(msiPatchRemove))
            return "Unapproved MSIPATCHREMOVE inputs are forbidden.";
        if (!string.IsNullOrWhiteSpace(sourceList))
            return "User-directed SOURCELIST substitution is forbidden.";
        if (!string.IsNullOrWhiteSpace(advertise))
            return "Advertised MSI installs (ADVERTISE) are forbidden.";
        if (!string.IsNullOrWhiteSpace(adminProperties))
            return "Unapproved ADMINPROPERTIES overrides are forbidden.";

        if (!string.IsNullOrWhiteSpace(addLocal))
        {
            foreach (var raw in addLocal.Split(',', StringSplitOptions.TrimEntries))
            {
                if (string.IsNullOrEmpty(raw) || !AllowedFeatureNames.Contains(raw))
                    return $"Unapproved MSI feature '{raw}' in ADDLOCAL.";
            }
        }

        return null;
    }
}
