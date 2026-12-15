namespace Revifox.Core;

/// <summary>Development-time locations. Only computes paths; never creates anything.</summary>
public static class DevPaths
{
    public static string DefaultDatabasePath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Revifox-dev",
        "measurements.db");
}
