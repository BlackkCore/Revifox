namespace Revifox.Core;

/// <summary>Microsoft's two servicing tracks for a Windows feature version (Home/Pro get 24 months, Enterprise/Education 36).</summary>
public enum ServicingChannel { HomePro, EnterpriseEducation }

/// <summary>
/// End-of-servicing table: after the end date Microsoft no longer ships security updates for that feature version and track. A fix that is
/// open by acceptance only warns about it; any other fix is refused there, and for it a version missing from the table is unknown and fails closed.
/// </summary>
public static class WindowsServicing
{
    /// <summary>Last serviced day, inclusive. Null = currently serviced, no end date encoded yet.</summary>
    private static readonly Dictionary<(string FeatureVersion, ServicingChannel Channel), DateOnly?> EndDates = new()
    {
        // 21H2-23H2: learn.microsoft.com/lifecycle/products/windows-11-home-and-pro and -enterprise-and-education (read 2026-12-02).
        [("11-21H2", ServicingChannel.HomePro)] = new DateOnly(2023, 10, 11),
        [("11-21H2", ServicingChannel.EnterpriseEducation)] = new DateOnly(2024, 10, 9),
        [("11-22H2", ServicingChannel.HomePro)] = new DateOnly(2024, 10, 9),
        [("11-22H2", ServicingChannel.EnterpriseEducation)] = new DateOnly(2025, 10, 15),
        [("11-23H2", ServicingChannel.HomePro)] = new DateOnly(2025, 11, 12),
        [("11-23H2", ServicingChannel.EnterpriseEducation)] = new DateOnly(2026, 11, 11),
        [("11-24H2", ServicingChannel.HomePro)] = new DateOnly(2026, 10, 13),
        [("11-24H2", ServicingChannel.EnterpriseEducation)] = new DateOnly(2027, 10, 12),
        [("11-25H2", ServicingChannel.HomePro)] = new DateOnly(2027, 10, 12),
        [("11-25H2", ServicingChannel.EnterpriseEducation)] = new DateOnly(2028, 10, 10),
        [("11-26H2", ServicingChannel.HomePro)] = null,
        [("11-26H2", ServicingChannel.EnterpriseEducation)] = null,
    };

    /// <summary>True when the feature version is in the table for this track and <paramref name="now"/> is on or before its end date.</summary>
    public static bool IsServiced(string featureVersion, ServicingChannel channel, DateTimeOffset now)
    {
        if (featureVersion is null || !Enum.IsDefined(channel) || !EndDates.TryGetValue((featureVersion, channel), out var end)) return false;
        // UTC calendar date, so the answer never depends on the PC's time zone setting; the cut-over can be up to a day off local midnight (accepted).
        return end is null || DateOnly.FromDateTime(now.UtcDateTime) <= end.Value;
    }

    /// <summary>True when the feature version has any row in the table (lets callers tell "no longer updated" from "unknown version").</summary>
    public static bool IsKnown(string featureVersion) => featureVersion is not null && EndDates.Keys.Any(k => k.FeatureVersion == featureVersion);
}
