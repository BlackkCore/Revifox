namespace Revifox.Core;

/// <summary>
/// Fail-safe managed-PC rule: Managed wins, then PossiblyManaged (anything unreadable or unrecognised), else Unmanaged.
/// The built-in authorities that every Windows PC has never count, whatever their type or state numbers.
/// Windows' own registration answer outranks a record that merely claims "enrolled"; a failed check keeps the PC blocked.
/// </summary>
public static class ManagedPcClassifier
{
    private const long Enrolled = 1; // EnrollmentState value for "enrolled" (probed on the dev PC only; other values are treated as unclear)

    private static readonly string[] BuiltInAuthorities = ["Deploy Authority", "Cloud Authority", "Local Authority"];

    public static ManagedPcAssessment Classify(ManagementFacts facts)
    {
        var managed = new List<string>();
        var possibly = new List<string>();

        Check(facts.DomainJoined, "domain-joined", managed, possibly);
        Check(facts.AzureAdJoined, "Azure AD joined", managed, possibly);
        Check(facts.EnterpriseJoined, "enterprise joined", managed, possibly);

        if (facts.MdmRegistered is { } registered) Check(registered, "registered with device management", managed, possibly);
        var notRegistered = facts.MdmRegistered is { Status: SourceStatus.Ok, Data: false };

        if (facts.Enrollments.Status != SourceStatus.Ok)
            possibly.Add($"MDM enrollments unreadable ({facts.Enrollments.Status})");
        else
            foreach (var e in facts.Enrollments.Data)
            {
                if (string.IsNullOrWhiteSpace(e.ProviderId)) possibly.Add("MDM enrollment without a provider");
                else if (BuiltInAuthorities.Contains(e.ProviderId.Trim(), StringComparer.OrdinalIgnoreCase)) continue;
                else if (e.EnrollmentState == Enrolled) { if (!notRegistered) managed.Add("MDM enrollment present"); }
                else possibly.Add("MDM enrollment with unclear state");
            }

        return managed.Count > 0 ? new(ManagedPcState.Managed, managed)
            : possibly.Count > 0 ? new(ManagedPcState.PossiblyManaged, possibly)
            : new(ManagedPcState.Unmanaged, []);
    }

    private static void Check(ReaderResult<bool> fact, string what, List<string> managed, List<string> possibly)
    {
        if (fact.Status != SourceStatus.Ok) possibly.Add($"{what} unreadable ({fact.Status})");
        else if (fact.Data) managed.Add($"PC is {what}");
    }
}
