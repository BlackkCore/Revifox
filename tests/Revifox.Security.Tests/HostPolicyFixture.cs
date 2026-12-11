using Revifox.Core;

namespace Revifox.Security.Tests;

internal static class HostPolicyFixture
{
    public static WindowsPolicySecurityInventory Read(DateTimeOffset now, KnownBoolState pending = KnownBoolState.Disabled) =>
        new("fixture-policy", now, now.AddMinutes(5), EvidenceScope.Machine,
            new OsInfo(26200, 1100, "25H2", "Professional", "X64", 45, false, false),
            new ManagedPcAssessment(ManagedPcState.Unmanaged, []),
            new PendingRebootSnapshot(pending, KnownBoolState.Disabled, KnownBoolState.Disabled),
            new SecurityControlSnapshot(KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled, KnownBoolState.Enabled),
            EvidenceQuality.Reported, []);
}
