using Revifox.Catalog;
using Revifox.Core;

namespace Revifox.Engine;

/// <summary>Result of strict v1.1.0 exact tuple admission.</summary>
public sealed record ExactAdmissionResult(
    bool Admitted,
    ManualAvailabilityStatus ManualBlockStatus,
    string Reason);

/// <summary>
/// Single authoritative v1.1.0 exact-tuple forward admission gate shared across preview, selection,
/// planning, and immediate execution.
/// Derives compatibility floors from trusted catalog metadata (<see cref="CatalogEntry.TestedOn"/>,
/// <see cref="CatalogEntry.Compatibility"/>, <see cref="CatalogEntry.Validation"/>), fails closed when
/// required safety/policy/reboot evidence is unknown or denied, enforces same-adapter GPU driver + HAGS
/// capability proof, and never blocks authorized rollback.
/// </summary>
public static class ExactAdmissionGate
{
    public static ExactAdmissionResult Evaluate(
        CatalogEntry entry,
        string featureVersion,
        PcProfile pc,
        DateTimeOffset nowUtc,
        DeviceInventorySnapshot? devices = null,
        WindowsPolicySecurityInventory? policySecurity = null,
        int? requiredMinOsBuild = null,
        Version? requiredMinGpuDriverVersion = null,
        bool requirePolicyInventory = false,
        bool allowAcceptance = true)
    {
        ArgumentNullException.ThrowIfNull(pc);
        var result = CatalogAdmissionGate.Evaluate(entry, featureVersion, pc.Edition, pc.Architecture, pc.ManagedState,
            nowUtc, devices, policySecurity, requiredMinOsBuild, requiredMinGpuDriverVersion, requirePolicyInventory,
            openByAcceptance: allowAcceptance && pc.OpenByAcceptance(entry, featureVersion));
        return new ExactAdmissionResult(result.Admitted, result.ManualBlockStatus, result.Reason);
    }
}
