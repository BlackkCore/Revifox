using System.Globalization;
using Revifox.Core;

namespace Revifox.Catalog;

/// <summary>Result of strict v1.1.0 exact tuple admission.</summary>
public sealed record CatalogAdmissionResult(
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
public static class CatalogAdmissionGate
{
    public static CatalogAdmissionResult Evaluate(
        CatalogEntry entry,
        string featureVersion,
        WindowsEdition? edition,
        CpuArchitecture? architecture,
        ManagedPcState managed,
        DateTimeOffset nowUtc,
        DeviceInventorySnapshot? devices = null,
        WindowsPolicySecurityInventory? inventory = null,
        int? requiredMinOsBuild = null,
        Version? requiredMinGpuDriverVersion = null,
        bool requirePolicyInventory = false,
        bool openByAcceptance = false)
    {
        ArgumentNullException.ThrowIfNull(entry);

        if (managed != ManagedPcState.Unmanaged)
            return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedByPolicy, "PC is managed or management status is unknown.");

        if (inventory is null)
        {
            if (requirePolicyInventory || requiredMinOsBuild.HasValue)
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedBySafetyUnknown, "Windows policy and pending-reboot safety inventory is unavailable; failing closed.");
        }
        else
        {
            if (requirePolicyInventory && (inventory.Os is not { } os
                || inventory.ObservedAtUtc > nowUtc.AddSeconds(5) || inventory.ExpiresAtUtc <= nowUtc
                || os.FeatureVersion != featureVersion || ValidationGate.EditionOf(os.Edition) != edition
                || ValidationGate.ArchitectureOf(os.Architecture) != architecture))
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedBySafetyUnknown, "Current policy inventory does not establish the running Windows tuple.");
            if (inventory.ManagedPc.State != ManagedPcState.Unmanaged)
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedByPolicy, "Windows policy inventory indicates managed or unknown management state.");
            if (inventory.PendingReboot.AnyRebootPending)
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedBySafetyUnknown, "A Windows reboot is pending; complete restart before applying forward changes.");
            if (inventory.PendingReboot.AnySignalUnknownOrDenied)
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedBySafetyUnknown, "Pending-reboot safety signals are unknown or denied; failing closed.");
            if (inventory.Quality is EvidenceQuality.Denied or EvidenceQuality.Unknown)
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedBySafetyUnknown, "OS policy/security inventory is unknown or denied; failing closed.");
        }

        if (string.IsNullOrWhiteSpace(featureVersion))
            return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedByCompatibility, "Windows feature version is unknown; refusing broad acceptance.");

        // The caller offers this fix behind an accepted warning (<see cref="ValidationGate.OpenByAcceptance"/>): version, range, servicing and
        // test records are what the warning says, not a refusal. Everything else in this gate still applies.
        if (!openByAcceptance)
        {
            if (!WindowsServicing.IsKnown(featureVersion))
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedByCompatibility, $"Windows feature version '{featureVersion}' is not in the servicing table.");

            if (ValidationGate.ServicingProblem(featureVersion, edition, nowUtc) is { } svcErr)
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedByCompatibility, svcErr);

            if (ValidationGate.CompatibilityProblem(entry, featureVersion, edition, architecture) is { } compatErr)
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedByCompatibility, compatErr);

            // Strict exact validation status: Draft and FakeTested are NEVER admitted for live execution!
            var status = ValidationGate.StatusFor(entry, featureVersion, edition);
            if (status < ValidationGate.MinimumStatus)
            {
                return new CatalogAdmissionResult(
                    false,
                    ManualAvailabilityStatus.BlockedByCompatibility,
                    $"Exact tuple ({featureVersion}, {edition}, {architecture}) validation status is {status}; at least {ValidationGate.MinimumStatus} is required (FakeTested/Draft and broad 11-* acceptance are refused).");
            }
        }

        // Derive minimum tested OS build from trusted catalog metadata when available.
        var catalogMinBuild = entry.TestedOn?
            .Where(t => string.Equals(t.FeatureVersion, featureVersion, StringComparison.OrdinalIgnoreCase) && t.Build > 0)
            .Select(t => (int?)t.Build)
            .Min();
        var effectiveMinBuild = requiredMinOsBuild ?? (inventory?.Os is not null ? catalogMinBuild : null);
        if (effectiveMinBuild.HasValue)
        {
            var actualBuild = inventory?.Os?.Build;
            if (actualBuild is null || actualBuild.Value < effectiveMinBuild.Value)
            {
                return new CatalogAdmissionResult(
                    false,
                    ManualAvailabilityStatus.BlockedByCompatibility,
                    $"OS build ({actualBuild?.ToString(CultureInfo.InvariantCulture) ?? "unknown"}) does not meet minimum required build {effectiveMinBuild.Value}.");
            }
        }

        //: GPU driver floor and HAGS hardware proof MUST refer to the SAME physical hardware GPU adapter!
        var hwErr = ValidationGate.HardwareProblem(entry);
        var needsDriver = requiredMinGpuDriverVersion is not null;
        var needsHags = hwErr is not null;
        if (needsDriver || needsHags)
        {
            var physicalGpus = devices?.Gpus.Where(g => !g.IsSoftwareOrRemote).ToList() ?? [];
            var qualified = physicalGpus.Where(g =>
                (!needsDriver || (!string.IsNullOrWhiteSpace(g.DriverVersion) && Version.TryParse(g.DriverVersion, out var parsed) && parsed >= requiredMinGpuDriverVersion))
                && (!needsHags || g.HagsStatus == TriStateCapability.Supported)).ToList();

            if (qualified.Count == 0)
            {
                if (needsHags && needsDriver)
                    return new CatalogAdmissionResult(false, ManualAvailabilityStatus.Unsupported, $"No single physical GPU adapter satisfies both driver >= {requiredMinGpuDriverVersion} and confirmed HAGS support.");
                if (needsHags)
                    return new CatalogAdmissionResult(false, ManualAvailabilityStatus.Unsupported, hwErr!);
                return new CatalogAdmissionResult(false, ManualAvailabilityStatus.BlockedByCompatibility, $"No hardware GPU adapter meets minimum required driver version {requiredMinGpuDriverVersion}.");
            }
        }

        return new CatalogAdmissionResult(true, ManualAvailabilityStatus.Eligible, "");
    }
}
