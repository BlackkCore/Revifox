namespace Revifox.Core.Optimization;

public enum StorageProposalDisposition
{
    ReadOnlyHealthAlert,
    EligibleReversibleSetting,
    SkippedInapplicable,
    BlockedDegradedOrPolicy,
    PreservedUnknownTelemetry,
}

public sealed record StorageVolumeStatus(
    string DiskId,
    string VolumeMount,
    long TotalBytes,
    long FreeBytes,
    bool? StorageSenseEnabled = null,
    bool PolicyControlled = false);

public sealed record StorageOptimizationFinding(
    string DiskId,
    string? VolumeMount,
    string FindingId,
    StorageProposalDisposition Disposition,
    string Summary,
    string Reason);

public sealed record StorageOptimizationAssessment(
    IReadOnlyList<StorageOptimizationFinding> Findings);

/// <summary>
/// deterministic storage optimization evaluator.
/// Separates read-only media health alerts from reversible OS settings (TRIM / Storage Sense),
/// skips USB/HDD/degraded/policy-controlled media, preserves unknown TRIM capability honestly,
/// and never prescribes irreversible cleanup or SSD defragmentation.
/// </summary>
public static class StorageOptimizationEvaluator
{
    private const double LowFreeSpaceRatioThreshold = 0.10;
    private const long LowFreeSpaceBytesThreshold = 15L * 1024 * 1024 * 1024; // 15 GiB
    private const int HighWearPercentThreshold = 85;
    private const int HighTempCelsiusThreshold = 70;

    public static StorageOptimizationAssessment Evaluate(
        IReadOnlyList<StorageHealth> disks,
        IReadOnlyList<StorageTrimCapabilityInfo> trimCapabilities,
        IReadOnlyList<StorageVolumeStatus>? volumes = null)
    {
        ArgumentNullException.ThrowIfNull(disks);
        ArgumentNullException.ThrowIfNull(trimCapabilities);

        var findings = new List<StorageOptimizationFinding>();
        var degradedDisks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var volumesByDisk = (volumes ?? [])
            .GroupBy(v => v.DiskId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        // 1. Read-only hardware health evaluation (strictly separated from optimization settings).
        foreach (var disk in disks)
        {
            if (disk.ReliabilityStatus == SourceStatus.Ok)
            {
                var isDegraded =
                    (disk.ReadErrorsTotal is > 0) ||
                    (disk.WearPercentUsed is >= HighWearPercentThreshold) ||
                    (disk.TemperatureC is >= HighTempCelsiusThreshold);

                if (isDegraded)
                {
                    degradedDisks.Add(disk.Id);
                    findings.Add(new StorageOptimizationFinding(
                        DiskId: disk.Id,
                        VolumeMount: null,
                        FindingId: "storage-health-degraded",
                        Disposition: StorageProposalDisposition.ReadOnlyHealthAlert,
                        Summary: $"Drive {disk.Id} reports degraded reliability telemetry.",
                        Reason: $"ReadErrors={disk.ReadErrorsTotal?.ToString() ?? "n/a"}, Wear={disk.WearPercentUsed?.ToString() ?? "n/a"}%, Temp={disk.TemperatureC?.ToString() ?? "n/a"}C. Back up data first; storage optimization mutations are blocked on this drive."));
                }
            }
        }

        // 2. TRIM capability vs OS policy evaluation.
        foreach (var trim in trimCapabilities)
        {
            if (degradedDisks.Contains(trim.DiskId))
            {
                findings.Add(new StorageOptimizationFinding(
                    DiskId: trim.DiskId,
                    VolumeMount: trim.VolumeMount,
                    FindingId: "trim-blocked-degraded-media",
                    Disposition: StorageProposalDisposition.BlockedDegradedOrPolicy,
                    Summary: $"TRIM optimization blocked on degraded drive {trim.DiskId}.",
                    Reason: "Drive has active hardware reliability alerts; do not run optimization changes on degraded media."));
                continue;
            }

            if (trim.BusType == StorageBusType.Usb)
            {
                findings.Add(new StorageOptimizationFinding(
                    DiskId: trim.DiskId,
                    VolumeMount: trim.VolumeMount,
                    FindingId: "trim-skipped-usb",
                    Disposition: StorageProposalDisposition.SkippedInapplicable,
                    Summary: $"USB drive {trim.DiskId} skipped for TRIM tuning.",
                    Reason: "USB bridges and external enclosures vary in UNMAP/TRIM support and are excluded."));
                continue;
            }

            if (trim.MediaType == StorageMediaType.Hdd)
            {
                findings.Add(new StorageOptimizationFinding(
                    DiskId: trim.DiskId,
                    VolumeMount: trim.VolumeMount,
                    FindingId: "trim-skipped-hdd",
                    Disposition: StorageProposalDisposition.SkippedInapplicable,
                    Summary: $"HDD {trim.DiskId} skipped for SSD TRIM tuning.",
                    Reason: "TRIM applies to solid-state media, not rotational HDDs."));
                continue;
            }

            if (trim.DeviceTrimSupported == TriStateCapability.Unknown || trim.OsTrimEnabled is null)
            {
                findings.Add(new StorageOptimizationFinding(
                    DiskId: trim.DiskId,
                    VolumeMount: trim.VolumeMount,
                    FindingId: "trim-capability-unknown",
                    Disposition: StorageProposalDisposition.PreservedUnknownTelemetry,
                    Summary: $"TRIM capability or OS TRIM state is unknown for {trim.DiskId}.",
                    Reason: trim.Reason ?? "Hardware TRIM support or OS DeleteNotify policy could not be verified; no mutation is proposed."));
                continue;
            }

            if (trim.DeviceTrimSupported == TriStateCapability.Supported && trim.OsTrimEnabled == false)
            {
                var policyBlocked = volumesByDisk.TryGetValue(trim.DiskId, out var diskVols)
                    && diskVols.Any(v => v.PolicyControlled);
                if (policyBlocked)
                {
                    findings.Add(new StorageOptimizationFinding(
                        DiskId: trim.DiskId,
                        VolumeMount: trim.VolumeMount,
                        FindingId: "trim-blocked-policy",
                        Disposition: StorageProposalDisposition.BlockedDegradedOrPolicy,
                        Summary: $"OS TRIM change blocked by policy on {trim.DiskId}.",
                        Reason: "Storage settings are policy-controlled on this volume."));
                }
                else
                {
                    findings.Add(new StorageOptimizationFinding(
                        DiskId: trim.DiskId,
                        VolumeMount: trim.VolumeMount,
                        FindingId: "enable-os-trim",
                        Disposition: StorageProposalDisposition.EligibleReversibleSetting,
                        Summary: $"Enable OS TRIM for supported {trim.BusType} {trim.MediaType} ({trim.DiskId}).",
                        Reason: "Device reports TRIM support while OS DeleteNotify is disabled; reversible setting change is eligible."));
                }
            }
        }

        // 3. Volume free-space & Storage Sense checks (no destructive cleanup proposed).
        foreach (var vol in volumes ?? [])
        {
            if (vol.TotalBytes <= 0) continue;
            var freeRatio = (double)vol.FreeBytes / vol.TotalBytes;
            var isLowSpace = freeRatio < LowFreeSpaceRatioThreshold || vol.FreeBytes < LowFreeSpaceBytesThreshold;
            if (!isLowSpace) continue;

            findings.Add(new StorageOptimizationFinding(
                DiskId: vol.DiskId,
                VolumeMount: vol.VolumeMount,
                FindingId: "volume-low-free-space",
                Disposition: StorageProposalDisposition.ReadOnlyHealthAlert,
                Summary: $"Low free space on {vol.VolumeMount} ({freeRatio:P0} free).",
                Reason: "Low free space degrades SSD write amplification and Windows servicing; irreversible deletions are never executed automatically."));

            if (vol.PolicyControlled)
            {
                findings.Add(new StorageOptimizationFinding(
                    DiskId: vol.DiskId,
                    VolumeMount: vol.VolumeMount,
                    FindingId: "storage-sense-blocked-policy",
                    Disposition: StorageProposalDisposition.BlockedDegradedOrPolicy,
                    Summary: $"Storage Sense configuration blocked by policy on {vol.VolumeMount}.",
                    Reason: "Storage Sense is controlled by Group Policy / MDM."));
            }
            else if (vol.StorageSenseEnabled == false && !degradedDisks.Contains(vol.DiskId))
            {
                findings.Add(new StorageOptimizationFinding(
                    DiskId: vol.DiskId,
                    VolumeMount: vol.VolumeMount,
                    FindingId: "enable-storage-sense",
                    Disposition: StorageProposalDisposition.EligibleReversibleSetting,
                    Summary: $"Consider enabling reversible Windows Storage Sense on {vol.VolumeMount}.",
                    Reason: "Free space is low and Storage Sense is currently off; enabling the OS setting is reversible and avoids destructive custom deletion."));
            }
        }

        return new StorageOptimizationAssessment(findings);
    }
}
