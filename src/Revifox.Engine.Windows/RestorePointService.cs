using System.Runtime.InteropServices;
using Microsoft.Win32;
using Revifox.Catalog;

namespace Revifox.Engine.Windows;

public enum SystemProtectionState { Enabled, Disabled, Unavailable }

public enum RestorePointOutcome
{
    Created,
    SkippedSystemProtectionOffNeedsConsent,
    ContinuedJournalOnlyUserDeclined,
    ContinuedJournalOnly24HourLimit,
    ContinuedJournalOnlyInsufficientSpace,
    ContinuedJournalOnlyUnavailable,
    ContinuedJournalOnlyFailed,
}

public sealed record RestorePointStatus(
    SystemProtectionState ProtectionState,
    bool Within24HourThrottle,
    long EstimatedDiskCostMinBytes,
    long EstimatedDiskCostMaxBytes,
    string Detail = "");

public sealed record RestorePointBatchDecision(
    RestorePointOutcome Outcome,
    bool RestorePointCreated,
    long? SequenceNumber,
    string Explanation,
    string DiskCostDisclosure,
    bool RequiresNoRestorePointFlow);

public sealed record NoRestorePointEntryGate(
    string EntryId,
    bool Allowed,
    string? Warning,
    string? RefusalReason);

/// <summary>Injectable Windows System Restore backend (M6-2, spec section 7).</summary>
public interface IRestorePointBackend
{
    RestorePointStatus QueryStatus(long systemDriveTotalBytes);
    bool TryEnableSystemProtection(out string error);
    (bool Succeeded, bool Hit24HourLimit, long SequenceNumber, string Error) CreateRestorePoint(string description);
}

/// <summary>
/// Orchestrates spec section 7 restore-point flows: System Protection check, disk-cost disclosure (~3-5%),
/// 24-hour throttle handling, and the "no restore point" flow where Reversible entries continue normally while
/// PartlyReversible entries require explicit per-item confirmation with warning.
/// Never implies a restore point guarantees full recovery.
/// </summary>
public sealed class RestorePointCoordinator(IRestorePointBackend backend)
{
    public const string PartlyReversibleNoRestorePointWarning = "no restore point — this can't be fully undone";
    public const string HonestyDisclaimer = "A Windows restore point is an extra safety net and does not guarantee full recovery; reversible changes are still tracked in Revifox's change journal.";

    public RestorePointBatchDecision PrepareForBatch(
        string description,
        PreflightResult preflight,
        long systemDriveTotalBytes,
        bool userApprovedEnablingProtection = false)
    {
        ArgumentNullException.ThrowIfNull(preflight);
        try { return PrepareCore(description, preflight, systemDriveTotalBytes, userApprovedEnablingProtection); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A backend that throws (COM/RPC failure, access denied) must never abort a batch: continue with the change journal only, PartlyReversible still needs its own approval.
            return new(
                RestorePointOutcome.ContinuedJournalOnlyFailed,
                RestorePointCreated: false,
                SequenceNumber: null,
                Explanation: $"Could not create a restore point ({ex.GetType().Name}); continuing with the change journal only. " + HonestyDisclaimer,
                DiskCostDisclosure: "",
                RequiresNoRestorePointFlow: true);
        }
    }

    private RestorePointBatchDecision PrepareCore(string description, PreflightResult preflight, long systemDriveTotalBytes, bool userApprovedEnablingProtection)
    {
        var status = backend.QueryStatus(systemDriveTotalBytes);
        var disclosure = FormatDiskCostDisclosure(status.EstimatedDiskCostMinBytes, status.EstimatedDiskCostMaxBytes);

        if (!preflight.RestorePointFits)
        {
            return new(
                RestorePointOutcome.ContinuedJournalOnlyInsufficientSpace,
                RestorePointCreated: false,
                SequenceNumber: null,
                Explanation: "Not enough free disk space for a restore point; continuing with the change journal only. " + HonestyDisclaimer,
                DiskCostDisclosure: disclosure,
                RequiresNoRestorePointFlow: true);
        }

        if (status.ProtectionState == SystemProtectionState.Unavailable)
        {
            return new(
                RestorePointOutcome.ContinuedJournalOnlyUnavailable,
                RestorePointCreated: false,
                SequenceNumber: null,
                Explanation: $"Windows System Protection is unavailable in this environment ({status.Detail}); continuing with the change journal only. " + HonestyDisclaimer,
                DiskCostDisclosure: disclosure,
                RequiresNoRestorePointFlow: true);
        }

        if (status.ProtectionState == SystemProtectionState.Disabled)
        {
            if (!userApprovedEnablingProtection)
            {
                return new(
                    RestorePointOutcome.SkippedSystemProtectionOffNeedsConsent,
                    RestorePointCreated: false,
                    SequenceNumber: null,
                    Explanation: $"Windows System Protection is currently turned off. Turning it on uses {disclosure}. Approve enabling it or continue with the change journal only.",
                    DiskCostDisclosure: disclosure,
                    RequiresNoRestorePointFlow: true);
            }

            if (!backend.TryEnableSystemProtection(out var enableErr))
            {
                return new(
                    RestorePointOutcome.ContinuedJournalOnlyFailed,
                    RestorePointCreated: false,
                    SequenceNumber: null,
                    Explanation: $"Could not enable System Protection ({enableErr}); continuing with the change journal only. " + HonestyDisclaimer,
                    DiskCostDisclosure: disclosure,
                    RequiresNoRestorePointFlow: true);
            }
        }

        if (status.Within24HourThrottle)
        {
            return new(
                RestorePointOutcome.ContinuedJournalOnly24HourLimit,
                RestorePointCreated: false,
                SequenceNumber: null,
                Explanation: "Windows allows one automatic restore point per 24 hours and one was created recently; continuing with the change journal only. " + HonestyDisclaimer,
                DiskCostDisclosure: disclosure,
                RequiresNoRestorePointFlow: true);
        }

        var (ok, limit24h, seq, err) = backend.CreateRestorePoint(description);
        if (ok)
        {
            return new(
                RestorePointOutcome.Created,
                RestorePointCreated: true,
                SequenceNumber: seq,
                Explanation: $"Created Windows restore point #{seq}. " + HonestyDisclaimer,
                DiskCostDisclosure: disclosure,
                RequiresNoRestorePointFlow: false);
        }

        if (limit24h)
        {
            return new(
                RestorePointOutcome.ContinuedJournalOnly24HourLimit,
                RestorePointCreated: false,
                SequenceNumber: null,
                Explanation: "Windows declined a new restore point because one was already created within the last 24 hours; continuing with the change journal only. " + HonestyDisclaimer,
                DiskCostDisclosure: disclosure,
                RequiresNoRestorePointFlow: true);
        }

        return new(
            RestorePointOutcome.ContinuedJournalOnlyFailed,
            RestorePointCreated: false,
            SequenceNumber: null,
            Explanation: $"Could not create a restore point ({err}); continuing with the change journal only. " + HonestyDisclaimer,
            DiskCostDisclosure: disclosure,
            RequiresNoRestorePointFlow: true);
    }

    /// <summary>
    /// Spec section 7 "no restore point available" rule: Reversible entries proceed normally; PartlyReversible
    /// entries are allowed ONLY when individually ticked in <paramref name="perItemNoRestorePointApprovals"/>,
    /// carrying the explicit warning <see cref="PartlyReversibleNoRestorePointWarning"/>.
    /// </summary>
    public static IReadOnlyList<NoRestorePointEntryGate> EvaluateNoRestorePointFlow(
        IReadOnlyList<CatalogEntry> entries,
        bool restorePointCreated,
        IReadOnlySet<string>? perItemNoRestorePointApprovals = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var approvals = perItemNoRestorePointApprovals ?? new HashSet<string>(StringComparer.Ordinal);
        var result = new List<NoRestorePointEntryGate>(entries.Count);
        foreach (var e in entries)
        {
            if (restorePointCreated || e.Reversibility == Reversibility.Reversible)
            {
                result.Add(new(e.Id, Allowed: true, Warning: null, RefusalReason: null));
            }
            else if (e.Reversibility == Reversibility.PartlyReversible)
            {
                var ticked = approvals.Contains(e.Id);
                result.Add(new(
                    e.Id,
                    Allowed: ticked,
                    Warning: PartlyReversibleNoRestorePointWarning,
                    RefusalReason: ticked ? null : $"requires individual confirmation ({PartlyReversibleNoRestorePointWarning})"));
            }
            else
            {
                result.Add(new(e.Id, Allowed: true, Warning: "this change cannot be undone by Revifox", RefusalReason: null));
            }
        }
        return result;
    }

    internal static string FormatDiskCostDisclosure(long minBytes, long maxBytes)
    {
        const double gib = 1024d * 1024d * 1024d;
        if (minBytes <= 0 || maxBytes <= 0) return "roughly 3-5% of your system drive";
        return $"roughly 3-5% of your system drive ({minBytes / gib:0.0}-{maxBytes / gib:0.0} GiB)";
    }

    /// <summary>Read-only preview status used in dry-run mode (never creates a restore point or enables System Protection).</summary>
    public BatchRestorePointResult PreviewStatus(long systemDriveTotalBytes)
    {
        var status = backend.QueryStatus(systemDriveTotalBytes);
        var disclosure = FormatDiskCostDisclosure(status.EstimatedDiskCostMinBytes, status.EstimatedDiskCostMaxBytes);
        var explanation = status.ProtectionState switch
        {
            SystemProtectionState.Enabled when status.Within24HourThrottle =>
                "Dry-run preview: a restore point was created within the last 24 hours; live runs would continue with the change journal only. " + HonestyDisclaimer,
            SystemProtectionState.Enabled =>
                $"Dry-run preview: System Protection is enabled (estimated disk usage {disclosure}); no restore point was created in dry-run. " + HonestyDisclaimer,
            SystemProtectionState.Disabled =>
                $"Dry-run preview: System Protection is turned off (turning it on uses {disclosure}); no restore point was created in dry-run. " + HonestyDisclaimer,
            _ =>
                $"Dry-run preview: System Protection is unavailable ({status.Detail}); live runs would continue with the change journal only. " + HonestyDisclaimer,
        };
        return new(
            RestorePointCreated: false,
            RequiresNoRestorePointFlow: status.ProtectionState != SystemProtectionState.Enabled || status.Within24HourThrottle,
            SequenceNumber: null,
            Explanation: explanation,
            DiskCostDisclosure: disclosure);
    }
}

/// <summary>
/// Wires <see cref="RestorePointCoordinator"/> into <see cref="Executor"/> via <see cref="IBatchRestorePointGate"/> (M6-2).
/// Guarantees zero OS mutations in dry-run mode and enforces the spec section 7 "no restore point" flow on live batches.
/// </summary>
public sealed class RestorePointBatchGate(
    RestorePointCoordinator coordinator,
    long systemDriveTotalBytes,
    bool userApprovedEnablingProtection = false) : IBatchRestorePointGate
{
    public BatchRestorePointResult PrepareForBatch(string batchId, PreflightResult preflight, bool dryRun)
    {
        if (dryRun)
            return coordinator.PreviewStatus(systemDriveTotalBytes);

        var decision = coordinator.PrepareForBatch(
            $"Revifox batch {batchId}",
            preflight,
            systemDriveTotalBytes,
            userApprovedEnablingProtection);

        return new(
            decision.RestorePointCreated,
            decision.RequiresNoRestorePointFlow,
            decision.SequenceNumber,
            decision.Explanation,
            decision.DiskCostDisclosure);
    }
}

/// <summary>Real Windows System Restore backend using <c>srclient.dll</c> (<c>SRSetRestorePointW</c>) and registry state.</summary>
public sealed class WindowsRestorePointBackend : IRestorePointBackend
{
    private const uint BeginSystemChange = 100;
    private const uint EndSystemChange = 101;
    private const uint ModifySettings = 12;
    private const int ErrorServiceDisabled = 1058;
    private const int ErrorAlreadyExists = 183;

    public RestorePointStatus QueryStatus(long systemDriveTotalBytes)
    {
        var minCost = systemDriveTotalBytes > 0 ? (long)(systemDriveTotalBytes * 0.03) : 0;
        var maxCost = systemDriveTotalBytes > 0 ? (long)(systemDriveTotalBytes * 0.05) : 0;
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var srKey = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore", false);
            if (srKey is null)
                return new(SystemProtectionState.Unavailable, false, minCost, maxCost, "SystemRestore registry key absent");

            var disableSr = srKey.GetValue("DisableSR") is int d && d != 0;
            var rpInterval = srKey.GetValue("RPSessionInterval") is int rp ? rp : 0;
            // Also check if VSS service exists (Windows Sandbox lacks System Protection / VSS restore points).
            using var vssKey = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\VSS", false);
            using var sppKey = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\swprv", false);
            if (vssKey is null || sppKey is null)
                return new(SystemProtectionState.Unavailable, false, minCost, maxCost, "Volume Shadow Copy services absent");

            var state = disableSr || rpInterval == 0 ? SystemProtectionState.Disabled : SystemProtectionState.Enabled;
            return new(state, Within24HourThrottle: false, minCost, maxCost, $"DisableSR={(disableSr ? 1 : 0)}, RPSessionInterval={rpInterval}");
        }
        catch (Exception ex)
        {
            return new(SystemProtectionState.Unavailable, false, minCost, maxCost, ex.Message);
        }
    }

    public bool TryEnableSystemProtection(out string error)
    {
        // Enabling System Protection requires an elevated real Windows PC with VSS and explicit user consent (owner manual check).
        error = "enabling System Protection requires an elevated Windows session with VSS";
        return false;
    }

    public (bool Succeeded, bool Hit24HourLimit, long SequenceNumber, string Error) CreateRestorePoint(string description)
    {
        var info = new RestorePointInfo
        {
            EventType = BeginSystemChange,
            RestorePointType = ModifySettings,
            SequenceNumber = 0,
            Description = description.Length > 255 ? description[..255] : description,
        };
        try
        {
            if (SRSetRestorePointW(ref info, out var status) && status.Status == 0)
            {
                // The snapshot is taken at BEGIN; the API requires a matching END with the returned sequence number,
                // otherwise the system change stays open. A failed END does not remove the point, so it is still reported.
                var end = new RestorePointInfo { EventType = EndSystemChange, RestorePointType = ModifySettings, SequenceNumber = status.SequenceNumber, Description = "" };
                _ = SRSetRestorePointW(ref end, out _);
                return (true, false, status.SequenceNumber, "");
            }
            if (status.Status == ErrorAlreadyExists)
                return (false, true, 0, "restore point frequency limit (24h)");
            if (status.Status == ErrorServiceDisabled)
                return (false, false, 0, "System Protection is disabled or unavailable (Win32 1058)");
            return (false, false, 0, $"SRSetRestorePointW failed (status={status.Status}, win32={Marshal.GetLastWin32Error()})");
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return (false, false, 0, "srclient.dll unavailable: " + ex.Message);
        }
    }

    // SRRestorePtAPI.h declares both structs under #pragma pack(1): STATEMGRSTATUS is 12 bytes, sequence number at offset 4.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 1)]
    internal struct RestorePointInfo
    {
        public uint EventType;
        public uint RestorePointType;
        public long SequenceNumber;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Description;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct StateMgrStatus
    {
        public int Status;
        public long SequenceNumber;
    }

#pragma warning disable SYSLIB1054
    [DllImport("srclient.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SRSetRestorePointW(ref RestorePointInfo restorePointSpec, out StateMgrStatus smgrStatus);
#pragma warning restore SYSLIB1054
}
