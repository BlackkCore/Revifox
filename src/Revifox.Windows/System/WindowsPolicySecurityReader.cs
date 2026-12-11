using System.Diagnostics;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// read-only Windows policy, servicing, pending-reboot, and security control inventory reader.
/// Reuses <see cref="OsInfoReader"/> and <see cref="ManagedPcReader"/>. Explicitly distinguishes
/// <see cref="KnownBoolState.Enabled"/>, <see cref="KnownBoolState.Disabled"/>, <see cref="KnownBoolState.Unknown"/>,
/// and <see cref="KnownBoolState.Denied"/> — missing or denied keys NEVER infer a disabled security feature.
/// </summary>
public static class WindowsPolicySecurityReader
{
    public const string CollectorVersion = "scan-01c/1.1.0";
    public const string CapabilityPolicyManagement = "windows.policy_management";
    public const string CapabilityPendingReboot = "windows.pending_reboot";
    public const string CapabilitySecurityControls = "windows.security_controls";

    private const RegistryHive Hklm = RegistryHive.LocalMachine;
    private const RegistryView View64 = RegistryView.Registry64;

    private const string CbsRebootKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
    private const string WuRebootKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
    private const string SessionManagerKey = @"SYSTEM\CurrentControlSet\Control\Session Manager";
    private const string PoliciesSystemKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string SecureBootKey = @"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
    private const string HvciKey = @"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
    private const string DefenderFeaturesKey = @"SOFTWARE\Microsoft\Windows Defender\Features";
    private const string DefenderRtpKey = @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";

    public static WindowsPolicySecurityInventory Read(
        IRegistryReader registry,
        Func<IRegistryReader, ReaderResult<ManagementFacts>>? readManagementFacts = null,
        Func<long>? uptimeSeconds = null,
        TimeProvider? clock = null,
        EvidenceScope actorScope = EvidenceScope.User,
        string? scanId = null)
    {
        ArgumentNullException.ThrowIfNull(registry);
        var time = clock ?? TimeProvider.System;
        var now = time.GetUtcNow();
        var expires = now + TimeSpan.FromMinutes(10);
        var effectiveScan = string.IsNullOrWhiteSpace(scanId) ? "pol-" + Guid.NewGuid().ToString("N")[..10] : scanId;
        var sw = Stopwatch.StartNew();

        var osRes = OsInfoReader.Read(registry, uptimeSeconds ?? (static () => Environment.TickCount64 / 1000));
        var os = osRes.Status == SourceStatus.Ok ? osRes.Data : null;

        var mgmtFacts = readManagementFacts is not null ? readManagementFacts(registry) : ManagedPcReader.ReadThisPc(registry);
        var managedAssessment = ManagedPcClassifier.Classify(mgmtFacts.Data);

        var pendingReboot = ReadPendingReboot(registry);

        var security = new SecurityControlSnapshot(
            UacEnabled: ReadDwordBool(registry, PoliciesSystemKey, "EnableLUA", enabledWhenNonZero: true),
            SecureBootEnabled: ReadDwordBool(registry, SecureBootKey, "UEFISecureBootEnabled", enabledWhenNonZero: true),
            HvciEnabled: ReadDwordBool(registry, HvciKey, "Enabled", enabledWhenNonZero: true),
            DefenderTamperProtection: ReadDefenderTamperProtection(registry),
            DefenderRealTimeProtection: ReadDwordBool(registry, DefenderRtpKey, "DisableRealtimeMonitoring", enabledWhenNonZero: false));

        sw.Stop();
        var overallQuality = osRes.Status == SourceStatus.AccessDenied || mgmtFacts.Status == SourceStatus.AccessDenied
            ? EvidenceQuality.Denied
            : os is null ? EvidenceQuality.Unknown : EvidenceQuality.Reported;

        var evidence = new List<EvidenceRecord>
        {
            new(
                $"{effectiveScan}:mgmt", EvidenceRecord.CurrentSchema, effectiveScan, now, sw.Elapsed, expires,
                CollectorVersion, CapabilityPolicyManagement, "machine:windows", actorScope, "OsInfoReader+ManagedPcReader",
                $"osBuild={os?.Build.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown"};edition={os?.Edition ?? "unknown"};arch={os?.Architecture ?? "unknown"};managed={managedAssessment.State}",
                null, overallQuality),
            new(
                $"{effectiveScan}:reboot", EvidenceRecord.CurrentSchema, effectiveScan, now, sw.Elapsed, expires,
                CollectorVersion, CapabilityPendingReboot, "machine:reboot", actorScope, "Registry:CBS+WU+SessionManager",
                $"anyPending={pendingReboot.AnyRebootPending.ToString().ToLowerInvariant()};cbs={pendingReboot.CbsRebootPending};wu={pendingReboot.WindowsUpdateRebootRequired};pfro={pendingReboot.PendingFileRenameOperations}",
                null, pendingReboot.AnySignalUnknownOrDenied ? EvidenceQuality.Unknown : EvidenceQuality.Reported),
            new(
                $"{effectiveScan}:sec", EvidenceRecord.CurrentSchema, effectiveScan, now, sw.Elapsed, expires,
                CollectorVersion, CapabilitySecurityControls, "machine:security", actorScope, "Registry:SecurityControls",
                $"uac={security.UacEnabled};secureBoot={security.SecureBootEnabled};hvci={security.HvciEnabled};tamper={security.DefenderTamperProtection};rtp={security.DefenderRealTimeProtection}",
                null, EvidenceQuality.Reported),
        };

        return new WindowsPolicySecurityInventory(
            effectiveScan, now, expires, actorScope, os, managedAssessment, pendingReboot, security, overallQuality, evidence);
    }

    /// <summary>The three servicing restart signals; an unreadable one stays Unknown or Denied, never "no restart".</summary>
    public static PendingRebootSnapshot ReadPendingReboot(IRegistryReader registry) => new(
        CbsRebootPending: ReadKeyExistsAsState(registry, CbsRebootKey),
        WindowsUpdateRebootRequired: ReadKeyExistsAsState(registry, WuRebootKey),
        PendingFileRenameOperations: ReadValuePresentAsState(registry, SessionManagerKey, "PendingFileRenameOperations"));

    private static KnownBoolState ReadKeyExistsAsState(IRegistryReader reg, string subKey)
    {
        var r = reg.ValueNames(Hklm, View64, subKey);
        return r.Status switch
        {
            SourceStatus.Ok => KnownBoolState.Enabled,
            SourceStatus.NotAvailable => KnownBoolState.Disabled, // key genuinely absent => no pending reboot flag
            SourceStatus.AccessDenied => KnownBoolState.Denied,
            _ => KnownBoolState.Unknown,
        };
    }

    private static KnownBoolState ReadValuePresentAsState(IRegistryReader reg, string subKey, string valueName)
    {
        var names = reg.ValueNames(Hklm, View64, subKey);
        return names.Status switch
        {
            SourceStatus.Ok => names.Data.Any(v => string.Equals(v, valueName, StringComparison.OrdinalIgnoreCase))
                ? KnownBoolState.Enabled
                : KnownBoolState.Disabled,
            SourceStatus.AccessDenied => KnownBoolState.Denied,
            _ => KnownBoolState.Unknown,
        };
    }

    /// <summary>
    /// Strict security-signal reader: ONLY an explicitly read numeric value yields Enabled/Disabled;
    /// NotAvailable (absent key/value) stays <see cref="KnownBoolState.Unknown"/> (never assumed disabled!).
    /// </summary>
    private static KnownBoolState ReadDwordBool(IRegistryReader reg, string subKey, string valueName, bool enabledWhenNonZero)
    {
        var r = reg.ReadNumber(Hklm, View64, subKey, valueName);
        return r.Status switch
        {
            SourceStatus.Ok when r.Data.HasValue =>
                (enabledWhenNonZero ? r.Data.Value != 0 : r.Data.Value == 0) ? KnownBoolState.Enabled : KnownBoolState.Disabled,
            SourceStatus.AccessDenied => KnownBoolState.Denied,
            _ => KnownBoolState.Unknown,
        };
    }

    private static KnownBoolState ReadDefenderTamperProtection(IRegistryReader reg)
    {
        var r = reg.ReadNumber(Hklm, View64, DefenderFeaturesKey, "TamperProtection");
        return r.Status switch
        {
            // Documented Defender TamperProtection bit: 5 = On (or bit 0x1 / 0x4 set), 0 or 4 = Off; unknown values stay Unknown.
            SourceStatus.Ok when r.Data == 5 => KnownBoolState.Enabled,
            SourceStatus.Ok when r.Data is 0 or 4 => KnownBoolState.Disabled,
            SourceStatus.AccessDenied => KnownBoolState.Denied,
            _ => KnownBoolState.Unknown,
        };
    }
}
