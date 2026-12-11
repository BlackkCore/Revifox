using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Read-only session/account identity snapshot for.</summary>
public sealed record SessionIdentityInfo(
    SourceStatus Status,
    string? UserSid,
    string? LogonSessionId,
    DateTimeOffset? LogonTimeUtc,
    string? Detail = null);

/// <summary>Testable read-only seam for current user SID and logon session identity.</summary>
public interface ISessionIdentityProvider
{
    SessionIdentityInfo Read();
}

/// <summary>
/// Read-only Windows session identity provider using the current process token (<c>WindowsIdentity</c> +
/// <c>GetTokenInformation(TokenStatistics)</c> for the 64-bit logon LUID). Never elevates, never reads raw usernames/emails.
/// </summary>
public sealed class WindowsSessionIdentityProvider : ISessionIdentityProvider
{
    public SessionIdentityInfo Read()
    {
        if (!OperatingSystem.IsWindows())
            return new SessionIdentityInfo(SourceStatus.NotAvailable, null, null, null, "non-windows");

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var sid = identity.User?.Value;
            if (string.IsNullOrWhiteSpace(sid))
                return new SessionIdentityInfo(SourceStatus.NotAvailable, null, null, null, "token-user-missing");

            var (logonLuid, logonTimeUtc) = TryReadLogonSession(identity.AccessToken.DangerousGetHandle());
            return new SessionIdentityInfo(SourceStatus.Ok, sid, logonLuid, logonTimeUtc);
        }
        catch (UnauthorizedAccessException)
        {
            return new SessionIdentityInfo(SourceStatus.AccessDenied, null, null, null, "token-access-denied");
        }
        catch (Exception)
        {
            return new SessionIdentityInfo(SourceStatus.ReadError, null, null, null, "token-read-error");
        }
    }

    private static (string? LogonIdHex, DateTimeOffset? LogonTimeUtc) TryReadLogonSession(nint tokenHandle)
    {
        const int TokenStatistics = 10;
        var size = Marshal.SizeOf<TokenStatisticsStruct>();
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(tokenHandle, TokenStatistics, buf, size, out _))
                return (null, null);
            var stats = Marshal.PtrToStructure<TokenStatisticsStruct>(buf);
            var luid = new Luid { LowPart = stats.AuthenticationIdLow, HighPart = stats.AuthenticationIdHigh };
            var combined = ((ulong)luid.HighPart << 32) | luid.LowPart;
            var hex = combined.ToString("x16", CultureInfo.InvariantCulture);
            var logonTime = TryReadLsaLogonTimeUtc(luid);
            return (hex, logonTime);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    /// <summary>
    /// Reads the authentic Windows logon timestamp for <paramref name="luid"/> via <c>LsaGetLogonSessionData</c>.
    /// Returns null whenever unavailable or denied — never fabricates a timestamp.
    /// </summary>
    private static DateTimeOffset? TryReadLsaLogonTimeUtc(Luid luid)
    {
        nint dataPtr = nint.Zero;
        try
        {
            if (LsaGetLogonSessionData(ref luid, out dataPtr) != 0 || dataPtr == nint.Zero)
                return null;
            var data = Marshal.PtrToStructure<SecurityLogonSessionDataPrefix>(dataPtr);
            if (data.LogonTime <= 0) return null;
            return DateTimeOffset.FromFileTime(data.LogonTime).ToUniversalTime();
        }
        catch (Exception)
        {
            return null;
        }
        finally
        {
            if (dataPtr != nint.Zero)
                _ = LsaFreeReturnBuffer(dataPtr);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LsaUnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }

    /// <summary>Prefix of Win32 SECURITY_LOGON_SESSION_DATA up through LogonTime (documented Win32 layout).</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityLogonSessionDataPrefix
    {
        public uint Size;
        public Luid LogonId;
        public LsaUnicodeString UserName;
        public LsaUnicodeString LogonDomain;
        public LsaUnicodeString AuthenticationPackage;
        public uint LogonType;
        public uint Session;
        public nint Sid;
        public long LogonTime;
    }

    [DllImport("secur32.dll", SetLastError = false)]
    private static extern int LsaGetLogonSessionData(ref Luid logonId, out nint ppLogonSessionData);

    [DllImport("secur32.dll", SetLastError = false)]
    private static extern int LsaFreeReturnBuffer(nint buffer);

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenStatisticsStruct
    {
        public uint TokenIdLow;
        public int TokenIdHigh;
        public uint AuthenticationIdLow;
        public int AuthenticationIdHigh;
        public long ExpirationTime;
        public uint TokenType;
        public uint ImpersonationLevel;
        public uint DynamicCharged;
        public uint DynamicAvailable;
        public uint GroupCount;
        public uint PrivilegeCount;
        public uint ModifiedIdLow;
        public int ModifiedIdHigh;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        nint tokenHandle,
        int tokenInformationClass,
        nint tokenInformation,
        int tokenInformationLength,
        out int returnLength);
}

/// <summary>Explicit bounds for one typed startup discovery pass.</summary>
public sealed record StartupDiscoveryOptions
{
    public const string CollectorVersion = "scan-01s/1.1.0";

    public bool IncludeUserSources { get; init; } = true;
    public int MaxTargetsPerSource { get; init; } = 512;
    public int MaxBootEvents { get; init; } = 256;
    public TimeSpan FreshnessWindow { get; init; } = TimeSpan.FromMinutes(15);
    public string? ProfileDirectoryForRedaction { get; init; }
}

/// <summary>
/// read-only typed startup discovery collector.
/// Reuses <see cref="StartupItemReader"/>, <see cref="OsInfoReader"/>, and <see cref="BootHistoryReader"/>
/// to produce owner-bound typed targets, boot/logon/OS/arch identity, explicit per-source status visibility,
/// and canonical privacy-safe <see cref="EvidenceRecord"/>s. Never infers identity from labels or PID alone.
/// </summary>
public static class StartupDiscoveryCollector
{
    public const string CapabilityBootLogonContext = "startup.boot_logon_context";
    public const string CapabilitySourceStatus = "startup.source_status";
    public const string CapabilityTargetDiscovery = "startup.target_discovery";

    public static StartupDiscoverySnapshot Collect(
        IRegistryReader registry,
        IDirectoryLister startupFolders,
        IEventSource events,
        ISessionIdentityProvider? sessionProvider = null,
        TimeProvider? clock = null,
        Func<long>? uptimeSeconds = null,
        StartupDiscoveryOptions? options = null,
        string? scanId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(startupFolders);
        ArgumentNullException.ThrowIfNull(events);

        var opts = options ?? new StartupDiscoveryOptions();
        var time = clock ?? TimeProvider.System;
        var observedAt = time.GetUtcNow();
        var expiresAt = observedAt + (opts.FreshnessWindow > TimeSpan.Zero ? opts.FreshnessWindow : TimeSpan.FromMinutes(15));
        var effectiveScanId = string.IsNullOrWhiteSpace(scanId) ? "scan-" + Guid.NewGuid().ToString("N")[..12] : scanId;
        var sw = Stopwatch.StartNew();
        var evidence = new List<EvidenceRecord>();

        if (cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return CanceledSnapshot(effectiveScanId, observedAt, expiresAt, sw.Elapsed);
        }

        // 1. Read session/account identity (owner-bound pseudonymous key, never raw username/email).
        var session = (sessionProvider ?? new WindowsSessionIdentityProvider()).Read();
        var userPseudoKey = session.Status == SourceStatus.Ok && !string.IsNullOrWhiteSpace(session.UserSid)
            ? EvidenceRecord.PseudonymousOwnerKey(session.UserSid, isMachineWide: false)
            : "UNKNOWN";
        var accountKnown = session.Status == SourceStatus.Ok && !string.IsNullOrWhiteSpace(session.UserSid);

        if (cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return CanceledSnapshot(effectiveScanId, observedAt, expiresAt, sw.Elapsed);
        }

        // 2. Read OS build/UBR/edition/arch via existing OsInfoReader.
        var osRes = OsInfoReader.Read(registry, uptimeSeconds ?? (static () => Environment.TickCount64 / 1000));
        var os = osRes.Status == SourceStatus.Ok ? osRes.Data : null;

        if (cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return CanceledSnapshot(effectiveScanId, observedAt, expiresAt, sw.Elapsed);
        }

        // 3. Read boot history & latest boot identity via existing BootHistoryReader.
        var bootHistory = BootHistoryReader.Read(events, Math.Max(1, opts.MaxBootEvents));
        BootRecord? latestBoot = bootHistory.PerfLogStatus == SourceStatus.Ok && bootHistory.Boots.Count > 0
            ? bootHistory.Boots[^1]
            : null;
        string? bootId = latestBoot is not null
            ? $"boot:{latestBoot.BootTimeUtc.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture)}:{latestBoot.Type}"
            : null;

        var contextQuality = DetermineContextQuality(osRes.Status, bootHistory.PerfLogStatus, bootHistory.BootTypeStatus, session.Status, latestBoot);
        var contextReason = BuildContextReason(osRes.Status, bootHistory.PerfLogStatus, bootHistory.BootTypeStatus, session.Status, latestBoot);
        var context = new BootLogonIdentity(
            BootId: bootId,
            BootTimeUtc: latestBoot?.BootTimeUtc,
            BootType: latestBoot?.Type ?? BootType.Unknown,
            LogonSessionId: session.LogonSessionId,
            LogonTimeUtc: session.LogonTimeUtc,
            OwnerPseudoKey: userPseudoKey,
            AccountScopeKnown: accountKnown,
            OsBuild: os?.Build,
            OsUbr: os?.Ubr,
            OsFeatureVersion: string.IsNullOrEmpty(os?.FeatureVersion) ? null : os.FeatureVersion,
            OsEdition: string.IsNullOrEmpty(os?.Edition) ? null : os.Edition,
            Architecture: string.IsNullOrEmpty(os?.Architecture) ? null : os.Architecture,
            Quality: contextQuality,
            Reason: contextReason);

        evidence.Add(new EvidenceRecord(
            Id: $"{effectiveScanId}:ctx",
            Schema: EvidenceRecord.CurrentSchema,
            ScanId: effectiveScanId,
            ObservedAtUtc: observedAt,
            Duration: sw.Elapsed,
            ExpiresAtUtc: expiresAt,
            CollectorVersion: StartupDiscoveryOptions.CollectorVersion,
            Capability: CapabilityBootLogonContext,
            TargetRef: bootId ?? "boot:unknown",
            Scope: EvidenceScope.Machine,
            Source: "OsInfoReader+BootHistoryReader+TokenStatistics",
            Value: $"bootType={context.BootType};osBuild={context.OsBuild?.ToString(CultureInfo.InvariantCulture) ?? "unknown"};arch={context.Architecture ?? "unknown"};logonKnown={(!string.IsNullOrWhiteSpace(context.LogonSessionId)).ToString().ToLowerInvariant()}",
            Unit: null,
            Quality: contextQuality,
            Reason: contextReason));

        if (cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return CanceledSnapshot(effectiveScanId, observedAt, expiresAt, sw.Elapsed, context, evidence);
        }

        // 4. Read startup items via existing StartupItemReader (bounded per source, explicit per-source statuses).
        var read = StartupItemReader.ReadDetailed(registry, startupFolders, opts.ProfileDirectoryForRedaction, opts.IncludeUserSources);

        foreach (var (src, status) in read.SourceStatuses.OrderBy(kv => (int)kv.Key))
        {
            var srcQuality = MapSourceStatus(status, src);
            evidence.Add(new EvidenceRecord(
                Id: $"{effectiveScanId}:src:{src}",
                Schema: EvidenceRecord.CurrentSchema,
                ScanId: effectiveScanId,
                ObservedAtUtc: observedAt,
                Duration: sw.Elapsed,
                ExpiresAtUtc: expiresAt,
                CollectorVersion: StartupDiscoveryOptions.CollectorVersion,
                Capability: CapabilitySourceStatus,
                TargetRef: $"source:{src}",
                Scope: IsMachineSource(src) ? EvidenceScope.Machine : EvidenceScope.User,
                Source: "StartupItemReader",
                Value: status.ToString(),
                Unit: null,
                Quality: srcQuality,
                Reason: status == SourceStatus.Ok ? null : $"Startup source '{src}' reported {status}."));
        }

        var targets = new List<TypedStartupTarget>();
        var perSourceCounts = new Dictionary<StartupSource, int>();
        var maxPerSource = Math.Max(1, opts.MaxTargetsPerSource);

        foreach (var item in read.Items)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                sw.Stop();
                return CanceledSnapshot(effectiveScanId, observedAt, expiresAt, sw.Elapsed, context, evidence, targets, read.SourceStatuses);
            }

            perSourceCounts.TryGetValue(item.Source, out var count);
            if (count >= maxPerSource) continue;
            perSourceCounts[item.Source] = count + 1;

            var typed = BuildTypedTarget(item, userPseudoKey, accountKnown, read.SourceStatuses[item.Source]);
            if (typed.RunScope is not null)
                typed = ResolveRunRegistration(registry, item, session.UserSid)?.Target
                    ?? typed with { CommandFingerprint = null, Quality = EvidenceQuality.Unknown };
            targets.Add(typed);

            evidence.Add(new EvidenceRecord(
                Id: $"{effectiveScanId}:tgt:{targets.Count}",
                Schema: EvidenceRecord.CurrentSchema,
                ScanId: effectiveScanId,
                ObservedAtUtc: observedAt,
                Duration: sw.Elapsed,
                ExpiresAtUtc: expiresAt,
                CollectorVersion: StartupDiscoveryOptions.CollectorVersion,
                Capability: CapabilityTargetDiscovery,
                TargetRef: typed.TargetRef,
                Scope: typed.IsMachineWide ? EvidenceScope.Machine : EvidenceScope.User,
                Source: "StartupItemReader",
                Value: $"source={typed.Source};owner={typed.OwnerPseudoKey};view={typed.HiveAndView};enabled={(typed.ApprovalEnabled?.ToString().ToLowerInvariant() ?? "unknown")};cmdFp={typed.CommandFingerprint ?? "none"}",
                Unit: null,
                Quality: typed.Quality,
                Reason: typed.Reason));
        }

        sw.Stop();
        return new StartupDiscoverySnapshot(
            effectiveScanId,
            observedAt,
            expiresAt,
            sw.Elapsed,
            Canceled: false,
            context,
            targets,
            read.SourceStatuses,
            evidence);
    }

    private static TypedStartupTarget BuildTypedTarget(StartupItem item, string userPseudoKey, bool accountKnown, SourceStatus sourceStatus)
    {
        var isMachine = IsMachineSource(item.Source);
        var ownerKey = isMachine ? "MACHINE" : (accountKnown ? userPseudoKey : "UNKNOWN");
        var runScope = item.Source switch
        {
            StartupSource.RunKeyMachine => RunScope.Machine64,
            StartupSource.RunKey32 => RunScope.Machine32,
            StartupSource.RunKeyUser => RunScope.CurrentUser,
            _ => (RunScope?)null,
        };

        var targetRef = runScope is { } rs
            ? StartupTargetToken.For(rs, item.Name)
            : item.Id;

        var (hiveAndView, subKeyOrFolder) = item.Source switch
        {
            StartupSource.RunKeyMachine or StartupSource.RunKey32 or StartupSource.RunKeyUser =>
                (RunHiveAndView(runScope!.Value, ownerKey), @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            StartupSource.StartupFolderMachine => ("FS\\MACHINE", "CommonStartup"),
            StartupSource.StartupFolderUser => ($"FS\\{ownerKey}", "UserStartup"),
            StartupSource.ScheduledTaskLogon => ("TASK\\LOGON", "TaskScheduler"),
            StartupSource.ServiceAuto => ("SCM\\AUTO", "Services"),
            _ => ("UNKNOWN", "UNKNOWN"),
        };

        var nameFp = EvidenceRecord.PrivacySafeFingerprint("startup-name|" + hiveAndView, item.Name);
        var cmdFp = CommandFingerprint(hiveAndView, item.CommandPath);
        var exeName = ExtractExecutableFileName(item.CommandPath);

        EvidenceQuality quality;
        string? reason = null;
        if (!isMachine && !accountKnown)
        {
            quality = EvidenceQuality.Unknown;
            reason = "User-scoped startup target owner SID could not be resolved.";
        }
        else if (sourceStatus == SourceStatus.AccessDenied)
        {
            quality = EvidenceQuality.Denied;
            reason = "Startup source was partially access-denied.";
        }
        else if (sourceStatus != SourceStatus.Ok)
        {
            quality = EvidenceQuality.Unknown;
            reason = $"Startup source reported {sourceStatus}.";
        }
        else if (item.Enabled is null && runScope is not null)
        {
            // StartupApproved absent or unreadable; item itself is reported from Run key.
            quality = EvidenceQuality.Reported;
        }
        else
        {
            quality = EvidenceQuality.Reported;
        }

        return new TypedStartupTarget(
            TargetRef: targetRef,
            Source: item.Source,
            RunScope: runScope,
            OwnerPseudoKey: ownerKey,
            HiveAndView: hiveAndView,
            SubKeyOrFolder: subKeyOrFolder,
            DisplayName: item.Name,
            NameFingerprint: nameFp,
            CommandFingerprint: cmdFp,
            ExecutableFileName: exeName,
            ApprovalEnabled: item.Enabled,
            Quality: quality,
            Reason: reason);
    }

    public static string? CommandFingerprint(string hiveAndView, string? command) =>
        string.IsNullOrWhiteSpace(command) ? null : EvidenceRecord.PrivacySafeFingerprint("startup-cmd|" + hiveAndView, command);

    public static (TypedStartupTarget Target, string Command)? ResolveRunRegistration(
        IRegistryReader registry, StartupItem item, string? currentUserSid)
    {
        if (StartupTargetToken.ScopeOf(item.Source) is not { } scope
            || !StartupTargetToken.TryResolveLocation(scope, currentUserSid, out var location, out _))
            return null;
        var hive = scope == RunScope.CurrentUser ? Microsoft.Win32.RegistryHive.CurrentUser : Microsoft.Win32.RegistryHive.LocalMachine;
        var view = scope == RunScope.Machine32 ? Microsoft.Win32.RegistryView.Registry32 : Microsoft.Win32.RegistryView.Registry64;
        var command = registry.ReadString(hive, view, location!.RunSubKey, item.Name);
        if (command.Status != SourceStatus.Ok || string.IsNullOrWhiteSpace(command.Data)) return null;

        const Microsoft.Win32.RegistryView nativeView = Microsoft.Win32.RegistryView.Registry64;
        var raw = registry.ReadBytes(hive, nativeView, location.ApprovedSubKey, item.Name);
        bool? enabled = raw switch
        {
            { Status: SourceStatus.Ok, Data.Length: >= 12 and <= 64 } => raw.Data[0] switch
            {
                0x02 or 0x06 => true, 0x03 => false, _ => null,
            },
            { Status: SourceStatus.NotAvailable } => MissingApproval(),
            _ => null,
        };
        bool? MissingApproval()
        {
            var names = registry.ValueNames(hive, nativeView, location.ApprovedSubKey);
            return names.Status == SourceStatus.NotAvailable
                || (names.Status == SourceStatus.Ok && !names.Data.Contains(item.Name, StringComparer.OrdinalIgnoreCase))
                ? true : null;
        }

        var owner = EvidenceRecord.PseudonymousOwnerKey(location.OwnerAccountKey, scope != RunScope.CurrentUser);
        var target = BuildTypedTarget(item with { CommandPath = command.Data, Enabled = enabled }, owner, true, SourceStatus.Ok);
        return (target, command.Data);
    }

    public static string RunHiveAndView(RunScope scope, string ownerKey) => scope switch
    {
        RunScope.CurrentUser => $"HKU\\{ownerKey}\\64",
        RunScope.Machine64 => "HKLM\\64",
        RunScope.Machine32 => "HKLM\\32",
        _ => throw new ArgumentOutOfRangeException(nameof(scope)),
    };

    internal static string? ExtractExecutableFileName(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var trimmed = command.Trim();
        string path;
        if (trimmed[0] == '"')
        {
            var end = trimmed.IndexOf('"', 1);
            path = end > 1 ? trimmed[1..end] : trimmed[1..];
        }
        else
        {
            var exeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx >= 0) path = trimmed[..(exeIdx + 4)];
            else
            {
                var space = trimmed.IndexOf(' ');
                path = space > 0 ? trimmed[..space] : trimmed;
            }
        }
        var name = path[(path.LastIndexOfAny(['\\', '/']) + 1)..].Trim();
        return name.Length is > 0 and <= 128 ? name.ToLowerInvariant() : null;
    }

    private static bool IsMachineSource(StartupSource source) =>
        source is StartupSource.RunKeyMachine or StartupSource.RunKey32 or StartupSource.StartupFolderMachine or StartupSource.ServiceAuto;

    private static EvidenceQuality MapSourceStatus(SourceStatus status, StartupSource src) => status switch
    {
        SourceStatus.Ok => EvidenceQuality.Reported,
        SourceStatus.AccessDenied => EvidenceQuality.Denied,
        SourceStatus.NotAvailable when src is StartupSource.ScheduledTaskLogon or StartupSource.ServiceAuto => EvidenceQuality.Unsupported,
        _ => EvidenceQuality.Unknown,
    };

    private static EvidenceQuality DetermineContextQuality(
        SourceStatus osStatus,
        SourceStatus bootPerfStatus,
        SourceStatus bootTypeStatus,
        SourceStatus sessionStatus,
        BootRecord? latestBoot)
    {
        if (osStatus == SourceStatus.AccessDenied || bootPerfStatus == SourceStatus.AccessDenied || sessionStatus == SourceStatus.AccessDenied)
            return EvidenceQuality.Denied;
        if (osStatus != SourceStatus.Ok || latestBoot is null || latestBoot.Type == BootType.Unknown || bootTypeStatus != SourceStatus.Ok || sessionStatus != SourceStatus.Ok)
            return EvidenceQuality.Unknown;
        return EvidenceQuality.Reported;
    }

    private static string? BuildContextReason(
        SourceStatus osStatus,
        SourceStatus bootPerfStatus,
        SourceStatus bootTypeStatus,
        SourceStatus sessionStatus,
        BootRecord? latestBoot)
    {
        var reasons = new List<string>();
        if (osStatus != SourceStatus.Ok) reasons.Add($"os={osStatus}");
        if (bootPerfStatus != SourceStatus.Ok) reasons.Add($"bootPerf={bootPerfStatus}");
        else if (latestBoot is null) reasons.Add("bootPerf=no-events");
        if (bootTypeStatus != SourceStatus.Ok) reasons.Add($"bootType={bootTypeStatus}");
        else if (latestBoot?.Type == BootType.Unknown) reasons.Add("bootType=Unknown");
        if (sessionStatus != SourceStatus.Ok) reasons.Add($"session={sessionStatus}");
        return reasons.Count == 0 ? null : string.Join("; ", reasons);
    }

    private static StartupDiscoverySnapshot CanceledSnapshot(
        string scanId,
        DateTimeOffset observedAt,
        DateTimeOffset expiresAt,
        TimeSpan duration,
        BootLogonIdentity? context = null,
        List<EvidenceRecord>? evidence = null,
        List<TypedStartupTarget>? targets = null,
        IReadOnlyDictionary<StartupSource, SourceStatus>? statuses = null)
    {
        var ctx = context ?? new BootLogonIdentity(null, null, BootType.Unknown, null, null, "UNKNOWN", false, null, null, null, null, null, EvidenceQuality.Unknown, "canceled");
        return new StartupDiscoverySnapshot(
            scanId,
            observedAt,
            expiresAt,
            duration,
            Canceled: true,
            ctx,
            targets ?? [],
            statuses ?? new Dictionary<StartupSource, SourceStatus>(),
            evidence ?? []);
    }
}
