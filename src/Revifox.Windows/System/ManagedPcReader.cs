using System.Runtime.InteropServices;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>Gathers raw managed-PC facts (read-only); <see cref="ManagedPcClassifier"/> turns them into an assessment.</summary>
public static class ManagedPcReader
{
    private const RegistryHive Hive = RegistryHive.LocalMachine;
    private const RegistryView View = RegistryView.Registry64;
    private const string EnrollmentsKey = @"SOFTWARE\Microsoft\Enrollments";
    private const string TcpipKey = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    private const string CloudDomainJoinKey = @"SYSTEM\CurrentControlSet\Control\CloudDomainJoin";

    // Probe (dev PC, 2026-11-29): Windows keeps ~29 GUID entries WITHOUT a ProviderID (types 1/2/10/11/18/29/32, state 1,
    // values only EnrollmentState/EnrollmentType/Altitude|Precedence) plus a ValidNodePaths key; none is an MDM enrollment.
    // Rule (allowlist, fail-safe): an entry without a ProviderID is skipped ONLY if every value name is one observed on those built-ins
    // (EnrollmentState, EnrollmentType, Altitude, Precedence; ValidNodePaths holds only NodePath<N> values). Any other value name keeps
    // the entry, and the classifier turns it into PossiblyManaged.
    // shortcut: calibrated on ONE PC (unmanaged, Windows 11 26H2); must be re-validated on a managed PC in M8 (roadmap §6 M8, release-gate item 5).
    private static readonly string[] BuiltInValueNames = ["EnrollmentState", "EnrollmentType", "Altitude", "Precedence"];

    private static bool IsBuiltInValueName(string n) =>
        BuiltInValueNames.Contains(n, StringComparer.OrdinalIgnoreCase)
        || (n.StartsWith("NodePath", StringComparison.OrdinalIgnoreCase) && n.Length > 8 && n[8..].All(char.IsAsciiDigit));

    /// <summary>The live read, with both of Windows' own checks. App, engine and command line all use these.</summary>
    public static ReaderResult<ManagementFacts> ReadThisPc(IRegistryReader? registry = null) =>
        Read(registry ?? new WindowsRegistryReader(), NetDomainJoined, RegisteredWithManagement);

    /// <param name="mdmRegistrationApi">Windows' registration check (use <see cref="RegisteredWithManagement"/>); a failure leaves the PC not unmanaged.</param>
    /// <param name="domainJoinApi">Optional authoritative domain-join check (use <see cref="NetDomainJoined"/>); when it is Ok it wins,
    /// otherwise the registry fallback (primary DNS suffix) is used. The fallback can over-report a manually set DNS suffix as joined (fail-safe direction).</param>
    /// <returns>Status is Ok only if every fact was read; Data is always populated and each fact carries its own status.</returns>
    public static ReaderResult<ManagementFacts> Read(IRegistryReader registry, Func<ReaderResult<bool>>? domainJoinApi = null, Func<ReaderResult<bool>>? mdmRegistrationApi = null)
    {
        var api = domainJoinApi?.Invoke();
        var facts = new ManagementFacts(
            api is { Status: SourceStatus.Ok } ? api : DomainFromRegistry(registry),
            // shortcut: Azure AD join = any JoinInfo subkey; enterprise join = any TenantInfo subkey. Unverified on a joined PC (none available); both only ever escalate toward Managed.
            SubKeysExist(registry, CloudDomainJoinKey + @"\JoinInfo"),
            SubKeysExist(registry, CloudDomainJoinKey + @"\TenantInfo"),
            Enrollments(registry),
            mdmRegistrationApi?.Invoke());

        ReaderResult<bool>[] all = [facts.DomainJoined, facts.AzureAdJoined, facts.EnterpriseJoined];
        var statuses = all.Select(f => f.Status).Append(facts.Enrollments.Status).Append(facts.MdmRegistered?.Status ?? SourceStatus.Ok).ToList();
        var worst = statuses.Contains(SourceStatus.AccessDenied) ? SourceStatus.AccessDenied
            : statuses.Any(s => s != SourceStatus.Ok) ? SourceStatus.NotAvailable : SourceStatus.Ok;
        return new(worst, facts);
    }

    private static ReaderResult<bool> SubKeysExist(IRegistryReader registry, string key)
    {
        var r = registry.SubKeyNames(Hive, View, key);
        return r.Status switch
        {
            SourceStatus.Ok => ReaderResult<bool>.Ok(r.Data.Count > 0),
            SourceStatus.NotAvailable => ReaderResult<bool>.Ok(false), // key absent = not joined (as on the dev PC)
            _ => new(r.Status, false),
        };
    }

    private static ReaderResult<bool> DomainFromRegistry(IRegistryReader registry)
    {
        var domain = registry.ReadString(Hive, View, TcpipKey, "Domain");
        var nv = registry.ReadString(Hive, View, TcpipKey, "NV Domain");
        if (domain.Data is { Length: > 0 } || nv.Data is { Length: > 0 }) return ReaderResult<bool>.Ok(true);
        if (domain.Status == SourceStatus.AccessDenied || nv.Status == SourceStatus.AccessDenied) return ReaderResult<bool>.Denied();
        return domain.Status == SourceStatus.Ok ? ReaderResult<bool>.Ok(false) : ReaderResult<bool>.NotAvailable();
    }

    private static ReaderResult<IReadOnlyList<MdmEnrollment>> Enrollments(IRegistryReader registry)
    {
        var ids = registry.SubKeyNames(Hive, View, EnrollmentsKey);
        if (ids.Status != SourceStatus.Ok) return new(ids.Status, []);

        var list = new List<MdmEnrollment>();
        foreach (var id in ids.Data)
        {
            var key = $@"{EnrollmentsKey}\{id}";
            var names = registry.ValueNames(Hive, View, key);
            if (names.Status == SourceStatus.AccessDenied) return ReaderResult<IReadOnlyList<MdmEnrollment>>.Denied([]); // never skip what we could not read
            if (names.Status != SourceStatus.Ok) continue; // key vanished between listing and reading

            var hasProvider = names.Data.Contains("ProviderID", StringComparer.OrdinalIgnoreCase);
            if (!hasProvider && names.Data.All(IsBuiltInValueName)) continue;

            list.Add(new MdmEnrollment(
                registry.ReadString(Hive, View, key, "ProviderID").Data,
                registry.ReadNumber(Hive, View, key, "EnrollmentType").Data,
                registry.ReadNumber(Hive, View, key, "EnrollmentState").Data));
        }
        return ReaderResult<IReadOnlyList<MdmEnrollment>>.Ok(list);
    }

    /// <summary>Authoritative domain-join check via netapi32 <c>NetGetJoinInformation</c> (read-only). Any failure is NotAvailable.</summary>
    public static ReaderResult<bool> NetDomainJoined()
    {
        try
        {
            if (NetGetJoinInformation(IntPtr.Zero, out var buffer, out var status) != 0) return ReaderResult<bool>.NotAvailable();
            try { return MapJoinStatus(status); }
            finally { if (buffer != IntPtr.Zero) NetApiBufferFree(buffer); }
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException)
        {
            return ReaderResult<bool>.NotAvailable();
        }
    }

    /// <summary>Whether this device is registered with a management (MDM) service: mdmregistration.dll <c>IsDeviceRegisteredWithManagement</c> (read-only). Any failure is NotAvailable.</summary>
    public static ReaderResult<bool> RegisteredWithManagement()
    {
        try
        {
            // A null buffer asks only for the yes/no, so the registered user's name is never read.
            var result = IsDeviceRegisteredWithManagement(out var registered, 0, IntPtr.Zero);
            return MapRegistrationResult(result, registered);
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException)
        {
            return ReaderResult<bool>.NotAvailable();
        }
    }

    public static ReaderResult<bool> MapRegistrationResult(int result, int registered) =>
        result == 0 ? ReaderResult<bool>.Ok(registered != 0) : ReaderResult<bool>.NotAvailable();

    /// <summary>NETSETUP_JOIN_STATUS: 1 unjoined and 2 workgroup are Ok(false), 3 domain is Ok(true); 0 (unknown) or anything else is NotAvailable so the registry fallback applies.</summary>
    public static ReaderResult<bool> MapJoinStatus(int status) => status switch
    {
        1 or 2 => ReaderResult<bool>.Ok(false),
        3 => ReaderResult<bool>.Ok(true),
        _ => ReaderResult<bool>.NotAvailable(),
    };

    // Plain DllImport (no string parameters, so fully blittable): LibraryImport would need AllowUnsafeBlocks, which this project forbids.
#pragma warning disable SYSLIB1054
    [DllImport("netapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NetGetJoinInformation(IntPtr server, out IntPtr nameBuffer, out int joinStatus);

    [DllImport("netapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NetApiBufferFree(IntPtr buffer);

    [DllImport("mdmregistration.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int IsDeviceRegisteredWithManagement(out int isRegistered, int cchUpn, IntPtr upn);
#pragma warning restore SYSLIB1054
}
