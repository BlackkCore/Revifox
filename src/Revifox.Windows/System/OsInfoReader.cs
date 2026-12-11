using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows;

/// <summary>
/// OS facts from the registry. The build number is required (missing/unparseable → NotAvailable); every other value degrades to a default.
/// Any denied key makes the whole result AccessDenied. Fast Startup needs both switches (gate finding G1); an absent switch value counts as off.
/// </summary>
public static class OsInfoReader
{
    private const RegistryHive H = RegistryHive.LocalMachine;
    private const RegistryView V = RegistryView.Registry64;
    private const string CurrentVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string SessionPower = @"SYSTEM\CurrentControlSet\Control\Session Manager\Power";
    private const string ControlPower = @"SYSTEM\CurrentControlSet\Control\Power";

    public static ReaderResult<OsInfo> Read(IRegistryReader registry) => Read(registry, static () => Environment.TickCount64 / 1000);

    public static ReaderResult<OsInfo> Read(IRegistryReader registry, Func<long> uptimeSeconds)
    {
        var build = registry.ReadString(H, V, CurrentVersion, "CurrentBuildNumber");
        var ubr = registry.ReadNumber(H, V, CurrentVersion, "UBR");
        var display = registry.ReadString(H, V, CurrentVersion, "DisplayVersion");
        var release = registry.ReadString(H, V, CurrentVersion, "ReleaseId");
        var edition = registry.ReadString(H, V, CurrentVersion, "EditionID");
        var hiberboot = registry.ReadNumber(H, V, SessionPower, "HiberbootEnabled");
        var hibernate = registry.ReadNumber(H, V, ControlPower, "HibernateEnabled");

        if (new[] { build.Status, ubr.Status, display.Status, edition.Status, hiberboot.Status, hibernate.Status }.Contains(SourceStatus.AccessDenied))
            return ReaderResult<OsInfo>.Denied();
        if (!int.TryParse(build.Data, NumberStyles.None, CultureInfo.InvariantCulture, out var buildNumber))
            return ReaderResult<OsInfo>.NotAvailable();

        return ReaderResult<OsInfo>.Ok(new OsInfo(
            buildNumber,
            (int)(ubr.Data ?? 0),
            display.Data ?? release.Data ?? "",
            edition.Data ?? "", // never ProductName: it still says "Windows 10" on newer builds
            RuntimeInformation.OSArchitecture.ToString(),
            uptimeSeconds(),
            hiberboot.Data is > 0,
            hibernate.Data is > 0));
    }
}
