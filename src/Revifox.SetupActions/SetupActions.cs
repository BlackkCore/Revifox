using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Revifox.Core;
using Revifox.Windows.Security;

namespace Revifox.SetupActions;

/// <summary>
/// Windows Installer custom actions (installer/wix/Revifox.wxs). No exception may leave an export: it would take msiexec's custom action host with it.
/// </summary>
[SupportedOSPlatform("windows")]
internal static partial class SetupActions
{
    private const uint Success = 0;
    private const uint InstallFailure = 1603;
    private const uint MoreData = 234;
    private const uint ErrorMessage = 0x01000000;

    /// <summary>Wizard: records why the chosen folder is refused (empty when it is fine). Never fails the wizard itself.</summary>
    [UnmanagedCallersOnly(EntryPoint = "CheckDestination")]
    private static uint CheckDestination(uint install)
    {
        try { MsiSetProperty(install, "REVIFOX_DESTINATION_ERROR", Problem(install)); }
        catch (Exception e) { MsiSetProperty(install, "REVIFOX_DESTINATION_ERROR", "The folder could not be checked: " + e.Message); }
        return Success;
    }

    /// <summary>Execute sequence, silent installs included: an unsafe folder stops the install before anything changes.</summary>
    [UnmanagedCallersOnly(EntryPoint = "RequireSafeDestination")]
    private static uint RequireSafeDestination(uint install)
    {
        try { return Problem(install) is { } reason ? Refuse(install, reason) : Success; }
        catch (Exception e) { return Refuse(install, "The install folder could not be checked: " + e.Message); }
    }

    /// <summary>A pre-release and its stable release share one MSI ProductVersion, so an older one is refused here by SemVer precedence.</summary>
    [UnmanagedCallersOnly(EntryPoint = "RefuseSemVerDowngrade")]
    private static uint RefuseSemVerDowngrade(uint install)
    {
        try
        {
            // RevifoxSemVer is a private (mixed-case) property: only the package sets it. No recorded version = an install older than this rule.
            if (!SemanticVersion.TryParse(Property(install, "RevifoxSemVer"), out var offered)) return Refuse(install, "This package has no readable version.");
            return SemanticVersion.TryParse(Property(install, "PREVSEMVER"), out var installed) && offered!.CompareTo(installed) < 0
                ? Refuse(install, $"Revifox {installed} is already installed. Downgrades are refused for security.")
                : Success;
        }
        catch (Exception e) { return Refuse(install, "The installed version could not be checked: " + e.Message); }
    }

    /// <summary>
    /// Deferred, as SYSTEM, before any file exists: creates each missing folder already locked, then checks again. A folder someone else creates in
    /// the meantime is owned by them, so the second check refuses it; ownership is never taken over, because handles opened earlier keep their access.
    /// CustomActionData is "INSTALLFOLDER|recorded previous folder".
    /// </summary>
    [UnmanagedCallersOnly(EntryPoint = "SecureDestination")]
    private static uint SecureDestination(uint install)
    {
        try
        {
            var data = Property(install, "CustomActionData").Split('|');
            if (data.Length != 2) return Refuse(install, "The install folder was not passed to setup.");
            var (folder, previous) = (data[0].TrimEnd('\\'), data[1]);

            if (InstallDestinationPolicy.CheckForSetup(folder, previous) is { } before) return Refuse(install, before);
            var missing = new Stack<string>();
            for (var path = folder; path is not null && !Directory.Exists(path); path = Path.GetDirectoryName(path)) missing.Push(path);
            var locked = DirectoryAclGuard.CreateDirectorySecurity(AclProfile.InstallDirectory);
            while (missing.TryPop(out var path)) new DirectoryInfo(path).Create(locked);
            if (InstallDestinationPolicy.CheckForSetup(folder, previous) is { } after) return Refuse(install, after);
            // Before Windows Installer writes into ProgramData, where any user may have made the folder first.
            return DirectoryAclGuard.ProvisionDataRoot(AppPaths.DefaultProgramDataRoot) is { } unsafeData ? Refuse(install, unsafeData) : Success;
        }
        catch (Exception e) { return Refuse(install, "The install folder could not be prepared: " + e.Message); }
    }

    private static string? Problem(uint install) =>
        InstallDestinationPolicy.CheckForSetup(Property(install, "INSTALLFOLDER"), Property(install, "PREVINSTALLDIR"));

    private static uint Refuse(uint install, string reason)
    {
        var record = MsiCreateRecord(0);
        MsiRecordSetString(record, 0, "Revifox setup: " + reason);
        MsiProcessMessage(install, ErrorMessage, record);
        MsiCloseHandle(record);
        return InstallFailure;
    }

    private static unsafe string Property(uint install, string name)
    {
        var buffer = new char[512];
        var length = (uint)buffer.Length;
        uint result;
        fixed (char* p = buffer) result = MsiGetProperty(install, name, p, &length);
        if (result == MoreData)
        {
            buffer = new char[++length];
            fixed (char* p = buffer) result = MsiGetProperty(install, name, p, &length);
        }
        return result == Success ? new string(buffer, 0, (int)length) : throw new InvalidOperationException($"MsiGetProperty({name}) failed: {result}.");
    }

    [LibraryImport("msi.dll", EntryPoint = "MsiGetPropertyW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial uint MsiGetProperty(uint install, string name, char* value, uint* length);

    [LibraryImport("msi.dll", EntryPoint = "MsiSetPropertyW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiSetProperty(uint install, string name, string? value);

    [LibraryImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiCreateRecord(uint fields);

    [LibraryImport("msi.dll", EntryPoint = "MsiRecordSetStringW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiRecordSetString(uint record, uint field, string value);

    [LibraryImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int MsiProcessMessage(uint install, uint messageType, uint record);

    [LibraryImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiCloseHandle(uint handle);
}
