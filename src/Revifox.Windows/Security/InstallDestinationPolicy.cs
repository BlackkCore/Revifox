using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Revifox.Core;

namespace Revifox.Windows.Security;

public sealed record InstallDrive(bool IsLocalFixed, string FileSystem, bool IsSubstituted);

/// <summary>The filesystem facts the policy needs, so it can be tested without touching real folders.</summary>
public interface IInstallPathProbe
{
    InstallDrive Drive(string root);
    bool FileExists(string path);
    bool DirectoryExists(string path);
    bool IsReparsePoint(string path);
    DirectorySecurity ReadSecurity(string directory);
    bool IsEmptyDirectory(string path);
}

/// <summary>
/// Where the elevated engine and the watcher may live: a folder on a local NTFS/ReFS drive that a standard user can neither
/// change nor swap out, including through a parent folder or a junction. Used by setup (wizard and silent), the app before it asks for elevation,
/// and the engine host. Returns null when the place is acceptable, otherwise one plain sentence for the person installing.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class InstallDestinationPolicy
{
    private const int GenericAll = 0x10000000;
    private const int GenericWrite = 0x40000000;
    private const FileSystemRights SwapOut = FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
    private const FileSystemRights Change = SwapOut | FileSystemRights.Delete | FileSystemRights.WriteData | FileSystemRights.AppendData
        | FileSystemRights.WriteExtendedAttributes | FileSystemRights.WriteAttributes;

    // SYSTEM, Administrators, TrustedInstaller; CREATOR OWNER and OWNER RIGHTS only ever stand for an owner, who must be one of those.
    private static readonly string[] Privileged = ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];
    private static readonly string[] Placeholders = ["S-1-3-0", "S-1-3-4"];

    /// <summary>The longest folder path accepted, leaving room under MAX_PATH for the files inside it.</summary>
    private const int MaxLength = 160;

    public static string? Check(string? path, IInstallPathProbe? probe = null) => Inspect(path, probe ?? new WindowsInstallPathProbe(), out _);

    public static string? CheckProtectedMachineData(string path) => Inspect(path, new WindowsInstallPathProbe(), out _, allowMachineData: true);

    /// <summary>As <see cref="Check"/>, and the folder must be new, empty or the one Revifox is already recorded in, so nothing planted there is ever loaded.</summary>
    public static string? CheckForSetup(string? path, string? previousInstallDir, IInstallPathProbe? probe = null)
    {
        probe ??= new WindowsInstallPathProbe();
        if (Inspect(path, probe, out var full) is { } reason) return reason;
        try
        {
            if (probe.DirectoryExists(full) && !probe.IsEmptyDirectory(full)
                && !string.Equals(full, previousInstallDir?.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return $"{full} already contains files. Choose a new or empty folder.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return $"{full} could not be inspected."; }
        return null;
    }

    private static string? Inspect(string? path, IInstallPathProbe probe, out string full, bool allowMachineData = false)
    {
        if (!TryNormalise(path, out full))
            return @"Choose a folder on a local drive by its full name, for example C:\Program Files\Revifox.";

        if (IsOrUnder(full, Environment.SpecialFolder.Windows) || !allowMachineData && IsOrUnder(full, Environment.SpecialFolder.CommonApplicationData)
            || Is(full, Environment.SpecialFolder.ProgramFiles) || Is(full, Environment.SpecialFolder.ProgramFilesX86))
            return $"{full} is a Windows or shared folder. Choose a folder of its own for Revifox.";

        var current = full;
        try
        {
            var root = full[..3];
            var drive = probe.Drive(root);
            if (!drive.IsLocalFixed || drive.IsSubstituted || drive.FileSystem is not ("NTFS" or "ReFS"))
                return $"{root} must be a local fixed drive formatted as NTFS or ReFS (not a network, removable or substituted drive).";

            var parts = full[3..].Split('\\');
            for (var i = -1; i < parts.Length; i++)
            {
                current = i < 0 ? root : Path.Combine([root, .. parts[..(i + 1)]]);
                if (probe.FileExists(current)) return $"{current} is a file, not a folder.";
                // Nothing below a missing folder exists; setup creates each missing one with locked permissions.
                if (!probe.DirectoryExists(current)) return null;
                if (i >= 0 && probe.IsReparsePoint(current)) return $"{current} is a link or junction to another place. Choose a real folder.";
                if (!OnlyAdminsCanAlter(probe.ReadSecurity(current), isTarget: i == parts.Length - 1, isRoot: i < 0))
                    return $"Standard users can change {current}. Choose a folder under Program Files, or one only administrators can change.";
            }
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return $"{current} could not be inspected.";
        }
    }

    private static bool OnlyAdminsCanAlter(DirectorySecurity security, bool isTarget, bool isRoot)
    {
        if (security.GetOwner(typeof(SecurityIdentifier)) is not { } owner || !Privileged.Contains(owner.Value)) return false;

        // The install folder itself must not take any change. A folder above it only matters if it lets someone remove or re-permission what is
        // below; a drive root itself cannot be deleted or renamed, so Delete on it grants nothing.
        var forbidden = isTarget ? Change : isRoot ? SwapOut : SwapOut | FileSystemRights.Delete;

        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            var sid = rule.IdentityReference.Value;
            if (rule.AccessControlType != AccessControlType.Allow || Privileged.Contains(sid) || Placeholders.Contains(sid)) continue;
            // Inherit-only entries do not apply to a folder above, but on the install folder they would apply to every file in it.
            if (!isTarget && (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;

            var rights = (int)rule.FileSystemRights;
            if ((rights & ((int)forbidden | GenericAll | (isTarget ? GenericWrite : 0))) != 0) return false;
        }
        return true;
    }

    /// <summary>"X:\a\b" only: no network or device paths, streams, relative or short (8.3) names, or names Windows would silently rewrite.</summary>
    private static bool TryNormalise(string? path, out string full)
    {
        full = "";
        if (string.IsNullOrWhiteSpace(path) || path.Any(char.IsControl)) return false;
        var trimmed = path.TrimEnd('\\');
        if (trimmed.Length is < 4 or > MaxLength || !char.IsAsciiLetter(trimmed[0]) || trimmed[1] != ':' || trimmed[2] != '\\') return false;
        foreach (var part in trimmed[3..].Split('\\'))
        {
            if (part.Length == 0 || part[^1] is '.' or ' ' || part.IndexOfAny(['<', '>', ':', '"', '/', '|', '?', '*']) >= 0 || ShortName().IsMatch(part))
                return false;
        }
        full = char.ToUpperInvariant(trimmed[0]) + trimmed[1..];
        return true;
    }

    private static bool Is(string full, Environment.SpecialFolder folder) =>
        string.Equals(full, Environment.GetFolderPath(folder), StringComparison.OrdinalIgnoreCase);

    private static bool IsOrUnder(string full, Environment.SpecialFolder folder) =>
        Is(full, folder) || AppPaths.IsPathUnderRoot(full, Environment.GetFolderPath(folder));

    [GeneratedRegex(@"~\d")]
    private static partial Regex ShortName();

    private sealed partial class WindowsInstallPathProbe : IInstallPathProbe
    {
        public InstallDrive Drive(string root)
        {
            var drive = new DriveInfo(root);
            var local = drive.DriveType == DriveType.Fixed;
            var buffer = new char[1024];
            // A SUBST letter is an alias for a folder that may sit anywhere, including a user's own.
            var length = QueryDosDevice(root[..2], buffer, (uint)buffer.Length);
            var substituted = length == 0 || new string(buffer).StartsWith(@"\??\", StringComparison.Ordinal);
            return new InstallDrive(local, local ? drive.DriveFormat : "", substituted);
        }

        public bool FileExists(string path) => File.Exists(path);
        public bool DirectoryExists(string path) => Directory.Exists(path);
        public bool IsReparsePoint(string path) => (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        public DirectorySecurity ReadSecurity(string directory) => new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        public bool IsEmptyDirectory(string path) => !Directory.EnumerateFileSystemEntries(path).Any();

        [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial uint QueryDosDevice(string deviceName, [Out] char[] targetPath, uint max);
    }
}
