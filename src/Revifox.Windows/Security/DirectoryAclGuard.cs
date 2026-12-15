using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Revifox.Core;

namespace Revifox.Windows.Security;

/// <summary>Security ACL profiles enforced and verified across Revifox directories.</summary>
public enum AclProfile
{
    /// <summary>Admin-only engine state (<c>%ProgramData%\Revifox\engine</c>): SYSTEM + Administrators FullControl only. No standard-user read or write.</summary>
    AdminOnlyEngine,

    /// <summary>Shared measurements directory (<c>%ProgramData%\Revifox\measurements</c>): SYSTEM + Administrators FullControl, LOCAL SERVICE Modify, Built-in Users ReadAndExecute only.</summary>
    MeasurementsShared,

    /// <summary>The data root (<c>%ProgramData%\Revifox</c>) and the engine export directory under it: SYSTEM + Administrators FullControl, Built-in Users ReadAndExecute only.</summary>
    ExportReadOnly,

    /// <summary>Installed program directory (<c>%ProgramFiles%\Revifox</c>): SYSTEM + Administrators (and TrustedInstaller) may write; Users/Authenticated Users ReadAndExecute only.</summary>
    InstallDirectory,
}

public sealed record AclVerificationResult(bool IsCompliant, IReadOnlyList<string> Violations)
{
    public static AclVerificationResult Compliant { get; } = new(true, []);
}

/// <summary>
/// Builds and audits Windows NTFS directory ACLs and reparse-point safety.
/// </summary>
[SupportedOSPlatform("windows")]
public static class DirectoryAclGuard
{
    private const FileSystemRights WriteOrControlMask =
        FileSystemRights.WriteData
        | FileSystemRights.AppendData
        | FileSystemRights.WriteExtendedAttributes
        | FileSystemRights.WriteAttributes
        | FileSystemRights.Delete
        | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.ChangePermissions
        | FileSystemRights.TakeOwnership;

    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier LocalServiceSid = new(WellKnownSidType.LocalServiceSid, null);
    private static readonly SecurityIdentifier UsersSid = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier AuthenticatedUsersSid = new(WellKnownSidType.AuthenticatedUserSid, null);
    private static readonly SecurityIdentifier WorldSid = new(WellKnownSidType.WorldSid, null);
    private static readonly SecurityIdentifier TrustedInstallerSid = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    /// <summary>Returns true when the current process token is LOCAL SERVICE or Local SYSTEM.</summary>
    public static bool IsCurrentProcessServiceAccount()
    {
        using var id = WindowsIdentity.GetCurrent();
        var user = id.User;
        return user is not null && (user.Equals(LocalServiceSid) || user.Equals(SystemSid));
    }

    /// <summary>Returns true when the current process holds Built-in Administrators privilege.</summary>
    public static bool IsCurrentProcessAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Creates a protected (non-inheriting) <see cref="DirectorySecurity"/> matching <paramref name="profile"/>.</summary>
    public static DirectorySecurity CreateDirectorySecurity(AclProfile profile)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

        switch (profile)
        {
            case AclProfile.AdminOnlyEngine:
                // SYSTEM + Administrators only.
                break;

            case AclProfile.MeasurementsShared:
                security.AddAccessRule(new FileSystemAccessRule(LocalServiceSid, FileSystemRights.Modify | FileSystemRights.Synchronize, inherit, PropagationFlags.None, AccessControlType.Allow));
                security.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize, inherit, PropagationFlags.None, AccessControlType.Allow));
                break;

            case AclProfile.ExportReadOnly:
            case AclProfile.InstallDirectory:
                security.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize, inherit, PropagationFlags.None, AccessControlType.Allow));
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(profile), "Unknown ACL profile.");
        }

        return security;
    }

    /// <summary>Verifies that neither <paramref name="path"/> nor any existing ancestor directory is a reparse point (junction/symlink).</summary>
    public static AclVerificationResult VerifyNoReparsePointsInPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return new AclVerificationResult(false, ["Path is empty."]);

        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new AclVerificationResult(false, ["Path is malformed."]);
        }

        var violations = new List<string>();
        var current = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var root = Path.GetPathRoot(full)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) ?? "";

        while (!string.IsNullOrEmpty(current) && !string.Equals(current, root, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                if (File.Exists(current) || Directory.Exists(current))
                {
                    var attrs = File.GetAttributes(current);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                        violations.Add($"Reparse point detected in path segment '{Path.GetFileName(current)}'.");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                violations.Add($"Could not inspect attributes for path segment '{Path.GetFileName(current)}'.");
                break;
            }

            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                break;
            current = parent;
        }

        return violations.Count == 0 ? AclVerificationResult.Compliant : new AclVerificationResult(false, violations);
    }

    /// <summary>True when SYSTEM, Administrators or TrustedInstaller own the directory: anyone else who owns it can rewrite its permissions.</summary>
    public static bool IsOwnedByAdministrators(string path)
    {
        try
        {
            return new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner
                && (owner.Equals(SystemSid) || owner.Equals(AdminsSid) || owner.Equals(TrustedInstallerSid));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PrivilegeNotHeldException) { return false; }
    }

    /// <summary>Same test for a file: only SYSTEM, Administrators or TrustedInstaller may own it.</summary>
    public static bool IsFileOwnedByAdministrators(string path)
    {
        try
        {
            return new FileInfo(path).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner
                && (owner.Equals(SystemSid) || owner.Equals(AdminsSid) || owner.Equals(TrustedInstallerSid));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PrivilegeNotHeldException) { return false; }
    }

    /// <summary>
    /// Creates a missing directory already locked and owned by Administrators, then checks it. Returns null when it is safe, otherwise why not.
    /// Any user can create folders under ProgramData, so one another account owns is refused: ownership is never taken over, because handles
    /// opened earlier keep their access.
    /// </summary>
    public static string? RequireAdminDirectory(string path, AclProfile profile)
    {
        if (!VerifyNoReparsePointsInPath(path).IsCompliant) return $"{path} is reached through a link or junction.";
        if (!Directory.Exists(path))
        {
            var security = CreateDirectorySecurity(profile);
            security.SetOwner(AdminsSid);
            new DirectoryInfo(path).Create(security);
        }
        if (!IsOwnedByAdministrators(path)) return $"{path} belongs to another account. An administrator must delete or rename it first.";
        var audit = VerifyDirectorySecurity(path, profile);
        return audit.IsCompliant ? null : $"{path} has unsafe permissions: {string.Join("; ", audit.Violations)}";
    }

    /// <summary>
    /// For an elevated app that finds the folder already there: a folder administrators own is locked to <paramref name="profile"/> again (earlier releases left it writable by users);
    /// a folder another account owns is renamed to <c>*.untrusted-yyyyMMddHHmmss</c> (kept, never deleted) and replaced by a fresh locked one. Returns null when the folder is now safe, otherwise why not.
    /// </summary>
    public static string? SecureAdminDirectory(string path, AclProfile profile, out string? movedAside)
    {
        movedAside = null;
        if (!VerifyNoReparsePointsInPath(path).IsCompliant) return $"{path} is reached through a link or junction.";
        if (Directory.Exists(path) && !IsOwnedByAdministrators(path))
        {
            var aside = $"{path.TrimEnd(Path.DirectorySeparatorChar)}.untrusted-{DateTime.UtcNow:yyyyMMddHHmmss}";
            try { Directory.Move(path, aside); movedAside = aside; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return $"{path} belongs to another account and could not be moved aside: {ex.Message}"; }
        }
        if (Directory.Exists(path))
            new DirectoryInfo(path).SetAccessControl(CreateDirectorySecurity(profile));
        return RequireAdminDirectory(path, profile);
    }

    /// <summary>
    /// Setup, as SYSTEM: the data root first, so no user can add to it afterwards, then its three folders. A folder administrators already own
    /// is locked again (earlier releases left the root writable by users); any other keeps its owner (entries it inherits can change with the root's) and refuses the install.
    /// </summary>
    public static string? ProvisionDataRoot(string root)
    {
        return Provision(root, AclProfile.ExportReadOnly)
            ?? Provision(Path.Combine(root, AppPaths.EngineSubfolder), AclProfile.AdminOnlyEngine)
            ?? Provision(Path.Combine(root, AppPaths.MeasurementsSubfolder), AclProfile.MeasurementsShared)
            ?? Provision(Path.Combine(root, AppPaths.ExportSubfolder), AclProfile.ExportReadOnly);

        static string? Provision(string path, AclProfile profile)
        {
            if (VerifyNoReparsePointsInPath(path).IsCompliant && Directory.Exists(path) && IsOwnedByAdministrators(path))
                new DirectoryInfo(path).SetAccessControl(CreateDirectorySecurity(profile));
            return RequireAdminDirectory(path, profile);
        }
    }

    /// <summary>Audits an existing directory's DACL (plus reparse-point safety) against <paramref name="profile"/>.</summary>
    public static AclVerificationResult VerifyDirectorySecurity(string path, AclProfile profile)
    {
        var reparse = VerifyNoReparsePointsInPath(path);
        if (!reparse.IsCompliant) return reparse;

        if (!Directory.Exists(path))
            return new AclVerificationResult(false, ["Directory does not exist."]);

        DirectorySecurity security;
        try
        {
            security = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PrivilegeNotHeldException)
        {
            return new AclVerificationResult(false, ["Unable to read directory security descriptor."]);
        }

        return AuditDirectorySecurity(security, profile);
    }

    /// <summary>Pure audit of a <see cref="DirectorySecurity"/> descriptor against <paramref name="profile"/> (testable without admin privileges).</summary>
    public static AclVerificationResult AuditDirectorySecurity(DirectorySecurity security, AclProfile profile)
    {
        ArgumentNullException.ThrowIfNull(security);
        var violations = new List<string>();

        if (profile != AclProfile.InstallDirectory && !security.AreAccessRulesProtected)
            violations.Add("DACL inheritance is enabled; privileged data directories must use a protected DACL.");

        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .OfType<FileSystemAccessRule>()
            .ToList();

        var hasSystemFull = false;
        var hasAdminsFull = false;

        foreach (var rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            if (rule.IdentityReference is not SecurityIdentifier sid)
            {
                violations.Add("Non-SID identity reference found in DACL.");
                continue;
            }

            if (sid.Equals(SystemSid) && rule.FileSystemRights.HasFlag(FileSystemRights.FullControl))
            {
                hasSystemFull = true;
                continue;
            }
            if (sid.Equals(AdminsSid) && rule.FileSystemRights.HasFlag(FileSystemRights.FullControl))
            {
                hasAdminsFull = true;
                continue;
            }

            var grantsWrite = (rule.FileSystemRights & WriteOrControlMask) != 0;

            switch (profile)
            {
                case AclProfile.AdminOnlyEngine:
                    violations.Add($"Unexpected Allow ACE for principal '{sid.Value}' on admin-only engine directory.");
                    break;

                case AclProfile.MeasurementsShared:
                    if (sid.Equals(LocalServiceSid))
                    {
                        if (rule.FileSystemRights.HasFlag(FileSystemRights.ChangePermissions)
                            || rule.FileSystemRights.HasFlag(FileSystemRights.TakeOwnership))
                            violations.Add("LOCAL SERVICE must not hold ChangePermissions or TakeOwnership on measurements directory.");
                    }
                    else if (sid.Equals(UsersSid) || sid.Equals(AuthenticatedUsersSid))
                    {
                        if (grantsWrite)
                            violations.Add($"Standard user principal '{sid.Value}' has write/control rights on measurements directory.");
                    }
                    else
                    {
                        violations.Add($"Unexpected Allow ACE for principal '{sid.Value}' on measurements directory.");
                    }
                    break;

                case AclProfile.ExportReadOnly:
                    if (!sid.Equals(UsersSid) || grantsWrite)
                        violations.Add($"Principal '{sid.Value}' may not hold these rights on a read-only data directory.");
                    break;

                case AclProfile.InstallDirectory:
                    if (sid.Equals(TrustedInstallerSid))
                    {
                        // TrustedInstaller is expected under Program Files.
                        continue;
                    }
                    if (grantsWrite)
                        violations.Add($"Non-privileged principal '{sid.Value}' has write/control rights on install directory.");
                    else if (sid.Equals(WorldSid))
                        violations.Add("Everyone (World) ACE should not be present on install directory.");
                    break;
            }
        }

        if (!hasSystemFull)
            violations.Add("SYSTEM FullControl ACE is missing.");
        if (!hasAdminsFull)
            violations.Add("Built-in Administrators FullControl ACE is missing.");

        return violations.Count == 0 ? AclVerificationResult.Compliant : new AclVerificationResult(false, violations);
    }
}
