using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Revifox.Windows.Security;

namespace Revifox.Security.Tests;

/// <summary>The data-folder guard that the V1 journal location relies on. Restored from the 1.0.0 suite (the old AdminDataDirectory wrapper is gone), run on temp folders only.</summary>
public sealed class DirectoryAclGuardTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "revifox-acl-" + Guid.NewGuid().ToString("N"));
    public DirectoryAclGuardTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try
        {
            foreach (var d in Directory.EnumerateDirectories(_root, "*", SearchOption.AllDirectories))
                if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) Directory.Delete(d, false);
            Directory.Delete(_root, true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static bool TryCreateJunction(string link, string target)
    {
        using var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
            { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true });
        p?.WaitForExit(5000);
        return p is { ExitCode: 0 } && Directory.Exists(link);
    }

    private static DirectorySecurity With(AclProfile profile, WellKnownSidType sid, FileSystemRights rights)
    {
        var s = DirectoryAclGuard.CreateDirectorySecurity(profile);
        s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), rights, AccessControlType.Allow));
        return s;
    }

    [Fact]
    public void The_audit_accepts_each_profile_as_created_and_rejects_a_leaked_user_entry()
    {
        foreach (var profile in new[] { AclProfile.AdminOnlyEngine, AclProfile.ExportReadOnly, AclProfile.MeasurementsShared, AclProfile.InstallDirectory })
            Assert.True(DirectoryAclGuard.AuditDirectorySecurity(DirectoryAclGuard.CreateDirectorySecurity(profile), profile).IsCompliant, profile.ToString());

        Assert.False(DirectoryAclGuard.AuditDirectorySecurity(With(AclProfile.AdminOnlyEngine, WellKnownSidType.BuiltinUsersSid, FileSystemRights.ReadAndExecute), AclProfile.AdminOnlyEngine).IsCompliant);
        Assert.False(DirectoryAclGuard.AuditDirectorySecurity(DirectoryAclGuard.CreateDirectorySecurity(AclProfile.MeasurementsShared), AclProfile.ExportReadOnly).IsCompliant);
        Assert.False(DirectoryAclGuard.AuditDirectorySecurity(With(AclProfile.MeasurementsShared, WellKnownSidType.BuiltinUsersSid, FileSystemRights.Write), AclProfile.MeasurementsShared).IsCompliant);
        Assert.False(DirectoryAclGuard.AuditDirectorySecurity(With(AclProfile.InstallDirectory, WellKnownSidType.AuthenticatedUserSid, FileSystemRights.Modify), AclProfile.InstallDirectory).IsCompliant);
    }

    [Fact]
    public void A_path_reached_through_a_junction_is_refused()
    {
        var real = Path.Combine(_root, "real");
        var link = Path.Combine(_root, "link");
        Directory.CreateDirectory(real);
        Assert.True(TryCreateJunction(link, real));

        Assert.False(DirectoryAclGuard.VerifyNoReparsePointsInPath(link).IsCompliant);
        Assert.NotNull(DirectoryAclGuard.RequireAdminDirectory(Path.Combine(link, "sub"), AclProfile.AdminOnlyEngine));
        Assert.False(Directory.Exists(Path.Combine(real, "sub")));
    }

    [Fact]
    public void A_folder_another_account_owns_is_refused_by_require_and_kept_aside_by_secure()
    {
        var folder = Path.Combine(_root, "planted");
        Directory.CreateDirectory(folder);
        var mine = new DirectorySecurity();
        mine.SetOwner(WindowsIdentity.GetCurrent().User!);   // explicit: an elevated run would otherwise own it as Administrators
        new DirectoryInfo(folder).SetAccessControl(mine);
        File.WriteAllText(Path.Combine(folder, "revifox-v1.db"), "history");

        Assert.Contains("belongs to another account", DirectoryAclGuard.RequireAdminDirectory(folder, AclProfile.AdminOnlyEngine));

        // Creating the replacement owned by Administrators needs elevation; a standard-user run stops there. Either way the old folder must survive, renamed.
        try { DirectoryAclGuard.SecureAdminDirectory(folder, AclProfile.AdminOnlyEngine, out _); }
        catch (IOException) { }
        var aside = Assert.Single(Directory.GetDirectories(_root, "planted.untrusted-*"));
        Assert.Equal("history", File.ReadAllText(Path.Combine(aside, "revifox-v1.db")));
    }
}
