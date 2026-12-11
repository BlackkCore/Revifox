using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Revifox.Windows.Security;

namespace Revifox.Updater;

[SupportedOSPlatform("windows")]
internal sealed class NativeInstallStorage(bool enforceAcl)
{
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    public void DirectoryAt(string path, AclProfile profile)
    {
        if (enforceAcl)
        {
            if (DirectoryAclGuard.RequireAdminDirectory(path, profile) is { } problem)
                throw new UnauthorizedAccessException(problem);
        }
        else
        {
            RequireLinkFreePath(path);
            Directory.CreateDirectory(path);
        }
    }

    public static void RequireLinkFreePath(string path)
    {
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(path).IsCompliant)
            throw new UnauthorizedAccessException("Native installation path contains an unsafe link.");
    }

    public FileStream Create(string path, bool readableByUsers = false)
    {
        if (!enforceAcl) return new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        var access = new FileSecurity();
        access.SetOwner(Administrators);
        access.SetAccessRuleProtection(true, false);
        access.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, AccessControlType.Allow));
        access.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl, AccessControlType.Allow));
        if (readableByUsers)
            access.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
        return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, access);
    }

    public FileStream Read(string path, long maximum, bool readableByUsers = false)
    {
        RequireLinkFreePath(path);
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            CheckFile(stream, readableByUsers);
            if (stream.Length > maximum) throw new InvalidDataException("Native installation input exceeds the size limit.");
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private void CheckFile(FileStream stream, bool readableByUsers)
    {
        if (!PreMainActivationGuard.TryGetFileIdentity(stream.SafeFileHandle, out var identity, out _)
            || identity.IsReparsePoint || !identity.HasSingleHardLink)
            throw new UnauthorizedAccessException("Native installation file is a link or lacks a verifiable regular file identity.");
        if (!enforceAcl) return;
        var security = stream.GetAccessControl();
        if (!Administrators.Equals(security.GetOwner(typeof(SecurityIdentifier))) && !System.Equals(security.GetOwner(typeof(SecurityIdentifier))))
            throw new UnauthorizedAccessException("Native installation file ownership is unsafe.");
        const FileSystemRights read = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = rule.IdentityReference;
            if (rule.AccessControlType == AccessControlType.Allow && !Administrators.Equals(sid) && !System.Equals(sid)
                && !(readableByUsers && Users.Equals(sid) && (rule.FileSystemRights & ~read) == 0))
                throw new UnauthorizedAccessException("Native installation file ACL is unsafe.");
        }
    }

    public byte[] ReadBytes(string path, int maximum, bool readableByUsers = false)
    {
        using var stream = Read(path, maximum, readableByUsers);
        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }

    public FileStream AcquireWriter(string path, bool readableByUsers = false)
    {
        RequireLinkFreePath(path);
        if (!File.Exists(path)) return Create(path, readableByUsers);
        var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        try { CheckFile(stream, readableByUsers); return stream; }
        catch { stream.Dispose(); throw; }
    }

    public void AtomicWrite(string path, byte[] bytes, bool readableByUsers = false)
    {
        var pending = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = Create(pending, readableByUsers))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            Move(pending, path, replace: true);
        }
        finally { File.Delete(pending); }
    }

    public static void Move(string source, string destination, bool replace = false)
    {
        const uint writeThrough = 8;
        const uint replaceExisting = 1;
        if (!MoveFileEx(source, destination, writeThrough | (replace ? replaceExisting : 0)))
            throw new IOException("Native installation could not publish the protected path.", new Win32Exception(Marshal.GetLastPInvokeError()));
    }

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string source, string destination, uint flags);
}
