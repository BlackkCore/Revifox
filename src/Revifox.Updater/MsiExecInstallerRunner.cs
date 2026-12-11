using System.Diagnostics;
using System.Runtime.Versioning;
using Revifox.Windows.Security;

namespace Revifox.Updater;

/// <summary>
/// Production <see cref="IInstallerRunner"/> that launches System32 <c>msiexec.exe</c> directly without shell
/// interpolation against an already-verified MSI inside the admin-only updates directory.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class MsiExecInstallerRunner : IInstallerRunner
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromMinutes(5);
    private readonly TimeSpan _timeout;

    public MsiExecInstallerRunner(TimeSpan? timeout = null)
    {
        _timeout = timeout ?? DefaultTimeout;
    }

    public int RunMsi(string verifiedAdminInstallerPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(verifiedAdminInstallerPath);
        var fullPath = Path.GetFullPath(verifiedAdminInstallerPath);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException("Verified MSI installer does not exist.", fullPath);
        if (!fullPath.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Installer path must reference an .msi file.", nameof(verifiedAdminInstallerPath));
        if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(fullPath).IsCompliant)
            throw new UnauthorizedAccessException("Refusing to execute an installer path containing a reparse point.");
        if (!PreMainActivationGuard.TryInspectFileIdentity(fullPath, out var preId, out var idErr)
            || preId.IsReparsePoint || !preId.HasSingleHardLink)
        {
            throw new UnauthorizedAccessException("Refusing to execute an installer that is a link, hardlink alias, or cannot be identified: " + idErr);
        }

        var msiExec = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "msiexec.exe");
        var psi = new ProcessStartInfo
        {
            FileName = msiExec,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System),
        };
        PreMainActivationGuard.SanitizeChildEnvironment(psi);
        psi.ArgumentList.Add("/i");
        psi.ArgumentList.Add(fullPath);
        psi.ArgumentList.Add("/qn");
        psi.ArgumentList.Add("/norestart");
        psi.ArgumentList.Add("TRANSFORMS=");
        psi.ArgumentList.Add("PATCH=");

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start msiexec.exe.");
        if (!proc.WaitForExit((int)_timeout.TotalMilliseconds))
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* best effort */ }
            return 1460; // ERROR_TIMEOUT
        }

        return proc.ExitCode;
    }
}
