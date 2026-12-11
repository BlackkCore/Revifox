using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Revifox.Catalog;
using Revifox.Core;
using Revifox.Windows.Security;

namespace Revifox.Engine.Windows;

/// <summary>A user-chosen game executable the host opened itself: the canonical path, what the file is, and the open handle that keeps writers out until the request ends.</summary>
public sealed record SelectedExecutable(string Path, ExecutableIdentity Identity, IDisposable Held);

/// <summary>
/// Opens the executable a user chose for a GPU preference. The path is untrusted text from the unelevated app, so nothing about the string is believed: the file is
/// opened once without write or delete sharing, the final path is read back from that handle and must equal the request (so 8.3 names, junctions, UNC and
/// extended-length forms, and alternate data streams all fail), and the hash is taken from the same handle. The hash and signer make sure that what is applied is
/// what the user approved; Windows applies the preference by path, so they give no protection after the change is made.
/// </summary>
public static class SelectedGameExecutableOpener
{
    private const int MaxHashedBytes = int.MaxValue; // shortcut: a game executable above 2 GiB is refused, lift with a streaming size policy if one ever ships

    public static SelectedExecutable? Open(string requestedPath)
    {
        if (!GpuExecutablePath.IsWellFormed(requestedPath)) return null;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        var name = System.IO.Path.GetFileName(requestedPath);
        if (requestedPath.StartsWith(windows, StringComparison.OrdinalIgnoreCase) || SecurityDenyList.IsProtected(name) || IsPackagedAppPath(requestedPath)) return null;
        FileStream? file = null;
        try
        {
            if (!DirectoryAclGuard.VerifyNoReparsePointsInPath(requestedPath).IsCompliant || new DriveInfo(requestedPath[..3]).DriveType != DriveType.Fixed) return null;
            file = new FileStream(requestedPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if ((File.GetAttributes(requestedPath) & FileAttributes.ReparsePoint) != 0 || file.Length is 0 or > MaxHashedBytes) return Fail(file);
            var final = FinalPath(file.SafeFileHandle);
            if (final is null || !string.Equals(final, requestedPath, StringComparison.OrdinalIgnoreCase)) return Fail(file);
            var sha = Convert.ToHexString(SHA256.HashData(file));
            file.Position = 0;
            return new SelectedExecutable(final, new ExecutableIdentity(Signer(final) ?? "", sha), file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException or SecurityException or NotSupportedException)
        {
            file?.Dispose();
            return null;
        }
    }

    private static SelectedExecutable? Fail(FileStream file)
    {
        file.Dispose();
        return null;
    }

    // Store apps keep their preference elsewhere and their folder is not ours to point at.
    private static bool IsPackagedAppPath(string path) => path.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase);

    private static string? Signer(string path)
    {
        if (WinVerifyTrustSignatureVerifier.RunWinVerifyTrust(path) != 0) return null;
        using var signer = WinVerifyTrustSignatureVerifier.TryExtractSignerCertificate(path);
        return signer?.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
    }

    private static string? FinalPath(SafeFileHandle handle)
    {
        var sb = new StringBuilder(512);
        var len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
        if (len == 0) return null;
        if (len >= sb.Capacity)
        {
            sb.EnsureCapacity((int)len + 1);
            len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
            if (len == 0 || len >= sb.Capacity) return null;
        }
        var path = sb.ToString(0, (int)len);
        return path.StartsWith(@"\\?\", StringComparison.Ordinal) && !path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase) ? path[4..] : null;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint size, uint flags);
}
