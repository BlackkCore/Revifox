using System.Diagnostics;
using Revifox.Core;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;

namespace Revifox.Engine.Windows.V1;

public sealed record OosuLaunchResult(bool Succeeded, string Message, string? ExecutablePath = null);

/// <summary>
/// Downloads the official standalone O&amp;O ShutUp10++ executable over HTTPS from oo-software.com,
/// verifies its Windows Authenticode signature, and launches it separately without integrating its settings into Revifox.
/// </summary>
public sealed class OosuLauncher
{
    public const string OfficialDownloadUrl = "https://dl5.oo-software.com/files/ooshutup10/OOSU10.exe";
    private const long MaxDownloadBytes = 150L * 1024 * 1024; // bounded download limit

    private readonly Func<string, string, CancellationToken, Task> _downloadAsync;
    private readonly Func<string, (bool Valid, string Detail)> _verifySignature;
    private readonly Action<string> _launchProcess;

    public OosuLauncher(
        Func<string, string, CancellationToken, Task>? downloadAsync = null,
        Func<string, (bool Valid, string Detail)>? verifySignature = null,
        Action<string>? launchProcess = null)
    {
        _downloadAsync = downloadAsync ?? DownloadBoundedAsync;
        _verifySignature = verifySignature ?? VerifyAuthenticode;
        _launchProcess = launchProcess ?? LaunchStandalone;
    }

    public async Task<OosuLaunchResult> DownloadVerifyAndLaunchAsync(string? targetDirectory = null, CancellationToken ct = default)
    {
        // The tool is run elevated, so it lives where only administrators can write: no standard-user process can swap it between the signature check and the launch.
        string dir;
        if (string.IsNullOrWhiteSpace(targetDirectory))
        {
            dir = Path.Combine(Path.GetDirectoryName(RevifoxJournalStore.DefaultPath())!, "tools");
            Directory.CreateDirectory(dir);
            var refused = Revifox.Windows.Security.DirectoryAclGuard.SecureAdminDirectory(dir, Revifox.Windows.Security.AclProfile.AdminOnlyEngine, out _);
            if (refused is not null)
                return new OosuLaunchResult(false, RuntimeText.T("oosu.unsafeDir", "O&O ShutUp10++ was not started: its download folder cannot be made safe ({0}).", refused));
        }
        else
        {
            dir = targetDirectory;
            Directory.CreateDirectory(dir);
        }

        var finalPath = Path.Combine(dir, "OOSU10.exe");
        var tempPath = Path.Combine(dir, $"OOSU10.{Guid.NewGuid():N}.tmp");

        try
        {
            await _downloadAsync(OfficialDownloadUrl, tempPath, ct).ConfigureAwait(false);

            var (valid, detail) = _verifySignature(tempPath);
            if (!valid)
            {
                TryDelete(tempPath);
                return new OosuLaunchResult(false, RuntimeText.T("oosu.sigFailed", "O&O ShutUp10++ signature verification failed: {0}", detail));
            }

            File.Move(tempPath, finalPath, overwrite: true);
            _launchProcess(finalPath);
            return new OosuLaunchResult(true, RuntimeText.T("oosu.launched", "O&O ShutUp10++ downloaded, verified, and launched."), finalPath);
        }
        catch (OperationCanceledException)
        {
            TryDelete(tempPath);
            return new OosuLaunchResult(false, RuntimeText.T("oosu.cancelled", "O&O ShutUp10++ download was cancelled."));
        }
        catch (Exception ex)
        {
            TryDelete(tempPath);
            return new OosuLaunchResult(false, RuntimeText.T("oosu.failed", "Failed to launch O&O ShutUp10++: {0}", ex.Message));
        }
    }

    private static async Task DownloadBoundedAsync(string url, string destination, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Revifox/" + BuildInfo.Version);

        using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();

        if (resp.Content.Headers.ContentLength is > MaxDownloadBytes)
            throw new InvalidOperationException("Downloaded file exceeds maximum allowed size.");

        await using var input = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        var buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = await input.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > MaxDownloadBytes)
                throw new InvalidOperationException("Downloaded file exceeded maximum allowed size.");
            await output.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
    }

    public static (bool Valid, string Detail) VerifyAuthenticode(string filePath)
    {
        var trustCode = WinVerifyTrustSignatureVerifier.RunWinVerifyTrust(filePath);
        if (trustCode != 0)
            return (false, RuntimeText.T("oosu.trust", "WinVerifyTrust rejected the file signature (0x{0:X8}).", trustCode));

        using var cert = WinVerifyTrustSignatureVerifier.TryExtractSignerCertificate(filePath);
        if (cert is null)
            return (false, RuntimeText.T("oosu.noCert", "The file has no readable Authenticode signer certificate."));

        var subject = cert.Subject ?? "";
        if (!IsOandOPublisher(cert))
            return (false, RuntimeText.T("oosu.publisher", "The file is signed by another publisher: {0}", subject));
        return (true, subject);
    }

    /// <summary>The signer's organisation AND common name must each be exactly the publisher; a longer name, or the words in another field, do not count.</summary>
    internal static bool IsOandOPublisher(X509Certificate2 cert)
    {
        var o = false;
        var cn = false;
        foreach (var rdn in cert.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            var value = rdn.GetSingleElementValue();
            if (!string.Equals(value, PublisherName, StringComparison.Ordinal)) continue;
            var type = rdn.GetSingleElementType().Value;
            if (type == "2.5.4.10") o = true;   // O
            if (type == "2.5.4.3") cn = true;   // CN
        }
        return o && cn;
    }

    internal const string PublisherName = "O&O Software GmbH";

    private static void LaunchStandalone(string exePath)
    {
        Process.Start(new ProcessStartInfo(exePath)
        {
            UseShellExecute = true,
            WorkingDirectory = Path.GetDirectoryName(exePath) ?? "",
        });
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }
}
