using System.Security.Cryptography;
using Revifox.Core;
using Revifox.Engine.Windows;
using Revifox.Windows.Security;

namespace Revifox.Security.Tests;

/// <summary>
/// Spec §21 — DLL hijacking (T4) and Authenticode / pinned-publisher signature verification (T1, T3, T11).
/// </summary>
public sealed class DllHijackingAndSignatureSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "revifox-sec-dll-" + Guid.NewGuid().ToString("N"));

    public DllHijackingAndSignatureSecurityTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    [Fact]
    public void NativeDllHardening_restricts_search_directories_and_clears_cwd()
    {
        var result = NativeDllHardening.Apply();
        Assert.True(result.DefaultDirectoriesRestricted);
        Assert.True(result.CwdRemovedFromSearchOrder);
    }

    [Fact]
    public void Planted_sqlite_dll_in_cwd_path_or_programdata_is_never_resolved()
    {
        var appDir = Path.Combine(_tempRoot, "app");
        var cwdDir = Path.Combine(_tempRoot, "cwd");
        var programDataDir = Path.Combine(_tempRoot, "programdata");
        Directory.CreateDirectory(appDir);
        Directory.CreateDirectory(cwdDir);
        Directory.CreateDirectory(programDataDir);

        // Plant rogue e_sqlite3.dll in CWD and simulated ProgramData, but NOT in appDir.
        File.WriteAllBytes(Path.Combine(cwdDir, "e_sqlite3.dll"), [0x4D, 0x5A, 0x00, 0x00]);
        File.WriteAllBytes(Path.Combine(programDataDir, "e_sqlite3.dll"), [0x4D, 0x5A, 0x00, 0x00]);

        var resolved = NativeDllHardening.ResolveSqliteLibraryPath(appDir);
        Assert.Null(resolved);

        // When a legitimate e_sqlite3.dll exists inside appDir, ONLY that path is returned.
        var legit = Path.Combine(appDir, "e_sqlite3.dll");
        File.WriteAllBytes(legit, [0x4D, 0x5A, 0x90, 0x00]);
        Assert.Equal(Path.GetFullPath(legit), NativeDllHardening.ResolveSqliteLibraryPath(appDir));
    }

    [Fact]
    public void RuntimeMode_detects_installed_vs_portable_and_blocks_prefix_tricks()
    {
        var trusted = new[] { @"C:\Program Files\Revifox" };

        Assert.Equal(RuntimeMode.Installed, AppPaths.DetectRuntimeMode(@"C:\Program Files\Revifox\Revifox.App.exe", trusted));
        Assert.Equal(RuntimeMode.Portable, AppPaths.DetectRuntimeMode(@"C:\Program Files\RevifoxEvil\Revifox.App.exe", trusted));
        Assert.Equal(RuntimeMode.Portable, AppPaths.DetectRuntimeMode(@"C:\Users\alice\Downloads\Revifox\Revifox.App.exe", trusted));
        Assert.Equal(RuntimeMode.Portable, AppPaths.DetectRuntimeMode(@"\\server\share\Revifox\Revifox.App.exe", trusted));
        Assert.Equal(RuntimeMode.Portable, AppPaths.DetectRuntimeMode(@"C:\Program Files\Revifox\..\RevifoxEvil\Revifox.App.exe", trusted));
        Assert.Equal(RuntimeMode.Portable, AppPaths.DetectRuntimeMode("Revifox.App.exe", trusted));
    }

    [Fact]
    public void WinVerifyTrust_fails_closed_when_no_publisher_pins_are_configured()
    {
        var verifier = new WinVerifyTrustSignatureVerifier(pinnedSha256Thumbprints: []);
        var systemExe = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        var report = verifier.Verify(systemExe);

        Assert.False(report.IsTrusted);
        Assert.Equal(BinarySignatureStatus.NoPinnedThumbprintsConfigured, report.Status);
        Assert.False(verifier.IsSignedByUs(systemExe));
    }

    [Fact]
    public void WinVerifyTrust_rejects_unsigned_and_tampered_binaries()
    {
        var dummyPin = new string('A', 64);
        var verifier = new WinVerifyTrustSignatureVerifier([dummyPin]);

        var unsignedExe = Path.Combine(_tempRoot, "unsigned.exe");
        File.WriteAllBytes(unsignedExe, [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00]);
        var report = verifier.Verify(unsignedExe);
        Assert.False(report.IsTrusted);
        Assert.Equal(BinarySignatureStatus.UntrustedOrInvalidSignature, report.Status);

        Assert.Equal(BinarySignatureStatus.MissingOrInvalidPath, verifier.Verify(Path.Combine(_tempRoot, "does-not-exist.exe")).Status);
        Assert.Equal(BinarySignatureStatus.MissingOrInvalidPath, verifier.Verify(@"\\server\share\evil.exe").Status);
    }

    [Fact]
    public void WinVerifyTrust_verifies_real_authenticode_signed_binary_and_enforces_publisher_pin()
    {
        // Use an embedded-signed inbox Windows binary (e.g. kernel32.dll or explorer.exe or signtool/dotnet) to exercise real WinVerifyTrust + cert pinning.
        string? signedBinary = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe"),
            Path.Combine(Environment.SystemDirectory, "winver.exe"),
            Path.Combine(Environment.SystemDirectory, "notepad.exe"),
        }.FirstOrDefault(p => File.Exists(p) && WinVerifyTrustSignatureVerifier.TryExtractSignerCertificate(p) is not null);

        Assert.NotNull(signedBinary);

        // Wrong pin must be rejected with PublisherPinMismatch even though WinVerifyTrust succeeded.
        var wrongPinVerifier = new WinVerifyTrustSignatureVerifier([new string('0', 64)]);
        var mismatch = wrongPinVerifier.Verify(signedBinary);
        Assert.False(mismatch.IsTrusted);
        Assert.Equal(BinarySignatureStatus.PublisherPinMismatch, mismatch.Status);
        Assert.NotNull(mismatch.SignerSha256Thumbprint);

        // Exact pin must succeed.
        var exactPinVerifier = new WinVerifyTrustSignatureVerifier([mismatch.SignerSha256Thumbprint!]);
        var matched = exactPinVerifier.Verify(signedBinary);
        Assert.True(matched.IsTrusted);
        Assert.Equal(BinarySignatureStatus.ValidAndPinned, matched.Status);

        // Tampering a single byte of a copy of the signed binary must break Authenticode validation.
        var tamperedCopy = Path.Combine(_tempRoot, "tampered.exe");
        File.Copy(signedBinary, tamperedCopy);
        var data = File.ReadAllBytes(tamperedCopy);
        data[data.Length / 2] ^= 0xFF;
        File.WriteAllBytes(tamperedCopy, data);

        var tamperedReport = exactPinVerifier.Verify(tamperedCopy);
        Assert.False(tamperedReport.IsTrusted);
        Assert.Equal(BinarySignatureStatus.UntrustedOrInvalidSignature, tamperedReport.Status);
    }
}
