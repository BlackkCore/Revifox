using System.Security.Cryptography;
using Revifox.Ipc.Server;
using Revifox.Updater;
using Revifox.Windows.Security;

namespace Revifox.Security.Tests;

/// <summary>The installer is checked again at the moment of launch and cannot be swapped while setup runs.</summary>
public sealed class InstallerLaunchTests : IDisposable
{
    private sealed class Sig(bool ok) : ISignatureVerifier
    {
        public bool IsSignedByUs(string imagePath) => ok;
    }

    private sealed class NoTransport : IGitHubReleaseTransport
    {
        public Task<GitHubApiResponse> FetchReleasesAsync(Uri apiUri, CancellationToken ct) => throw new InvalidOperationException();
        public Task<byte[]> DownloadBytesAsync(Uri url, long maxBytes, CancellationToken ct) => throw new InvalidOperationException();
    }

    private readonly string _dir = Directory.CreateTempSubdirectory("revifox-launch-").FullName;

    private (GitHubReleaseUpdater Updater, List<string> Started, TaskCompletionSource Setup) Make(bool signed)
    {
        var started = new List<string>();
        var setup = new TaskCompletionSource();
        var updater = new GitHubReleaseUpdater("", "1.0.1", new NoTransport(), new Sig(signed), downloadDirectory: _dir)
        {
            StartInstaller = path => { started.Add(path); return setup.Task; },
        };
        return (updater, started, setup);
    }

    [Fact]
    public void The_installer_is_locked_from_the_last_check_until_setup_ends()
    {
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "updates")).FullName;
        var msi = Path.Combine(folder, "Revifox-1.1.0-x64.msi");
        File.WriteAllBytes(msi, "verified"u8.ToArray());
        var sha = Convert.ToHexString(SHA256.HashData("verified"u8.ToArray()));
        var (updater, started, setup) = Make(signed: true);

        Assert.True(updater.LaunchVerifiedInstaller(msi, sha));
        Assert.EndsWith(@"\updates\Revifox-1.1.0-x64.msi", Assert.Single(started), StringComparison.OrdinalIgnoreCase);
        Assert.Throws<IOException>(() => File.WriteAllBytes(msi, "swapped"u8.ToArray()));
        Assert.Throws<IOException>(() => File.Delete(msi));
        Assert.Throws<IOException>(() => File.Move(msi, msi + ".old"));
        // No folder above it can be moved away and replaced either.
        Assert.ThrowsAny<Exception>(() => Directory.Move(folder, folder + "-moved"));
        Assert.ThrowsAny<Exception>(() => Directory.Move(_dir, _dir + "-moved"));
        Assert.Equal("verified"u8.ToArray(), File.ReadAllBytes(msi));

        setup.SetResult();
        File.Delete(msi);
    }

    [Fact]
    public void A_file_changed_after_download_an_untrusted_signer_or_a_path_outside_the_download_folder_is_never_started()
    {
        var msi = Path.Combine(_dir, "Revifox-1.1.0-x64.msi");
        File.WriteAllBytes(msi, "swapped"u8.ToArray());
        var verified = Convert.ToHexString(SHA256.HashData("verified"u8.ToArray()));
        var swapped = Convert.ToHexString(SHA256.HashData("swapped"u8.ToArray()));

        var (updater, started, _) = Make(signed: true);
        Assert.False(updater.LaunchVerifiedInstaller(msi, verified));
        Assert.False(updater.LaunchVerifiedInstaller(msi, ""));
        Assert.False(updater.LaunchVerifiedInstaller(Environment.ProcessPath!, swapped));
        var (untrusted, startedUntrusted, _) = Make(signed: false);
        Assert.False(untrusted.LaunchVerifiedInstaller(msi, swapped));

        Assert.Empty(started);
        Assert.Empty(startedUntrusted);
        File.Delete(msi);
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);
}
