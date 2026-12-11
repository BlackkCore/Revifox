using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;
using Revifox.Setup;

namespace Revifox.Security.Tests;

public sealed class SetupPackageTests
{
    private static string Repo([CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", ".."));

    private static byte[] Checkpoint(long sequence) => Encoding.UTF8.GetBytes("{\"payload\":{\"sequence\":" + sequence + "}}");

    [Fact]
    public async Task What_the_release_script_packs_is_what_the_setup_program_reads()
    {
        var folder = Directory.CreateTempSubdirectory("revifox-setup-");
        try
        {
            var start = new ProcessStartInfo("pwsh") { RedirectStandardError = true };
            foreach (var arg in new[] { "-NoProfile", "-File", Path.Combine(Repo(), "tools", "packaging", "pack-setup.ps1") }) start.ArgumentList.Add(arg);
            foreach (var name in new[] { "Program", "Verifier", "Checkpoint", "Release", "InnerManifest", "Payload" })
            {
                var file = Path.Combine(folder.FullName, name);
                File.WriteAllText(file, name + " bytes");
                start.ArgumentList.Add("-" + name);
                start.ArgumentList.Add(file);
            }
            var packed = Path.Combine(folder.FullName, "setup.exe");
            start.ArgumentList.Add("-Out");
            start.ArgumentList.Add(packed);
            using var pack = Process.Start(start)!;
            var errors = await pack.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
            await pack.WaitForExitAsync(TestContext.Current.CancellationToken);
            Assert.True(pack.ExitCode == 0, errors);

            using var image = File.OpenRead(packed);
            var parts = Package.Read(image)!;
            Assert.Equal("Program bytes".Length, parts[0].Offset);
            var read = parts.Select((part, index) =>
            {
                var bytes = new MemoryStream();
                if (index == 4) Package.Expand(image, part, bytes);
                else Package.Copy(image, part, bytes);
                return Encoding.UTF8.GetString(bytes.ToArray());
            });
            Assert.Equal(["Verifier bytes", "Checkpoint bytes", "Release bytes", "InnerManifest bytes", "Payload bytes"], read);
        }
        finally { folder.Delete(recursive: true); }
    }

    [Fact]
    public void A_program_with_nothing_appended_carries_nothing_and_a_cut_file_is_refused()
    {
        Assert.Null(Package.Read(new MemoryStream(new byte[4096])));
        var damaged = new byte[64];
        "RVFXSET1"u8.CopyTo(damaged.AsSpan(56));   // lengths of zero
        Assert.Throws<InvalidDataException>(() => Package.Read(new MemoryStream(damaged)));
    }

    [Fact]
    public void A_downloaded_checkpoint_wins_only_when_it_is_newer()
    {
        var carried = Checkpoint(10);
        Assert.Same(carried, Package.Newest(carried, null));
        Assert.Same(carried, Package.Newest(carried, Checkpoint(9)));
        Assert.Same(carried, Package.Newest(carried, "not a checkpoint"u8.ToArray()));
        var newer = Checkpoint(11);
        Assert.Same(newer, Package.Newest(carried, newer));
    }
}
