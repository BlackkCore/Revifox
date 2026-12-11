using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Revifox.Catalog;
using Revifox.Engine.Host;

namespace Revifox.Security.Tests;

/// <summary>
/// (T, host side) and a client outside the install root is admitted only when its folder is EXACTLY the portable part of the admitted signed closure
/// (complete, byte-identical, nothing extra, no links). The guarantee is the on-disk snapshot at check time.
/// </summary>
public sealed class PortableClientAdmissionTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "revifox-portable-" + Guid.NewGuid().ToString("N")[..10]);
    private readonly InnerPayloadManifestV1 _inner;
    private readonly IPortableClientVerifierAlias _verifier;

    private sealed class IPortableClientVerifierAlias(Revifox.Ipc.Server.IPortableClientVerifier inner)
    {
        public bool Admits(string image) => inner.IsAdmittedPortableClient(image);
    }

    private static readonly Dictionary<string, string> Files = new()
    {
        ["Revifox.App.exe"] = "app-exe-bytes",
        ["Revifox.App.dll"] = "app-dll-bytes",
        ["Revifox.App.runtimeconfig.json"] = "runtime-config",
        ["Revifox.App.deps.json"] = "deps",
        ["Strings/fa/Revifox.App.resources.dll"] = "fa-resources",
        ["Revifox.Engine.Host.exe"] = "the host belongs to the closure but is never in a portable folder",
    };

    public PortableClientAdmissionTests()
    {
        Directory.CreateDirectory(_root);
        var members = Files.OrderBy(f => f.Key, StringComparer.Ordinal).Select(f => new ClosureMemberV1
        {
            RelativeMember = f.Key, ByteLength = Encoding.UTF8.GetByteCount(f.Value),
            Sha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(f.Value))), Role = ClosureMemberRole.ManagedAssembly,
        }).ToArray();
        _inner = new InnerPayloadManifestV1
        {
            SchemaVersion = 1, Product = "revifox", Version = "1.1.0", MonotonicVersion = 1, Architecture = TrustArchitecture.X64,
            UpgradeCode = "{E47B5B84-9F1C-4B8F-A76D-32D9B84A7101}", SourceRevision = new string('a', 40), RequiredCatalogKeyId = new string('b', 64),
            MinCatalogVersion = 1, MinPolicyEpoch = 1, InterpreterVersion = "1.1.0", ClosureMembers = members,
            FeatureSets = [new() { FeatureName = "MainFeature", MemberNames = members.Select(m => m.RelativeMember).ToArray() }],
        };
        _verifier = new(ProtectedClosureValidator.CreatePortableClientVerifier(_inner));
    }

    public void Dispose() { try { Directory.Delete(_root, true); } catch { } }

    private static readonly string[] Portable = Files.Keys.Where(k => !k.StartsWith("Revifox.Engine.", StringComparison.Ordinal)).ToArray();

    private string Complete() => Folder(Portable);

    private string Folder(params string[] names)
    {
        var dir = Path.Combine(_root, "usb-" + Guid.NewGuid().ToString("N")[..6]);
        foreach (var n in names)
        {
            var p = Path.Combine(dir, n.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, Files[n], new UTF8Encoding(false));
        }
        return dir;
    }

    private static void Cmd(string args)
    {
        using var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c " + args) { CreateNoWindow = true, UseShellExecute = false })!;
        p.WaitForExit();
    }

    [Fact]
    public void The_complete_portable_set_with_the_app_image_is_admitted_and_the_host_is_not_required()
    {
        var dir = Complete();
        Assert.False(File.Exists(Path.Combine(dir, "Revifox.Engine.Host.exe")));
        Assert.True(_verifier.Admits(Path.Combine(dir, "Revifox.App.exe")));
    }

    [Theory]
    [InlineData("Revifox.App.dll")]
    [InlineData("Revifox.App.runtimeconfig.json")]
    [InlineData("Revifox.App.deps.json")]
    [InlineData("Strings/fa/Revifox.App.resources.dll")]
    public void A_missing_dependency_runtime_config_or_satellite_is_refused_even_though_everything_present_matches(string missing)
    {
        var dir = Complete();
        File.Delete(Path.Combine(dir, missing.Replace('/', Path.DirectorySeparatorChar)));
        Assert.False(_verifier.Admits(Path.Combine(dir, "Revifox.App.exe")));
    }

    [Fact]
    public void An_extra_empty_directory_or_one_beyond_the_signed_depth_is_refused()
    {
        var empty = Complete();
        Directory.CreateDirectory(Path.Combine(empty, "planted"));
        Assert.False(_verifier.Admits(Path.Combine(empty, "Revifox.App.exe")));

        var deep = Complete();
        Directory.CreateDirectory(Path.Combine(deep, "a", "b", "c", "d", "e", "f", "g", "h", "i", "j"));
        Assert.False(_verifier.Admits(Path.Combine(deep, "Revifox.App.exe")));
    }

    [Fact]
    public void A_junction_or_link_inside_the_folder_is_refused_before_it_is_entered()
    {
        var other = Complete();
        var dir = Complete();
        var link = Path.Combine(dir, "Strings", "fa-link");
        Cmd($"mklink /J \"{link}\" \"{other}\"");
        try
        {
            Assert.True(Directory.Exists(link));
            Assert.False(_verifier.Admits(Path.Combine(dir, "Revifox.App.exe")));
        }
        finally { if (Directory.Exists(link)) Directory.Delete(link); }
    }

    [Fact]
    public void The_required_set_excludes_exactly_what_the_portable_zip_builder_excludes()
    {
        var script = File.ReadAllText(FindUp("tools/packaging/build-release.ps1"));
        Assert.Contains(@"$privileged = '^(Revifox\.Engine\.|Revifox\.Watcher\.|task\\)'", script);
        Assert.True(ProtectedClosureValidatorAccess.IsPrivileged("Revifox.Engine.Host.exe"));
        Assert.True(ProtectedClosureValidatorAccess.IsPrivileged("Revifox.Engine.Windows.dll"));
        Assert.True(ProtectedClosureValidatorAccess.IsPrivileged("Revifox.Watcher.exe"));
        Assert.True(ProtectedClosureValidatorAccess.IsPrivileged("task/RevifoxWatcherTask.xml"));
        Assert.False(ProtectedClosureValidatorAccess.IsPrivileged("Revifox.App.exe"));
        Assert.False(ProtectedClosureValidatorAccess.IsPrivileged("e_sqlite3.dll"));
    }

    private static string FindUp(string relative)
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, relative))) return Path.Combine(d.FullName, relative);
        throw new FileNotFoundException(relative);
    }

    [Fact]
    public void One_changed_byte_in_any_file_is_refused()
    {
        var dir = Complete();
        File.WriteAllText(Path.Combine(dir, "Revifox.App.dll"), "app-dll-bytez", new UTF8Encoding(false));
        Assert.False(_verifier.Admits(Path.Combine(dir, "Revifox.App.exe")));
    }

    [Fact]
    public void An_extra_file_even_one_with_a_known_name_in_the_wrong_place_is_refused()
    {
        var dir = Complete();
        File.WriteAllText(Path.Combine(dir, "hostfxr.dll"), "planted");
        Assert.False(_verifier.Admits(Path.Combine(dir, "Revifox.App.exe")));

        var wrongPlace = Complete();
        Directory.CreateDirectory(Path.Combine(wrongPlace, "sub"));
        File.WriteAllText(Path.Combine(wrongPlace, "sub", "Revifox.App.dll"), Files["Revifox.App.dll"]);
        Assert.False(_verifier.Admits(Path.Combine(wrongPlace, "Revifox.App.exe")));
    }

    [Fact]
    public void An_image_that_is_not_the_closure_app_executable_or_does_not_exist_is_refused()
    {
        var dir = Complete();
        Assert.False(_verifier.Admits(Path.Combine(dir, "Revifox.App.dll")));
        Assert.False(_verifier.Admits(Path.Combine(dir, "Other.exe")));
        var empty = Path.Combine(_root, "empty");
        Directory.CreateDirectory(empty);
        Assert.False(_verifier.Admits(Path.Combine(empty, "Revifox.App.exe")));
        // An otherwise-matching subset (the executable alone) used to be admitted; completeness is now required.
        Assert.False(_verifier.Admits(Path.Combine(Folder("Revifox.App.exe", "Revifox.App.dll"), "Revifox.App.exe")));
    }

    [Fact]
    public void A_missing_app_image_inside_an_otherwise_valid_folder_is_refused()
    {
        var dir = Complete();
        File.Delete(Path.Combine(dir, "Revifox.App.exe"));
        Assert.False(_verifier.Admits(Path.Combine(dir, "Revifox.App.exe")));
    }

    [Fact]
    public void A_junction_in_the_client_path_a_hard_link_or_a_relative_or_unc_path_is_refused()
    {
        var real = Complete();
        var link = Path.Combine(_root, "junction-" + Guid.NewGuid().ToString("N")[..6]);
        Cmd($"mklink /J \"{link}\" \"{real}\"");
        try
        {
            Assert.True(Directory.Exists(link));
            Assert.False(_verifier.Admits(Path.Combine(link, "Revifox.App.exe")));
        }
        finally { if (Directory.Exists(link)) Directory.Delete(link); }

        var linked = Complete();
        File.Delete(Path.Combine(linked, "Revifox.App.dll"));
        Cmd($"mklink /H \"{Path.Combine(linked, "Revifox.App.dll")}\" \"{Path.Combine(real, "Revifox.App.dll")}\"");
        Assert.True(File.Exists(Path.Combine(linked, "Revifox.App.dll")));
        Assert.False(_verifier.Admits(Path.Combine(linked, "Revifox.App.exe")));

        Assert.False(_verifier.Admits(@"usb\Revifox.App.exe"));
        Assert.False(_verifier.Admits(@"\\server\share\Revifox.App.exe"));
        Assert.False(_verifier.Admits(@"\\?\C:\usb\Revifox.App.exe"));
        Assert.False(_verifier.Admits(""));
    }

    [Fact]
    public void A_folder_with_more_files_than_the_closure_could_hold_is_refused()
    {
        var dir = Complete();
        for (var i = 0; i < 2050; i++) File.WriteAllText(Path.Combine(dir, $"f{i}.bin"), "x");
        Assert.False(_verifier.Admits(Path.Combine(dir, "Revifox.App.exe")));
    }
}

internal static class ProtectedClosureValidatorAccess
{
    public static bool IsPrivileged(string name) => ProtectedClosureValidator.IsPrivilegedMember(name);
}
