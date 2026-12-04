using System.Security.AccessControl;
using System.Security.Principal;
using Revifox.Windows.Security;

namespace Revifox.Windows.Tests;

/// <summary>Where Revifox may be installed: only places a standard user can neither change nor replace. Pure: no real folder is read.</summary>
public sealed class InstallDestinationPolicyTests
{
    private const string Admins = "S-1-5-32-544";
    private const string System_ = "S-1-5-18";
    private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string Users = "S-1-5-32-545";
    private const string AuthenticatedUsers = "S-1-5-11";
    private const string CreatorOwner = "S-1-3-0";
    private const string SomeUser = "S-1-5-21-1-2-3-1001";

    private static readonly string ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    private static readonly string Drive = Path.GetPathRoot(ProgramFiles)!;

    private static DirectorySecurity Acl(string owner, params (string Sid, FileSystemRights Rights, PropagationFlags Flags)[] extra)
    {
        var security = new DirectorySecurity();
        security.SetOwner(new SecurityIdentifier(owner));
        const InheritanceFlags both = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (var sid in new[] { System_, Admins })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl, both, PropagationFlags.None, AccessControlType.Allow));
        foreach (var (sid, rights, flags) in extra)
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), rights, flags == PropagationFlags.None ? InheritanceFlags.None : both, flags, AccessControlType.Allow));
        return security;
    }

    private static DirectorySecurity Locked() => Acl(Admins, (Users, FileSystemRights.ReadAndExecute, PropagationFlags.None));

    /// <summary>The ACL Windows puts on a system drive root: signed-in users may add folders here, and modify what is inside folders that inherit.</summary>
    private static DirectorySecurity WindowsDriveRoot() => Acl(TrustedInstaller,
        (AuthenticatedUsers, FileSystemRights.AppendData, PropagationFlags.None),
        (AuthenticatedUsers, FileSystemRights.Modify, PropagationFlags.InheritOnly),
        (CreatorOwner, FileSystemRights.FullControl, PropagationFlags.InheritOnly),
        (Users, FileSystemRights.ReadAndExecute, PropagationFlags.None));

    private sealed class Fake : IInstallPathProbe
    {
        public InstallDrive DriveFacts { get; set; } = new(true, "NTFS", false);
        public Dictionary<string, DirectorySecurity> Folders { get; } = new(StringComparer.OrdinalIgnoreCase)
        {
            [Drive] = WindowsDriveRoot(),
            [ProgramFiles] = Acl(TrustedInstaller, (Users, FileSystemRights.ReadAndExecute, PropagationFlags.None)),
        };
        public HashSet<string> Files { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Links { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> NotEmpty { get; } = new(StringComparer.OrdinalIgnoreCase);

        InstallDrive IInstallPathProbe.Drive(string root) => DriveFacts;
        public bool FileExists(string path) => Files.Contains(path);
        public bool DirectoryExists(string path) => Folders.ContainsKey(path);
        public bool IsReparsePoint(string path) => Links.Contains(path);
        public DirectorySecurity ReadSecurity(string directory) => Folders[directory];
        public bool IsEmptyDirectory(string path) => !NotEmpty.Contains(path);
    }

    private static string At(params string[] parts) => Path.Combine([Drive, .. parts]);

    [Fact]
    public void The_default_folder_is_accepted() =>
        Assert.Null(InstallDestinationPolicy.CheckForSetup(Path.Combine(ProgramFiles, "Revifox") + @"\", null, new Fake()));

    [Fact]
    public void A_new_folder_with_spaces_directly_on_the_drive_is_accepted_because_setup_creates_it_locked() =>
        Assert.Null(InstallDestinationPolicy.CheckForSetup(At("My Tools", "Revifox App"), null, new Fake()));

    [Theory]
    [InlineData(@"Revifox")]
    [InlineData(@"\Revifox")]
    [InlineData(@"\\server\share\Revifox")]
    [InlineData(@"\\?\C:\Revifox")]
    [InlineData(@"C:\Tools:stream\Revifox")]
    [InlineData(@"C:\Tools\..\Revifox")]
    [InlineData(@"C:\Tools.\Revifox")]
    [InlineData(@"C:\Tools \Revifox")]
    [InlineData(@"C:\PROGRA~1\Revifox")]
    [InlineData(@"C:\Tools\Revifox|x")]
    [InlineData(@"C:\")]
    [InlineData("")]
    public void Paths_that_are_not_a_plain_local_folder_are_refused(string path) =>
        Assert.NotNull(InstallDestinationPolicy.CheckForSetup(path, null, new Fake()));

    [Fact]
    public void System_and_data_folders_are_refused()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        foreach (var path in new[] { windows, Path.Combine(windows, "Revifox"), ProgramFiles, programData, Path.Combine(programData, "Revifox") })
        {
            var fake = new Fake();
            fake.Folders[windows] = Locked();
            fake.Folders[programData] = Locked();
            Assert.NotNull(InstallDestinationPolicy.CheckForSetup(path, null, fake));
        }
    }

    [Theory]
    [InlineData(false, "NTFS", false)]
    [InlineData(true, "FAT32", false)]
    [InlineData(true, "exFAT", false)]
    [InlineData(true, "NTFS", true)]
    public void Only_a_real_local_fixed_drive_with_permissions_is_accepted(bool localFixed, string fileSystem, bool substituted)
    {
        var fake = new Fake { DriveFacts = new(localFixed, fileSystem, substituted) };
        Assert.NotNull(InstallDestinationPolicy.CheckForSetup(At("Tools", "Revifox"), null, fake));
    }

    [Fact]
    public void A_junction_anywhere_on_the_way_is_refused()
    {
        var fake = new Fake();
        fake.Folders[At("Tools")] = Locked();
        fake.Links.Add(At("Tools"));
        Assert.NotNull(InstallDestinationPolicy.CheckForSetup(At("Tools", "Revifox"), null, fake));
    }

    [Fact]
    public void A_file_in_the_way_is_refused()
    {
        var fake = new Fake();
        fake.Files.Add(At("Tools"));
        Assert.NotNull(InstallDestinationPolicy.CheckForSetup(At("Tools", "Revifox"), null, fake));
    }

    [Fact]
    public void A_folder_owned_by_a_user_is_refused_because_the_owner_can_reopen_it()
    {
        var fake = new Fake();
        fake.Folders[At("Mine")] = Acl(SomeUser);
        Assert.NotNull(InstallDestinationPolicy.CheckForSetup(At("Mine", "Revifox"), null, fake));
    }

    [Theory]
    [InlineData(FileSystemRights.Modify)]
    [InlineData(FileSystemRights.DeleteSubdirectoriesAndFiles)]
    [InlineData(FileSystemRights.ChangePermissions)]
    [InlineData(FileSystemRights.TakeOwnership)]
    public void A_parent_a_standard_user_could_swap_out_is_refused(FileSystemRights rights)
    {
        var fake = new Fake();
        fake.Folders[At("Apps")] = Acl(Admins, (AuthenticatedUsers, rights, PropagationFlags.None));
        Assert.NotNull(InstallDestinationPolicy.CheckForSetup(At("Apps", "Revifox"), null, fake));
    }

    [Theory]
    [InlineData(FileSystemRights.CreateFiles, PropagationFlags.None)]
    [InlineData(FileSystemRights.AppendData, PropagationFlags.None)]
    [InlineData(FileSystemRights.Modify, PropagationFlags.InheritOnly)]
    public void The_install_folder_itself_must_not_let_a_standard_user_add_or_change_anything(FileSystemRights rights, PropagationFlags flags)
    {
        var fake = new Fake();
        var path = At("Apps", "Revifox");
        fake.Folders[At("Apps")] = Locked();
        fake.Folders[path] = Acl(Admins, (Users, rights, flags));
        Assert.NotNull(InstallDestinationPolicy.Check(path, fake));
    }

    [Theory]
    [InlineData("GW")]
    [InlineData("GA")]
    public void Generic_write_rights_count_as_write(string generic)
    {
        var fake = new Fake();
        var path = At("Apps");
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm($"O:BAG:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;{generic};;;BU)");
        fake.Folders[path] = security;
        Assert.NotNull(InstallDestinationPolicy.Check(path, fake));
    }

    [Fact]
    public void A_data_drive_whose_root_lets_users_add_files_is_still_usable_for_a_new_folder()
    {
        var fake = new Fake();
        fake.Folders[Drive] = Acl(Admins, (AuthenticatedUsers, FileSystemRights.Modify, PropagationFlags.None));
        Assert.Null(InstallDestinationPolicy.CheckForSetup(At("Apps", "Revifox"), null, fake));
    }

    [Fact]
    public void An_installed_folder_with_the_expected_permissions_passes_the_runtime_check()
    {
        var fake = new Fake();
        var path = At("Apps", "Revifox");
        fake.Folders[At("Apps")] = Locked();
        fake.Folders[path] = Locked();
        fake.NotEmpty.Add(path);
        Assert.Null(InstallDestinationPolicy.Check(path + @"\", fake));
    }

    [Fact]
    public void A_folder_with_other_files_is_refused_unless_it_is_the_recorded_install_folder()
    {
        var fake = new Fake();
        var path = At("Apps", "Revifox");
        fake.Folders[At("Apps")] = Locked();
        fake.Folders[path] = Locked();
        fake.NotEmpty.Add(path);

        Assert.NotNull(InstallDestinationPolicy.CheckForSetup(path, null, fake));
        Assert.NotNull(InstallDestinationPolicy.CheckForSetup(path, At("Other"), fake));
        Assert.Null(InstallDestinationPolicy.CheckForSetup(path, path.ToUpperInvariant() + @"\", fake));
    }

    [Fact]
    public void An_existing_empty_locked_folder_is_accepted()
    {
        var fake = new Fake();
        fake.Folders[At("Apps")] = Locked();
        Assert.Null(InstallDestinationPolicy.CheckForSetup(At("Apps"), null, fake));
    }
}
