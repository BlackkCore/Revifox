using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows.Tests;

public sealed class FakeDirectoryLister : IDirectoryLister
{
    public ReaderResult<IReadOnlyList<string>> User { get; set; } = ReaderResult<IReadOnlyList<string>>.NotAvailable([]);
    public ReaderResult<IReadOnlyList<string>> Machine { get; set; } = ReaderResult<IReadOnlyList<string>>.NotAvailable([]);

    public ReaderResult<IReadOnlyList<string>> StartupFileNames(bool machineWide) => machineWide ? Machine : User;

    public static ReaderResult<IReadOnlyList<string>> Files(params string[] names) => ReaderResult<IReadOnlyList<string>>.Ok(names);
}

public class StartupItemReaderTests
{
    private const string Fake = @"C:\Users\someone";
    private const string Run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string Approved = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
    private const RegistryHive LM = RegistryHive.LocalMachine;
    private const RegistryHive CU = RegistryHive.CurrentUser;
    private const RegistryView V64 = RegistryView.Registry64;
    private const RegistryView V32 = RegistryView.Registry32;

    private static ReaderResult<IReadOnlyList<StartupItem>> Read(FakeRegistryReader reg, FakeDirectoryLister? dirs = null) =>
        StartupItemReader.Read(reg, dirs ?? new FakeDirectoryLister(), Fake);

    [Fact]
    public void RunKeys_AreListedPerSourceWithDeterministicIds()
    {
        var reg = new FakeRegistryReader()
            .SetValue(LM, V64, Run, "OneDrive", @"""C:\Program Files\OneDrive\od.exe"" /background")
            .SetValue(LM, V32, Run, "Legacy", @"C:\old\legacy.exe")
            .SetValue(CU, V64, Run, "MyTool", @"""C:\Users\someone\AppData\Local\Tool\tool.exe"" --silent");
        var r = Read(reg);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Collection(r.Data.OrderBy(i => i.Id, StringComparer.Ordinal),
            i => Assert.Equal(("hkcu-run:mytool", StartupSource.RunKeyUser), (i.Id, i.Source)),
            i => Assert.Equal(("hklm-run:onedrive", StartupSource.RunKeyMachine), (i.Id, i.Source)),
            i => Assert.Equal(("hklm32-run:legacy", StartupSource.RunKey32), (i.Id, i.Source)));
        Assert.Equal(@"""%USERPROFILE%\AppData\Local\Tool\tool.exe"" --silent", r.Data.Single(i => i.Name == "MyTool").CommandPath);
        Assert.All(r.Data, i => Assert.Null(i.Publisher));
        Assert.DoesNotContain(r.Data, i => i.Id.Contains("someone"));
    }

    [Fact]
    public void RunOnce_IsNotListed()
    {
        var reg = new FakeRegistryReader()
            .SetValue(CU, V64, Run, "Keep", "a.exe")
            .SetValue(CU, V64, Run + "Once", "Transient", "b.exe");
        Assert.Equal(["Keep"], Read(reg).Data.Select(i => i.Name));
    }

    [Fact]
    public void StartupApproved_FirstByteParity_GivesEnabledState()
    {
        var reg = new FakeRegistryReader()
            .SetValue(CU, V64, Run, "On", "a").SetValue(CU, V64, Run, "Off", "b").SetValue(CU, V64, Run, "Unknown", "c")
            .SetValue(CU, V64, Approved + @"\Run", "On", new byte[] { 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 })
            .SetValue(CU, V64, Approved + @"\Run", "Off", new byte[] { 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 })
            .SetValue(LM, V64, Run, "Machine", "d")
            .SetValue(LM, V64, Approved + @"\Run", "Machine", new byte[] { 0x06, 0, 0, 0 });
        var items = Read(reg).Data.ToDictionary(i => i.Name);
        Assert.True(items["On"].Enabled);
        Assert.False(items["Off"].Enabled);
        Assert.Null(items["Unknown"].Enabled);
        Assert.True(items["Machine"].Enabled);
    }

    [Theory]
    [InlineData((byte)0x00)]
    [InlineData((byte)0x01)]
    [InlineData((byte)0x04)]
    [InlineData((byte)0x07)]
    public void StartupApproved_UndocumentedFirstBytes_AreUnknownNotGuessed(byte first)
    {
        var reg = new FakeRegistryReader()
            .SetValue(CU, V64, Run, "X", "a")
            .SetValue(CU, V64, Approved + @"\Run", "X", new byte[] { first, 0, 0, 0 });
        Assert.Null(Read(reg).Data.Single().Enabled);
    }

    [Fact]
    public void Run32_UsesRun32ApprovalsInTheNativeHive()
    {
        var reg = new FakeRegistryReader()
            .SetValue(LM, V32, Run, "Legacy", "a")
            .SetValue(LM, V64, Approved + @"\Run32", "Legacy", new byte[] { 0x03, 0, 0, 0 })
            .SetValue(LM, V64, Approved + @"\Run", "Legacy", new byte[] { 0x02, 0, 0, 0 });
        Assert.False(Read(reg).Data.Single().Enabled);
    }

    [Fact]
    public void StartupFolders_ListFileNamesOnly_SkipDesktopIni_AndUseFolderApprovals()
    {
        var reg = new FakeRegistryReader()
            .SetValue(CU, V64, Approved + @"\StartupFolder", "Hello.lnk", new byte[] { 0x03, 0, 0, 0 })
            .SetValue(LM, V64, Approved + @"\StartupFolder", "Shared.lnk", new byte[] { 0x02, 0, 0, 0 });
        var dirs = new FakeDirectoryLister
        {
            User = FakeDirectoryLister.Files("Hello.lnk", "desktop.ini"),
            Machine = FakeDirectoryLister.Files("Shared.lnk", "DESKTOP.INI", ""),
        };
        var items = Read(reg, dirs).Data.ToDictionary(i => i.Id);
        Assert.Equal(2, items.Count);
        var user = items["startup-user:hello.lnk"];
        Assert.Equal((StartupSource.StartupFolderUser, false, null), (user.Source, user.Enabled, user.CommandPath));
        var machine = items["startup-machine:shared.lnk"];
        Assert.Equal((StartupSource.StartupFolderMachine, true), (machine.Source, machine.Enabled));
    }

    [Fact]
    public void EverySourceDenied_IsAccessDeniedWithNoItems()
    {
        var reg = new FakeRegistryReader().Deny(LM, V64, Run).Deny(LM, V32, Run).Deny(CU, V64, Run);
        var dirs = new FakeDirectoryLister { User = ReaderResult<IReadOnlyList<string>>.Denied([]), Machine = ReaderResult<IReadOnlyList<string>>.Denied([]) };
        var r = Read(reg, dirs);
        Assert.Equal(SourceStatus.AccessDenied, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact]
    public void AbsentRunKeys_AreOkAndEmpty_NotUnavailable()
    {
        // A missing Run key (HKCU, WOW6432Node) means "no entries there", so the snapshot can still be recorded as complete.
        var r = StartupItemReader.ReadDetailed(new FakeRegistryReader().SetValue(LM, V64, Run, "Only", "a.exe"), new FakeDirectoryLister(), Fake);
        Assert.Equal(SourceStatus.Ok, r.SourceStatuses[StartupSource.RunKey32]);
        Assert.Equal(SourceStatus.Ok, r.SourceStatuses[StartupSource.RunKeyUser]);
        Assert.Equal(["Only"], r.Items.Select(i => i.Name));
    }

    [Fact]
    public void FolderListedAsAbsent_IsOkAndEmpty_UnreadableFolder_IsReadError()
    {
        var dirs = new FakeDirectoryLister { User = FakeDirectoryLister.Files(), Machine = ReaderResult<IReadOnlyList<string>>.ReadError([]) };
        var r = StartupItemReader.ReadDetailed(new FakeRegistryReader(), dirs, Fake);
        Assert.Equal(SourceStatus.Ok, r.SourceStatuses[StartupSource.StartupFolderUser]);
        Assert.Equal(SourceStatus.ReadError, r.SourceStatuses[StartupSource.StartupFolderMachine]);
    }

    [Fact]
    public void ReadErrorOnARunKeyEnumeration_MakesThatSourceNotOk_NotAbsent()
    {
        var reg = new FakeRegistryReader().SetValue(LM, V64, Run, "Tool", "a.exe").Fail(CU, V64, Run);
        var r = StartupItemReader.ReadDetailed(reg, new FakeDirectoryLister { User = FakeDirectoryLister.Files(), Machine = FakeDirectoryLister.Files() }, Fake);
        Assert.Equal(SourceStatus.ReadError, r.SourceStatuses[StartupSource.RunKeyUser]);
        Assert.Equal(SourceStatus.Ok, r.SourceStatuses[StartupSource.RunKeyMachine]);
        Assert.Equal(SourceStatus.Ok, r.SourceStatuses[StartupSource.RunKey32]); // absent: still complete
        Assert.Equal(["Tool"], r.Items.Select(i => i.Name));
    }

    [Fact]
    public void ReadErrorOnAStartupApprovedKey_MakesTheSourceNotOk()
    {
        var reg = new FakeRegistryReader().SetValue(CU, V64, Run, "Tool", "a.exe").Fail(CU, V64, Approved + @"\Run");
        var r = StartupItemReader.ReadDetailed(reg, new FakeDirectoryLister(), Fake);
        Assert.Equal(SourceStatus.ReadError, r.SourceStatuses[StartupSource.RunKeyUser]);
        Assert.Null(r.Items.Single().Enabled);
    }

    [Fact]
    public void MissingApprovalRecord_IsUnknownButTheSourceStaysOk()
    {
        var reg = new FakeRegistryReader().SetValue(CU, V64, Run, "Tool", "a.exe");
        Assert.Equal(SourceStatus.Ok, StartupItemReader.ReadDetailed(reg, new FakeDirectoryLister(), Fake).SourceStatuses[StartupSource.RunKeyUser]);
    }

    [Fact]
    public void NameAndCommand_AreCappedAt256Characters()
    {
        var long300 = new string('y', 300);
        var item = Read(new FakeRegistryReader().SetValue(CU, V64, Run, long300, long300)).Data.Single();
        Assert.Equal(new string('y', 256) + "…", item.Name);
        Assert.Equal(new string('y', 256) + "…", item.CommandPath);
        Assert.Equal("hkcu-run:" + item.Name, item.Id);
    }

    [Theory]
    [InlineData(@"D:\Redirected\Startup", @"D:\Redirected", true)]  // the parent exists: believably absent
    [InlineData(@"\\srv\share\Startup", @"\\srv\share", true)]      // the share answers, the folder is not on it
    [InlineData(@"\\srv\share\Startup", @"nothing", false)]         // offline share
    [InlineData(@"Z:\Redirected\Startup", @"nothing", false)]       // unmounted drive
    public void IsAbsent_NeedsTheParentToExist_OrAPresentFixedDriveRoot(string dir, string existing, bool expected) =>
        Assert.Equal(expected, WindowsDirectoryLister.IsAbsent(dir, p => p.Equals(existing, StringComparison.OrdinalIgnoreCase)));

    [Fact]
    public void IsAbsent_AnAnsweringRootThatIsNotALocalFixedDrive_DoesNotVouchForTheFolder() =>
        Assert.False(WindowsDirectoryLister.IsAbsent(@"\\srv\share\Startup", p => p == @"\\srv\share\"));

    [Fact]
    public void WindowsDirectoryLister_FolderNotFoundWithoutAVouchingAncestor_IsReadError_NotOkEmpty()
    {
        var missing = Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N"), "Startup");
        Assert.Equal(SourceStatus.ReadError, WindowsDirectoryLister.ListFileNames(missing, _ => false).Status);
        var absent = WindowsDirectoryLister.ListFileNames(missing, _ => true);
        Assert.Equal(SourceStatus.Ok, absent.Status);
        Assert.Empty(absent.Data);
    }

    [Fact]
    public void WindowsDirectoryLister_MissingFolder_IsOkAndEmpty()
    {
        var missing = Path.Combine(Path.GetTempPath(), "revifox-no-such-" + Guid.NewGuid().ToString("N"));
        var r = WindowsDirectoryLister.ListFileNames(missing);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Empty(r.Data);
        Assert.Equal(SourceStatus.Ok, WindowsDirectoryLister.ListFileNames("").Status);
    }

    [Fact]
    public void WindowsDirectoryLister_ExistingFolder_ListsFileNamesOnly()
    {
        var dir = Directory.CreateTempSubdirectory("revifox-lister-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "a.lnk"), "");
            Directory.CreateDirectory(Path.Combine(dir.FullName, "sub"));
            var r = WindowsDirectoryLister.ListFileNames(dir.FullName);
            Assert.Equal(SourceStatus.Ok, r.Status);
            Assert.Equal(["a.lnk"], r.Data);
        }
        finally { dir.Delete(recursive: true); }
    }

    [Fact]
    public void MixedDenial_IsOkWithReadableDataAndPerSourceStatuses()
    {
        var reg = new FakeRegistryReader().Deny(LM, V64, Run).SetValue(CU, V64, Run, "Mine", "a.exe");
        var r = StartupItemReader.ReadDetailed(reg, new FakeDirectoryLister(), Fake);
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Equal(["Mine"], r.Items.Select(i => i.Name));
        Assert.Equal(SourceStatus.AccessDenied, r.SourceStatuses[StartupSource.RunKeyMachine]);
        Assert.Equal(SourceStatus.Ok, r.SourceStatuses[StartupSource.RunKeyUser]);
        Assert.Equal(SourceStatus.Ok, r.SourceStatuses[StartupSource.RunKey32]); // absent key = empty, not unavailable
        // Not implemented in M2: reported as NotAvailable, never silently Ok.
        Assert.Equal(SourceStatus.NotAvailable, r.SourceStatuses[StartupSource.ScheduledTaskLogon]);
        Assert.Equal(SourceStatus.NotAvailable, r.SourceStatuses[StartupSource.ServiceAuto]);
    }

    [Fact]
    public void OddValues_DoNotThrow_AndDegradeToNulls()
    {
        var reg = new FakeRegistryReader()
            .SetValue(CU, V64, Run, "Dword", 5)                      // not a string: listed, no command
            .SetValue(CU, V64, Run, "", "default.exe")               // unnamed default value: skipped
            .SetValue(CU, V64, Run, "Short", "a.exe")
            .SetValue(CU, V64, Approved + @"\Run", "Short", Array.Empty<byte>()) // empty blob: unknown state
            .SetValue(CU, V64, Approved + @"\Run", "Dword", "not-bytes");
        var items = Read(reg).Data.ToDictionary(i => i.Name);
        Assert.Equal(2, items.Count);
        Assert.Null(items["Dword"].CommandPath);
        Assert.Null(items["Dword"].Enabled);
        Assert.Null(items["Short"].Enabled);
    }

    [Fact]
    public void NamesAndCommands_NeverCarrySidsOrProfile()
    {
        const string sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        var reg = new FakeRegistryReader().SetValue(CU, V64, Run, $"Task {sid}", $@"""C:\Users\someone\a.exe"" /u {sid}");
        var item = Read(reg).Data.Single();
        Assert.Equal("Task <sid>", item.Name);
        Assert.Equal("hkcu-run:task <sid>", item.Id);
        Assert.Equal(@"""%USERPROFILE%\a.exe"" /u <sid>", item.CommandPath);
    }

    [Fact]
    public void Ids_AreCaseFoldedAndStable()
    {
        var a = Read(new FakeRegistryReader().SetValue(CU, V64, Run, "MyTool", "x")).Data.Single();
        var b = Read(new FakeRegistryReader().SetValue(CU, V64, Run, "MYTOOL", "y")).Data.Single();
        Assert.Equal(a.Id, b.Id);
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_ReadsRealStartupItems()
    {
        var r = StartupItemReader.ReadDetailed(new WindowsRegistryReader(), new WindowsDirectoryLister());
        Assert.Equal(SourceStatus.Ok, r.Status);
        // The M2 registry probe found 2 + 1 + 7 Run values on this PC; keep the range loose.
        Assert.InRange(r.Items.Count, 1, 200);
        Assert.Contains(r.Items, i => i.Source == StartupSource.RunKeyUser);
        Assert.All(r.Items, i => Assert.DoesNotContain(Environment.UserName, i.Id, StringComparison.OrdinalIgnoreCase));
        Assert.All(r.Items.Where(i => i.CommandPath is not null), i =>
            Assert.DoesNotContain(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), i.CommandPath!, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(SourceStatus.Ok, r.SourceStatuses[StartupSource.StartupFolderUser]);
    }
}
