using System.Security.Principal;
using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows.Tests;

public class WindowsRegistryReaderTests
{
    private const RegistryHive H = RegistryHive.LocalMachine;
    private const RegistryView V = RegistryView.Registry64;
    private const string CurrentVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private static readonly WindowsRegistryReader Reader = new();

    [Theory]
    [InlineData(typeof(IOException), SourceStatus.ReadError)]
    [InlineData(typeof(ObjectDisposedException), SourceStatus.ReadError)]
    [InlineData(typeof(UnauthorizedAccessException), SourceStatus.AccessDenied)]
    [InlineData(typeof(System.Security.SecurityException), SourceStatus.AccessDenied)]
    public void FailureWhileReadingAnExistingKey_IsReadErrorOrDenied_NeverAbsent(Type failure, SourceStatus expected)
    {
        // HKCU\Software always exists, so the body runs and throws like a registry I/O failure would.
        var r = WindowsRegistryReader.WithKey<IReadOnlyList<string>>(RegistryHive.CurrentUser, RegistryView.Registry64, "Software", [],
            _ => throw (Exception)Activator.CreateInstance(failure, "x")!);
        Assert.Equal(expected, r.Status);
        Assert.Empty(r.Data);
    }

    [Fact, Trait("Category", "DevPc")]
    public void ReadString_WindowsBuildNumber_IsOkAndNumeric()
    {
        var r = Reader.ReadString(H, V, CurrentVersion, "CurrentBuildNumber");
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.True(int.Parse(r.Data!) > 19000);
    }

    [Fact, Trait("Category", "DevPc")]
    public void ReadNumber_Ubr_IsOkAndPositive()
    {
        var r = Reader.ReadNumber(H, V, CurrentVersion, "UBR");
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.True(r.Data > 0);
    }

    [Fact, Trait("Category", "DevPc")]
    public void MissingKey_IsNotAvailable_ForEveryOperation()
    {
        const string missing = @"SOFTWARE\RevifoxDoesNotExist\Nope";
        Assert.Equal(SourceStatus.NotAvailable, Reader.ReadString(H, V, missing, "x").Status);
        Assert.Equal(SourceStatus.NotAvailable, Reader.ReadNumber(H, V, missing, "x").Status);
        Assert.Equal(SourceStatus.NotAvailable, Reader.ReadBytes(H, V, missing, "x").Status);
        var subs = Reader.SubKeyNames(H, V, missing);
        Assert.Equal(SourceStatus.NotAvailable, subs.Status);
        Assert.Empty(subs.Data);
        Assert.Equal(SourceStatus.NotAvailable, Reader.ValueNames(H, V, missing).Status);
    }

    [Fact, Trait("Category", "DevPc")]
    public void MissingValue_AndWrongType_AreNotAvailable()
    {
        Assert.Equal(SourceStatus.NotAvailable, Reader.ReadString(H, V, CurrentVersion, "RevifoxNoSuchValue").Status);
        Assert.Equal(SourceStatus.NotAvailable, Reader.ReadNumber(H, V, CurrentVersion, "CurrentBuildNumber").Status); // REG_SZ, not a number
        Assert.Equal(SourceStatus.NotAvailable, Reader.ReadString(H, V, CurrentVersion, "UBR").Status); // REG_DWORD, not a string
    }

    [Fact, Trait("Category", "DevPc")]
    public void SubKeyNamesAndValueNames_ListRealKeys()
    {
        var subs = Reader.SubKeyNames(H, V, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
        Assert.Equal(SourceStatus.Ok, subs.Status);
        Assert.NotEmpty(subs.Data);
        var values = Reader.ValueNames(H, V, CurrentVersion);
        Assert.Equal(SourceStatus.Ok, values.Status);
        Assert.Contains("UBR", values.Data);
    }

    [Fact, Trait("Category", "DevPc")]
    public void ReadBytes_RealBinaryValue_IsOk_AndWrongTypeIsNotAvailable()
    {
        // FullProcessInformationSID (REG_BINARY) ships with every Windows 8+ install; only the length is checked, bytes are never inspected or printed.
        var r = Reader.ReadBytes(H, V, @"SYSTEM\CurrentControlSet\Control\Windows", "FullProcessInformationSID");
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.True(r.Data!.Length > 0);
        Assert.Equal(SourceStatus.NotAvailable, Reader.ReadBytes(H, V, CurrentVersion, "UBR").Status);
    }

    [Fact, Trait("Category", "DevPc")]
    public void ReadString_ExpandString_IsReturnedUnexpanded()
    {
        // System windir is REG_EXPAND_SZ "%SystemRoot%"; DoNotExpandEnvironmentNames must keep the token.
        var r = Reader.ReadString(H, V, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "windir");
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.Contains('%', r.Data!);
    }

    [Fact, Trait("Category", "DevPc")]
    public void ReadNumber_RealQword_IsOkAndPositive()
    {
        var r = Reader.ReadNumber(H, V, CurrentVersion, "InstallTime"); // REG_QWORD (FILETIME)
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.True(r.Data > 0);
    }

    [Theory]
    [InlineData(int.MinValue, 0x80000000L)] // REG_DWORD with the high bit set arrives from the BCL as a negative int
    [InlineData(-1, 0xFFFFFFFFL)]
    [InlineData(7, 7L)]
    [InlineData(long.MaxValue, long.MaxValue)] // REG_QWORD
    public void ToNumber_ReadsDwordAsUnsigned_AndQwordAsIs(object raw, long expected) =>
        Assert.Equal(expected, WindowsRegistryReader.ToNumber(raw));

    [Fact]
    public void ToNumber_OtherTypes_AreNull() => Assert.Null(WindowsRegistryReader.ToNumber("7"));

    [Fact, Trait("Category", "DevPc")]
    public void ProtectedKey_IsAccessDenied_ForStandardUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        Assert.SkipWhen(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator), "SAM is readable only elevated/SYSTEM; this test needs a standard (non-elevated) user");
        var r = Reader.SubKeyNames(H, V, @"SAM\SAM");
        Assert.Equal(SourceStatus.AccessDenied, r.Status);
        Assert.Empty(r.Data);
    }
}
