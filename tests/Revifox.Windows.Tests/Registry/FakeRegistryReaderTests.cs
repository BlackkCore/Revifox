using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows.Tests;

public class FakeRegistryReaderTests
{
    private const RegistryHive H = RegistryHive.LocalMachine;
    private const RegistryView V = RegistryView.Registry64;

    [Fact]
    public void ReadString_ReturnsSetValue_AndNotAvailableForMissingKeyOrValue()
    {
        var f = new FakeRegistryReader().SetValue(H, V, @"A\B", "x", "hello");
        Assert.Equal("hello", f.ReadString(H, V, @"A\B", "x").Data);
        Assert.Equal(SourceStatus.NotAvailable, f.ReadString(H, V, @"A\B", "nope").Status);
        Assert.Equal(SourceStatus.NotAvailable, f.ReadString(H, V, @"A\C", "x").Status);
    }

    [Fact]
    public void WrongValueType_IsNotAvailable()
    {
        var f = new FakeRegistryReader().SetValue(H, V, "A", "s", "text").SetValue(H, V, "A", "n", 5);
        Assert.Equal(SourceStatus.NotAvailable, f.ReadNumber(H, V, "A", "s").Status);
        Assert.Equal(SourceStatus.NotAvailable, f.ReadString(H, V, "A", "n").Status);
        Assert.Equal(5L, f.ReadNumber(H, V, "A", "n").Data);
    }

    [Fact]
    public void ReadBytes_ReturnsBytes()
    {
        var f = new FakeRegistryReader().SetValue(H, V, "A", "b", new byte[] { 2, 0 });
        Assert.Equal(new byte[] { 2, 0 }, f.ReadBytes(H, V, "A", "b").Data);
    }

    [Fact]
    public void ViewsAndHivesAreSeparate()
    {
        var f = new FakeRegistryReader().SetValue(H, RegistryView.Registry32, "A", "x", "32");
        Assert.Equal(SourceStatus.NotAvailable, f.ReadString(H, V, "A", "x").Status);
        Assert.Equal(SourceStatus.NotAvailable, f.ReadString(RegistryHive.CurrentUser, RegistryView.Registry32, "A", "x").Status);
    }

    [Fact]
    public void DeniedKey_ReturnsAccessDeniedForEveryOperation()
    {
        var f = new FakeRegistryReader().SetValue(H, V, "A", "x", "1").Deny(H, V, "A");
        Assert.Equal(SourceStatus.AccessDenied, f.ReadString(H, V, "A", "x").Status);
        Assert.Equal(SourceStatus.AccessDenied, f.ReadNumber(H, V, "A", "x").Status);
        Assert.Equal(SourceStatus.AccessDenied, f.ReadBytes(H, V, "A", "x").Status);
        Assert.Equal(SourceStatus.AccessDenied, f.SubKeyNames(H, V, "A").Status);
        Assert.Equal(SourceStatus.AccessDenied, f.ValueNames(H, V, "A").Status);
    }

    [Fact]
    public void FailingKey_ReturnsReadErrorForEveryOperation_NotAbsent()
    {
        var f = new FakeRegistryReader().SetValue(H, V, "A", "x", "1").Fail(H, V, "A");
        Assert.Equal(SourceStatus.ReadError, f.ReadString(H, V, "A", "x").Status);
        Assert.Equal(SourceStatus.ReadError, f.ReadNumber(H, V, "A", "x").Status);
        Assert.Equal(SourceStatus.ReadError, f.ReadBytes(H, V, "A", "x").Status);
        Assert.Equal(SourceStatus.ReadError, f.SubKeyNames(H, V, "A").Status);
        Assert.Equal(SourceStatus.ReadError, f.ValueNames(H, V, "A").Status);
    }

    [Fact]
    public void ReadNumber_DwordWithTheHighBitSet_IsUnsigned_LikeTheRealReader()
    {
        var f = new FakeRegistryReader().SetValue(H, V, "A", "x", int.MinValue).SetValue(H, V, "A", "q", long.MaxValue);
        Assert.Equal(0x80000000L, f.ReadNumber(H, V, "A", "x").Data);
        Assert.Equal(long.MaxValue, f.ReadNumber(H, V, "A", "q").Data);
    }

    [Fact]
    public void SubKeyNames_ListsDirectChildrenOnce_AndValueNamesList()
    {
        var f = new FakeRegistryReader()
            .SetValue(H, V, @"U\one", "DisplayName", "1")
            .SetValue(H, V, @"U\one\deep", "z", "z")
            .AddKey(H, V, @"U\two");
        var subs = f.SubKeyNames(H, V, "U");
        Assert.Equal(SourceStatus.Ok, subs.Status);
        Assert.Equal(["one", "two"], subs.Data.OrderBy(x => x));
        Assert.Equal(["DisplayName"], f.ValueNames(H, V, @"U\one").Data);
        Assert.Equal(SourceStatus.NotAvailable, f.SubKeyNames(H, V, "Missing").Status);
        Assert.Empty(f.SubKeyNames(H, V, "Missing").Data);
    }
}
