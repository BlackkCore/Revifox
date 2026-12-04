using Microsoft.Win32;
using Revifox.Core;

namespace Revifox.Windows.Tests;

public class PolicyProbeTests
{
    private const RegistryHive H = RegistryHive.LocalMachine;
    private const RegistryView V = RegistryView.Registry64;
    private const string Pol = @"SOFTWARE\Policies\Microsoft\Dsh";

    private static ReaderResult<bool> Probe(FakeRegistryReader r, string value = "AllowNewsAndInterests") =>
        PolicyProbe.IsPolicyControlled(r, @"Microsoft\Dsh", value);

    [Fact]
    public void ExactValuePresent_IsTrue()
    {
        var r = Probe(new FakeRegistryReader().SetValue(H, V, Pol, "AllowNewsAndInterests", 0));
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.True(r.Data);
    }

    [Fact]
    public void ValueNameCaseDiffers_IsStillTrue() =>
        Assert.True(Probe(new FakeRegistryReader().SetValue(H, V, Pol, "allownewsandinterests", 0)).Data);

    [Fact]
    public void OnlySiblingValuePresent_IsFalse()
    {
        var r = Probe(new FakeRegistryReader().SetValue(H, V, Pol, "SomethingElse", 1));
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.False(r.Data);
    }

    [Fact]
    public void KeyExistsButEmpty_IsFalse()
    {
        var r = Probe(new FakeRegistryReader().AddKey(H, V, Pol));
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.False(r.Data);
    }

    [Fact]
    public void ValueOnlyInChildKey_IsFalse() =>
        Assert.False(Probe(new FakeRegistryReader().SetValue(H, V, Pol + @"\Child", "AllowNewsAndInterests", 0)).Data);

    [Fact]
    public void KeyMissing_IsOkFalse()
    {
        var r = Probe(new FakeRegistryReader());
        Assert.Equal(SourceStatus.Ok, r.Status);
        Assert.False(r.Data);
    }

    [Fact]
    public void KeyDenied_IsDenied()
    {
        var r = Probe(new FakeRegistryReader().Deny(H, V, Pol));
        Assert.Equal(SourceStatus.AccessDenied, r.Status);
        Assert.False(r.Data);
    }

    [Fact, Trait("Category", "DevPc")]
    public void DevPc_KnownPolicyValue_ReturnsStatusWithoutThrowing()
    {
        // Probe 2026-11-29: this PC has the value Microsoft\Dsh\AllowNewsAndInterests; assert only the status (the value is the owner's to change).
        var real = new WindowsRegistryReader();
        Assert.Equal(SourceStatus.Ok, PolicyProbe.IsPolicyControlled(real, @"Microsoft\Dsh", "AllowNewsAndInterests").Status);
        var bogus = PolicyProbe.IsPolicyControlled(real, @"Microsoft\Dsh", "NoSuchPolicyValue_Revifox");
        Assert.Equal(SourceStatus.Ok, bogus.Status);
        Assert.False(bogus.Data);
    }
}
