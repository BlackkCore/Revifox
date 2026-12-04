namespace Revifox.Core.Tests;

public class BootTypeMappingTests
{
    [Fact] public void FromKernelBootType_0_IsCold() => Assert.Equal(BootType.Cold, BootTypeMapping.FromKernelBootType(0));

    [Theory, InlineData(1), InlineData(2), InlineData(99)]
    public void FromKernelBootType_Other_IsUnknown(int raw) => Assert.Equal(BootType.Unknown, BootTypeMapping.FromKernelBootType(raw));
}
